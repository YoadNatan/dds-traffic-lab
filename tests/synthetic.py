"""Synthetic runs for the tests: a real plan (from ddslab.plan) plus a capture
and node summaries shaped like the ones Connext and `ddslab node` produce.
Lets the analyzer and the report be tested without RTI Connext or a network."""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from pathlib import Path

from ddslab import rtps
from ddslab.gen_xml import write_run_files
from ddslab.matrix import parse_matrix
from ddslab.model import parse_model
from ddslab.pcapio import PcapWriter, ip_packets_for_udp
from ddslab.plan import build_plan
from ddslab.util import lat_bucket, write_json

MINI_MODEL = {
    "system": {"name": "mini", "domain_id": 3},
    "roles": {"sensor": {"count": 3}, "station": {"count": 2}},
    "topics": {
        "Track": {"payload_bytes": 100, "instances": 2, "rate_hz": 10, "publishers": ["sensor"],
                  "subscribers": ["station"], "reliability": "best_effort", "durability": "volatile",
                  "history_depth": 1},
        "Order": {"payload_bytes": 64, "instances": 1, "rate_hz": 5, "publishers": ["station"],
                  "subscribers": ["sensor"], "reliability": "reliable", "durability": "transient_local",
                  "history_depth": 1},
    },
    "network": {"budgets_mbps": [0.5, 2]},
}

MINI_MATRIX = {
    "duration_sec": 12, "warmup_sec": 3, "linger_sec": 1,
    "late_joiner": {"role": "station", "at_sec": 6},
    "variants": [{"name": "baseline"}],
}

SPDP_FILLER = 600
SEDP_FILLER = 400
MATCH_DELAY = 0.6        # data starts this long after both ends are up
HB_EVERY = 4             # piggyback heartbeat every N reliable data messages
SEDP_CTRL_PER_PAIR = 6   # 3 heartbeats + 3 acknacks per ordered pair


@dataclass
class Packet:
    t: float             # absolute time
    src_port: int
    dst_port: int
    payload: bytes
    cat: str             # expected category (for assertions)
    topic: str | None = None


@dataclass
class SimRun:
    run_dir: Path
    plan: dict
    start: float
    packets: list[Packet] = field(default_factory=list)
    prefixes: dict[str, bytes] = field(default_factory=dict)
    spdp_lens: list[int] = field(default_factory=list)   # serialized DATA(p) size of every SPDP message
    sedp_lens: list[int] = field(default_factory=list)

    def count(self, a: float, b: float, cat: str | None = None) -> tuple[int, int]:
        """(packets, IP bytes) with a <= t - start < b (IP bytes = payload + 28; no fragmentation here)."""
        sel = [p for p in self.packets if a <= p.t - self.start < b and (cat is None or p.cat == cat)]
        return len(sel), sum(len(p.payload) + 28 for p in sel)


def _prefix(src_id: int) -> bytes:
    return struct.pack(">III", 0x0A000001, 0x1000 + src_id, 1)


def make_run(root: Path, model_data: dict = MINI_MODEL, matrix_data: dict = MINI_MATRIX,
             start: float = 1_700_000_000.0, run_index: int = 0, lose: int = 2) -> SimRun:
    model = parse_model(model_data)
    matrix = parse_matrix(matrix_data, model)
    run = matrix.runs(model)[run_index]
    plan = build_plan(model, matrix, run)
    run_dir = Path(root) / "runs" / run.run_id
    write_run_files(plan, run_dir)
    write_json(run_dir / "run.json", {"start_epoch": start, "host_offsets": {"local": 0.0}})
    sim = SimRun(run_dir, plan, start)
    _simulate(sim)
    _write_capture(sim, run_dir / "capture_local.pcap")
    _write_summaries(sim, lose)
    return sim


def _simulate(sim: SimRun) -> None:
    plan, S = sim.plan, sim.start
    nodes = plan["nodes"]
    topics = plan["model"]["topics"]
    duration = float(plan["timing"]["duration_sec"])
    for n in nodes:
        sim.prefixes[n["name"]] = _prefix(n["src_id"])
    start_of = {n["name"]: float(n["start_offset_sec"]) for n in nodes}
    sport = {n["name"]: 40000 + n["src_id"] for n in nodes}
    pk = sim.packets

    def hdr(name: str) -> bytes:
        return rtps.build_header(sim.prefixes[name])

    # ---- SPDP: 5 initial announcements to every peer, 2 to each newcomer
    for a in nodes:
        pl = rtps.build_spdp_payload(a["name"], sim.prefixes[a["name"]],
                                     meta=[("127.0.0.1", a["ports"]["meta_unicast"])],
                                     user=[("127.0.0.1", a["ports"]["user_unicast"])], filler=SPDP_FILLER)
        sends = []
        for k in range(5):
            for b in nodes:
                if b is not a:
                    sends.append((start_of[a["name"]] + 0.05 + 0.2 * k, b))
        for b in nodes:
            if b is not a and start_of[b["name"]] > start_of[a["name"]]:
                for k in range(2):
                    sends.append((start_of[b["name"]] + 0.1 + 0.2 * k, b))
        for i, (t, b) in enumerate(sorted(sends, key=lambda x: x[0])):
            msg = hdr(a["name"]) + rtps.build_info_ts(S + t) + rtps.build_data(0x000100C7, 0x000100C2, i + 1, pl)
            pk.append(Packet(S + t, sport[a["name"]], b["ports"]["meta_unicast"], msg, "spdp"))
            sim.spdp_lens.append(len(pl))

    # ---- SEDP: every endpoint announced to every peer, plus reliability control
    for a in nodes:
        for b in nodes:
            if a is b:
                continue
            t = max(start_of[a["name"]], start_of[b["name"]]) + 0.25
            sn = 0
            for side, ents in (("w", a["writes"]), ("r", a["reads"])):
                for tn in ents:
                    sn += 1
                    ent = topics[tn]["writer_entity_id"] if side == "w" else topics[tn]["reader_entity_id"]
                    guid = sim.prefixes[a["name"]] + struct.pack(">I", ent)
                    pl = rtps.build_sedp_payload(tn, topics[tn]["type_name"], guid, filler=SEDP_FILLER)
                    sim.sedp_lens.append(len(pl))
                    wid, rid = (0x000003C2, 0x000003C7) if side == "w" else (0x000004C2, 0x000004C7)
                    msg = (hdr(a["name"]) + rtps.build_info_dst(sim.prefixes[b["name"]]) + rtps.build_info_ts(S + t)
                           + rtps.build_data(rid, wid, sn, pl))
                    pk.append(Packet(S + t + 0.001 * sn, sport[a["name"]], b["ports"]["meta_unicast"], msg, "sedp"))
            for k in range(SEDP_CTRL_PER_PAIR // 2):
                tt = t + 0.05 + 0.1 * k
                hb = hdr(a["name"]) + rtps.build_info_dst(sim.prefixes[b["name"]]) + rtps.build_heartbeat(
                    0x000003C7, 0x000003C2, 1, max(sn, 1), k + 1)
                pk.append(Packet(S + tt, sport[a["name"]], b["ports"]["meta_unicast"], hb, "discovery_control"))
                ack = hdr(b["name"]) + rtps.build_info_dst(sim.prefixes[a["name"]]) + rtps.build_acknack(
                    0x000003C7, 0x000003C2, max(sn, 1) + 1, k + 1)
                pk.append(Packet(S + tt + 0.002, sport[b["name"]], a["ports"]["meta_unicast"], ack, "discovery_control"))

    # ---- user data, unicast to every matched reader
    for tn, t in topics.items():
        rate = float(t["instances"]) * float(t["rate_hz"])
        reliable = t["reliability"] == "reliable"
        payload = b"\x00\x01\x00\x00" + bytes(int(t["wire_payload_bytes"]))
        for w in nodes:
            if tn not in w["writes"]:
                continue
            readers = [r for r in nodes if tn in r["reads"] and r is not w]
            t_first = start_of[w["name"]] + MATCH_DELAY
            n_samples = int((duration - t_first) * rate)
            for i in range(n_samples):
                ts = t_first + i / rate
                sn = i + 1
                for r in readers:
                    if ts < max(start_of[w["name"]], start_of[r["name"]]) + MATCH_DELAY:
                        continue
                    msg = (hdr(w["name"]) + rtps.build_info_dst(sim.prefixes[r["name"]]) + rtps.build_info_ts(S + ts)
                           + rtps.build_data(t["reader_entity_id"], t["writer_entity_id"], sn, payload))
                    hb = reliable and sn % HB_EVERY == 0
                    if hb:
                        msg += rtps.build_heartbeat(t["reader_entity_id"], t["writer_entity_id"], 1, sn, sn // HB_EVERY)
                    pk.append(Packet(S + ts, sport[w["name"]], r["ports"]["user_unicast"], msg, "user_data", tn))
                    if hb:
                        ack = (hdr(r["name"]) + rtps.build_info_dst(sim.prefixes[w["name"]])
                               + rtps.build_acknack(t["reader_entity_id"], t["writer_entity_id"], sn + 1, sn // HB_EVERY))
                        pk.append(Packet(S + ts + 0.001, sport[r["name"]], w["ports"]["user_unicast"], ack,
                                         "user_control", tn))
    pk.sort(key=lambda p: p.t)


def _write_capture(sim: SimRun, path: Path) -> None:
    with PcapWriter(path) as w:
        for i, p in enumerate(sim.packets):
            for ipk in ip_packets_for_udp("127.0.0.1", p.src_port, "127.0.0.1", p.dst_port, p.payload, i):
                w.write(p.t, ipk)


def _write_summaries(sim: SimRun, lose: int) -> None:
    plan, S = sim.plan, sim.start
    topics = plan["model"]["topics"]
    duration = float(plan["timing"]["duration_sec"])
    nodes = plan["nodes"]
    for n in nodes:
        start = float(n["start_offset_sec"])
        matched = (0.7 if n["late"] else 0.55 + 0.01 * n["src_id"])
        sent, recv, lost, lat = {}, {}, {}, {}
        for tn in n["writes"]:
            rate = float(topics[tn]["instances"]) * float(topics[tn]["rate_hz"])
            sent[tn] = int((duration - start - MATCH_DELAY) * rate)
        for tn in n["reads"]:
            got = sum(1 for p in sim.packets if p.topic == tn and p.cat == "user_data"
                      and p.dst_port == n["ports"]["user_unicast"])
            recv[tn] = got
            lost[tn] = lose if (tn == "Track" and n["src_id"] == min(x["src_id"] for x in nodes if tn in x["reads"])) else 0
            lat[tn] = {str(lat_bucket(350.0)): got}
        summary = {
            "node": n["name"], "role": n["role"], "host": n["host"], "late": n["late"],
            "participant_id": n["participant_id"], "src_id": n["src_id"], "t0": S + start, "clock_offset": 0.0,
            "scheduled_start": S + start, "participant_created_s": 0.03, "all_matched_s": matched,
            "matched": {"writers": {}, "readers": {}},
            "first_sample_s": {tn: matched + 0.05 for tn in n["reads"]},
            "all_sources_s": {tn: matched + 0.15 for tn in n["reads"]},
            "first_from_s": {}, "sent": sent, "target_sent": dict(sent), "write_errors": {},
            "received": recv, "lost": lost, "duplicates": {}, "latency_hist_local": lat, "latency_hist_remote": {},
            "protocol": {}, "errors": [],
        }
        write_json(sim.run_dir / "nodes" / n["name"] / "summary.json", summary)
