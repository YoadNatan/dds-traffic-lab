"""Turn a run (capture files + node logs) into metrics.

Works in two modes:
* run mode: a run directory made by `ddslab run` (plan.json, nodes/*, capture*.pcap*)
* capture mode: any pcap/pcapng of any RTI Connext system (`ddslab analyze --pcap`),
  with participants named from their SPDP announcements.
"""
from __future__ import annotations

import math
import statistics
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from . import rtps
from .pcapio import iter_udp
from .util import hist_merge, hist_stats, read_json, read_jsonl

CATS = ["user_data", "user_control", "spdp", "sedp", "discovery_control", "builtin_other", "other"]
DISCOVERY_CATS = ["spdp", "sedp", "discovery_control", "builtin_other"]
CAT_LABELS = {
    "user_data": "User data (DATA/DATA_FRAG/DATA_BATCH)",
    "user_control": "Reliability control (HEARTBEAT/ACKNACK/GAP)",
    "spdp": "Participant discovery (SPDP/SPDP2)",
    "sedp": "Endpoint discovery (SEDP)",
    "discovery_control": "Discovery reliability control",
    "builtin_other": "Other builtin (SPDP2/TypeLookup/liveliness...)",
    "other": "Other / non-RTPS",
}
BIN = 0.1  # seconds


class Binned:
    """Values accumulated in BIN-second bins relative to a reference time."""

    def __init__(self) -> None:
        self.d: dict[int, float] = defaultdict(float)

    def add(self, rel: float, v: float) -> None:
        self.d[int(math.floor(rel / BIN))] += v

    def total(self, a: float | None = None, b: float | None = None) -> float:
        lo = -10 ** 12 if a is None else int(math.floor(a / BIN + 1e-9))
        hi = 10 ** 12 if b is None else int(math.floor(b / BIN + 1e-9))
        return sum(v for k, v in self.d.items() if lo <= k < hi)

    def per_second(self, start: float, end: float) -> list[float]:
        n = max(int(math.ceil(end - start)), 0)
        out = [0.0] * n
        for k, v in self.d.items():
            t = k * BIN - start
            i = int(math.floor(t + 1e-9))
            if 0 <= i < n:
                out[i] += v
        return out

    def last_rel(self) -> float | None:
        return (max(self.d) + 1) * BIN if self.d else None


def _binned_dict() -> dict[str, Binned]:
    return defaultdict(Binned)


@dataclass
class CaptureStats:
    t_ref: float | None = None
    first_ts: float | None = None
    last_ts: float | None = None
    files: list[str] = field(default_factory=list)
    datagrams: int = 0
    rtps_messages: int = 0
    non_rtps: int = 0
    truncated: int = 0
    max_rtps_message: int = 0
    cat_pkts: dict[str, Binned] = field(default_factory=_binned_dict)
    cat_bytes: dict[str, Binned] = field(default_factory=_binned_dict)
    topic_data_bytes: dict[str, Binned] = field(default_factory=_binned_dict)
    topic_ctrl_bytes: dict[str, Binned] = field(default_factory=_binned_dict)
    topic_pkts: dict[str, Binned] = field(default_factory=_binned_dict)
    topic_samples: dict[str, Binned] = field(default_factory=_binned_dict)
    topic_payload_bytes: dict[str, Binned] = field(default_factory=_binned_dict)
    tx_bytes: dict[str, Binned] = field(default_factory=_binned_dict)   # by sender guid prefix
    tx_pkts: dict[str, Binned] = field(default_factory=_binned_dict)
    rx_bytes: dict[str, Binned] = field(default_factory=_binned_dict)   # by "ip:port"
    rx_pkts: dict[str, Binned] = field(default_factory=_binned_dict)
    multicast_bytes: Binned = field(default_factory=Binned)
    participants: dict[str, dict] = field(default_factory=dict)        # guid prefix -> info
    endpoint_topics: dict[str, str] = field(default_factory=dict)      # guid prefix+entity -> topic
    entity_topics: dict[int, set] = field(default_factory=lambda: defaultdict(set))  # entity id -> topics
    builtin_entities: dict[str, float] = field(default_factory=lambda: defaultdict(float))
    cal: dict = field(default_factory=lambda: defaultdict(list))


def _is_multicast(ip: str) -> bool:
    try:
        first = int(ip.split(".", 1)[0])
    except ValueError:
        return False
    return 224 <= first <= 239


def _category(sm: rtps.Submessage) -> str | None:
    if sm.kind in rtps.DATA_KINDS:
        fam = rtps.entity_family(sm.writer_id)
        if fam == "user":
            return "user_data"
        if fam.startswith("spdp"):
            return "spdp"
        if fam.startswith("sedp"):
            return "sedp"
        if fam == "builtin_other" and sm.kind == rtps.DATA and rtps.announces_participant(sm.payload):
            return "spdp"  # SPDP2 and other participant announcements
        return "builtin_other"
    if sm.kind in rtps.CONTROL_KINDS:
        ent = sm.writer_id or sm.reader_id
        return "discovery_control" if rtps.is_builtin(ent) else "user_control"
    if sm.kind in (rtps.SEC_BODY, rtps.SEC_PREFIX, rtps.SEC_POSTFIX, rtps.SRTPS_PREFIX, rtps.SRTPS_POSTFIX):
        return "other"
    return None


def _is_meta_port(port: int) -> bool:
    """RTPS well-known ports (default gains): metatraffic (discovery) ports are base+0 (multicast)
    and base+10+2*participant_id (unicast), with base = 7400 + 250*domain."""
    if port < 7400:
        return False
    off = (port - 7400) % 250
    return off == 0 or (off >= 10 and off % 2 == 0)


def _learn_participants(paths: list[str]) -> dict[str, dict]:
    """First pass: participant names/locators from participant announcements (SPDP/SPDP2),
    reading only datagrams sent to discovery (metatraffic) ports."""
    out: dict[str, dict] = {}
    for path in paths:
        for dg in iter_udp(path):
            if not _is_meta_port(dg.dport):
                continue
            try:
                msg = rtps.parse(dg.payload)
            except rtps.NotRtps:
                continue
            for sm in msg.submessages:
                if sm.kind == rtps.DATA and sm.payload and _category(sm) == "spdp":
                    info = rtps.participant_info(sm.payload)
                    if info:
                        out[info.get("guid_prefix") or msg.guid_prefix.hex()] = info
    return out

def analyze_capture(captures: list[tuple[str, str | None]], plan: dict | None = None,
                    t_ref: float | None = None, host_of_guid: dict[str, str] | None = None,
                    offsets: dict[str, float] | None = None) -> CaptureStats:
    """captures: [(path, host name or None)]. With several files (one per host),
    each datagram is counted only in the capture of the host whose node sent it."""
    st = CaptureStats(t_ref=t_ref, files=[p for p, _ in captures])
    topic_by_writer: dict[int, str] = {}
    topic_settings = {}
    lo, hi = 7400, 7400 + 250 * 233 + 249
    if plan:
        for name, t in plan["model"]["topics"].items():
            topic_by_writer[int(t["writer_entity_id"])] = name
        topic_settings = plan.get("topic_settings", {})
        lo, hi = plan["ports"]["range"]
    dedupe = len(captures) > 1
    host_of_ip: dict[str, str] = {}
    if dedupe and host_of_guid is None:
        parts = _learn_participants([p for p, _ in captures])
        node_host = {n["name"]: n["host"] for n in (plan or {}).get("nodes", [])}
        host_of_guid = {g: node_host[i["name"]] for g, i in parts.items() if i.get("name") in node_host}
    if dedupe and plan:
        addrs: dict[str, list[str]] = {}
        for h in plan.get("hosts", []):
            if h.get("node_count"):
                addrs.setdefault(h.get("address") or "", []).append(h["name"])
        host_of_ip = {a: hs[0] for a, hs in addrs.items() if len(hs) == 1 and a and not a.startswith("127.")}

    def on_other(ts: float, ip_len: int) -> None:
        if st.t_ref is None:
            st.t_ref = ts
        rel = ts - st.t_ref
        st.cat_pkts["other"].add(rel, 1)
        st.cat_bytes["other"].add(rel, ip_len)

    offsets = offsets or {}
    for path, host in captures:
        off = float(offsets.get(host, 0.0)) if host else 0.0
        for dg in iter_udp(path, on_other=None if dedupe else on_other):
            if off:
                dg.fragments = [(ts - off, ln) for ts, ln in dg.fragments]
                dg.ts -= off
            ts0 = dg.fragments[0][0]
            if st.t_ref is None:
                st.t_ref = ts0
            if st.first_ts is None or ts0 < st.first_ts:
                st.first_ts = ts0
            if st.last_ts is None or dg.ts > st.last_ts:
                st.last_ts = dg.ts
            in_domain = lo <= dg.dport <= hi or lo <= dg.sport <= hi
            msg = None
            if in_domain:
                try:
                    msg = rtps.parse(dg.payload)
                except rtps.NotRtps:
                    msg = None
            if msg is not None and dedupe and host is not None:
                owner = host_of_guid.get(msg.guid_prefix.hex()) if host_of_guid else None
                if owner is None:
                    owner = host_of_ip.get(dg.src)
                if owner and owner != host:
                    continue  # this host only received it; the sender's capture counts it
            st.datagrams += 1
            if msg is None:
                st.non_rtps += 1
                for ts, ln in dg.fragments:
                    rel = ts - st.t_ref
                    st.cat_pkts["other"].add(rel, 1)
                    st.cat_bytes["other"].add(rel, ln)
                continue
            st.rtps_messages += 1
            st.max_rtps_message = max(st.max_rtps_message, dg.udp_len)
            if dg.truncated or msg.truncated:
                st.truncated += 1
            _account(st, dg, msg, topic_by_writer, topic_settings)
    return st


def _endpoint_topic(st: CaptureStats, msg: rtps.RtpsMessage, sm: rtps.Submessage, guid: str) -> str:
    """Topic of the writer a submessage belongs to, from the endpoint announcements (SEDP) seen so far.
    ACKNACKs are sent by the reader's participant: the writer then lives in the destination participant."""
    owner = guid
    if sm.kind in rtps.READER_SIDE and msg.dst_prefix is not None:
        owner = msg.dst_prefix.hex()
    t = st.endpoint_topics.get(owner + f"{sm.writer_id:08x}")
    if t:
        return t
    known = st.entity_topics.get(sm.writer_id)
    if known and len(known) == 1:  # the same entity id used for one topic everywhere (as ddslab does)
        return next(iter(known))
    return f"entity_0x{sm.writer_id:08x}"


_PRIORITY = {c: i for i, c in enumerate(["user_data", "spdp", "sedp", "builtin_other", "user_control",
                                          "discovery_control", "other"])}


def _account(st: CaptureStats, dg, msg: rtps.RtpsMessage, topic_by_writer: dict[int, str],
             topic_settings: dict) -> None:
    guid = msg.guid_prefix.hex()
    weights: list[tuple[str, float, rtps.Submessage]] = []
    has_user_data = has_user_hb = False
    sedp_count = 0
    for sm in msg.submessages:
        cat = _category(sm)
        if cat is None:
            continue
        weights.append((cat, float(sm.length), sm))
        if cat == "user_data":
            has_user_data = True
        elif cat == "user_control" and sm.kind == rtps.HEARTBEAT:
            has_user_hb = True
        if cat in ("builtin_other", "discovery_control") or (cat in ("spdp", "sedp")):
            ent = sm.writer_id or sm.reader_id
            st.builtin_entities[f"0x{ent:08x}"] += sm.length
        # discovery payloads
        if sm.kind == rtps.DATA and sm.payload is not None:
            fam = rtps.entity_family(sm.writer_id)
            if cat == "spdp":
                info = rtps.participant_info(sm.payload)
                if info:
                    st.participants[info.get("guid_prefix") or guid] = info
                st.cal["spdp_payload"].append(sm.payload_len)
            elif fam in ("sedp_pub", "sedp_sub"):
                info = rtps.endpoint_info(sm.payload)
                if info and info.get("guid") and info.get("topic"):
                    st.endpoint_topics[info["guid"]] = info["topic"]
                    st.entity_topics[int(info["guid"][24:32], 16)].add(info["topic"])
                st.cal["sedp_payload"].append(sm.payload_len)
                sedp_count += 1
    if sedp_count:
        st.cal["sedp_per_msg"].append(sedp_count)
    if not weights:
        weights = [("other", 1.0, None)]
    total_w = sum(w for _, w, _ in weights) or 1.0
    pcat = min((c for c, _, _ in weights), key=lambda c: _PRIORITY[c])
    ip_total = sum(ln for _, ln in dg.fragments)
    rel_last = dg.ts - st.t_ref
    multicast = _is_multicast(dg.dst)
    rx_key = f"{dg.dst}:{dg.dport}"
    for ts, ln in dg.fragments:
        rel = ts - st.t_ref
        st.cat_pkts[pcat].add(rel, 1)
        for cat, w, _ in weights:
            st.cat_bytes[cat].add(rel, ln * w / total_w)
        st.tx_bytes[guid].add(rel, ln)
        st.tx_pkts[guid].add(rel, 1)
        if multicast:
            st.multicast_bytes.add(rel, ln)
        else:
            st.rx_bytes[rx_key].add(rel, ln)
            st.rx_pkts[rx_key].add(rel, 1)
    # per topic
    topic_seen = set()
    for cat, w, sm in weights:
        if sm is None or cat not in ("user_data", "user_control"):
            continue
        topic = topic_by_writer.get(sm.writer_id) or _endpoint_topic(st, msg, sm, guid)
        share = ip_total * w / total_w
        if cat == "user_data":
            st.topic_data_bytes[topic].add(rel_last, share)
            st.topic_samples[topic].add(rel_last, sm.samples)
            st.topic_payload_bytes[topic].add(rel_last, sm.payload_len)
            if sm.kind == rtps.DATA:
                st.cal["inline_qos"].append(sm.inline_qos_len)
            elif sm.kind == rtps.DATA_BATCH:
                st.cal["batch"].append((topic, sm.samples, sm.length))
        else:
            st.topic_ctrl_bytes[topic].add(rel_last, share)
            if sm.kind == rtps.HEARTBEAT:
                st.cal["hb"].append(1)
            elif sm.kind == rtps.ACKNACK:
                st.cal["acknack"].append(1)
        if topic not in topic_seen:
            st.topic_pkts[topic].add(rel_last, len(dg.fragments))
            topic_seen.add(topic)
    if has_user_data:
        reliable = True
        if topic_settings:
            names = {topic_by_writer.get(sm.writer_id) for c, _, sm in weights if c == "user_data" and sm}
            reliable = any(topic_settings.get(n, {}).get("reliability") == "reliable" for n in names if n)
        if reliable:
            st.cal["rel_data_msgs"].append(1)
            if has_user_hb:
                st.cal["piggy_hb"].append(1)
        if not multicast:
            st.cal["unicast_data_msgs"].append(1)
            if msg.dst_prefix is not None:
                st.cal["info_dst"].append(1)


# --------------------------------------------------------------------------
# Node logs
# --------------------------------------------------------------------------

def load_node_results(run_dir: Path) -> dict[str, dict]:
    out = {}
    nodes_dir = run_dir / "nodes"
    if not nodes_dir.exists():
        return out
    for d in sorted(nodes_dir.iterdir()):
        if not d.is_dir():
            continue
        s = read_json(d / "summary.json")
        if s is None:
            ev = read_jsonl(d / "events.jsonl")
            s = {"node": d.name, "incomplete": True, "events": len(ev)}
        out[d.name] = s
    return out


# --------------------------------------------------------------------------
# Metrics
# --------------------------------------------------------------------------

def _rate_block(pkts: float, ip_bytes: float, seconds: float, link_overhead: float) -> dict:
    if seconds <= 0:
        return {"pps": None, "ip_mbps": None, "link_mbps": None}
    link = ip_bytes + pkts * link_overhead
    return {"pps": pkts / seconds, "ip_mbps": ip_bytes * 8 / seconds / 1e6, "link_mbps": link * 8 / seconds / 1e6}


def _volume_block(st: CaptureStats, a: float, b: float, link_overhead: float) -> dict:
    by_cat = {}
    tb = tp = 0.0
    for c in CATS:
        p = st.cat_pkts[c].total(a, b) if c in st.cat_pkts else 0.0
        by = st.cat_bytes[c].total(a, b) if c in st.cat_bytes else 0.0
        by_cat[c] = {"pkts": p, "ip_bytes": by, "link_bytes": by + p * link_overhead}
        tb += by
        tp += p
    disc_b = sum(by_cat[c]["ip_bytes"] for c in DISCOVERY_CATS)
    disc_p = sum(by_cat[c]["pkts"] for c in DISCOVERY_CATS)
    return {"window": [a, b], "pkts": tp, "ip_bytes": tb, "link_bytes": tb + tp * link_overhead,
            "discovery_pkts": disc_p, "discovery_ip_bytes": disc_b,
            "discovery_link_bytes": disc_b + disc_p * link_overhead, "by_category": by_cat}


def _calibration(st: CaptureStats, plan: dict | None, startup: dict | None) -> dict:
    c = st.cal
    out: dict = {"_samples": {}}

    def put(name, value, n):
        if value is not None and n:
            out[name] = value
            out["_samples"][name] = n

    if c["spdp_payload"]:
        put("spdp_payload_bytes", max(statistics.median(c["spdp_payload"]) - 4, 0), len(c["spdp_payload"]))
    if c["sedp_payload"]:
        put("sedp_payload_bytes", max(statistics.median(c["sedp_payload"]) - 4, 0), len(c["sedp_payload"]))
    if c["sedp_per_msg"]:
        put("sedp_samples_per_msg", statistics.mean(c["sedp_per_msg"]), len(c["sedp_per_msg"]))
    if c["inline_qos"]:
        put("data_inline_qos_bytes", statistics.mean(c["inline_qos"]), len(c["inline_qos"]))
    if c["unicast_data_msgs"]:
        frac = len(c["info_dst"]) / len(c["unicast_data_msgs"])
        put("unicast_has_info_dst", frac >= 0.5, len(c["unicast_data_msgs"]))
    if c["rel_data_msgs"] and c["piggy_hb"]:
        put("hb_piggyback_every_msgs", len(c["rel_data_msgs"]) / len(c["piggy_hb"]), len(c["rel_data_msgs"]))
    if c["hb"] and c["acknack"]:
        put("acks_per_heartbeat", len(c["acknack"]) / len(c["hb"]), len(c["hb"]))
    if c["batch"] and plan:
        pts = []
        for topic, n, length in c["batch"]:
            t = plan["model"]["topics"].get(topic)
            if t and n > 0:
                ser = ((4 + int(t["wire_payload_bytes"]) + 3) // 4) * 4
                pts.append((n, length - n * ser))  # fixed + n * per_sample_info
        if len(pts) >= 2 and len({n for n, _ in pts}) >= 2:
            mx = statistics.mean(n for n, _ in pts)
            my = statistics.mean(y for _, y in pts)
            sxx = sum((n - mx) ** 2 for n, _ in pts)
            b = sum((n - mx) * (y - my) for n, y in pts) / sxx
            a = my - b * mx
            put("batch_per_sample_bytes", max(b, 0.0), len(pts))
            put("batch_fixed_bytes", max(a, 0.0), len(pts))
        elif pts:
            per = 8.0
            put("batch_fixed_bytes", max(statistics.mean(y - n * per for n, y in pts), 0.0), len(pts))
    if startup and plan:
        n = len([x for x in plan["nodes"] if not x.get("late")])
        ctrl = startup["by_category"]["discovery_control"]["pkts"]
        if n > 1 and ctrl and plan["variant"]["discovery"] in ("sdp", "sdp2"):
            put("sedp_control_msgs_per_pair", ctrl / (n * (n - 1)), int(ctrl))
    return out


def build_metrics(run_dir: Path | None, st: CaptureStats | None, plan: dict | None,
                  link_overhead: float | None = None) -> dict:
    nodes = load_node_results(run_dir) if run_dir else {}
    run_info = read_json(run_dir / "run.json", {}) if run_dir else {}
    if link_overhead is None:
        link_overhead = float((plan or {}).get("model", {}).get("network", {}).get("link_overhead_bytes", 38))
    timing = (plan or {}).get("timing", {})
    duration = float(timing.get("duration_sec") or 0) or None
    warmup = float(timing.get("warmup_sec") or 0)

    # reference time: scheduled start, else earliest node start, else first packet
    t_ref = run_info.get("start_epoch")
    if t_ref is None:
        t0s = [n["t0"] - (n.get("clock_offset") or 0.0) for n in nodes.values() if n.get("t0") and not n.get("late")]
        t_ref = min(t0s) if t0s else (st.t_ref if st else None)
    if st is not None and st.t_ref is not None and t_ref is not None and abs(st.t_ref - t_ref) > 1e-9:
        _shift(st, st.t_ref - t_ref)
        st.t_ref = t_ref

    m: dict = {"run_id": (plan or {}).get("run_id"), "variant": (plan or {}).get("variant", {}).get("name"),
               "scale": (plan or {}).get("scale"), "network": (plan or {}).get("network"),
               "link_overhead_bytes": link_overhead, "t_ref": t_ref}
    if plan:
        m["nodes_planned"] = len(plan["nodes"])
        m["discovery_mode"] = plan["variant"]["discovery"]

    # ---- startup and late join from node logs
    node_name_by_guid: dict[str, str] = {}
    startup_s = None
    per_node = {}
    for name, s in nodes.items():
        if s.get("guid_prefix"):
            node_name_by_guid[s["guid_prefix"]] = name
        rel_start = (s["t0"] - (s.get("clock_offset") or 0.0) - t_ref) if (s.get("t0") and t_ref) else None
        per_node[name] = {
            "late": s.get("late", False), "host": s.get("host"), "start_rel_s": rel_start,
            "matched_s": s.get("all_matched_s"), "first_sample_s": s.get("first_sample_s", {}),
            "all_sources_s": s.get("all_sources_s", {}), "participant_create_s": s.get("participant_created_s"),
            "incomplete": s.get("incomplete", False), "errors": s.get("errors", [])[:5],
            "process_cpu_pct": s.get("process_cpu_pct"),
        }
    cpus = [v["process_cpu_pct"] for v in per_node.values() if v.get("process_cpu_pct") is not None]
    if cpus:
        m["cpu"] = {"process_avg_pct": sum(cpus) / len(cpus), "process_max_pct": max(cpus)}
    initial = {k: v for k, v in per_node.items() if not v["late"]}
    if initial:
        done = [v for v in initial.values() if v["matched_s"] is not None and v["start_rel_s"] is not None]
        if len(done) == len(initial):
            startup_s = max(v["start_rel_s"] + v["matched_s"] for v in done)
        fs = [min(v["first_sample_s"].values()) for v in initial.values() if v["first_sample_s"]]
        ms = [v["matched_s"] for v in initial.values() if v["matched_s"] is not None]
        m["startup"] = {
            "system_all_matched_s": startup_s,
            "nodes_matched": len(ms), "nodes": len(initial),
            "node_matched_s": _dist(ms),
            "node_first_sample_s": _dist(fs),
            "per_node": per_node,
        }
    if st is not None:
        for g, info in st.participants.items():
            if info.get("name"):
                node_name_by_guid.setdefault(g, info["name"])

    # ---- capture based metrics
    if st is not None and st.t_ref is not None:
        if duration:
            end = duration
        else:  # a capture of any system: the whole capture, in whole bins (the last packet's bin included)
            last = (st.last_ts - st.t_ref) if st.last_ts else 0.0
            end = (math.floor(last / BIN + 1e-9) + 1) * BIN
        steady_a = min(warmup, end * 0.5) if duration else 0.0
        steady = _volume_block(st, steady_a, end, link_overhead)
        secs = max(end - steady_a, 1e-9)
        m["capture"] = {"files": st.files, "datagrams": st.datagrams, "rtps_messages": st.rtps_messages,
                        "non_rtps": st.non_rtps, "truncated": st.truncated,
                        "max_rtps_message": st.max_rtps_message,
                        "first_rel_s": (st.first_ts - st.t_ref) if st.first_ts else None,
                        "last_rel_s": (st.last_ts - st.t_ref) if st.last_ts else None}
        cat_rates = {c: dict(_rate_block(v["pkts"], v["ip_bytes"], secs, 0), **{
            "link_mbps": (v["link_bytes"] * 8 / secs / 1e6)}, share=(v["ip_bytes"] / steady["ip_bytes"]
                                                                       if steady["ip_bytes"] else 0.0))
                     for c, v in steady["by_category"].items()}
        topics = {}
        for t in sorted(set(st.topic_data_bytes) | set(st.topic_ctrl_bytes)):
            db = st.topic_data_bytes[t].total(steady_a, end)
            cb = st.topic_ctrl_bytes[t].total(steady_a, end)
            pk = st.topic_pkts[t].total(steady_a, end)
            topics[t] = {"data_ip_mbps": db * 8 / secs / 1e6, "ctrl_ip_mbps": cb * 8 / secs / 1e6,
                         "pps": pk / secs, "samples_on_wire_per_s": st.topic_samples[t].total(steady_a, end) / secs,
                         "payload_mbps": st.topic_payload_bytes[t].total(steady_a, end) * 8 / secs / 1e6,
                         "link_mbps": (db + cb + pk * link_overhead) * 8 / secs / 1e6}
        by_node = {}
        for g in st.tx_bytes:
            name = node_name_by_guid.get(g, g)
            b = st.tx_bytes[g].total(steady_a, end)
            p = st.tx_pkts[g].total(steady_a, end)
            by_node.setdefault(name, {"tx_ip_mbps": 0.0, "tx_link_mbps": 0.0, "tx_pps": 0.0,
                                      "rx_ip_mbps": 0.0, "rx_pps": 0.0})
            by_node[name]["tx_ip_mbps"] += b * 8 / secs / 1e6
            by_node[name]["tx_link_mbps"] += (b + p * link_overhead) * 8 / secs / 1e6
            by_node[name]["tx_pps"] += p / secs
        rx_owner = _rx_owner_map(plan, st)
        unattributed_rx = 0.0
        for key in st.rx_bytes:
            name = rx_owner.get(key)
            b = st.rx_bytes[key].total(steady_a, end)
            p = st.rx_pkts[key].total(steady_a, end)
            if name is None:
                unattributed_rx += b
                continue
            by_node.setdefault(name, {"tx_ip_mbps": 0.0, "tx_link_mbps": 0.0, "tx_pps": 0.0,
                                      "rx_ip_mbps": 0.0, "rx_pps": 0.0})
            by_node[name]["rx_ip_mbps"] += b * 8 / secs / 1e6
            by_node[name]["rx_pps"] += p / secs
        # peak second
        per_sec_link = [0.0] * max(int(math.ceil(end - steady_a)), 0)
        per_sec_pps = [0.0] * len(per_sec_link)
        for c in CATS:
            bs = st.cat_bytes[c].per_second(steady_a, end) if c in st.cat_bytes else []
            ps = st.cat_pkts[c].per_second(steady_a, end) if c in st.cat_pkts else []
            for i in range(len(per_sec_link)):
                if i < len(bs):
                    per_sec_link[i] += bs[i] + (ps[i] if i < len(ps) else 0) * link_overhead
                if i < len(ps):
                    per_sec_pps[i] += ps[i]
        payload_total = sum(st.topic_payload_bytes[t].total(steady_a, end) for t in st.topic_payload_bytes)
        m["steady"] = {
            "window": [steady_a, end], "seconds": secs,
            "total": _rate_block(steady["pkts"], steady["ip_bytes"], secs, link_overhead),
            "by_category": cat_rates, "by_topic": topics, "by_node": by_node,
            "multicast_ip_mbps": st.multicast_bytes.total(steady_a, end) * 8 / secs / 1e6,
            "unattributed_rx_ip_mbps": unattributed_rx * 8 / secs / 1e6,
            "peak_1s": {"link_mbps": max(per_sec_link) * 8 / 1e6 if per_sec_link else None,
                        "pps": max(per_sec_pps) if per_sec_pps else None},
            "payload_share_of_ip": (payload_total / steady["ip_bytes"]) if steady["ip_bytes"] else None,
        }
        # startup window discovery volume
        if "startup" in m:
            win_end = startup_s if startup_s is not None else min(10.0, end)
            m["startup"]["window"] = [0.0, win_end]
            m["startup"]["until_all_matched"] = _volume_block(st, -5.0, win_end, link_overhead)
            m["startup"]["first_10s"] = _volume_block(st, -5.0, 10.0, link_overhead)
        else:
            m["startup"] = {"first_10s": _volume_block(st, -5.0, 10.0, link_overhead)}
        # time series (1 s)
        t_end = max(end, (st.last_ts - st.t_ref) if st.last_ts else end)
        t_start = min(0.0, math.floor((st.first_ts - st.t_ref) if st.first_ts else 0.0))
        ts_link = {}
        for c in CATS:
            bs = st.cat_bytes[c].per_second(t_start, t_end) if c in st.cat_bytes else []
            ps = st.cat_pkts[c].per_second(t_start, t_end) if c in st.cat_pkts else []
            n = max(len(bs), len(ps))
            ts_link[c] = [((bs[i] if i < len(bs) else 0) + (ps[i] if i < len(ps) else 0) * link_overhead) * 8 / 1e6
                          for i in range(n)]
        n_sec = max((len(v) for v in ts_link.values()), default=0)
        pps = [0.0] * n_sec
        for c in CATS:
            ps = st.cat_pkts[c].per_second(t_start, t_end) if c in st.cat_pkts else []
            for i, v in enumerate(ps):
                pps[i] += v
        m["timeseries"] = {"t0": t_start, "link_mbps": ts_link, "pps": pps}
        m["participants"] = {g: i.get("name") for g, i in st.participants.items()}
        m["builtin_entities"] = dict(sorted(st.builtin_entities.items(), key=lambda kv: -kv[1])[:12])
        m["calibration"] = _calibration(st, plan, m["startup"].get("until_all_matched"))

    # ---- late joiner
    late = [(k, v) for k, v in per_node.items() if v["late"]]
    if late:
        name, v = late[0]
        lj = {"node": name, "matched_s": v["matched_s"], "first_sample_s": v["first_sample_s"],
              "all_sources_s": v["all_sources_s"], "start_rel_s": v["start_rel_s"]}
        if st is not None and v["start_rel_s"] is not None:
            a = v["start_rel_s"]
            b = a + (v["matched_s"] if v["matched_s"] is not None else 5.0)
            b = max(b, a + 0.5)
            lj["window"] = [a, b]
            vol = _volume_block(st, a, b, link_overhead)
            # subtract the background measured just before the join, scaled to the window length
            bg = _volume_block(st, max(a - (b - a), 0.0), a, link_overhead)
            lj["volume"] = vol
            lj["background_before"] = bg
            lj["extra_discovery_link_bytes"] = max(vol["discovery_link_bytes"] - bg["discovery_link_bytes"], 0.0)
            lj["extra_total_link_bytes"] = max(vol["link_bytes"] - bg["link_bytes"], 0.0)
        m["late_join"] = lj

    # ---- delivery from node summaries
    m["delivery"] = _delivery(nodes, plan)
    m["node_errors"] = {k: v.get("errors")[:5] for k, v in nodes.items() if v.get("errors")}
    m["incomplete_nodes"] = [k for k, v in nodes.items() if v.get("incomplete")]
    m["protocol"] = _protocol_totals(nodes)
    return m


def _dist(xs: list[float]) -> dict | None:
    if not xs:
        return None
    xs = sorted(xs)
    return {"min": xs[0], "median": statistics.median(xs), "max": xs[-1], "n": len(xs)}


def _shift(st: CaptureStats, delta: float) -> None:
    """Re-reference all bins by `delta` seconds (new_rel = old_rel + delta)."""
    shift_bins = int(round(delta / BIN))

    def mv(b: Binned) -> None:
        if not shift_bins:
            return
        nd: dict[int, float] = defaultdict(float)
        for k, v in b.d.items():
            nd[k + shift_bins] += v
        b.d = nd

    for coll in (st.cat_pkts, st.cat_bytes, st.topic_data_bytes, st.topic_ctrl_bytes, st.topic_pkts,
                 st.topic_samples, st.topic_payload_bytes, st.tx_bytes, st.tx_pkts, st.rx_bytes, st.rx_pkts):
        for b in coll.values():
            mv(b)
    mv(st.multicast_bytes)


def _rx_owner_map(plan: dict | None, st: CaptureStats) -> dict[str, str]:
    out: dict[str, str] = {}
    for g, info in st.participants.items():
        name = info.get("name") or g
        for ip, port in info.get("meta_locators", []) + info.get("user_locators", []):
            out[f"{ip}:{port}"] = name
    if plan:
        hosts = {h["name"]: h for h in plan.get("hosts", [])}
        single = len([h for h in plan.get("hosts", []) if h.get("node_count")]) == 1
        for n in plan["nodes"]:
            addr = hosts.get(n["host"], {}).get("address", "127.0.0.1")
            for port in (n["ports"]["meta_unicast"], n["ports"]["user_unicast"]):
                out.setdefault(f"{addr}:{port}", n["name"])
                if single:
                    out.setdefault(f"127.0.0.1:{port}", n["name"])
    if plan and len([h for h in plan.get("hosts", []) if h.get("node_count")]) == 1:
        # single host: any local address reaches the node with that port
        by_port = {}
        for n in plan["nodes"]:
            by_port[n["ports"]["meta_unicast"]] = n["name"]
            by_port[n["ports"]["user_unicast"]] = n["name"]
        for key in list(st.rx_bytes):
            if key not in out:
                port = int(key.rsplit(":", 1)[1])
                if port in by_port:
                    out[key] = by_port[port]
    return out


def _delivery(nodes: dict[str, dict], plan: dict | None) -> dict:
    topics = set()
    for s in nodes.values():
        topics |= set((s.get("sent") or {}).keys()) | set((s.get("received") or {}).keys())
    out = {}
    for t in sorted(topics):
        sent = sum((s.get("sent") or {}).get(t, 0) for s in nodes.values())
        target = sum((s.get("target_sent") or {}).get(t, 0) for s in nodes.values())
        recv = sum((s.get("received") or {}).get(t, 0) for s in nodes.values())
        lost = sum((s.get("lost") or {}).get(t, 0) for s in nodes.values())
        werr = sum((s.get("write_errors") or {}).get(t, 0) for s in nodes.values())
        hist_same = hist_merge((s.get("latency_hist_local") or {}).get(t) for s in nodes.values())
        hist_remote = hist_merge((s.get("latency_hist_remote") or {}).get(t) for s in nodes.values())
        out[t] = {"sent": sent, "target_sent": target,
                  "rate_achieved_pct": (100.0 * sent / target) if target else None,
                  "received": recv, "lost": lost, "write_errors": werr,
                  "loss_pct": (100.0 * lost / (recv + lost)) if (recv + lost) else None,
                  "latency_same_host": hist_stats(hist_same), "latency_cross_host": hist_stats(hist_remote)}
    return out


def _protocol_totals(nodes: dict[str, dict]) -> dict:
    out: dict[str, dict] = {}
    for s in nodes.values():
        for side in ("writers", "readers"):
            for t, fields_ in ((s.get("protocol") or {}).get(side) or {}).items():
                acc = out.setdefault(f"{side}:{t}", {})
                for k, v in fields_.items():
                    if isinstance(v, (int, float)) and not isinstance(v, bool):
                        acc[k] = acc.get(k, 0) + v
    return out


def find_captures(run_dir: Path) -> list[tuple[str, str | None]]:
    caps = sorted(list(run_dir.glob("capture*.pcap")) + list(run_dir.glob("capture*.pcapng")))
    out = []
    for c in caps:
        stem = c.stem  # capture or capture_<host>
        host = stem.split("_", 1)[1] if "_" in stem else None
        out.append((str(c), host))
    return out


def analyze_run(run_dir: Path, link_overhead: float | None = None) -> dict:
    plan = read_json(run_dir / "plan.json")
    run_info = read_json(run_dir / "run.json", {})
    caps = find_captures(run_dir)
    st = None
    if caps:
        st = analyze_capture(caps, plan, t_ref=run_info.get("start_epoch"), offsets=run_info.get("host_offsets"))
    return build_metrics(run_dir, st, plan, link_overhead)


def analyze_pcap(paths: list[str], plan_path: str | None = None, link_overhead: float | None = None) -> dict:
    plan = read_json(plan_path) if plan_path else None
    st = analyze_capture([(p, None) for p in paths], plan)
    return build_metrics(None, st, plan, link_overhead)
