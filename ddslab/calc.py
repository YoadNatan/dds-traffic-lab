"""Offline capacity calculator: estimates packets and bandwidth from the traffic
model alone, before any DDS process runs.

All rates are per second. "IP bytes" count IPv4 header + UDP + RTPS; "link
bytes" add network.link_overhead_bytes per IP packet (Ethernet framing by
default). "System total" is the sum of every transmission, which is what a
shared medium (radio, hub, one WAN link) carries; per-node numbers are what a
single node's link carries on a switched network.

The numbers are a model: exact for framing, estimated for Connext-specific
sizes (see constants.Calibration). Calibrate with a measured run."""
from __future__ import annotations

import math
from dataclasses import dataclass, field

from .constants import (ACKNACK, DATA_FIXED, DATA_FRAG_FIXED, ENCAPSULATION, HEARTBEAT, INFO_DST, INFO_TS,
                        IP_FRAGMENT_PAYLOAD_ALIGN, IPV4_HEADER, RTPS_HEADER, UDP_HEADER, Calibration, pad4)
from .matrix import Variant, effective_topic_settings
from .model import Network, Topic, TrafficModel


@dataclass
class Flow:
    """Traffic volume: RTPS messages (= UDP datagrams), IP packets, bytes."""
    msgs: float = 0.0
    pkts: float = 0.0
    ip_bytes: float = 0.0
    link_bytes: float = 0.0

    def add(self, other: "Flow", k: float = 1.0) -> "Flow":
        self.msgs += other.msgs * k
        self.pkts += other.pkts * k
        self.ip_bytes += other.ip_bytes * k
        self.link_bytes += other.link_bytes * k
        return self

    def times(self, k: float) -> "Flow":
        return Flow(self.msgs * k, self.pkts * k, self.ip_bytes * k, self.link_bytes * k)

    @property
    def ip_mbps(self) -> float:
        return self.ip_bytes * 8 / 1e6

    @property
    def link_mbps(self) -> float:
        return self.link_bytes * 8 / 1e6

    def to_dict(self) -> dict:
        return {"msgs": self.msgs, "pkts": self.pkts, "ip_bytes": self.ip_bytes, "link_bytes": self.link_bytes,
                "ip_mbps": self.ip_mbps, "link_mbps": self.link_mbps}


def datagram(udp_payload: float, net: Network) -> Flow:
    """One UDP datagram carrying `udp_payload` bytes of RTPS, with IP fragmentation."""
    ip_payload = udp_payload + UDP_HEADER
    per_frag = (net.mtu - IPV4_HEADER) // IP_FRAGMENT_PAYLOAD_ALIGN * IP_FRAGMENT_PAYLOAD_ALIGN
    n = max(1, math.ceil(ip_payload / per_frag))
    ip_bytes = ip_payload + IPV4_HEADER * n
    return Flow(1.0, float(n), float(ip_bytes), float(ip_bytes + n * net.link_overhead_bytes))


@dataclass
class WriterStream:
    """What one writer node of one topic puts on the network."""
    topic: str
    role: str
    remote_readers: int
    multicast: bool
    reliable: bool
    samples_per_s: float          # average written samples/s by this node
    peak_samples_per_s: float
    samples_per_msg: float        # >1 with batching
    data_msg: Flow                # one data message (one copy)
    data_per_s: Flow              # data sent by this writer (all copies)
    peak_data_per_s: Flow
    hb_per_s: Flow                # periodic heartbeats (all copies)
    ack_per_s_per_reader: Flow    # ACKNACKs one remote reader sends to this writer
    goodput_bytes_per_s: float    # payload bytes delivered to remote readers


def _data_message_flow(t: Topic, settings: dict, rate: float, unicast: bool, cal: Calibration,
                       net: Network) -> tuple[Flow, float]:
    """Return (flow of the messages needed to carry ONE sample-group, samples per message group).
    For unbatched data a group is one sample (maybe fragmented); for batching it is one batch."""
    prefix = RTPS_HEADER + INFO_TS + (INFO_DST if (unicast and cal.unicast_has_info_dst) else 0)
    serialized = pad4(ENCAPSULATION + t.payload_bytes)
    hb_bytes = (HEARTBEAT / cal.hb_piggyback_every_msgs) if settings["reliability"] == "reliable" else 0.0
    batching = settings.get("batching")
    if batching:
        flush_s = float(batching.flush_ms) / 1000.0
        cap = max(1, int(batching.max_bytes // serialized))
        n = max(1.0, min(float(cap), rate * flush_s)) if rate > 0 else 1.0
        size = prefix + cal.batch_fixed_bytes + n * (cal.batch_per_sample_bytes + serialized) + hb_bytes
        if size <= cal.message_size_max:
            return datagram(size, net), n
        # batch would not fit: fall through to one sample per message
    single = prefix + DATA_FIXED + cal.data_inline_qos_bytes + serialized + hb_bytes
    if single <= cal.message_size_max:
        return datagram(single, net), 1.0
    # DATA_FRAG: split serialized data into fragments that fit message_size_max
    frag_hdr = prefix + DATA_FRAG_FIXED + cal.data_inline_qos_bytes
    room = cal.message_size_max - frag_hdr
    room = max(1024, int(room // 4 * 4))
    n_full, rest = divmod(int(serialized), room)
    flow = Flow()
    if n_full:
        flow.add(datagram(frag_hdr + room, net), n_full)
    if rest:
        flow.add(datagram(frag_hdr + rest, net))
    flow.add(Flow(ip_bytes=hb_bytes, link_bytes=hb_bytes))
    return flow, 1.0


def _control_flows(unicast: bool, cal: Calibration, net: Network) -> tuple[Flow, Flow]:
    hb = datagram(RTPS_HEADER + (INFO_DST if unicast else 0) + HEARTBEAT, net)
    ack = datagram(RTPS_HEADER + INFO_DST + ACKNACK + cal.acknack_bitmap_bytes, net)
    return hb, ack


def writer_stream(model: TrafficModel, t: Topic, role: str, settings: dict, counts: dict[str, int],
                  cal: Calibration, duration_sec: float | None) -> WriterStream:
    net = model.network
    rr = model.remote_readers(t, role, counts)
    mc = bool(settings["multicast"])
    unicast = not mc
    reliable = settings["reliability"] == "reliable"
    avg = t.rate_per_writer(duration_sec)
    peak = t.peak_rate_per_writer()
    group_flow, per_group = _data_message_flow(t, settings, peak if t.pattern == "burst" else avg, unicast, cal, net)
    copies = 0 if rr == 0 else (1 if mc else rr)
    groups_per_s = avg / per_group
    peak_groups_per_s = peak / per_group
    data = group_flow.times(groups_per_s * copies)
    peak_data = group_flow.times(peak_groups_per_s * copies)
    hb_one, ack_one = _control_flows(unicast, cal, net)
    hb = Flow()
    ack = Flow()
    if reliable and rr > 0:
        msgs_per_dest = groups_per_s * group_flow.msgs
        periodic = min(1.0 / cal.heartbeat_period_s, msgs_per_dest)
        hb = hb_one.times(periodic * copies)
        hb_seen = msgs_per_dest / cal.hb_piggyback_every_msgs + periodic
        ack = ack_one.times(hb_seen * cal.acks_per_heartbeat)
    return WriterStream(
        topic=t.name, role=role, remote_readers=rr, multicast=mc, reliable=reliable,
        samples_per_s=avg, peak_samples_per_s=peak, samples_per_msg=per_group, data_msg=group_flow,
        data_per_s=data, peak_data_per_s=peak_data, hb_per_s=hb, ack_per_s_per_reader=ack,
        goodput_bytes_per_s=avg * t.payload_bytes * rr,
    )


@dataclass
class DiscoveryEstimate:
    startup: Flow            # whole system, from cold start until every endpoint is known
    steady_per_s: Flow       # whole system, periodic participant announcements
    spdp_startup: Flow
    sedp_startup: Flow
    per_node_steady_tx: Flow


def _spdp_msg(cal: Calibration, net: Network) -> Flow:
    return datagram(RTPS_HEADER + INFO_TS + DATA_FIXED + pad4(ENCAPSULATION + cal.spdp_payload_bytes), net)


def _sedp_msgs(n_samples: float, cal: Calibration, net: Network) -> Flow:
    per_msg = max(cal.sedp_samples_per_msg, 1.0)
    size = RTPS_HEADER + INFO_DST + INFO_TS + per_msg * (DATA_FIXED + pad4(ENCAPSULATION + cal.sedp_payload_bytes))
    return datagram(size, net).times(n_samples / per_msg)


def _ctrl_msg(cal: Calibration, net: Network) -> Flow:
    # average of a heartbeat and an ACKNACK message
    hb = RTPS_HEADER + INFO_DST + HEARTBEAT
    ack = RTPS_HEADER + INFO_DST + ACKNACK + cal.acknack_bitmap_bytes
    return datagram((hb + ack) / 2, net)


def discovery_estimate(model: TrafficModel, variant: Variant, counts: dict[str, int],
                       cal: Calibration) -> DiscoveryEstimate:
    net = model.network
    n = sum(counts.values())
    multicast = variant.discovery_peers == "multicast"
    dest = 1 if multicast else max(n - 1, 0)
    spdp = _spdp_msg(cal, net)
    per_node_startup = cal.spdp_initial_announcements * dest + cal.spdp_new_remote_announcements * max(n - 1, 0)
    spdp_start = spdp.times(per_node_startup * n) if n > 1 else Flow()
    steady_node = spdp.times(dest / cal.spdp_period_s) if n > 1 else Flow()
    sedp_start = Flow()
    if variant.discovery in ("sdp", "sdp2", "cds") and n > 1:  # cds: SEDP runs peer to peer
        endpoints = sum(counts.get(r, 0) * model.endpoints_of(r) for r in model.roles)
        sedp_start.add(_sedp_msgs(endpoints * (n - 1), cal, net))
        sedp_start.add(_ctrl_msg(cal, net).times(cal.sedp_control_msgs_per_pair * n * (n - 1)))
    startup = Flow().add(spdp_start).add(sedp_start)
    return DiscoveryEstimate(startup=startup, steady_per_s=steady_node.times(n), spdp_startup=spdp_start,
                             sedp_startup=sedp_start, per_node_steady_tx=steady_node)


@dataclass
class LateJoinEstimate:
    role: str
    spdp: Flow
    sedp: Flow
    durable_replay: Flow
    total: Flow
    replay_samples: float


def late_join_estimate(model: TrafficModel, variant: Variant, counts: dict[str, int], role: str,
                       cal: Calibration) -> LateJoinEstimate:
    net = model.network
    n = sum(counts.values())  # existing participants
    multicast = variant.discovery_peers == "multicast"
    spdp = _spdp_msg(cal, net)
    dest_new = 1 if multicast else n
    spdp_flow = spdp.times(cal.spdp_initial_announcements * dest_new + 2 * cal.spdp_new_remote_announcements * n)
    sedp = Flow()
    if variant.discovery in ("sdp", "sdp2", "cds"):
        existing_endpoints = sum(counts.get(r, 0) * model.endpoints_of(r) for r in model.roles)
        sedp.add(_sedp_msgs(model.endpoints_of(role) * n + existing_endpoints, cal, net))
        sedp.add(_ctrl_msg(cal, net).times(cal.sedp_control_msgs_per_pair * 2 * n))
    replay = Flow()
    replay_samples = 0.0
    settings = effective_topic_settings(model, variant)
    for t in model.reads(role):
        s = settings[t.name]
        if s["durability"] != "transient_local":
            continue
        writers = model.writer_nodes(t, counts)
        depth = s["history_depth"] if s["history_depth"] is not None else 10000
        per_writer = min(t.instances * depth, 10000 if s["history_depth"] is None else t.instances * depth)
        replay_samples += per_writer * writers
        # replayed samples go unicast to the newcomer, unbatched repair traffic
        unb = dict(s, batching=None)
        msg, _ = _data_message_flow(t, unb, 1.0, True, cal, net)
        replay.add(msg, per_writer * writers)
    total = Flow().add(spdp_flow).add(sedp).add(replay)
    return LateJoinEstimate(role, spdp_flow, sedp, replay, total, replay_samples)


@dataclass
class CalcResult:
    model_name: str
    variant: str
    counts: dict[str, int]
    nodes: int
    streams: list[WriterStream]
    data_per_s: Flow
    peak_data_per_s: Flow
    control_per_s: Flow
    discovery: DiscoveryEstimate
    total_steady_per_s: Flow
    goodput_bytes_per_s: float
    per_role: dict[str, dict]
    late_join: LateJoinEstimate | None
    budgets: list[dict] = field(default_factory=list)
    calibration: str = "defaults"
    discovery_mode: str = "sdp"

    def to_dict(self) -> dict:
        def st(s: WriterStream) -> dict:
            return {"topic": s.topic, "role": s.role, "remote_readers": s.remote_readers, "multicast": s.multicast,
                    "reliable": s.reliable, "samples_per_s": s.samples_per_s,
                    "peak_samples_per_s": s.peak_samples_per_s, "samples_per_msg": s.samples_per_msg,
                    "data_per_s": s.data_per_s.to_dict(), "hb_per_s": s.hb_per_s.to_dict(),
                    "ack_per_s_per_reader": s.ack_per_s_per_reader.to_dict()}
        d = self.discovery
        out = {
            "model": self.model_name, "variant": self.variant, "counts": self.counts, "nodes": self.nodes,
            "streams": [st(s) for s in self.streams],
            "data_per_s": self.data_per_s.to_dict(), "peak_data_per_s": self.peak_data_per_s.to_dict(),
            "control_per_s": self.control_per_s.to_dict(),
            "discovery": {"startup": d.startup.to_dict(), "spdp_startup": d.spdp_startup.to_dict(),
                          "sedp_startup": d.sedp_startup.to_dict(), "steady_per_s": d.steady_per_s.to_dict()},
            "total_steady_per_s": self.total_steady_per_s.to_dict(),
            "goodput_mbps": self.goodput_bytes_per_s * 8 / 1e6,
            "per_role": {r: {k: (v.to_dict() if isinstance(v, Flow) else v) for k, v in x.items()}
                         for r, x in self.per_role.items()},
            "budgets": self.budgets, "calibration": self.calibration, "discovery_mode": self.discovery_mode,
        }
        if self.late_join:
            lj = self.late_join
            out["late_join"] = {"role": lj.role, "spdp": lj.spdp.to_dict(), "sedp": lj.sedp.to_dict(),
                                "durable_replay": lj.durable_replay.to_dict(), "total": lj.total.to_dict(),
                                "replay_samples": lj.replay_samples}
        return out


def calculate(model: TrafficModel, variant: Variant | None = None, counts: dict[str, int] | None = None,
              cal: Calibration | None = None, duration_sec: float | None = None,
              late_join_role: str | None = None) -> CalcResult:
    variant = variant or Variant("baseline")
    cal = cal or Calibration()
    counts = dict(counts or model.counts())
    m = model.with_counts(counts)
    settings = effective_topic_settings(m, variant)

    streams: list[WriterStream] = []
    data, peak, ctrl = Flow(), Flow(), Flow()
    goodput = 0.0
    per_role: dict[str, dict] = {r: {"tx": Flow(), "rx": Flow(), "nodes": counts.get(r, 0)} for r in m.roles}
    for t in m.topics.values():
        s = settings[t.name]
        for role in t.publishers:
            k = counts.get(role, 0)
            if k == 0:
                continue
            ws = writer_stream(m, t, role, s, counts, cal, duration_sec)
            streams.append(ws)
            data.add(ws.data_per_s, k)
            peak.add(ws.peak_data_per_s, k)
            ctrl.add(ws.hb_per_s, k)
            ctrl.add(ws.ack_per_s_per_reader, k * ws.remote_readers)
            goodput += ws.goodput_bytes_per_s * k
            # per-node view: the writer's node sends data + heartbeats, receives ACKNACKs
            per_role[role]["tx"].add(ws.data_per_s).add(ws.hb_per_s)
            per_role[role]["rx"].add(ws.ack_per_s_per_reader, ws.remote_readers)
            # each reader node receives one copy per remote writer and acks it
            one_copy = ws.data_msg.times(ws.samples_per_s / ws.samples_per_msg) if ws.remote_readers else Flow()
            hb_copy = ws.hb_per_s.times(1.0 / max(1 if ws.multicast else ws.remote_readers, 1))
            for rrole in t.subscribers:
                rn = counts.get(rrole, 0)
                if rn == 0:
                    continue
                remote_writers = k - (1 if rrole == role else 0)
                if remote_writers <= 0:
                    continue
                per_role[rrole]["rx"].add(one_copy, remote_writers).add(hb_copy, remote_writers)
                per_role[rrole]["tx"].add(ws.ack_per_s_per_reader, remote_writers)

    disc = discovery_estimate(m, variant, counts, cal)
    n = sum(counts.values())
    for r, x in per_role.items():
        if x["nodes"]:
            x["tx"].add(disc.per_node_steady_tx)
            x["rx"].add(disc.per_node_steady_tx.times((n - 1) / max(1 if variant.discovery_peers == "multicast" else n - 1, 1)))
    total = Flow().add(data).add(ctrl).add(disc.steady_per_s)
    late = late_join_estimate(m, variant, counts, late_join_role, cal) if late_join_role else None
    res = CalcResult(model.name, variant.name, counts, n, streams, data, peak, ctrl, disc, total, goodput,
                     per_role, late, calibration=cal.source, discovery_mode=variant.discovery)
    res.budgets = budget_check(res, model.network.budgets_mbps)
    return res


SPDP2_NOTE = ("SPDP2 (sdp2/static2) is estimated like SPDP: its participant announcements differ "
              "(smaller periodic ones), so measure it with `ddslab run` before relying on the number.")


def budget_check(res: CalcResult, budgets_mbps: list[float]) -> list[dict]:
    out = []
    steady = res.total_steady_per_s.link_mbps
    peak = steady + max(0.0, res.peak_data_per_s.link_mbps - res.data_per_s.link_mbps)
    node_max = max((x["tx"].link_mbps for x in res.per_role.values() if x["nodes"]), default=0.0)
    node_rx_max = max((x["rx"].link_mbps for x in res.per_role.values() if x["nodes"]), default=0.0)
    for b in budgets_mbps:
        spare = b - steady
        startup_bits = res.discovery.startup.link_bytes * 8
        drain = (startup_bits / (spare * 1e6)) if spare > 0 else None
        item = {"budget_mbps": b, "steady_util": steady / b, "peak_util": peak / b,
                "max_node_tx_util": node_max / b, "max_node_rx_util": node_rx_max / b,
                "startup_discovery_min_s": drain, "fits": steady <= b and peak <= b}
        if res.late_join:
            jb = res.late_join.total.link_bytes * 8
            item["late_join_min_s"] = (jb / (spare * 1e6)) if spare > 0 else None
        out.append(item)
    return out


def sweep(model: TrafficModel, variant: Variant, cal: Calibration, count_sets: list[dict[str, int]],
          late_join_role: str | None = None) -> list[CalcResult]:
    return [calculate(model, variant, c, cal, late_join_role=late_join_role) for c in count_sets]
