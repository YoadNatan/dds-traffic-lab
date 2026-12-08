"""Experiment matrix: which configurations (variants), node counts (scales),
network conditions and hosts to run. Each combination is one run."""
from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .model import DURABILITY, RELIABILITY, TrafficModel, _Errors, _num

DISCOVERY_MODES = ("sdp", "sdp2", "static", "static2", "cds")
PEER_MODES = ("unicast", "multicast")
TRANSPORTS = {"udpv4": "UDPv4", "shmem_udpv4": "SHMEM|UDPv4", "udpv4_wan": "UDPv4_WAN"}
COMPRESSION_ALGORITHMS = ("LZ4", "ZLIB", "BZIP2")
PAYLOAD_FILLS = ("zeros", "text", "random")
CDS_DEFAULT_ADDRESS = "127.0.0.1:7400"
# QoS a variant sets for every topic, or per topic under "topics:"
TOPIC_LEVEL = ("reliability", "durability", "history_depth", "batching", "data_multicast", "compression",
               "disable_positive_acks", "time_based_filter_ms", "deadline_ms", "liveliness_lease_ms")
RUN_ID_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,119}$")  # no leading "." (no "..")


class MatrixError(ValueError):
    def __init__(self, errors: list[str]):
        self.errors = errors
        super().__init__("\n".join(errors))


@dataclass
class Batching:
    max_bytes: int = 8192
    flush_ms: float = 10.0


@dataclass
class Compression:
    algorithm: str = "LZ4"   # LZ4 | ZLIB | BZIP2
    threshold: int = 1024    # writer_compression_threshold: smaller samples (or batches) are not compressed.
                             # The Connext default is 8192, which leaves small samples uncompressed.


@dataclass
class ParticipantLiveliness:
    assert_sec: float = 30.0   # Connext 7.7 defaults: assert every 30 s, lease 100 s
    lease_sec: float = 100.0


@dataclass
class Variant:
    name: str
    reliability: str | None = None
    durability: str | None = None
    history_depth: int | str | None = None  # int or "all"
    batching: Batching | None = None
    data_multicast: bool | None = None
    compression: Compression | None = None
    disable_positive_acks: bool | None = None
    time_based_filter_ms: float | None = None
    deadline_ms: float | None = None
    liveliness_lease_ms: float | None = None
    topics: dict[str, dict] = field(default_factory=dict)  # per-topic overrides of the keys above
    discovery: str = "sdp"
    discovery_peers: str = "unicast"
    cds_address: str = CDS_DEFAULT_ADDRESS
    transport: str = "udpv4"
    participant_liveliness: ParticipantLiveliness | None = None
    payload_fill: str = "zeros"
    participant_xml: str = ""
    writer_xml: str = ""
    reader_xml: str = ""
    description: str = ""

    def to_dict(self) -> dict:
        return {
            "name": self.name, "reliability": self.reliability, "durability": self.durability,
            "history_depth": self.history_depth, "batching": _batching_dict(self.batching),
            "data_multicast": self.data_multicast, "compression": _compression_dict(self.compression),
            "disable_positive_acks": self.disable_positive_acks, "time_based_filter_ms": self.time_based_filter_ms,
            "deadline_ms": self.deadline_ms, "liveliness_lease_ms": self.liveliness_lease_ms,
            "topics": {t: _topic_level_dict(o) for t, o in self.topics.items()},
            "discovery": self.discovery, "discovery_peers": self.discovery_peers, "cds_address": self.cds_address,
            "transport": self.transport,
            "participant_liveliness": None if self.participant_liveliness is None else {
                "assert_sec": self.participant_liveliness.assert_sec,
                "lease_sec": self.participant_liveliness.lease_sec},
            "payload_fill": self.payload_fill,
            "participant_xml": self.participant_xml, "writer_xml": self.writer_xml, "reader_xml": self.reader_xml,
            "description": self.description,
        }

    def features(self) -> list[str]:
        """Short labels of what this variant changes, for reports."""
        out = []
        if self.discovery != "sdp" or self.discovery_peers != "unicast":
            out.append(f"discovery {self.discovery}" + (f" @{self.cds_address}" if self.discovery == "cds" else
                                                         f"/{self.discovery_peers}"))
        if self.transport != "udpv4":
            out.append(f"transport {TRANSPORTS[self.transport]}")
        if self.participant_liveliness:
            out.append(f"participant liveliness {self.participant_liveliness.assert_sec:g}/"
                       f"{self.participant_liveliness.lease_sec:g}s")
        if self.payload_fill != "zeros":
            out.append(f"payload {self.payload_fill}")
        out += _topic_level_labels({k: getattr(self, k) for k in TOPIC_LEVEL if getattr(self, k) is not None})
        for t, o in sorted(self.topics.items()):
            out += [f"{t}: {x}" for x in _topic_level_labels(o)]
        return out

    def unmodeled(self) -> list[str]:
        """Settings the bandwidth calculator does not model (its estimate ignores them)."""
        levels = [{k: getattr(self, k) for k in TOPIC_LEVEL}] + list(self.topics.values())
        out = []
        if any(lv.get("compression") for lv in levels):
            out.append("compression")
        if any(lv.get("time_based_filter_ms") for lv in levels):
            out.append("time-based filter")
        if any(lv.get("disable_positive_acks") for lv in levels):
            out.append("disable_positive_acks")
        if self.discovery == "cds":
            out.append("Cloud Discovery Service")
        if self.transport == "shmem_udpv4":
            out.append("shared memory (not on the wire)")
        return out


def _batching_dict(b: Batching | None) -> dict | None:
    return None if b is None else {"max_bytes": b.max_bytes, "flush_ms": b.flush_ms}


def _compression_dict(c: Compression | None) -> dict | None:
    return None if c is None else {"algorithm": c.algorithm, "threshold": c.threshold}


def _topic_level_dict(o: dict) -> dict:
    out = dict(o)
    if "batching" in out:
        out["batching"] = _batching_dict(out["batching"])
    if "compression" in out:
        out["compression"] = _compression_dict(out["compression"])
    return out


def _topic_level_from_dict(d: dict) -> dict:
    out = dict(d)
    if out.get("batching"):
        out["batching"] = Batching(int(out["batching"]["max_bytes"]), float(out["batching"]["flush_ms"]))
    if out.get("compression"):
        out["compression"] = Compression(str(out["compression"]["algorithm"]), int(out["compression"]["threshold"]))
    return out


def _topic_level_labels(o: dict) -> list[str]:
    out = []
    for k, v in o.items():
        if k == "batching":
            out.append("no batching" if v is None else f"batching {v.max_bytes}B/{v.flush_ms:g}ms")
        elif k == "compression":
            out.append("no compression" if v is None else f"compression {v.algorithm} >={v.threshold}B")
        elif k == "disable_positive_acks":
            out.append("no positive ACKs" if v else "positive ACKs")
        elif k == "time_based_filter_ms":
            out.append(f"time-based filter {v:g}ms")
        elif k == "deadline_ms":
            out.append(f"deadline {v:g}ms")
        elif k == "liveliness_lease_ms":
            out.append(f"liveliness lease {v:g}ms")
        elif k == "data_multicast":
            out.append("data multicast" if v else "data unicast")
        elif k == "history_depth":
            out.append(f"history {v}")
        else:
            out.append(str(v))
    return out


def variant_from_dict(d: dict) -> Variant:
    """Inverse of Variant.to_dict (plan.json -> Variant), used by the report."""
    lv = _topic_level_from_dict({k: d.get(k) for k in TOPIC_LEVEL})
    pl = d.get("participant_liveliness")
    return Variant(name=d["name"], reliability=lv["reliability"], durability=lv["durability"],
                   history_depth=lv["history_depth"], batching=lv["batching"] or None,
                   data_multicast=lv["data_multicast"], compression=lv["compression"] or None,
                   disable_positive_acks=lv["disable_positive_acks"], time_based_filter_ms=lv["time_based_filter_ms"],
                   deadline_ms=lv["deadline_ms"], liveliness_lease_ms=lv["liveliness_lease_ms"],
                   topics={t: _topic_level_from_dict(o) for t, o in (d.get("topics") or {}).items()},
                   discovery=d.get("discovery") or "sdp", discovery_peers=d.get("discovery_peers") or "unicast",
                   cds_address=d.get("cds_address") or CDS_DEFAULT_ADDRESS, transport=d.get("transport") or "udpv4",
                   participant_liveliness=ParticipantLiveliness(float(pl["assert_sec"]), float(pl["lease_sec"]))
                   if pl else None,
                   payload_fill=d.get("payload_fill") or "zeros",
                   participant_xml=d.get("participant_xml") or "", writer_xml=d.get("writer_xml") or "",
                   reader_xml=d.get("reader_xml") or "", description=d.get("description") or "")


@dataclass
class Scale:
    name: str
    counts: dict[str, int] | None = None
    factor: float | None = None

    def apply(self, model: TrafficModel) -> dict[str, int]:
        base = model.counts()
        if self.factor is not None:
            base = {r: int(math.ceil(c * self.factor)) if c > 0 else 0 for r, c in base.items()}
        if self.counts:
            base.update({r: int(c) for r, c in self.counts.items()})
        return base


@dataclass
class NetCondition:
    name: str
    rate_mbit: float | None = None
    delay_ms: float | None = None
    jitter_ms: float | None = None
    loss_pct: float | None = None
    limit_pkts: int | None = None

    @property
    def shaped(self) -> bool:
        return any(v for v in (self.rate_mbit, self.delay_ms, self.jitter_ms, self.loss_pct))

    def to_dict(self) -> dict:
        return {"name": self.name, "rate_mbit": self.rate_mbit, "delay_ms": self.delay_ms,
                "jitter_ms": self.jitter_ms, "loss_pct": self.loss_pct, "limit_pkts": self.limit_pkts}


@dataclass
class Host:
    name: str
    address: str = "127.0.0.1"
    agent: str | None = None  # http://host:7788 ; None = this machine
    roles: list[str] | None = None  # None = all roles
    capture_iface: str | None = None
    netem_dev: str | None = None  # interface for tc netem on this host

    def accepts(self, role: str) -> bool:
        return self.roles is None or role in self.roles

    def to_dict(self) -> dict:
        return {"name": self.name, "address": self.address, "agent": self.agent, "roles": self.roles,
                "capture_iface": self.capture_iface, "netem_dev": self.netem_dev}


@dataclass
class LateJoiner:
    role: str
    at_sec: float


@dataclass
class CaptureCfg:
    enabled: bool = True
    iface: str | None = None
    snaplen: int = 0
    tool: str | None = None  # dumpcap | tcpdump | None (auto)


@dataclass
class RunSpec:
    run_id: str
    variant: Variant
    scale: Scale
    network: NetCondition
    counts: dict[str, int]


@dataclass
class Matrix:
    duration_sec: float = 60.0
    warmup_sec: float = 10.0
    linger_sec: float = 3.0
    start_spread_ms: float = 0.0
    nodes_per_process: int = 1
    late_joiner: LateJoiner | None = None
    variants: list[Variant] = field(default_factory=lambda: [Variant("baseline")])
    scales: list[Scale] = field(default_factory=lambda: [Scale("model")])
    networks: list[NetCondition] = field(default_factory=lambda: [NetCondition("unshaped")])
    hosts: list[Host] = field(default_factory=lambda: [Host("local")])
    capture: CaptureCfg = field(default_factory=CaptureCfg)
    source: str | None = None

    def runs(self, model: TrafficModel) -> list[RunSpec]:
        out = []
        for v in self.variants:
            for s in self.scales:
                for n in self.networks:
                    parts = [v.name]
                    if len(self.scales) > 1 or s.name != "model":
                        parts.append(s.name)
                    if len(self.networks) > 1 or n.shaped:
                        parts.append(n.name)
                    out.append(RunSpec("__".join(parts), v, s, n, s.apply(model)))
        return out

    @property
    def distributed(self) -> bool:
        return any(h.agent for h in self.hosts)


_TOP = {"duration_sec", "warmup_sec", "linger_sec", "start_spread_ms", "nodes_per_process", "late_joiner",
        "variants", "scales", "networks", "hosts", "capture"}
_VARIANT = set(TOPIC_LEVEL) | {"name", "topics", "discovery", "discovery_peers", "cds_address", "transport",
                               "participant_liveliness", "payload_fill", "participant_xml", "writer_xml",
                               "reader_xml", "description"}
_SCALE = {"name", "counts", "factor"}
_NET = {"name", "rate_mbit", "delay_ms", "jitter_ms", "loss_pct", "limit_pkts"}
_HOST = {"name", "address", "agent", "roles", "capture_iface", "netem_dev"}
_CAPTURE = {"enabled", "iface", "snaplen", "tool"}


def _named_list(errs: _Errors, where: str, raw: Any) -> list[dict]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        errs.add(where, "must be a list")
        return []
    out, seen = [], set()
    for i, item in enumerate(raw):
        if isinstance(item, str):
            item = {"name": item}
        if not isinstance(item, dict) or "name" not in item:
            errs.add(f"{where}[{i}]", "each entry needs a name")
            continue
        n = str(item["name"])
        if not RUN_ID_RE.match(n) or "__" in n:
            errs.add(f"{where}[{i}].name", "use letters, digits, '-', '.', '_'; start with a letter or digit; no '__'")
        if n in seen:
            errs.add(f"{where}[{i}].name", f"duplicate name '{n}'")
        seen.add(n)
        out.append(item)
    return out


def _topic_level(errs: _Errors, w: str, v: dict) -> dict:
    """Parse the QoS keys a variant sets for every topic (or one topic under topics:). Returns only the
    keys present; batching / compression false give None (switched off)."""
    out: dict = {}
    if v.get("reliability") is not None:
        if v["reliability"] not in RELIABILITY:
            errs.add(f"{w}.reliability", f"must be one of {', '.join(RELIABILITY)}")
        out["reliability"] = v["reliability"]
    if v.get("durability") is not None:
        if v["durability"] not in DURABILITY:
            errs.add(f"{w}.durability", f"must be one of {', '.join(DURABILITY)}")
        out["durability"] = v["durability"]
    if v.get("history_depth") is not None:
        hd = v["history_depth"]
        if isinstance(hd, str) and hd.lower() == "all":
            out["history_depth"] = "all"
        else:
            out["history_depth"] = _num(errs, f"{w}.history_depth", hd, kind=int, minimum=1, default=1)
    if "batching" in v:
        b = v["batching"]
        if b in (None, False):
            out["batching"] = None
        else:
            if b is True:
                b = {}
            if not isinstance(b, dict):
                errs.add(f"{w}.batching", "must be a mapping {max_bytes, flush_ms} or false")
            else:
                errs.unknown_keys(f"{w}.batching", b, {"max_bytes", "flush_ms"})
                out["batching"] = Batching(
                    int(_num(errs, f"{w}.batching.max_bytes", b.get("max_bytes", 8192), kind=int, minimum=64,
                             maximum=65000, default=8192)),
                    float(_num(errs, f"{w}.batching.flush_ms", b.get("flush_ms", 10), minimum=0, maximum=10000,
                               default=10.0)))
    if v.get("data_multicast") is not None:
        if not isinstance(v["data_multicast"], bool):
            errs.add(f"{w}.data_multicast", "must be true or false")
        out["data_multicast"] = bool(v["data_multicast"])
    if "compression" in v:
        c = v["compression"]
        if c in (None, False):
            out["compression"] = None
        else:
            if isinstance(c, str):
                c = {"algorithm": c}
            if c is True:
                c = {}
            if not isinstance(c, dict):
                errs.add(f"{w}.compression", "must be LZ4 / ZLIB / BZIP2, a mapping {algorithm, threshold} or false")
            else:
                errs.unknown_keys(f"{w}.compression", c, {"algorithm", "threshold"})
                alg = str(c.get("algorithm", "LZ4")).upper()
                if alg not in COMPRESSION_ALGORITHMS:
                    errs.add(f"{w}.compression.algorithm", f"must be one of {', '.join(COMPRESSION_ALGORITHMS)}")
                out["compression"] = Compression(alg, int(_num(errs, f"{w}.compression.threshold",
                                                               c.get("threshold", 1024), kind=int, minimum=0,
                                                               maximum=1 << 30, default=1024)))
    if v.get("disable_positive_acks") is not None:
        if not isinstance(v["disable_positive_acks"], bool):
            errs.add(f"{w}.disable_positive_acks", "must be true or false")
        out["disable_positive_acks"] = bool(v["disable_positive_acks"])
    for k in ("time_based_filter_ms", "deadline_ms", "liveliness_lease_ms"):
        if v.get(k) is not None:
            out[k] = _num(errs, f"{w}.{k}", v[k], minimum=0, maximum=86_400_000, default=0.0)
    return out


def parse_matrix(data: Any, model: TrafficModel, source: str | None = None) -> Matrix:
    errs = _Errors()
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise MatrixError(["matrix: must be a mapping"])
    errs.unknown_keys("matrix", data, _TOP)
    m = Matrix(source=source)
    m.duration_sec = _num(errs, "duration_sec", data.get("duration_sec", 60), minimum=1, maximum=86400, default=60.0)
    m.warmup_sec = _num(errs, "warmup_sec", data.get("warmup_sec", 10), minimum=0, maximum=86400, default=10.0)
    m.linger_sec = _num(errs, "linger_sec", data.get("linger_sec", 3), minimum=0, maximum=600, default=3.0)
    m.start_spread_ms = _num(errs, "start_spread_ms", data.get("start_spread_ms", 0), minimum=0, maximum=600000, default=0.0)
    m.nodes_per_process = int(_num(errs, "nodes_per_process", data.get("nodes_per_process", 1), kind=int,
                                   minimum=1, maximum=500, default=1) or 1)
    if m.warmup_sec >= m.duration_sec:
        errs.add("warmup_sec", "must be shorter than duration_sec")

    lj = data.get("late_joiner")
    if lj is not None:
        if not isinstance(lj, dict):
            errs.add("late_joiner", "must be a mapping {role, at_sec}")
        else:
            errs.unknown_keys("late_joiner", lj, {"role", "at_sec"})
            role = lj.get("role")
            if role not in model.roles:
                errs.add("late_joiner.role", f"unknown role {role!r}")
            at = _num(errs, "late_joiner.at_sec", lj.get("at_sec"), minimum=0, exclusive_min=True, default=1.0)
            if at is not None and at >= m.duration_sec:
                errs.add("late_joiner.at_sec", "must be earlier than duration_sec")
            m.late_joiner = LateJoiner(str(role), float(at or 1))

    variants = []
    for i, v in enumerate(_named_list(errs, "variants", data.get("variants"))):
        w = f"variants[{i}]({v['name']})"
        errs.unknown_keys(w, v, _VARIANT)
        var = Variant(name=str(v["name"]), description=str(v.get("description", "")))
        for k, val in _topic_level(errs, w, v).items():
            setattr(var, k, val)
        tov = v.get("topics")
        if tov is not None:
            if not isinstance(tov, dict):
                errs.add(f"{w}.topics", "must be a mapping topic -> settings")
            else:
                for tname, o in tov.items():
                    if tname not in model.topics:
                        errs.add(f"{w}.topics", f"unknown topic {tname!r}")
                        continue
                    if not isinstance(o, dict):
                        errs.add(f"{w}.topics.{tname}", "must be a mapping")
                        continue
                    errs.unknown_keys(f"{w}.topics.{tname}", o, set(TOPIC_LEVEL))
                    var.topics[str(tname)] = _topic_level(errs, f"{w}.topics.{tname}", o)
        tr = str(v.get("transport", "udpv4")).lower()
        if tr not in TRANSPORTS:
            errs.add(f"{w}.transport", f"must be one of {', '.join(TRANSPORTS)}")
        var.transport = tr
        fill = str(v.get("payload_fill", "zeros"))
        if fill not in PAYLOAD_FILLS:
            errs.add(f"{w}.payload_fill", f"must be one of {', '.join(PAYLOAD_FILLS)}")
        var.payload_fill = fill
        pl = v.get("participant_liveliness")
        if pl is not None:
            if not isinstance(pl, dict):
                errs.add(f"{w}.participant_liveliness", "must be a mapping {assert_sec, lease_sec}")
            else:
                errs.unknown_keys(f"{w}.participant_liveliness", pl, {"assert_sec", "lease_sec"})
                a = _num(errs, f"{w}.participant_liveliness.assert_sec", pl.get("assert_sec", 30), minimum=0.01,
                         maximum=86400, default=30.0)
                ls = _num(errs, f"{w}.participant_liveliness.lease_sec", pl.get("lease_sec", 100), minimum=0.01,
                          maximum=86400, default=100.0)
                if a is not None and ls is not None and a >= ls:
                    errs.add(f"{w}.participant_liveliness", "assert_sec must be shorter than lease_sec")
                var.participant_liveliness = ParticipantLiveliness(float(a or 30), float(ls or 100))
        if v.get("cds_address") is not None:
            addr = str(v["cds_address"])
            if not re.match(r"^[A-Za-z0-9_.-]+(:\d{1,5})?$", addr):
                errs.add(f"{w}.cds_address", "must look like HOST or HOST:PORT")
            var.cds_address = addr if ":" in addr else f"{addr}:7400"
        disc = str(v.get("discovery", "sdp"))
        if disc not in DISCOVERY_MODES:
            errs.add(f"{w}.discovery", f"must be one of {', '.join(DISCOVERY_MODES)}")
        var.discovery = disc
        peers = str(v.get("discovery_peers", "unicast"))
        if peers not in PEER_MODES:
            errs.add(f"{w}.discovery_peers", f"must be one of {', '.join(PEER_MODES)}")
        var.discovery_peers = peers
        for key in ("participant_xml", "writer_xml", "reader_xml"):
            if v.get(key):
                setattr(var, key, str(v[key]))
        variants.append(var)
    if variants:
        m.variants = variants

    scales = []
    for i, s in enumerate(_named_list(errs, "scales", data.get("scales"))):
        w = f"scales[{i}]({s['name']})"
        errs.unknown_keys(w, s, _SCALE)
        sc = Scale(str(s["name"]))
        if s.get("factor") is not None:
            sc.factor = _num(errs, f"{w}.factor", s["factor"], minimum=0, exclusive_min=True, maximum=1000, default=1.0)
        c = s.get("counts")
        if c is not None:
            if not isinstance(c, dict):
                errs.add(f"{w}.counts", "must be a mapping role -> count")
            else:
                sc.counts = {}
                for role, cnt in c.items():
                    if role not in model.roles:
                        errs.add(f"{w}.counts", f"unknown role {role!r}")
                        continue
                    sc.counts[role] = int(_num(errs, f"{w}.counts.{role}", cnt, kind=int, minimum=0, maximum=10000, default=0))
        scales.append(sc)
    if scales:
        m.scales = scales

    nets = []
    for i, n in enumerate(_named_list(errs, "networks", data.get("networks"))):
        w = f"networks[{i}]({n['name']})"
        errs.unknown_keys(w, n, _NET)
        nc = NetCondition(str(n["name"]))
        if n.get("rate_mbit") is not None:
            nc.rate_mbit = _num(errs, f"{w}.rate_mbit", n["rate_mbit"], minimum=0, exclusive_min=True, maximum=100000)
        if n.get("delay_ms") is not None:
            nc.delay_ms = _num(errs, f"{w}.delay_ms", n["delay_ms"], minimum=0, maximum=60000)
        if n.get("jitter_ms") is not None:
            nc.jitter_ms = _num(errs, f"{w}.jitter_ms", n["jitter_ms"], minimum=0, maximum=60000)
        if n.get("loss_pct") is not None:
            nc.loss_pct = _num(errs, f"{w}.loss_pct", n["loss_pct"], minimum=0, maximum=100)
        if n.get("limit_pkts") is not None:
            nc.limit_pkts = int(_num(errs, f"{w}.limit_pkts", n["limit_pkts"], kind=int, minimum=1, maximum=10_000_000, default=1000))
        if nc.jitter_ms and not nc.delay_ms:
            errs.add(f"{w}.jitter_ms", "needs delay_ms too")
        nets.append(nc)
    if nets:
        m.networks = nets

    hosts = []
    for i, h in enumerate(_named_list(errs, "hosts", data.get("hosts"))):
        w = f"hosts[{i}]({h['name']})"
        errs.unknown_keys(w, h, _HOST)
        roles = h.get("roles")
        if roles in (None, "all"):
            roles = None
        elif isinstance(roles, str):
            roles = [roles]
        if roles is not None:
            for r in roles:
                if r not in model.roles:
                    errs.add(f"{w}.roles", f"unknown role {r!r}")
        agent = h.get("agent")
        if agent is not None and not re.match(r"^https?://[^/\s]+(:\d+)?/?$", str(agent)):
            errs.add(f"{w}.agent", "must look like http://10.0.0.5:7788")
        hosts.append(Host(str(h["name"]), str(h.get("address", "127.0.0.1")), agent, roles,
                          h.get("capture_iface"), h.get("netem_dev")))
    if hosts:
        m.hosts = hosts
        for role in model.roles:
            if model.roles[role].count and not any(x.accepts(role) for x in hosts):
                errs.add("hosts", f"no host accepts role '{role}'")
        local = [x for x in hosts if not x.agent]
        if len(local) > 1:
            errs.add("hosts", "only one host may run without an agent (this machine)")

    cap = data.get("capture")
    if cap is not None:
        if cap is False:
            m.capture = CaptureCfg(enabled=False)
        elif not isinstance(cap, dict):
            errs.add("capture", "must be a mapping or false")
        else:
            errs.unknown_keys("capture", cap, _CAPTURE)
            tool = cap.get("tool")
            if tool not in (None, "dumpcap", "tcpdump"):
                errs.add("capture.tool", "must be dumpcap or tcpdump")
            m.capture = CaptureCfg(bool(cap.get("enabled", True)), cap.get("iface"),
                                   int(_num(errs, "capture.snaplen", cap.get("snaplen", 0), kind=int, minimum=0,
                                            maximum=262144, default=0)), tool)

    if errs.items:
        raise MatrixError(errs.items)
    return m


def load_matrix(path: str | Path | None, model: TrafficModel) -> Matrix:
    if path is None:
        return parse_matrix({}, model)
    p = Path(path)
    try:
        data = yaml.safe_load(p.read_text(encoding="utf-8"))
    except yaml.YAMLError as e:
        raise MatrixError([f"{p}: YAML syntax error: {e}"]) from None
    return parse_matrix(data, model, source=str(p))


def effective_topic_settings(model: TrafficModel, variant: Variant) -> dict[str, dict]:
    """Per-topic QoS after variant overrides (used by both XML generator and calculator):
    the model's topic, then the variant's settings for every topic, then the variant's
    settings for this topic (topics:)."""
    out = {}
    for t in model.topics.values():
        lv = {k: getattr(variant, k) for k in TOPIC_LEVEL if getattr(variant, k) is not None}
        if variant.batching is None:
            lv.pop("batching", None)
        lv.update(variant.topics.get(t.name, {}))
        hd = lv.get("history_depth", t.history_depth)
        hd = None if hd in ("all", None) else int(hd)  # None = KEEP_ALL
        out[t.name] = {
            "reliability": lv.get("reliability") or t.reliability,
            "durability": lv.get("durability") or t.durability,
            "history_depth": hd,
            "multicast": lv["data_multicast"] if lv.get("data_multicast") is not None else t.multicast,
            "batching": lv.get("batching"),
            "compression": lv.get("compression"),
            "disable_positive_acks": bool(lv.get("disable_positive_acks")),
            "time_based_filter_ms": lv.get("time_based_filter_ms") or None,
            "deadline_ms": lv.get("deadline_ms") or None,
            "liveliness_lease_ms": lv.get("liveliness_lease_ms") or None,
        }
    return out
