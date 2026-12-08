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

DISCOVERY_MODES = ("sdp", "sdp2", "static", "static2")
PEER_MODES = ("unicast", "multicast")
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
class Variant:
    name: str
    reliability: str | None = None
    durability: str | None = None
    history_depth: int | str | None = None  # int or "all"
    batching: Batching | None = None
    data_multicast: bool | None = None
    discovery: str = "sdp"
    discovery_peers: str = "unicast"
    participant_xml: str = ""
    writer_xml: str = ""
    reader_xml: str = ""
    description: str = ""

    def to_dict(self) -> dict:
        return {
            "name": self.name, "reliability": self.reliability, "durability": self.durability,
            "history_depth": self.history_depth,
            "batching": None if self.batching is None else {"max_bytes": self.batching.max_bytes,
                                                            "flush_ms": self.batching.flush_ms},
            "data_multicast": self.data_multicast, "discovery": self.discovery,
            "discovery_peers": self.discovery_peers, "participant_xml": self.participant_xml,
            "writer_xml": self.writer_xml, "reader_xml": self.reader_xml, "description": self.description,
        }


def variant_from_dict(d: dict) -> Variant:
    """Inverse of Variant.to_dict (plan.json -> Variant), used by the report."""
    b = d.get("batching")
    return Variant(name=d["name"], reliability=d.get("reliability"), durability=d.get("durability"),
                   history_depth=d.get("history_depth"),
                   batching=Batching(int(b["max_bytes"]), float(b["flush_ms"])) if b else None,
                   data_multicast=d.get("data_multicast"), discovery=d.get("discovery") or "sdp",
                   discovery_peers=d.get("discovery_peers") or "unicast",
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
_VARIANT = {"name", "reliability", "durability", "history_depth", "batching", "data_multicast", "discovery",
            "discovery_peers", "participant_xml", "writer_xml", "reader_xml", "description"}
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
        if v.get("reliability") is not None:
            if v["reliability"] not in RELIABILITY:
                errs.add(f"{w}.reliability", f"must be one of {', '.join(RELIABILITY)}")
            var.reliability = v["reliability"]
        if v.get("durability") is not None:
            if v["durability"] not in DURABILITY:
                errs.add(f"{w}.durability", f"must be one of {', '.join(DURABILITY)}")
            var.durability = v["durability"]
        if v.get("history_depth") is not None:
            hd = v["history_depth"]
            if isinstance(hd, str) and hd.lower() == "all":
                var.history_depth = "all"
            else:
                var.history_depth = _num(errs, f"{w}.history_depth", hd, kind=int, minimum=1, default=1)
        b = v.get("batching")
        if b not in (None, False):
            if b is True:
                b = {}
            if not isinstance(b, dict):
                errs.add(f"{w}.batching", "must be a mapping {max_bytes, flush_ms} or false")
            else:
                errs.unknown_keys(f"{w}.batching", b, {"max_bytes", "flush_ms"})
                var.batching = Batching(
                    int(_num(errs, f"{w}.batching.max_bytes", b.get("max_bytes", 8192), kind=int, minimum=64,
                             maximum=65000, default=8192)),
                    float(_num(errs, f"{w}.batching.flush_ms", b.get("flush_ms", 10), minimum=0, maximum=10000,
                               default=10.0)))
        if v.get("data_multicast") is not None:
            if not isinstance(v["data_multicast"], bool):
                errs.add(f"{w}.data_multicast", "must be true or false")
            var.data_multicast = bool(v["data_multicast"])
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
    """Per-topic QoS after variant overrides (used by both XML generator and calculator)."""
    out = {}
    for t in model.topics.values():
        hd = t.history_depth
        if variant.history_depth is not None:
            hd = None if variant.history_depth == "all" else int(variant.history_depth)
        out[t.name] = {
            "reliability": variant.reliability or t.reliability,
            "durability": variant.durability or t.durability,
            "history_depth": hd,
            "multicast": t.multicast if variant.data_multicast is None else variant.data_multicast,
            "batching": variant.batching,
        }
    return out
