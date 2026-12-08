"""Traffic model: which topics exist, how big and how fast they are, and which
process types (roles) write and read them.

The model is what you fill in (templates/traffic_model.yaml). Everything else
(XML types, QoS profiles, the deployment plan, the calculator) is derived from it.
"""
from __future__ import annotations

import difflib
import math
import re
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

import yaml

NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,62}$")

# Every generated sample carries these fields so the load generator can measure
# delivery: src (uint32, key), id (uint32, key), ts_ns (int64), seq (uint32).
HEADER_BYTES = 20

RELIABILITY = ("best_effort", "reliable")
DURABILITY = ("volatile", "transient_local")
PATTERNS = ("periodic", "burst")


class ModelError(ValueError):
    """The model file has errors. `errors` lists every problem found."""

    def __init__(self, errors: list[str]):
        self.errors = errors
        super().__init__("\n".join(errors))


@dataclass
class Burst:
    count: int
    interval_ms: float = 0.0
    at_sec: list[float] | None = None
    every_sec: float | None = None
    offset_sec: float = 0.0

    def times(self, duration_sec: float) -> list[float]:
        """Burst start times (seconds from node start) within the run."""
        if self.at_sec is not None:
            return [t for t in sorted(self.at_sec) if 0 <= t < duration_sec]
        out, t = [], self.offset_sec
        while t < duration_sec and self.every_sec:
            out.append(t)
            t += self.every_sec
        return out

    def avg_rate(self, duration_sec: float | None = None) -> float:
        """Average samples per second per writer."""
        if self.every_sec:
            return self.count / self.every_sec
        if self.at_sec and duration_sec:
            return self.count * len(self.times(duration_sec)) / duration_sec
        if self.at_sec:
            span = max(max(self.at_sec), 1.0)
            return self.count * len(self.at_sec) / span
        return 0.0

    def peak_rate(self) -> float:
        """Samples per second per writer while a burst is being sent."""
        if self.interval_ms > 0:
            return 1000.0 / self.interval_ms
        return float(self.count)  # the whole burst within ~1 s (back to back)


@dataclass
class Topic:
    name: str
    payload_bytes: int
    instances: int
    publishers: list[str]
    subscribers: list[str]
    pattern: str = "periodic"
    rate_hz: float = 0.0
    burst: Burst | None = None
    reliability: str = "reliable"
    durability: str = "volatile"
    history_depth: int | None = 1  # None = KEEP_ALL
    multicast: bool = False
    index: int = 0
    description: str = ""

    @property
    def type_name(self) -> str:
        return f"ddslab::{self.name}_T"

    @property
    def wire_payload_bytes(self) -> int:
        """Size of the generated sample (never below the measurement header)."""
        return max(self.payload_bytes, HEADER_BYTES)

    @property
    def pad_bytes(self) -> int:
        return self.wire_payload_bytes - HEADER_BYTES

    @property
    def writer_object_id(self) -> int:
        # Fixed RTPS object ids make endpoints recognizable on the wire and are
        # required by static endpoint discovery. Writers 0x100000+i, readers 0x200000+i.
        return 0x100000 + self.index

    @property
    def reader_object_id(self) -> int:
        return 0x200000 + self.index

    @property
    def writer_entity_id(self) -> int:
        return (self.writer_object_id << 8) | 0x02  # user writer with key

    @property
    def reader_entity_id(self) -> int:
        return (self.reader_object_id << 8) | 0x07  # user reader with key

    def rate_per_writer(self, duration_sec: float | None = None) -> float:
        """Average samples/s written by one publishing node."""
        if self.pattern == "periodic":
            return self.instances * self.rate_hz
        assert self.burst is not None
        return self.burst.avg_rate(duration_sec)

    def peak_rate_per_writer(self) -> float:
        if self.pattern == "periodic":
            return self.instances * self.rate_hz
        assert self.burst is not None
        return self.burst.peak_rate()


@dataclass
class Role:
    name: str
    count: int
    description: str = ""


@dataclass
class Network:
    mtu: int = 1500
    # Bytes a link adds to every IP packet. Ethernet on the wire: 14 header +
    # 4 FCS + 8 preamble + 12 inter-frame gap = 38. Use the right value for
    # radio or tunnelled links (e.g. VPN headers).
    link_overhead_bytes: int = 38
    budgets_mbps: list[float] = field(default_factory=list)


@dataclass
class TrafficModel:
    name: str
    domain_id: int
    roles: dict[str, Role]
    topics: dict[str, Topic]
    network: Network = field(default_factory=Network)
    source: str | None = None
    warnings: list[str] = field(default_factory=list)

    # ---- derived helpers -------------------------------------------------
    def counts(self) -> dict[str, int]:
        return {r.name: r.count for r in self.roles.values()}

    def with_counts(self, counts: dict[str, int]) -> "TrafficModel":
        roles = {n: replace(r, count=int(counts.get(n, r.count))) for n, r in self.roles.items()}
        return replace(self, roles=roles)

    def writes(self, role: str) -> list[Topic]:
        return [t for t in self.topics.values() if role in t.publishers]

    def reads(self, role: str) -> list[Topic]:
        return [t for t in self.topics.values() if role in t.subscribers]

    def endpoints_of(self, role: str) -> int:
        return len(self.writes(role)) + len(self.reads(role))

    def writer_nodes(self, topic: Topic, counts: dict[str, int] | None = None) -> int:
        c = counts or self.counts()
        return sum(c.get(r, 0) for r in topic.publishers)

    def reader_nodes(self, topic: Topic, counts: dict[str, int] | None = None) -> int:
        c = counts or self.counts()
        return sum(c.get(r, 0) for r in topic.subscribers)

    def remote_readers(self, topic: Topic, writer_role: str, counts: dict[str, int] | None = None) -> int:
        """Readers on *other* nodes that a writer of `writer_role` sends to."""
        n = self.reader_nodes(topic, counts)
        if writer_role in topic.subscribers:
            n -= 1  # its own reader is local: no network traffic
        return max(n, 0)

    def total_nodes(self, counts: dict[str, int] | None = None) -> int:
        c = counts or self.counts()
        return sum(c.values())


# --------------------------------------------------------------------------
# Loading and validation
# --------------------------------------------------------------------------

_TOP_KEYS = {"system", "roles", "topics", "network"}
_SYSTEM_KEYS = {"name", "domain_id", "description"}
_ROLE_KEYS = {"count", "description"}
_TOPIC_KEYS = {
    "payload_bytes", "instances", "publishers", "subscribers", "pattern", "rate_hz",
    "burst", "reliability", "durability", "history_depth", "multicast", "description",
}
_BURST_KEYS = {"count", "interval_ms", "at_sec", "every_sec", "offset_sec"}
_NETWORK_KEYS = {"mtu", "link_overhead_bytes", "budgets_mbps"}


class _Errors:
    def __init__(self) -> None:
        self.items: list[str] = []

    def add(self, where: str, msg: str) -> None:
        self.items.append(f"{where}: {msg}")

    def unknown_keys(self, where: str, data: dict, allowed: set[str]) -> None:
        for k in data:
            if k not in allowed:
                hint = difflib.get_close_matches(str(k), sorted(allowed), n=1)
                extra = f" (did you mean '{hint[0]}'?)" if hint else ""
                self.add(where, f"unknown key '{k}'{extra}")


def _num(errs: _Errors, where: str, value: Any, *, kind=float, minimum=None, maximum=None,
         exclusive_min=False, default=None):
    if value is None:
        if default is None:
            errs.add(where, "is required")
        return default
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        errs.add(where, f"must be a number, got {value!r}")
        return default
    if kind is int and (not float(value).is_integer()):
        errs.add(where, f"must be a whole number, got {value!r}")
        return default
    v = kind(value)
    if minimum is not None and (v <= minimum if exclusive_min else v < minimum):
        errs.add(where, f"must be {'>' if exclusive_min else '>='} {minimum}, got {value!r}")
    if maximum is not None and v > maximum:
        errs.add(where, f"must be <= {maximum}, got {value!r}")
    return v


def _name_list(errs: _Errors, where: str, value: Any, known: set[str]) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list):
        errs.add(where, "must be a list of role names")
        return []
    out = []
    for v in value:
        if v not in known:
            hint = difflib.get_close_matches(str(v), sorted(known), n=1)
            extra = f" (did you mean '{hint[0]}'?)" if hint else ""
            errs.add(where, f"unknown role '{v}'{extra}")
        elif v not in out:
            out.append(v)
    return out


def parse_model(data: Any, source: str | None = None) -> TrafficModel:
    errs = _Errors()
    warnings: list[str] = []
    if not isinstance(data, dict):
        raise ModelError(["model: the file must contain a mapping (system/roles/topics)"])
    errs.unknown_keys("model", data, _TOP_KEYS)

    system = data.get("system") or {}
    if not isinstance(system, dict):
        errs.add("system", "must be a mapping")
        system = {}
    errs.unknown_keys("system", system, _SYSTEM_KEYS)
    name = str(system.get("name") or (Path(source).stem if source else "system"))
    domain_id = _num(errs, "system.domain_id", system.get("domain_id", 0), kind=int, minimum=0, maximum=232)

    roles_raw = data.get("roles")
    roles: dict[str, Role] = {}
    if not isinstance(roles_raw, dict) or not roles_raw:
        errs.add("roles", "define at least one role (process type), e.g. 'sensor: {count: 4}'")
        roles_raw = {}
    for rname, rdata in roles_raw.items():
        where = f"roles.{rname}"
        if not NAME_RE.match(str(rname)):
            errs.add(where, "role names must start with a letter and use only letters, digits and _")
            continue
        if isinstance(rdata, (int, float)) and not isinstance(rdata, bool):
            rdata = {"count": rdata}
        if not isinstance(rdata, dict):
            errs.add(where, "must be a mapping like {count: 4}")
            continue
        errs.unknown_keys(where, rdata, _ROLE_KEYS)
        count = _num(errs, f"{where}.count", rdata.get("count"), kind=int, minimum=0, maximum=10000, default=0)
        roles[str(rname)] = Role(str(rname), int(count or 0), str(rdata.get("description", "")))
    role_names = set(roles)

    topics_raw = data.get("topics")
    topics: dict[str, Topic] = {}
    if not isinstance(topics_raw, dict) or not topics_raw:
        errs.add("topics", "define at least one topic")
        topics_raw = {}
    for idx, (tname, tdata) in enumerate(topics_raw.items()):
        where = f"topics.{tname}"
        if not NAME_RE.match(str(tname)):
            errs.add(where, "topic names must start with a letter and use only letters, digits and _")
            continue
        if not isinstance(tdata, dict):
            errs.add(where, "must be a mapping")
            continue
        errs.unknown_keys(where, tdata, _TOPIC_KEYS)
        payload = _num(errs, f"{where}.payload_bytes", tdata.get("payload_bytes"), kind=int, minimum=1,
                       maximum=64 * 1024 * 1024, default=HEADER_BYTES)
        pattern = str(tdata.get("pattern", "periodic"))
        if pattern not in PATTERNS:
            errs.add(f"{where}.pattern", f"must be one of {', '.join(PATTERNS)}")
            pattern = "periodic"
        rate = 0.0
        burst = None
        if pattern == "periodic":
            rate = _num(errs, f"{where}.rate_hz", tdata.get("rate_hz"), minimum=0, exclusive_min=True,
                        maximum=1_000_000, default=1.0)
            if "burst" in tdata:
                errs.add(f"{where}.burst", "only used with pattern: burst")
        else:
            b = tdata.get("burst")
            if not isinstance(b, dict):
                errs.add(f"{where}.burst", "pattern: burst needs a burst: {count, interval_ms, every_sec or at_sec}")
                b = {}
            errs.unknown_keys(f"{where}.burst", b, _BURST_KEYS)
            count = _num(errs, f"{where}.burst.count", b.get("count"), kind=int, minimum=1, maximum=1_000_000, default=1)
            interval = _num(errs, f"{where}.burst.interval_ms", b.get("interval_ms", 0), minimum=0, maximum=3_600_000, default=0.0)
            at_sec = b.get("at_sec")
            every = b.get("every_sec")
            if at_sec is not None:
                if not isinstance(at_sec, list) or not all(isinstance(x, (int, float)) and not isinstance(x, bool) and x >= 0 for x in at_sec):
                    errs.add(f"{where}.burst.at_sec", "must be a list of times in seconds, e.g. [5, 15, 30]")
                    at_sec = None
                else:
                    at_sec = [float(x) for x in at_sec]
            if every is not None:
                every = _num(errs, f"{where}.burst.every_sec", every, minimum=0, exclusive_min=True, default=None)
            if at_sec is None and every is None:
                errs.add(f"{where}.burst", "give either every_sec (repeat) or at_sec (list of times)")
            if at_sec is not None and every is not None:
                errs.add(f"{where}.burst", "give every_sec or at_sec, not both")
            offset = _num(errs, f"{where}.burst.offset_sec", b.get("offset_sec", 0), minimum=0, default=0.0)
            burst = Burst(int(count or 1), float(interval or 0), at_sec, every, float(offset or 0))
            if "rate_hz" in tdata:
                errs.add(f"{where}.rate_hz", "not used with pattern: burst (use burst.count / every_sec)")
        instances = _num(errs, f"{where}.instances", tdata.get("instances", 1), kind=int, minimum=1, maximum=10_000_000, default=1)
        pubs = _name_list(errs, f"{where}.publishers", tdata.get("publishers"), role_names)
        subs = _name_list(errs, f"{where}.subscribers", tdata.get("subscribers"), role_names)
        if not pubs:
            errs.add(f"{where}.publishers", "list at least one role that writes this topic")
        rel = str(tdata.get("reliability", "reliable"))
        if rel not in RELIABILITY:
            errs.add(f"{where}.reliability", f"must be one of {', '.join(RELIABILITY)}")
            rel = "reliable"
        dur = str(tdata.get("durability", "volatile"))
        if dur not in DURABILITY:
            errs.add(f"{where}.durability", f"must be one of {', '.join(DURABILITY)}")
            dur = "volatile"
        hd_raw = tdata.get("history_depth", 1)
        if isinstance(hd_raw, str) and hd_raw.lower() == "all":
            hd = None
        else:
            hd = _num(errs, f"{where}.history_depth", hd_raw, kind=int, minimum=1, maximum=1_000_000, default=1)
        mc = tdata.get("multicast", False)
        if not isinstance(mc, bool):
            errs.add(f"{where}.multicast", "must be true or false")
            mc = False
        t = Topic(
            name=str(tname), payload_bytes=int(payload or HEADER_BYTES), instances=int(instances or 1),
            publishers=pubs, subscribers=subs, pattern=pattern, rate_hz=float(rate or 0), burst=burst,
            reliability=rel, durability=dur, history_depth=hd, multicast=mc, index=idx,
            description=str(tdata.get("description", "")),
        )
        topics[t.name] = t
        if t.payload_bytes < HEADER_BYTES:
            warnings.append(
                f"topics.{t.name}: payload_bytes={t.payload_bytes} is below the {HEADER_BYTES}-byte measurement "
                f"header; the load generator sends {HEADER_BYTES}-byte samples (the calculator uses your value)")
        if not subs:
            warnings.append(f"topics.{t.name}: no subscribers - DDS sends no user data for a topic nobody reads")
        if hd is None and rel == "reliable":
            warnings.append(
                f"topics.{t.name}: history_depth=all with reliable delivery keeps every unacknowledged sample; "
                f"slow readers will block the writer (that is part of what you measure)")

    net_raw = data.get("network") or {}
    if not isinstance(net_raw, dict):
        errs.add("network", "must be a mapping")
        net_raw = {}
    errs.unknown_keys("network", net_raw, _NETWORK_KEYS)
    mtu = _num(errs, "network.mtu", net_raw.get("mtu", 1500), kind=int, minimum=576, maximum=65535, default=1500)
    loh = _num(errs, "network.link_overhead_bytes", net_raw.get("link_overhead_bytes", 38), kind=int, minimum=0,
               maximum=1000, default=38)
    budgets = net_raw.get("budgets_mbps") or []
    if not isinstance(budgets, list) or not all(isinstance(b, (int, float)) and not isinstance(b, bool) and b > 0 for b in budgets):
        errs.add("network.budgets_mbps", "must be a list of positive numbers, e.g. [2, 10, 100]")
        budgets = []

    if errs.items:
        raise ModelError(errs.items)
    for r in roles.values():
        if not any(r.name in t.publishers or r.name in t.subscribers for t in topics.values()):
            warnings.append(f"roles.{r.name}: this role neither writes nor reads any topic")
    return TrafficModel(
        name=name, domain_id=int(domain_id or 0), roles=roles, topics=topics,
        network=Network(int(mtu or 1500), int(loh if loh is not None else 38), [float(b) for b in budgets]),
        source=source, warnings=warnings,
    )


def load_model(path: str | Path) -> TrafficModel:
    p = Path(path)
    try:
        data = yaml.safe_load(p.read_text(encoding="utf-8"))
    except yaml.YAMLError as e:
        raise ModelError([f"{p}: YAML syntax error: {e}"]) from None
    return parse_model(data, source=str(p))


def model_to_dict(m: TrafficModel) -> dict:
    """Plain dict form (used inside plan.json so nodes need no YAML)."""
    topics = {}
    for t in m.topics.values():
        d = {
            "index": t.index, "payload_bytes": t.payload_bytes, "wire_payload_bytes": t.wire_payload_bytes,
            "instances": t.instances, "publishers": t.publishers, "subscribers": t.subscribers,
            "pattern": t.pattern, "reliability": t.reliability, "durability": t.durability,
            "history_depth": t.history_depth if t.history_depth is not None else "all",
            "multicast": t.multicast, "type_name": t.type_name,
            "writer_object_id": t.writer_object_id, "reader_object_id": t.reader_object_id,
            "writer_entity_id": t.writer_entity_id, "reader_entity_id": t.reader_entity_id,
        }
        if t.pattern == "periodic":
            d["rate_hz"] = t.rate_hz
        else:
            b = t.burst
            d["burst"] = {"count": b.count, "interval_ms": b.interval_ms, "at_sec": b.at_sec,
                          "every_sec": b.every_sec, "offset_sec": b.offset_sec}
        topics[t.name] = d
    return {
        "name": m.name, "domain_id": m.domain_id,
        "roles": {r.name: {"count": r.count} for r in m.roles.values()},
        "topics": topics,
        "network": {"mtu": m.network.mtu, "link_overhead_bytes": m.network.link_overhead_bytes,
                    "budgets_mbps": m.network.budgets_mbps},
    }


def model_from_plan_dict(d: dict) -> TrafficModel:
    """Inverse of model_to_dict (round trip through the YAML parser rules)."""
    topics = {}
    for name, t in d["topics"].items():
        td = {k: t[k] for k in ("payload_bytes", "instances", "publishers", "subscribers", "pattern",
                                "reliability", "durability", "history_depth", "multicast") if k in t}
        if t["pattern"] == "periodic":
            td["rate_hz"] = t["rate_hz"]
        else:
            td["burst"] = {k: v for k, v in t["burst"].items() if v is not None}
        topics[name] = td
    return parse_model({"system": {"name": d["name"], "domain_id": d["domain_id"]},
                        "roles": d["roles"], "topics": topics, "network": d.get("network", {})})


def describe_rate(t: Topic) -> str:
    if t.pattern == "periodic":
        return f"{t.instances} inst x {t.rate_hz:g} Hz"
    b = t.burst
    when = f"every {b.every_sec:g}s" if b.every_sec else f"at {b.at_sec}"
    gap = f", {b.interval_ms:g} ms apart" if b.interval_ms else ", back to back"
    return f"burst {b.count} {when}{gap}"


def fmt_rate(x: float) -> str:
    if x >= 100:
        return f"{x:,.0f}"
    if x >= 1:
        return f"{x:,.1f}"
    return f"{x:.3g}"


def isclose(a: float, b: float) -> bool:
    return math.isclose(a, b, rel_tol=1e-9, abs_tol=1e-12)
