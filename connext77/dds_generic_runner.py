#!/usr/bin/env python3
"""Generic RTI Connext 7.7 load runner (DynamicData, no generated code).

Section 5 of the plan (connext77/README.md). One process is one
DomainParticipant, that is one node: the central node (--role hub) or edge
node K (--role edge --node-id K). Types and QoS come from XML; rates, sizes,
keys and filters come from a scenario JSON. Switching configuration means
other profile names on the command line, never a code change:

  python dds_generic_runner.py --role hub --edges 4
  python dds_generic_runner.py --role edge --node-id 1 --edges 4 \
      --participant-qos Disc_2_Unicast_Peers --stream-qos EntityPicture=QoS_HighRate_Batched --enable-cft

--role pub / --role sub keep the plan's original behaviour: publish, or
subscribe to, every stream of the scenario (--mode pub|sub is accepted too).

What it prints every second: samples sent and received per topic, latency
(average and P99) and the process CPU. The central node also shows a status
table of the edge nodes. With --json-out it writes a summary at the end:
time to full discovery, per-topic counts, samples missing (sequence gaps),
latency percentiles, CPU, liveliness and deadline events.

Latency is receive time minus the writer's timestamp_ns: exact on one
machine, and between machines only as good as their clock synchronization.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import random
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_SCENARIO = HERE / "scenarios" / "scenario.json"
DEFAULT_LIBRARY = "Connext77_Benchmark_Lib"
RUNTIME_LIBRARY = "Runner_Runtime_Lib"
ROLES = ("hub", "edge", "pub", "sub")
PEER_INDEX_LIMIT = 16
CDS_DEFAULT_PORT = 7400
LINGER_SEC = 2.0
LATENCY_KEEP = 200_000  # latency values kept per topic (reservoir sample beyond this)
STATUS_STALE_SEC = 3.0


class ScenarioError(ValueError):
    pass


# --------------------------------------------------------------------------
# Scenario
# --------------------------------------------------------------------------

def _parse_value(text: str):
    try:
        return json.loads(text)
    except ValueError:
        return text


def apply_sets(cfg: dict, sets: list[str]) -> None:
    """--set duration_sec=30 / --set EntityPicture.instances=100"""
    streams = {s["topic"]: s for s in cfg.get("streams", [])}
    for item in sets or []:
        if "=" not in item:
            raise ScenarioError(f"--set {item!r}: use KEY=VALUE or TOPIC.KEY=VALUE")
        key, value = item.split("=", 1)
        value = _parse_value(value)
        if "." in key:
            topic, field = key.split(".", 1)
            if topic not in streams:
                raise ScenarioError(f"--set {item!r}: no stream with topic {topic!r} (have {', '.join(streams)})")
            streams[topic][field] = value
        else:
            cfg[key] = value


def load_scenario(path: str | Path, sets: list[str] | None = None) -> dict:
    path = Path(path)
    try:
        cfg = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ScenarioError(f"scenario file not found: {path}") from None
    except ValueError as e:
        raise ScenarioError(f"{path}: invalid JSON: {e}") from None
    if not isinstance(cfg, dict) or not isinstance(cfg.get("streams"), list) or not cfg["streams"]:
        raise ScenarioError(f"{path}: needs a 'streams' list")
    cfg["_dir"] = str(path.resolve().parent)
    apply_sets(cfg, sets or [])
    seen = set()
    for i, s in enumerate(cfg["streams"]):
        where = f"{path.name}: streams[{i}]"
        for k in ("topic", "type"):
            if not s.get(k):
                raise ScenarioError(f"{where}: '{k}' is required")
        if s["topic"] in seen:
            raise ScenarioError(f"{where}: topic {s['topic']!r} appears twice")
        seen.add(s["topic"])
        s.setdefault("index", i)
        mode = s.setdefault("mode", "periodic")
        if mode not in ("periodic", "burst"):
            raise ScenarioError(f"{where}: mode must be periodic or burst")
        for k in ("publishers", "subscribers"):
            roles = s.get(k)
            if roles is not None and (not isinstance(roles, list) or any(r not in ("hub", "edge") for r in roles)):
                raise ScenarioError(f"{where}: {k} must be a list of 'hub' / 'edge'")
        if s.get("key", "sequence") not in ("sequence", "node"):
            raise ScenarioError(f"{where}: key must be 'sequence' or 'node'")
    return cfg


def xml_files(cfg: dict) -> list[str]:
    base = Path(cfg.get("_dir", "."))
    files = cfg.get("xml_files") or ["../xml/system_types.xml", "../xml/USER_QOS_PROFILES.xml"]
    return [str((base / f).resolve()) if not Path(f).is_absolute() else f for f in files]


def qualify(name: str, cfg: dict) -> str:
    return name if "::" in name else f"{cfg.get('qos_library', DEFAULT_LIBRARY)}::{name}"


def stream_profile(stream: dict, stream_qos: dict[str, str], side: str, cfg: dict) -> str | None:
    """The endpoint profile of a stream: --stream-qos, else reader_qos_profile (readers), else qos_profile.
    side is "w" or "r". gen_configs.py static uses the same choice, so the XML describes the same QoS."""
    prof = stream_qos.get(stream["topic"])
    if prof is None:
        prof = stream.get("reader_qos_profile") if side == "r" and stream.get("reader_qos_profile") else \
            stream.get("qos_profile")
    return qualify(prof, cfg) if prof else None


def parse_stream_qos(values: list[str] | None, topics: list[str]) -> dict[str, str]:
    """--stream-qos PROFILE (all streams, as in the plan) or TOPIC=PROFILE[,TOPIC=PROFILE]"""
    out: dict[str, str] = {}
    for v in values or []:
        for part in [p for p in v.split(",") if p.strip()]:
            if "=" in part:
                t, prof = part.split("=", 1)
                if t not in topics:
                    raise ScenarioError(f"--stream-qos {part!r}: unknown topic {t!r} (have {', '.join(topics)})")
                out[t] = prof.strip()
            else:
                for t in topics:
                    out[t] = part.strip()
    return out


# --------------------------------------------------------------------------
# Roles, keys, sectors and endpoint ids
# --------------------------------------------------------------------------

def publishes(stream: dict, role: str) -> bool:
    if role in ("pub", "sub"):
        return role == "pub"
    return role in (stream.get("publishers") or [])


def subscribes(stream: dict, role: str) -> bool:
    if role in ("pub", "sub"):
        return role == "sub"
    return role in (stream.get("subscribers") or [])


def node_name(role: str, node_id: int) -> str:
    if role == "hub":
        return "Central_Node" if node_id == 1 else f"Central_Node_{node_id}"
    if role == "edge":
        return f"Edge_{node_id}"
    return f"Node_{role}_{node_id}"


# Fixed RTPS object ids (as in ddslab): static endpoint discovery needs them, and they make each
# topic recognizable on the wire. The entity id is the object id followed by the entity kind
# (0x02 keyed writer, 0x07 keyed reader): EntityPicture's writer is 0x10000002 in Wireshark.

def writer_object_id(stream: dict) -> int:
    return int(stream.get("writer_object_id", 0x100000 + int(stream["index"])))


def reader_object_id(stream: dict) -> int:
    return int(stream.get("reader_object_id", 0x200000 + int(stream["index"])))


def writer_entity_id(stream: dict) -> int:
    return (writer_object_id(stream) << 8) | 0x02


def reader_entity_id(stream: dict) -> int:
    return (reader_object_id(stream) << 8) | 0x07


def area(cfg: dict) -> dict:
    a = {"x_min": 0.0, "x_max": 1000.0, "y_min": 0.0, "y_max": 1000.0, "z_min": 0.0, "z_max": 100.0}
    a.update({k: float(v) for k, v in (cfg.get("area") or {}).items()})
    return a


def sector_bounds(cfg: dict, node_id: int, edges: int) -> tuple[float, float]:
    """Edge node K of N owns the K-th of N equal strips of the area along x."""
    a = area(cfg)
    n = max(int(edges), 1)
    k = (max(int(node_id), 1) - 1) % n
    w = (a["x_max"] - a["x_min"]) / n
    return a["x_min"] + k * w, a["x_min"] + (k + 1) * w


def filter_for(stream: dict, cfg: dict, role: str, node_id: int, edges: int) -> tuple[str, list[str]] | None:
    expr = stream.get("content_filter")
    if not expr:
        return None
    params = stream.get("filter_params")
    if params == "sector":
        lo, hi = sector_bounds(cfg, node_id, edges)
        return expr, [f"{lo:.6g}", f"{hi:.6g}"]
    if isinstance(params, list):
        return expr, [str(p) for p in params]
    return expr, []


def expected_matches(stream: dict, role: str, edges: int, hubs: int) -> tuple[int | None, int | None]:
    """(matches a writer of this node should reach, matches a reader should reach), None if unknown."""
    if role not in ("hub", "edge"):
        return None, None
    counts = {"hub": hubs, "edge": edges}
    # A writer also matches a reader of its own participant, so nothing is subtracted.
    subs = sum(counts[r] for r in stream.get("subscribers") or [])
    pubs = sum(counts[r] for r in stream.get("publishers") or [])
    return (subs if publishes(stream, role) else 0), (pubs if subscribes(stream, role) else 0)


# --------------------------------------------------------------------------
# QoS provider and QoS objects (no participant needed: testable without a license)
# --------------------------------------------------------------------------

def make_provider(dds, files: list[str], participant_profiles: list[str]):
    """Load the XML files. Several participant profiles are combined into one
    (multiple inheritance, later profiles win). Returns (provider, profile name)."""
    if len(participant_profiles) <= 1:
        prov = dds.QosProvider(";".join(files))
        return prov, (participant_profiles[0] if participant_profiles else None)
    bases = "".join(f"<element>{p}</element>" for p in participant_profiles)
    combined = (f'<dds><qos_library name="{RUNTIME_LIBRARY}"><qos_profile name="Participant">'
                f"<base_name>{bases}</base_name></qos_profile></qos_library></dds>")
    params = dds.QosProviderParams()
    params.url_profile = list(files)
    params.string_profile = [combined]
    params.ignore_user_profile = True
    params.ignore_environment_profile = True
    params.ignore_resource_profile = True
    return dds.QosProvider(params), f"{RUNTIME_LIBRARY}::Participant"


def peers_list(peers: str | None, cds: str | None, index_limit: int = PEER_INDEX_LIMIT) -> list[str] | None:
    if cds:
        host, _, port = cds.partition(":")
        return [f"rtps@udpv4://{host}:{int(port or CDS_DEFAULT_PORT)}"]
    if peers:
        out = []
        for p in [x.strip() for x in peers.split(",") if x.strip()]:
            out.append(p if ("://" in p or "@" in p) else f"{index_limit}@builtin.udpv4://{p}")
        return out
    return None


STATIC_CONFIG_PROPERTY = "dds.discovery.endpoint.lbediscovery.config_file"
DPSE_BIT = 0b01000  # builtin_discovery_plugins: SPDP=1, SEDP=2, DPSE=8, SPDP2=16


def participant_qos(dds, provider, profile: str | None, name: str, peers: list[str] | None,
                    static_xml: str | None = None):
    qos = provider.participant_qos_from_profile(profile) if profile else dds.DomainParticipantQos()
    qos.participant_name.name = name  # static discovery finds this node's endpoints in the XML by this name
    if peers is not None:
        qos.discovery.initial_peers = peers
        qos.discovery.multicast_receive_addresses = []
    if static_xml:
        # With the Python API the plugin does not find the endpoint XML by itself unless it is in a
        # default location (USER_QOS_PROFILES.xml in the working directory): give the path.
        qos.property[STATIC_CONFIG_PROPERTY] = str(static_xml)
    return qos


def uses_dpse(qos) -> bool | None:
    """True if the participant QoS enables static endpoint discovery (DPSE); None if it cannot tell."""
    try:
        return bool(int(str(qos.discovery_config.builtin_discovery_plugins), 2) & DPSE_BIT)
    except (AttributeError, ValueError):
        return None


def writer_qos(dds, provider, profile: str | None, stream: dict):
    qos = provider.datawriter_qos_from_profile(profile) if profile else dds.DataWriterQos()
    qos.protocol.rtps_object_id = writer_object_id(stream)
    return qos


def reader_qos(dds, provider, profile: str | None, stream: dict):
    qos = provider.datareader_qos_from_profile(profile) if profile else dds.DataReaderQos()
    qos.protocol.rtps_object_id = reader_object_id(stream)
    return qos


def member_names(dyn) -> set[str]:
    try:
        return {m.name for m in dyn.members()}
    except Exception:  # pragma: no cover - a type without members()
        return set()


# --------------------------------------------------------------------------
# Sample generators: realistic, changing values (so compression and content
# filters behave as with real data), plus the measurement fields
# --------------------------------------------------------------------------

def _pad_text(prefix: str, length: int) -> str:
    length = int(length)
    if length <= 0:
        return ""
    s = prefix + " "
    return (s * (length // len(s) + 1))[:length]


class Generator:
    """Base: key, measurement fields, static fields and padded strings."""

    def __init__(self, stream: dict, cfg: dict, dyn, node_id: int, edges: int, rng: random.Random):
        self.stream = stream
        self.cfg = cfg
        self.members = member_names(dyn)
        self.node_id = node_id
        self.edges = max(int(edges), 1)
        self.rng = rng
        self.key_field = stream.get("key_field")
        self.ts_field = stream.get("timestamp_field", "timestamp_ns")
        self.seq_field = stream.get("seq_field", "seq")
        self.src_field = stream.get("source_field", "source_id")
        self.seq: dict = {}
        if stream.get("key", "sequence") == "node":
            self.instances = 1
        else:
            self.instances = max(1, int(stream.get("instances", 1)))

    def _set(self, sample, field: str, value) -> None:
        if not self.members or field in self.members:
            sample[field] = value

    def init(self, sample) -> None:
        for f, v in (self.stream.get("static_fields") or {}).items():
            sample[f] = v
        for f, n in (self.stream.get("string_pad_fields") or {}).items():
            sample[f] = "X" * int(n)
        if self.src_field in self.members:
            sample[self.src_field] = self.node_id

    def key_of(self, i: int):
        if self.stream.get("key", "sequence") == "node":
            k = self.node_id
        else:
            k = i
        if self.stream.get("key_type") == "string":
            return f"{self.stream.get('key_prefix', 'ID_')}{k}"
        return k

    def fill(self, sample, i: int, now: float) -> None:
        """i = instance number 1..instances"""
        key = self.key_of(i)
        if self.key_field:
            sample[self.key_field] = key
        n = self.seq.get(key, 0) + 1
        self.seq[key] = n
        if self.seq_field in self.members:
            sample[self.seq_field] = n
        self.fill_fields(sample, i, now)

    def fill_fields(self, sample, i: int, now: float) -> None:
        pass

    def stamp(self, sample) -> None:
        if self.ts_field and (not self.members or self.ts_field in self.members):
            sample[self.ts_field] = time.time_ns()


class EntityGenerator(Generator):
    """Entities moving in the area: constant velocity, bouncing off the edges."""

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        ar = area(self.cfg)
        self.ar = ar
        n = self.instances
        r = self.rng
        self.x = [r.uniform(ar["x_min"], ar["x_max"]) for _ in range(n)]
        self.y = [r.uniform(ar["y_min"], ar["y_max"]) for _ in range(n)]
        self.z = [r.uniform(ar["z_min"], ar["z_max"]) for _ in range(n)]
        speed = float(self.stream.get("max_speed", 15.0))
        self.vx = [r.uniform(-speed, speed) for _ in range(n)]
        self.vy = [r.uniform(-speed, speed) for _ in range(n)]
        self.vz = [r.uniform(-speed / 10, speed / 10) for _ in range(n)]
        self.cls = [r.randrange(16) for _ in range(n)]
        self.ident = [r.randrange(4) for _ in range(n)]
        self.last = [None] * n

    @staticmethod
    def _bounce(p, v, lo, hi):
        if p < lo:
            return lo + (lo - p), -v
        if p > hi:
            return hi - (p - hi), -v
        return p, v

    def fill_fields(self, sample, i, now):
        j = i - 1
        dt = 0.0 if self.last[j] is None else now - self.last[j]
        self.last[j] = now
        ar = self.ar
        self.x[j], self.vx[j] = self._bounce(self.x[j] + self.vx[j] * dt, self.vx[j], ar["x_min"], ar["x_max"])
        self.y[j], self.vy[j] = self._bounce(self.y[j] + self.vy[j] * dt, self.vy[j], ar["y_min"], ar["y_max"])
        self.z[j], self.vz[j] = self._bounce(self.z[j] + self.vz[j] * dt, self.vz[j], ar["z_min"], ar["z_max"])
        s = self._set
        s(sample, "pos_x", self.x[j])
        s(sample, "pos_y", self.y[j])
        s(sample, "pos_z", self.z[j])
        s(sample, "vel_x", self.vx[j])
        s(sample, "vel_y", self.vy[j])
        s(sample, "vel_z", self.vz[j])
        s(sample, "classification", self.cls[j])
        s(sample, "identity", self.ident[j])
        s(sample, "quality", 60 + self.rng.randrange(41))


class UnitStatusGenerator(Generator):
    """Status of this edge node: mostly healthy, resources draining slowly,
    position near the middle of its sector."""

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        lo, hi = sector_bounds(self.cfg, self.node_id, self.edges)
        ar = area(self.cfg)
        self.px = (lo + hi) / 2
        self.py = (ar["y_min"] + ar["y_max"]) / 2
        self.resource = 100.0
        self.capacity = 80.0
        self.t_start = None

    def fill_fields(self, sample, i, now):
        if self.t_start is None:
            self.t_start = now
        elapsed = now - self.t_start
        self.resource = max(0.0, 100.0 - 0.05 * elapsed)
        self.capacity = min(100.0, max(0.0, self.capacity + self.rng.uniform(-1, 1)))
        degraded = self.rng.random() < 0.02
        s = self._set
        s(sample, "health", 1 if degraded else 0)  # HEALTH_DEGRADED / HEALTH_OK
        s(sample, "mode", 1)  # MODE_ACTIVE
        s(sample, "readiness", 1 if degraded else 0)  # PARTIALLY_READY / READY
        s(sample, "resource_pct", self.resource)
        s(sample, "capacity_pct", self.capacity)
        s(sample, "pos_x", self.px + self.rng.uniform(-5, 5))
        s(sample, "pos_y", self.py + self.rng.uniform(-5, 5))
        pad = (self.stream.get("string_pad_fields") or {}).get("state_desc")
        if pad:
            s(sample, "state_desc", _pad_text(f"unit {self.node_id} {'degraded' if degraded else 'ok'}", pad))


class CommandGenerator(Generator):
    """Commands to one edge node in turn, or to all (-1) every fifth command."""

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.n = 0

    def fill_fields(self, sample, i, now):
        self.n += 1
        target = -1 if self.n % 5 == 0 else (self.n - 1) % self.edges + 1
        s = self._set
        s(sample, "target_unit", target)
        s(sample, "kind", self.n % 4)
        s(sample, "central_mode", 1)  # MODE_ACTIVE
        pad = (self.stream.get("string_pad_fields") or {}).get("payload")
        if pad:
            s(sample, "payload", _pad_text(f"command {self.n} to {target}", pad))


GENERATORS = {"static": Generator, "entities": EntityGenerator, "unit_status": UnitStatusGenerator,
              "commands": CommandGenerator}


def make_generator(stream: dict, cfg: dict, dyn, node_id: int, edges: int, rng: random.Random) -> Generator:
    kind = stream.get("generator", "static")
    if kind not in GENERATORS:
        raise ScenarioError(f"stream {stream['topic']}: generator must be one of {', '.join(GENERATORS)}")
    return GENERATORS[kind](stream, cfg, dyn, node_id, edges, rng)


# --------------------------------------------------------------------------
# Statistics
# --------------------------------------------------------------------------

def percentile(sorted_values: list[float], p: float) -> float | None:
    if not sorted_values:
        return None
    k = (len(sorted_values) - 1) * p
    lo, hi = math.floor(k), math.ceil(k)
    if lo == hi:
        return sorted_values[int(k)]
    return sorted_values[lo] + (sorted_values[hi] - sorted_values[lo]) * (k - lo)


class Latency:
    def __init__(self, rng: random.Random):
        self.rng = rng
        self.window: list[float] = []
        self.keep: list[float] = []
        self.n = 0
        self.total = 0.0
        self.max = 0.0

    def add(self, ms: float) -> None:
        self.window.append(ms)
        self.n += 1
        self.total += ms
        self.max = max(self.max, ms)
        if len(self.keep) < LATENCY_KEEP:
            self.keep.append(ms)
        else:
            j = self.rng.randrange(self.n)
            if j < LATENCY_KEEP:
                self.keep[j] = ms

    def take_window(self) -> tuple[float, float] | None:
        w, self.window = self.window, []
        if not w:
            return None
        w.sort()
        return sum(w) / len(w), percentile(w, 0.99)

    def summary(self) -> dict | None:
        if not self.n:
            return None
        k = sorted(self.keep)
        return {"n": self.n, "avg": self.total / self.n, "p50": percentile(k, 0.5), "p99": percentile(k, 0.99),
                "max": self.max}


# --------------------------------------------------------------------------
# The node
# --------------------------------------------------------------------------

class WriterSlot:
    """A writer that a phase change can replace while the publishing thread runs."""

    def __init__(self):
        self.lock = threading.Lock()
        self.writer = None
        self.profile = None


class Runner:
    def __init__(self, dds, cfg: dict, args, out=sys.stdout):
        self.dds = dds
        self.cfg = cfg
        self.args = args
        self.out = out
        self.role = args.role
        self.node_id = int(args.node_id)
        self.edges = int(args.edges if args.edges is not None else cfg.get("edges", 4))
        self.hubs = int(args.hubs if args.hubs is not None else cfg.get("hubs", 1))
        self.name = args.name or node_name(self.role, self.node_id)
        self.rng = random.Random(args.seed if args.seed is not None else 1000 + self.node_id)
        self.streams = cfg["streams"]
        self.topic_names = [s["topic"] for s in self.streams]
        self.stream_by_topic = {s["topic"]: s for s in self.streams}
        self.stream_qos = parse_stream_qos(args.stream_qos, self.topic_names)
        self.cft = bool(args.enable_cft)
        self.duration = float(args.duration if args.duration is not None else cfg.get("duration_sec", 60))
        self.phases = sorted(cfg.get("phases") or [], key=lambda p: float(p.get("at_sec", 0)))
        self.lock = threading.Lock()
        self.stop_writing = threading.Event()
        # results
        self.t0 = None
        self.created_s = None
        self.errors: list[str] = []
        self.sent = {}
        self.target = {}
        self.write_errors = {}
        self.received = {}
        self.sec_sent = {}
        self.sec_received = {}
        self.missing = {}
        self.duplicates = {}
        self.first_sample_s = {}
        self.last_seq: dict = {}
        self.latency = {}
        self.matched = {}  # "w:Topic" / "r:Topic" -> {"expected", "count", "reached_s"}
        self.all_matched_s = None
        self.liveliness_events: list[dict] = []
        self.deadline_missed = {}
        self.offered_deadline_missed = {}
        self.units: dict = {}
        self.cpu_samples: list[float] = []
        self.timeline: list[dict] = []  # one record per second: sent, received, latency, cpu
        self.phase_log: list[dict] = []
        self.writers: dict[str, WriterSlot] = {}
        self.readers: dict[str, dict] = {}
        self.gens: dict[str, Generator] = {}
        self.keep = []

    # ---------------------------------------------------------------- helpers
    def rel(self, t: float | None = None) -> float:
        return (time.time() if t is None else t) - self.t0

    def say(self, line: str) -> None:
        if self.args.view != "quiet":
            print(line, file=self.out, flush=True)

    def profile_for(self, topic: str, side: str) -> str | None:
        return stream_profile(self.stream_by_topic[topic], self.stream_qos, side, self.cfg)

    # ---------------------------------------------------------------- setup
    def setup(self) -> None:
        dds = self.dds
        # The static-discovery file (gen_configs.py static) carries the types and the QoS library itself:
        # load it instead of the scenario's files (the parser refuses a library loaded twice).
        files = [str(Path(self.args.static_endpoints).resolve())] if self.args.static_endpoints else xml_files(self.cfg)
        prof_names = self.args.participant_qos or self.cfg.get("participant_qos_profile")
        if isinstance(prof_names, str):
            prof_names = [p.strip() for p in prof_names.split(",") if p.strip()]
        self.participant_profiles = [qualify(p, self.cfg) for p in (prof_names or [])]
        self.provider, pprof = make_provider(dds, files, self.participant_profiles)
        peers = peers_list(self.args.peers, self.args.cds, self.args.peer_index_limit)
        static_xml = str(Path(self.args.static_endpoints).resolve()) if self.args.static_endpoints else None
        pq = participant_qos(dds, self.provider, pprof, self.name, peers, static_xml)
        dpse = uses_dpse(pq)
        if static_xml and dpse is False:
            self.say(f"[{self.name}] WARNING: --static-endpoints given, but the participant QoS does not enable "
                     f"DPSE (use Disc_5_Static_DPSE): the endpoint XML is ignored")
        elif dpse and not static_xml:
            self.say(f"[{self.name}] WARNING: DPSE without --static-endpoints: remote endpoints are only found "
                     f"if USER_QOS_PROFILES.xml in the working directory describes them (gen_configs.py static)")
        domain = int(self.args.domain if self.args.domain is not None else self.cfg.get("domain_id", 0))
        t_create = time.time()
        self.participant = dds.DomainParticipant(domain, pq)
        self.created_s = self.rel(time.time())
        self.say(f"[{self.name}] participant created in {time.time() - t_create:.3f}s on domain {domain} "
                 f"(participant QoS: {', '.join(self.participant_profiles) or 'default'})")
        self.publisher = dds.Publisher(self.participant)
        self.subscriber = dds.Subscriber(self.participant)
        self.topics = {}
        self.types = {}
        self.ws = dds.WaitSet()
        for s in self.streams:
            t = s["topic"]
            if not (publishes(s, self.role) or subscribes(s, self.role)):
                continue
            dyn = self.provider.type(s["type_library"], s["type"]) if s.get("type_library") else \
                self.provider.type(s["type"])
            self.types[t] = dyn
            self.topics[t] = dds.DynamicData.Topic(self.participant, t, dyn)
            ew, er = expected_matches(s, self.role, self.edges, self.hubs)
            if publishes(s, self.role):
                self.sent[t] = self.target[t] = self.write_errors[t] = self.sec_sent[t] = 0
                self.gens[t] = make_generator(s, self.cfg, dyn, self.node_id, self.edges, self.rng)
                self.writers[t] = WriterSlot()
                self.matched[f"w:{t}"] = {"expected": ew, "count": 0, "reached_s": None}
                self._create_writer(t)
            if subscribes(s, self.role):
                self.received[t] = self.missing[t] = self.duplicates[t] = self.sec_received[t] = 0
                self.latency[t] = Latency(self.rng)
                self.deadline_missed[t] = 0
                self.matched[f"r:{t}"] = {"expected": er, "count": 0, "reached_s": None}
                self._create_reader(t, self.cft)
        for key, m in self.matched.items():
            if m["expected"] == 0:
                m["reached_s"] = self.rel()
        self._check_all_matched()

    def _create_writer(self, topic: str) -> None:
        dds = self.dds
        s = self.stream_by_topic[topic]
        slot = self.writers[topic]
        prof = self.profile_for(topic, "w")
        w = dds.DynamicData.DataWriter(self.publisher, self.topics[topic], writer_qos(dds, self.provider, prof, s))
        sc = dds.StatusCondition(w)
        sc.enabled_statuses = dds.StatusMask.PUBLICATION_MATCHED | dds.StatusMask.OFFERED_DEADLINE_MISSED
        sc.set_handler(self._writer_status_handler(topic, w))
        self.ws.attach_condition(sc)
        with slot.lock:
            slot.writer = w
            slot.profile = prof
            slot.condition = sc
        self.say(f"[{self.name}] writer  {topic:<15} qos={prof}")

    def _create_reader(self, topic: str, cft: bool) -> None:
        dds = self.dds
        s = self.stream_by_topic[topic]
        prof = self.profile_for(topic, "r")
        flt = filter_for(s, self.cfg, self.role, self.node_id, self.edges) if cft else None
        target = self.topics[topic]
        cft_topic = None
        if flt:
            expr, params = flt
            f = dds.Filter(expr, params) if params else dds.Filter(expr)
            cft_topic = dds.DynamicData.ContentFilteredTopic(self.topics[topic], f"{topic}_CFT_{self.name}", f)
            target = cft_topic
        r = dds.DynamicData.DataReader(self.subscriber, target, reader_qos(dds, self.provider, prof, s))
        sc = dds.StatusCondition(r)
        sc.enabled_statuses = (dds.StatusMask.SUBSCRIPTION_MATCHED | dds.StatusMask.LIVELINESS_CHANGED
                               | dds.StatusMask.REQUESTED_DEADLINE_MISSED)
        sc.set_handler(self._reader_status_handler(topic, r))
        rc = dds.ReadCondition(r, dds.DataState.any, self._data_handler(topic, r))
        self.ws.attach_condition(sc)
        self.ws.attach_condition(rc)
        self.readers[topic] = {"reader": r, "cft": cft_topic, "conditions": [sc, rc], "profile": prof,
                               "filter": None if not flt else {"expression": flt[0], "parameters": flt[1]}}
        extra = f" filter: {flt[0]} {flt[1]}" if flt else ""
        self.say(f"[{self.name}] reader  {topic:<15} qos={prof}{extra}")

    def _close_writer(self, topic: str) -> None:
        slot = self.writers[topic]
        with slot.lock:
            w, slot.writer = slot.writer, None
            self.ws.detach_condition(slot.condition)
            w.close()

    def _close_reader(self, topic: str) -> None:
        rd = self.readers.pop(topic)
        for c in rd["conditions"]:
            self.ws.detach_condition(c)
        rd["reader"].close()
        if rd["cft"] is not None:
            rd["cft"].close()

    # ---------------------------------------------------------------- status handlers
    def _on_matched(self, key: str, count: int) -> None:
        m = self.matched[key]
        m["count"] = count
        if m["reached_s"] is None and m["expected"] is not None and count >= m["expected"]:
            m["reached_s"] = self.rel()
            self._check_all_matched()

    def _check_all_matched(self) -> None:
        if self.all_matched_s is not None or not self.matched:
            return
        if any(m["expected"] is None or m["reached_s"] is None for m in self.matched.values()):
            return
        self.all_matched_s = self.rel()
        self.say(f"[{self.name}] all endpoints matched {self.all_matched_s - (self.created_s or 0):.3f}s "
                 f"after participant creation")

    def _writer_status_handler(self, topic: str, writer):
        def handler(_cond):
            if self.stop_writing.is_set():
                return  # the linger: peers are shutting down, keep the statuses of the run itself
            st = writer.publication_matched_status
            self._on_matched(f"w:{topic}", int(st.current_count))
            od = writer.offered_deadline_missed_status
            if od.total_count:
                self.offered_deadline_missed[topic] = int(od.total_count)
        return handler

    def _reader_status_handler(self, topic: str, reader):
        def handler(_cond):
            if self.stop_writing.is_set():
                return  # the linger: peers are shutting down, keep the statuses of the run itself
            st = reader.subscription_matched_status
            self._on_matched(f"r:{topic}", int(st.current_count))
            lv = reader.liveliness_changed_status
            if lv.alive_count_change or lv.not_alive_count_change:
                ev = {"t_s": round(self.rel(), 3), "topic": topic, "alive": int(lv.alive_count),
                      "not_alive": int(lv.not_alive_count), "alive_change": int(lv.alive_count_change),
                      "not_alive_change": int(lv.not_alive_count_change)}
                self.liveliness_events.append(ev)
                if int(lv.not_alive_count_change) > 0:
                    self.say(f"[{self.name}] LIVELINESS LOST on {topic}: alive {ev['alive']}, "
                             f"not alive {ev['not_alive']} (t={ev['t_s']:.1f}s)")
                elif int(lv.alive_count_change) > 0 and self.rel() > 1.0:
                    self.say(f"[{self.name}] liveliness regained on {topic}: alive {ev['alive']} (t={ev['t_s']:.1f}s)")
            dm = reader.requested_deadline_missed_status
            if int(dm.total_count_change) > 0:
                self.deadline_missed[topic] = int(dm.total_count)
                self.say(f"[{self.name}] DEADLINE MISSED on {topic} (total {int(dm.total_count)})")
        return handler

    def _data_handler(self, topic: str, reader):
        s = self.stream_by_topic[topic]
        ts_f = s.get("timestamp_field", "timestamp_ns")
        seq_f = s.get("seq_field", "seq")
        src_f = s.get("source_field", "source_id")
        key_f = s.get("key_field")
        members = member_names(self.types[topic])
        has_seq = seq_f in members and src_f in members
        has_ts = bool(ts_f) and ts_f in members
        lat = self.latency[topic]
        is_status = s.get("generator") == "unit_status" and self.role == "hub"

        def handler(_cond):
            now_ns = time.time_ns()
            got = 0
            for data, info in reader.take():
                if not info.valid:
                    continue
                got += 1
                if has_ts:
                    ts = int(data[ts_f])
                    if ts > 0:
                        lat.add((now_ns - ts) / 1e6)
                if has_seq:
                    k = (int(data[src_f]), data[key_f] if key_f else None)
                    seq = int(data[seq_f])
                    last = self.last_seq.get((topic, k))
                    if last is not None:
                        if seq > last + 1:
                            self.missing[topic] += seq - last - 1
                        elif seq <= last:
                            self.duplicates[topic] += 1
                    if last is None or seq > last:
                        self.last_seq[(topic, k)] = seq
                if is_status:
                    self._update_unit(data, now_ns / 1e9)
            if got:
                if topic not in self.first_sample_s:
                    self.first_sample_s[topic] = self.rel()
                self.received[topic] += got
                self.sec_received[topic] += got
        return handler

    def _update_unit(self, data, now: float) -> None:
        def get(f):
            try:
                return data[f]
            except Exception:
                return None
        uid = get("unit_id")
        self.units[uid] = {"t": now, "health": get("health"), "mode": get("mode"), "readiness": get("readiness"),
                           "resource_pct": get("resource_pct"), "capacity_pct": get("capacity_pct")}

    # ---------------------------------------------------------------- publishing
    def _write(self, topic: str, sample) -> None:
        slot = self.writers[topic]
        self.gens[topic].stamp(sample)
        try:
            with slot.lock:
                if slot.writer is None:
                    return
                slot.writer.write(sample)
            self.sent[topic] += 1
            self.sec_sent[topic] += 1
        except Exception as e:  # e.g. a full KEEP_ALL history
            self.write_errors[topic] += 1
            if self.write_errors[topic] <= 3:
                self.errors.append(f"write {topic}: {type(e).__name__}: {e}")

    def _periodic(self, topic: str) -> None:
        s = self.stream_by_topic[topic]
        gen = self.gens[topic]
        instances = gen.instances
        rate = float(s.get("total_rate_hz", instances * float(s.get("rate_hz_per_instance", 1.0))))
        if rate <= 0:
            return
        sample = self.dds.DynamicData(self.types[topic])
        gen.init(sample)
        tick = min(max(1.0 / rate, 0.002), 0.010)
        if self.duration > 0:
            self.target[topic] = int(round(rate * max(self.duration - self.rel(), 0)))
        pending, n = 0.0, 0
        last = time.perf_counter()
        next_tick = last
        while not self.stop_writing.is_set():
            now = time.perf_counter()
            pending += rate * (now - last)
            last = now
            k = int(pending)
            pending -= k
            wall = time.time()
            for _ in range(k):
                i = n % instances + 1
                n += 1
                gen.fill(sample, i, wall)
                self._write(topic, sample)
            next_tick += tick
            delay = next_tick - time.perf_counter()
            if delay > 0:
                self.stop_writing.wait(delay)
            elif delay < -1.0:
                next_tick = time.perf_counter()  # far behind: do not catch up in one burst

    def _burst(self, topic: str) -> None:
        s = self.stream_by_topic[topic]
        gen = self.gens[topic]
        count = int(s.get("count", 1))
        interval = float(s.get("interval_ms", 0)) / 1000.0
        if s.get("at_sec") is not None:
            times = sorted(float(x) for x in s["at_sec"])
        else:
            every = float(s.get("every_sec", 0) or 0)
            horizon = self.duration if self.duration > 0 else 3600.0
            times, x = [], float(s.get("offset_sec", 0))
            while every > 0 and x < horizon:
                times.append(x)
                x += every
        if self.duration > 0:
            times = [x for x in times if x < self.duration]
        times = [x for x in times if x >= self.rel() - 0.001]  # a late node skips past bursts
        self.target[topic] = count * len(times)
        instances = max(1, int(s.get("instances", count)))
        sample = self.dds.DynamicData(self.types[topic])
        gen.init(sample)
        n = 0
        for at in times:
            wait = self.t0 + at - time.time()
            if wait > 0 and self.stop_writing.wait(wait):
                return
            for j in range(count):
                if self.stop_writing.is_set():
                    return
                gen.fill(sample, n % instances + 1, time.time())
                n += 1
                self._write(topic, sample)
                if interval > 0 and j + 1 < count and self.stop_writing.wait(interval):
                    return

    def _guard(self, fn, topic):
        try:
            fn(topic)
        except Exception as e:
            self.errors.append(f"publisher {topic}: {type(e).__name__}: {e}")
            self.say(f"[{self.name}] ERROR publishing {topic}: {e}")

    # ---------------------------------------------------------------- phases (live QoS switch)
    def _apply_phase(self, phase: dict) -> None:
        sq = phase.get("stream_qos")
        if isinstance(sq, str):
            sq = {t: sq for t in (phase.get("streams") or self.topic_names)}
        sq = dict(sq or {})
        cft = phase.get("enable_cft", self.cft)
        changed = []
        for t in self.topic_names:
            new_prof = sq.get(t)
            touch_qos = new_prof is not None
            touch_cft = t in self.readers and cft != self.cft and bool(self.stream_by_topic[t].get("content_filter"))
            if not (touch_qos or touch_cft):
                continue
            if touch_qos:
                self.stream_qos[t] = new_prof
            if t in self.writers and touch_qos:
                self._close_writer(t)
                self._create_writer(t)
                changed.append(f"writer {t}")
            if t in self.readers and (touch_qos or touch_cft):
                self._close_reader(t)
                self._create_reader(t, cft)
                changed.append(f"reader {t}")
        self.cft = cft
        rec = {"at_sec": float(phase.get("at_sec", 0)), "applied_s": round(self.rel(), 3), "changed": changed,
               "label": phase.get("label", "")}
        self.phase_log.append(rec)
        self.say(f"[{self.name}] PHASE {rec['label'] or rec['at_sec']}: recreated {', '.join(changed) or 'nothing'}")

    # ---------------------------------------------------------------- console
    def _second(self, sec: int, cpu_pct: float) -> None:
        """Close one second: record it in the timeline (the JSON summary) and print it."""
        windows = {t: self.latency[t].take_window() for t in self.sec_received}
        self.timeline.append({
            "t": sec, "cpu": round(cpu_pct, 2),
            "sent": dict(self.sec_sent), "received": dict(self.sec_received),
            "latency_ms": {t: [round(w[0], 3), round(w[1], 3)] for t, w in windows.items() if w}})
        if self.args.view != "quiet":
            parts = []
            if self.sec_sent:
                parts.append("sent " + " ".join(f"{t} {n}/s" for t, n in self.sec_sent.items()))
            if self.sec_received:
                rp = []
                for t, n in self.sec_received.items():
                    w = windows[t]
                    rp.append(f"{t} {n}/s" + (f" (avg {w[0]:.2f}ms, P99 {w[1]:.2f}ms)" if w else ""))
                parts.append("recv " + " ".join(rp))
            self.say(f"[{self.name} t={sec:3d}s] " + " | ".join(parts) + f" | cpu {cpu_pct:.1f}%")
        for t in self.sec_sent:
            self.sec_sent[t] = 0
        for t in self.sec_received:
            self.sec_received[t] = 0
        if self.role == "hub" and self.args.view in ("auto", "status") and self.units is not None:
            self._status_table()

    def _status_table(self) -> None:
        now = time.time()
        health = {0: "OK", 1: "DEGRADED", 2: "FAILED"}
        ready = {0: "READY", 1: "PARTIAL", 2: "NOT_READY"}
        expected = list(range(1, self.edges + 1))
        rows = []
        for uid in sorted(set(expected) | {u for u in self.units if u is not None}, key=lambda x: (str(type(x)), x)):
            u = self.units.get(uid)
            if u is None:
                rows.append(f"    unit {uid!s:>4}  --  no status yet")
                continue
            age = now - u["t"]
            state = "STALE" if age > STATUS_STALE_SEC else "live"

            def code(v, names):
                try:
                    return names.get(int(v), str(v))
                except (TypeError, ValueError):
                    return str(v)
            res = u["resource_pct"]
            cap = u["capacity_pct"]
            rows.append(f"    unit {uid!s:>4}  {state:<5} age {age:5.1f}s  health {code(u['health'], health):<8} "
                        f"ready {code(u['readiness'], ready):<9} res {res if res is None else round(float(res), 1)}% "
                        f"cap {cap if cap is None else round(float(cap), 1)}%")
        live = sum(1 for uid in expected if uid in self.units and now - self.units[uid]["t"] <= STATUS_STALE_SEC)
        self.say(f"  edge nodes reporting: {live}/{len(expected)}")
        for r in rows:
            self.say(r)

    # ---------------------------------------------------------------- run
    def run(self) -> int:
        start_at = self.args.start_at
        if start_at:
            wait = float(start_at) - time.time()
            if wait > 0:
                time.sleep(wait)
        self.t0 = float(start_at) if start_at else time.time()
        threads = []
        try:
            self.setup()
            for t in self.writers:
                fn = self._periodic if self.stream_by_topic[t].get("mode", "periodic") == "periodic" else self._burst
                th = threading.Thread(target=self._guard, args=(fn, t), name=f"pub-{t}", daemon=True)
                th.start()
                threads.append(th)
            phases = list(self.phases)
            next_sec = self.t0 + max(1, math.floor(self.rel()) + 1)
            sec = int(next_sec - self.t0)
            cpu_last, wall_last = time.process_time(), time.time()
            end = self.t0 + self.duration if self.duration > 0 else None
            while True:
                now = time.time()
                if end is not None and now >= end:
                    break
                self.ws.dispatch(self.dds.Duration(0, 50_000_000))
                while phases and self.rel() >= float(phases[0].get("at_sec", 0)):
                    self._apply_phase(phases.pop(0))
                if time.time() >= next_sec:
                    c, w = time.process_time(), time.time()
                    cpu = 100.0 * (c - cpu_last) / max(w - wall_last, 1e-6)
                    cpu_last, wall_last = c, w
                    self.cpu_samples.append(cpu)
                    self._second(sec, cpu)
                    sec += 1
                    next_sec += 1.0
        except KeyboardInterrupt:
            self.say(f"[{self.name}] interrupted")
        except Exception as e:
            self.errors.append(f"{type(e).__name__}: {e}")
            self.say(f"[{self.name}] ERROR: {type(e).__name__}: {e}")
            if "DomainParticipant" in str(e) and not os.environ.get("RTI_LICENSE_FILE"):
                self.say(f"[{self.name}] hint: without a license file the participant cannot be created: "
                         f"set RTI_LICENSE_FILE to your rti_license.dat")
        finally:
            self.stop_writing.set()
            for th in threads:
                th.join(timeout=2.0)
            if getattr(self, "participant", None) is not None:
                linger_end = time.time() + LINGER_SEC
                try:
                    while time.time() < linger_end:
                        self.ws.dispatch(self.dds.Duration(0, 50_000_000))
                except Exception as e:  # pragma: no cover
                    self.errors.append(f"linger: {e}")
            summary = self.summary()
            if self.args.json_out:
                p = Path(self.args.json_out)
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(json.dumps(summary, indent=2), encoding="utf-8")
            self.say(f"[{self.name}] final: sent {summary['sent']} received {summary['received']} "
                     f"missing {summary['missing']}")
            if getattr(self, "participant", None) is not None:
                try:
                    self.participant.close()
                except Exception as e:  # pragma: no cover
                    self.errors.append(f"close: {e}")
        return 1 if self.errors else 0

    def summary(self) -> dict:
        cpu = self.cpu_samples[1:] or self.cpu_samples  # the first second includes start-up
        filtered = {t: bool(r.get("filter")) for t, r in self.readers.items()}
        return {
            "node": self.name, "role": self.role, "node_id": self.node_id, "edges": self.edges, "hubs": self.hubs,
            "t0_epoch": self.t0, "duration_sec": self.duration,
            "participant_qos": self.participant_profiles,
            "stream_qos": {t: (self.writers[t].profile if t in self.writers else None) or
                           (self.readers[t]["profile"] if t in self.readers else None) for t in self.topic_names
                           if t in self.writers or t in self.readers},
            "content_filters": {t: r.get("filter") for t, r in self.readers.items() if r.get("filter")},
            "participant_created_s": self.created_s,
            "all_matched_s": self.all_matched_s,
            "discovery_s": None if self.all_matched_s is None or self.created_s is None
            else self.all_matched_s - self.created_s,
            "matched": self.matched,
            "sent": self.sent, "target_sent": self.target, "write_errors": self.write_errors,
            "received": self.received, "missing": self.missing, "duplicates": self.duplicates,
            "missing_includes_filtered": filtered,
            "first_sample_s": self.first_sample_s,
            "latency_ms": {t: lat.summary() for t, lat in self.latency.items()},
            "cpu_pct": {"avg": (sum(cpu) / len(cpu)) if cpu else None, "max": max(cpu) if cpu else None},
            "liveliness_events": self.liveliness_events,
            "requested_deadline_missed": self.deadline_missed,
            "offered_deadline_missed": self.offered_deadline_missed,
            "phases": self.phase_log,
            "timeline": self.timeline,
            "errors": self.errors,
        }


# --------------------------------------------------------------------------
# Command line
# --------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Generic RTI Connext 7.7 DynamicData load runner (hub / edge nodes)")
    p.add_argument("--scenario", default=str(DEFAULT_SCENARIO), help="scenario JSON (default: scenarios/scenario.json)")
    p.add_argument("--role", choices=ROLES, help="hub = central node, edge = edge node, pub/sub = every stream")
    p.add_argument("--mode", choices=("pub", "sub"), help="same as --role pub/sub (the plan's original option)")
    p.add_argument("--node-id", type=int, default=1, help="this node's number (edge K of N, unit_id of its status)")
    p.add_argument("--edges", type=int, default=None, help="number of edge nodes in the system (default: scenario)")
    p.add_argument("--hubs", type=int, default=None, help="number of central nodes (default: scenario or 1)")
    p.add_argument("--name", help="participant name (default Central_Node / Edge_K)")
    p.add_argument("--participant-qos", action="append",
                   help="participant profile(s), comma separated, combined in order, e.g. "
                        "Disc_2_Unicast_Peers,Transport_SHMEM_UDPv4,Liveliness_Tuned")
    p.add_argument("--stream-qos", action="append",
                   help="PROFILE for every stream, or TOPIC=PROFILE[,TOPIC=PROFILE] (repeatable)")
    p.add_argument("--enable-cft", action="store_true", help="content-filtered topics on the readers that define one")
    p.add_argument("--peers", help="unicast discovery peers: host,host,... (replaces the profile's initial_peers)")
    p.add_argument("--peer-index-limit", type=int, default=PEER_INDEX_LIMIT,
                   help="participant indexes tried per peer host (the N in N@host, default 16)")
    p.add_argument("--cds", help="Cloud Discovery Service address HOST[:PORT] (default port 7400)")
    p.add_argument("--static-endpoints",
                   help="XML of gen_configs.py static (types, QoS and every node's endpoints), loaded instead of "
                        "the scenario's xml_files; use with --participant-qos Disc_5_Static_DPSE")
    p.add_argument("--domain", type=int, help="domain id (default: scenario)")
    p.add_argument("--duration", type=float, help="seconds to run, 0 = until Ctrl-C (default: scenario)")
    p.add_argument("--start-at", type=float, help="Unix time to start at (all nodes of a demo share it)")
    p.add_argument("--set", action="append", default=[], metavar="KEY=VALUE",
                   help="override the scenario, e.g. duration_sec=30 or EntityPicture.instances=1000")
    p.add_argument("--seed", type=int, help="random seed of the data generators")
    p.add_argument("--json-out", help="write the summary to this JSON file")
    p.add_argument("--view", choices=("auto", "status", "log", "quiet"), default="auto",
                   help="console output (auto: status table on the central node)")
    return p


def main(argv: list[str] | None = None, dds=None, out=sys.stdout) -> int:
    args = build_parser().parse_args(argv)
    if args.mode and not args.role:
        args.role = args.mode
    if not args.role:
        print("give --role hub|edge|pub|sub", file=sys.stderr)
        return 2
    try:
        cfg = load_scenario(args.scenario, args.set)
        if args.static_endpoints:
            if not Path(args.static_endpoints).is_file():
                raise ScenarioError(f"--static-endpoints: {args.static_endpoints} not found (gen_configs.py static)")
            # the discovery plugin may also read the default QoS provider: point it at the same file
            os.environ["NDDS_QOS_PROFILES"] = str(Path(args.static_endpoints).resolve())
        if dds is None:
            try:
                import rti.connextdds as dds  # noqa: WPS433
            except ImportError as e:
                print(f"rti.connextdds is not installed (pip install rti.connext): {e}", file=sys.stderr)
                return 2
        return Runner(dds, cfg, args, out=out).run()
    except ScenarioError as e:
        print(f"scenario error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
