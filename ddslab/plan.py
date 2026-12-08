"""Deployment plan for one run: every node (participant), where it runs, its
participant id (and therefore its ports), what it writes and reads, and how
many matches it should reach. The plan is written to plan.json and is the only
thing a node process needs besides the generated XML."""
from __future__ import annotations

import time
from dataclasses import asdict, dataclass, field

from . import __version__
from .matrix import Matrix, RunSpec, effective_topic_settings
from .model import TrafficModel, model_to_dict

PORT_BASE = 7400
DOMAIN_GAIN = 250
PARTICIPANT_GAIN = 2
MAX_PARTICIPANTS_PER_HOST = 120  # ports of participant id 119 are the last inside the domain's range
SPDP_MULTICAST = "239.255.0.1"


class PlanError(ValueError):
    pass


def domain_ports(domain_id: int) -> dict:
    base = PORT_BASE + DOMAIN_GAIN * domain_id
    return {"base": base, "meta_multicast": base, "user_multicast": base + 1,
            "meta_unicast_0": base + 10, "user_unicast_0": base + 11, "gain": PARTICIPANT_GAIN,
            "range": [base, base + DOMAIN_GAIN - 1]}


def node_ports(domain_id: int, participant_id: int) -> dict:
    base = PORT_BASE + DOMAIN_GAIN * domain_id
    return {"meta_unicast": base + 10 + PARTICIPANT_GAIN * participant_id,
            "user_unicast": base + 11 + PARTICIPANT_GAIN * participant_id}


def topic_multicast_address(topic_index: int) -> str:
    return f"239.255.10.{(topic_index % 250) + 1}"


@dataclass
class NodeSpec:
    name: str
    role: str
    host: str
    participant_id: int
    late: bool = False
    start_offset_sec: float = 0.0
    writes: list[str] = field(default_factory=list)
    reads: list[str] = field(default_factory=list)
    expect_writer_matches: dict[str, int] = field(default_factory=dict)
    expect_reader_matches: dict[str, int] = field(default_factory=dict)
    expect_sources: dict[str, list[str]] = field(default_factory=dict)
    ports: dict = field(default_factory=dict)
    src_id: int = 0


def build_plan(model: TrafficModel, matrix: Matrix, run: RunSpec) -> dict:
    counts = run.counts
    m = model.with_counts(counts)
    hosts = matrix.hosts

    # ---- place nodes on hosts (round robin among hosts that accept the role)
    nodes: list[NodeSpec] = []
    next_pid: dict[str, int] = {h.name: 0 for h in hosts}

    def place(role: str, k: int) -> str:
        cands = [h for h in hosts if h.accepts(role)]
        if not cands:
            raise PlanError(f"no host accepts role '{role}'")
        return cands[k % len(cands)].name

    for role in m.roles.values():
        for k in range(role.count):
            host = place(role.name, k)
            nodes.append(NodeSpec(name=f"{role.name}_{k + 1}", role=role.name, host=host,
                                  participant_id=next_pid[host]))
            next_pid[host] += 1
    late = None
    if matrix.late_joiner is not None:
        lj = matrix.late_joiner
        host = place(lj.role, m.roles[lj.role].count)
        late = NodeSpec(name=f"{lj.role}_late", role=lj.role, host=host, participant_id=next_pid[host],
                        late=True, start_offset_sec=float(lj.at_sec))
        next_pid[host] += 1
        nodes.append(late)

    for h, n in next_pid.items():
        if n > MAX_PARTICIPANTS_PER_HOST:
            raise PlanError(
                f"host '{h}' would run {n} participants in one domain; the RTPS port range allows "
                f"{MAX_PARTICIPANTS_PER_HOST}. Spread the nodes over more hosts.")
    if not [n for n in nodes if not n.late]:
        raise PlanError("this run has no nodes (all role counts are 0)")

    # ---- start offsets (spread) and per-node endpoints / expectations
    initial = [n for n in nodes if not n.late]
    spread = matrix.start_spread_ms / 1000.0
    for i, n in enumerate(initial):
        n.start_offset_sec = (spread * i / max(len(initial) - 1, 1)) if spread > 0 else 0.0

    for i, n in enumerate(nodes):
        n.src_id = i + 1
        n.writes = [t.name for t in m.writes(n.role)]
        n.reads = [t.name for t in m.reads(n.role)]
        n.ports = node_ports(m.domain_id, n.participant_id)

    def population(include: NodeSpec | None) -> list[NodeSpec]:
        pop = list(initial)
        if include is not None and include.late:
            pop.append(include)
        return pop

    for n in nodes:
        pop = population(n)
        for t in n.writes:
            n.expect_writer_matches[t] = sum(1 for x in pop if t in x.reads)
        for t in n.reads:
            srcs = [x.name for x in pop if t in x.writes]
            n.expect_reader_matches[t] = len(srcs)
            n.expect_sources[t] = srcs

    # ---- discovery peers
    host_by_name = {h.name: h for h in hosts}
    per_host = {h.name: sum(1 for n in nodes if n.host == h.name) for h in hosts}
    variant = run.variant
    if variant.discovery == "cds":
        # Cloud Discovery Service: every participant announces itself to the service only
        host, _, port = variant.cds_address.partition(":")
        initial_peers = [f"rtps@udpv4://{host}:{int(port or 7400)}"]
        mcast_rx = []
    elif variant.discovery_peers == "multicast":
        initial_peers = [f"builtin.udpv4://{SPDP_MULTICAST}"]
        mcast_rx = [f"builtin.udpv4://{SPDP_MULTICAST}"]
    else:
        initial_peers = [f"{per_host[h] - 1}@builtin.udpv4://{host_by_name[h].address}"
                         for h in per_host if per_host[h] > 0]
        mcast_rx = []

    settings = effective_topic_settings(m, variant)
    for t in m.topics.values():
        s = settings[t.name]
        s["batching"] = None if s["batching"] is None else {"max_bytes": s["batching"].max_bytes,
                                                            "flush_ms": s["batching"].flush_ms}
        s["compression"] = None if s["compression"] is None else {"algorithm": s["compression"].algorithm,
                                                                  "threshold": s["compression"].threshold}
        s["history_depth"] = "all" if s["history_depth"] is None else s["history_depth"]
        s["multicast_address"] = topic_multicast_address(t.index) if s["multicast"] else None

    processes = []
    npp = max(1, matrix.nodes_per_process)
    for h in hosts:
        hn = [n for n in nodes if n.host == h.name and not n.late]
        for i in range(0, len(hn), npp):
            processes.append({"host": h.name, "nodes": [x.name for x in hn[i:i + npp]]})
        for x in nodes:
            if x.host == h.name and x.late:
                processes.append({"host": h.name, "nodes": [x.name]})

    return {
        "ddslab_version": __version__,
        "created": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "run_id": run.run_id,
        "model": model_to_dict(m),
        "variant": variant.to_dict(),
        "network": run.network.to_dict(),
        "scale": {"name": run.scale.name, "counts": counts},
        "timing": {
            "duration_sec": matrix.duration_sec, "warmup_sec": matrix.warmup_sec,
            "linger_sec": matrix.linger_sec, "start_spread_ms": matrix.start_spread_ms,
            "late_at_sec": matrix.late_joiner.at_sec if matrix.late_joiner else None,
        },
        "domain_id": m.domain_id,
        "ports": domain_ports(m.domain_id),
        "discovery": {"mode": variant.discovery, "peers": variant.discovery_peers,
                      "initial_peers": initial_peers, "multicast_receive_addresses": mcast_rx},
        "topic_settings": settings,
        "hosts": [dict(h.to_dict(), node_count=per_host[h.name]) for h in hosts],
        "nodes": [asdict(n) for n in nodes],
        "processes": processes,
        "files": {"xml": "ddslab.xml"},
    }


def plan_nodes(plan: dict) -> dict[str, dict]:
    return {n["name"]: n for n in plan["nodes"]}
