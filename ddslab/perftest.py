"""RTI Perftest command lines that reproduce one topic of the traffic model.

Perftest measures one topic with one writer per process, so it is the quick
way to check a single flow (rate, size, reliability, batching) against the
calculator; discovery, startup and several topics at once need `ddslab run`.
Flag names follow Perftest 4.x; check `perftest_cpp -help` on your version."""
from __future__ import annotations

import math

from .model import ModelError, TrafficModel

PERFTEST_MIN_DATALEN = 28  # Perftest's own header is part of -dataLen


def _common(model: TrafficModel, t, duration: int) -> list[str]:
    args = ["-dataLen", str(max(t.payload_bytes, PERFTEST_MIN_DATALEN)), "-domain", str(model.domain_id),
            "-executionTime", str(int(duration))]
    if t.instances > 1:
        args += ["-keyed", "-instances", str(t.instances)]
    if t.reliability == "best_effort":
        args.append("-bestEffort")
    if t.durability == "transient_local":
        args += ["-durability", "1"]
    if t.multicast:
        args.append("-multicast")
    return args


def perftest_commands(model: TrafficModel, topic: str, duration: int = 60, subscribers: int | None = None,
                      batch_bytes: int = 0) -> str:
    if topic not in model.topics:
        raise ModelError([f"unknown topic '{topic}' (known: {', '.join(model.topics)})"])
    t = model.topics[topic]
    counts = model.counts()
    n_pub = sum(counts.get(r, 0) for r in t.publishers)
    n_sub = subscribers if subscribers is not None else sum(counts.get(r, 0) for r in t.subscribers)
    if n_pub == 0 or n_sub == 0:
        raise ModelError([f"topic '{topic}' has {n_pub} writer node(s) and {n_sub} reader node(s) in this model"])
    rate = t.rate_per_writer()
    pub_rate = max(1, int(math.ceil(rate)))
    common = _common(model, t, duration)
    pub = (["perftest_cpp", "-pub", "-numSubscribers", str(n_sub), "-pubRate", str(pub_rate),
            "-latencyCount", str(pub_rate), "-batchSize", str(batch_bytes)] + common)
    sub = ["perftest_cpp", "-sub", "-numPublishers", str(n_pub)] + common

    lines = [
        f"# RTI Perftest for topic '{t.name}': {t.payload_bytes} B, {rate:g} samples/s per writer "
        f"({t.reliability}, {t.durability}{', multicast' if t.multicast else ''})",
        f"# {n_pub} publisher(s) ({', '.join(t.publishers)}) -> {n_sub} subscriber(s) ({', '.join(t.subscribers)})",
    ]
    if t.pattern == "burst":
        lines.append("# NOTE: this topic is bursty; Perftest sends at the AVERAGE rate. Use `ddslab run` for the bursts.")
    if t.payload_bytes < PERFTEST_MIN_DATALEN:
        lines.append(f"# NOTE: Perftest needs -dataLen >= {PERFTEST_MIN_DATALEN}; the sample is a bit larger than in the model.")
    lines.append("# Start the subscribers first. On other hosts add:  -peer <address of each other host>")
    lines.append("# Batching is off (-batchSize 0) like the model; try -batchSize 8192 to compare.")
    lines.append("")

    def emit(base: list[str], flag: str, n: int, label: str) -> None:
        lines.append(f"# {label} x{n}")
        if n <= 4:
            for i in range(n):
                lines.append(" ".join(base[:2] + [flag, str(i)] + base[2:]))
            return
        rest = " ".join(base[2:])
        lines.append("# Linux / macOS:")
        lines.append(f"for i in $(seq 0 {n - 1}); do {base[0]} {base[1]} {flag} $i {rest} & done; wait")
        lines.append("# Windows PowerShell:")
        lines.append(f"0..{n - 1} | ForEach-Object {{ Start-Process {base[0]} -ArgumentList \"{base[1]} {flag} $_ {rest}\" }}")

    emit(sub, "-sidMultiSubTest", n_sub, "subscribers")
    lines.append("")
    emit(pub, "-pidMultiPubTest", n_pub, "publishers (publisher 0 also measures latency)")
    lines.append("")
    lines.append(f"# Compare with:  ddslab calc <model> --detail   (topic {t.name}, one writer node)")
    return "\n".join(lines)
