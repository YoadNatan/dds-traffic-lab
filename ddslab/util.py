"""Small shared helpers: JSON files, latency histograms, formatting."""
from __future__ import annotations

import json
import math
import os
from pathlib import Path
from typing import Any, Iterable

BUCKETS_PER_DECADE = 20  # latency histogram resolution (~12 % per bucket)


def read_json(path: str | Path, default: Any = None) -> Any:
    p = Path(path)
    if not p.exists():
        return default
    return json.loads(p.read_text(encoding="utf-8"))


def write_json(path: str | Path, data: Any) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(p.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, default=_json_default), encoding="utf-8")
    os.replace(tmp, p)


def _json_default(o: Any) -> Any:
    if hasattr(o, "to_dict"):
        return o.to_dict()
    if isinstance(o, (set, tuple)):
        return list(o)
    if isinstance(o, bytes):
        return o.hex()
    raise TypeError(f"not JSON serializable: {type(o)}")


def read_jsonl(path: str | Path) -> list[dict]:
    p = Path(path)
    if not p.exists():
        return []
    out = []
    with p.open(encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue  # partial last line of a killed process
    return out


# ---- latency histogram (log buckets, mergeable) ---------------------------

def lat_bucket(us: float) -> int:
    if us <= 1.0:
        return 0
    return int(math.floor(math.log10(us) * BUCKETS_PER_DECADE))


def lat_bucket_upper_us(idx: int) -> float:
    return 10 ** ((idx + 1) / BUCKETS_PER_DECADE)


def hist_merge(hists: Iterable[dict]) -> dict:
    out: dict[str, int] = {}
    for h in hists:
        for k, v in (h or {}).items():
            out[str(k)] = out.get(str(k), 0) + int(v)
    return out


def hist_stats(h: dict) -> dict | None:
    """count, p50, p90, p99, max (milliseconds) from a histogram {bucket: count}."""
    if not h:
        return None
    items = sorted((int(k), int(v)) for k, v in h.items() if int(v) > 0)
    n = sum(v for _, v in items)
    if n == 0:
        return None

    def pct(p: float) -> float:
        target = p * n
        acc = 0
        for k, v in items:
            acc += v
            if acc >= target:
                return lat_bucket_upper_us(k) / 1000.0
        return lat_bucket_upper_us(items[-1][0]) / 1000.0

    return {"count": n, "p50_ms": pct(0.50), "p90_ms": pct(0.90), "p99_ms": pct(0.99),
            "max_ms": lat_bucket_upper_us(items[-1][0]) / 1000.0}


# ---- formatting -------------------------------------------------------------

def fmt_bytes(n: float | None) -> str:
    if n is None:
        return "-"
    for unit, k in (("GB", 1e9), ("MB", 1e6), ("kB", 1e3)):
        if abs(n) >= k:
            return f"{n / k:.2f} {unit}"
    return f"{n:.0f} B"


def fmt_mbps(x: float | None) -> str:
    if x is None:
        return "-"
    if x >= 100:
        return f"{x:.0f}"
    if x >= 1:
        return f"{x:.2f}"
    if x >= 0.001:
        return f"{x:.3f}"
    return f"{x:.2g}"


def fmt_s(x: float | None) -> str:
    if x is None:
        return "-"
    if x < 1:
        return f"{x * 1000:.0f} ms"
    return f"{x:.2f} s"


def table(rows: list[list[Any]], header: list[str], align: str | None = None) -> str:
    cells = [[str(c) for c in header]] + [[("-" if c is None else str(c)) for c in r] for r in rows]
    widths = [max(len(r[i]) for r in cells) for i in range(len(header))]
    align = align or ("l" + "r" * (len(header) - 1))
    lines = []
    for j, r in enumerate(cells):
        parts = [(c.ljust(w) if a == "l" else c.rjust(w)) for c, w, a in zip(r, widths, align)]
        lines.append("  ".join(parts))
        if j == 0:
            lines.append("  ".join("-" * w for w in widths))
    return "\n".join(lines)
