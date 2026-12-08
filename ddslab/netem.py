"""Network shaping with Linux tc/netem (bandwidth, delay, jitter, loss).

On a single machine the run shapes the loopback interface: every node then
shares one emulated link, like a radio net or one WAN line. On several
machines each host shapes its own egress interface (hosts[].netem_dev)."""
from __future__ import annotations

import os
import platform
import shutil
import subprocess


class NetemError(RuntimeError):
    pass


def netem_args(cond: dict) -> list[str]:
    args: list[str] = []
    if cond.get("delay_ms"):
        args += ["delay", f"{float(cond['delay_ms']):g}ms"]
        if cond.get("jitter_ms"):
            args += [f"{float(cond['jitter_ms']):g}ms"]
    if cond.get("loss_pct"):
        args += ["loss", f"{float(cond['loss_pct']):g}%"]
    if cond.get("rate_mbit"):
        args += ["rate", f"{float(cond['rate_mbit']):g}mbit"]
    if cond.get("limit_pkts"):
        args += ["limit", str(int(cond["limit_pkts"]))]
    return args


def _prefix() -> list[str]:
    if os.geteuid() == 0:  # type: ignore[attr-defined]
        return []
    if shutil.which("sudo"):
        return ["sudo", "-n"]
    raise NetemError("tc needs root: run as root or allow passwordless sudo for tc")


def commands(dev: str, cond: dict) -> tuple[list[str], list[str]]:
    apply = ["tc", "qdisc", "replace", "dev", dev, "root", "netem"] + netem_args(cond)
    clear = ["tc", "qdisc", "del", "dev", dev, "root"]
    return apply, clear


def supported() -> tuple[bool, str]:
    if platform.system() != "Linux":
        return False, ("network shaping uses Linux tc/netem; on Windows use a Linux machine/VM in the path "
                       "or a tool such as clumsy, and run the unshaped matrix here")
    if shutil.which("tc") is None:
        return False, "tc not found (install iproute2)"
    try:
        _prefix()
    except NetemError as e:
        return False, str(e)
    return True, "tc/netem available"


def apply(dev: str, cond: dict, dry_run: bool = False) -> list[str]:
    cmd, _ = commands(dev, cond)
    if dry_run:
        return cmd
    ok, why = supported()
    if not ok:
        raise NetemError(why)
    r = subprocess.run(_prefix() + cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise NetemError(f"{' '.join(cmd)} failed: {r.stderr.strip()}")
    return cmd


def clear(dev: str, dry_run: bool = False) -> list[str]:
    _, cmd = commands(dev, {})
    if dry_run:
        return cmd
    if platform.system() != "Linux" or shutil.which("tc") is None:
        return cmd
    try:
        subprocess.run(_prefix() + cmd, capture_output=True, text=True)
    except NetemError:
        pass
    return cmd


def show(dev: str) -> str:
    if shutil.which("tc") is None:
        return "tc not found"
    r = subprocess.run(["tc", "qdisc", "show", "dev", dev], capture_output=True, text=True)
    return (r.stdout or r.stderr).strip()
