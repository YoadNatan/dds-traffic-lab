"""Packet capture with dumpcap / tshark (Linux, Windows, macOS) or tcpdump (Linux/macOS)."""
from __future__ import annotations

import os
import platform
import shutil
import signal
import subprocess
import time
from pathlib import Path

WINDOWS_DIRS = [r"C:\Program Files\Wireshark", r"C:\Program Files (x86)\Wireshark"]


def find_tool(preferred: str | None = None) -> tuple[str, str] | None:
    names = [preferred] if preferred else ["dumpcap", "tshark", "tcpdump"]
    for name in names:
        exe = shutil.which(name)
        if exe is None and platform.system() == "Windows" and name in ("dumpcap", "tshark"):
            for d in WINDOWS_DIRS:
                cand = Path(d) / f"{name}.exe"
                if cand.exists():
                    exe = str(cand)
                    break
        if exe:
            return name, exe
    return None


def default_iface(local_only: bool) -> str | None:
    system = platform.system()
    if system == "Linux":
        return "any"  # loopback + every NIC (multicast may leave through a NIC)
    if system == "Darwin":
        return "lo0" if local_only else None
    if system == "Windows":
        return r"\Device\NPF_Loopback" if local_only else None
    return None


def bpf_filter(port_lo: int, port_hi: int) -> str:
    # UDP in the domain's port range, plus non-first IP fragments (they carry no UDP header)
    return f"(udp portrange {port_lo}-{port_hi}) or (ip[6:2] & 0x1fff != 0)"


def list_interfaces(preferred: str | None = None) -> str:
    tool = find_tool(preferred)
    if tool is None:
        return "no capture tool found (install Wireshark/dumpcap or tcpdump)"
    name, exe = tool
    flag = "-D"
    try:
        out = subprocess.run([exe, flag], capture_output=True, text=True, timeout=20)
        return (out.stdout or "") + (out.stderr or "")
    except Exception as e:  # pragma: no cover
        return f"{name} {flag} failed: {e}"


class Capture:
    def __init__(self, out_file: Path, iface: str, bpf: str, snaplen: int = 0, duration_s: float | None = None,
                 tool: str | None = None):
        found = find_tool(tool)
        if found is None:
            raise RuntimeError("no capture tool found: install Wireshark (dumpcap) or tcpdump, "
                               "or disable capture in the matrix (capture: false)")
        self.tool, self.exe = found
        self.out_file = Path(out_file)
        self.iface = iface
        self.bpf = bpf
        self.snaplen = snaplen
        self.duration_s = duration_s
        self.proc: subprocess.Popen | None = None
        self.log_path = self.out_file.with_suffix(".log")

    def command(self) -> list[str]:
        if self.tool in ("dumpcap", "tshark"):
            cmd = [self.exe, "-i", self.iface, "-w", str(self.out_file), "-f", self.bpf, "-q"]
            if self.snaplen:
                cmd += ["-s", str(self.snaplen)]
            if self.duration_s:
                cmd += ["-a", f"duration:{int(self.duration_s) + 1}"]
            return cmd
        cmd = [self.exe, "-i", self.iface, "-w", str(self.out_file), "-U", "-n",
               "-s", str(self.snaplen or 262144)]
        return cmd + [self.bpf]

    def start(self) -> None:
        self.out_file.parent.mkdir(parents=True, exist_ok=True)
        log = self.log_path.open("w")
        kwargs = {}
        if platform.system() == "Windows":
            kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP  # type: ignore[attr-defined]
        self.proc = subprocess.Popen(self.command(), stdout=log, stderr=subprocess.STDOUT, **kwargs)
        # wait until the file exists (capture really started) or the tool failed
        deadline = time.time() + 10
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(f"{self.tool} exited at start: {self.log_text()[-800:]}")
            if self.out_file.exists() and self.out_file.stat().st_size > 0:
                break
            time.sleep(0.1)
        time.sleep(0.5)

    def log_text(self) -> str:
        try:
            return self.log_path.read_text(errors="replace")
        except OSError:
            return ""

    def running(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def stop(self, grace_s: float = 5.0) -> None:
        if self.proc is None or self.proc.poll() is not None:
            return
        if platform.system() == "Windows":
            # dumpcap stops by itself (-a duration); give it a moment, then end it
            try:
                self.proc.wait(timeout=grace_s)
                return
            except subprocess.TimeoutExpired:
                try:
                    self.proc.send_signal(signal.CTRL_BREAK_EVENT)  # type: ignore[attr-defined]
                except Exception:
                    pass
        else:
            self.proc.send_signal(signal.SIGINT)
        try:
            self.proc.wait(timeout=grace_s)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=5)


def capture_supported() -> tuple[bool, str]:
    tool = find_tool()
    if tool is None:
        return False, "no dumpcap/tshark/tcpdump found"
    if platform.system() != "Windows" and os.geteuid() != 0 and tool[0] == "tcpdump":  # type: ignore[attr-defined]
        return True, "tcpdump found (needs root or CAP_NET_RAW)"
    return True, f"{tool[0]} found at {tool[1]}"
