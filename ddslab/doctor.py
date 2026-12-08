"""Environment checks: Python, Connext + license, capture tool, network shaping,
socket buffers, and an optional live smoke test of discovery between two
participants (dynamic or static)."""
from __future__ import annotations

import os
import platform
import shutil
import sys
from pathlib import Path

from .capture import capture_supported, list_interfaces
from .netem import supported as netem_supported


def _line(ok: bool | None, what: str, detail: str = "") -> str:
    mark = {True: "OK  ", False: "FAIL", None: "WARN"}[ok]
    return f"[{mark}] {what}" + (f" - {detail}" if detail else "")


def check(interfaces: bool = False, dds_smoke: bool = False) -> int:
    lines = []
    bad = 0
    v = sys.version_info
    lines.append(_line(v >= (3, 9), "Python", f"{platform.python_version()} ({sys.executable})"))
    try:
        import yaml  # noqa: F401
        lines.append(_line(True, "PyYAML"))
    except ImportError:
        lines.append(_line(False, "PyYAML", "pip install pyyaml"))
        bad += 1
    try:
        import rti.connextdds as dds
        ver = getattr(dds, "__version__", None)
        try:
            from importlib.metadata import version
            ver = ver or version("rti.connext")
        except Exception:
            pass
        lines.append(_line(True, "rti.connextdds", f"version {ver or '?'}"))
        lic = os.environ.get("RTI_LICENSE_FILE")
        lines.append(_line(None if not lic else True, "RTI_LICENSE_FILE",
                           lic or "not set (Connext also looks for rti_license.dat in the working directory)"))
        if dds_smoke:
            lines += _smoke(dds)
    except ImportError:
        lines.append(_line(False, "rti.connextdds", "pip install rti.connext  (needed to run nodes; not for calc/analyze)"))
    ok, why = capture_supported()
    lines.append(_line(ok if ok else None, "capture", why))
    ok, why = netem_supported()
    lines.append(_line(ok if ok else None, "network shaping (tc/netem)", why))
    if platform.system() == "Linux":
        for key in ("rmem_max", "wmem_max"):
            p = Path(f"/proc/sys/net/core/{key}")
            if p.exists():
                val = int(p.read_text().strip())
                good = val >= 4 * 1024 * 1024
                lines.append(_line(True if good else None, f"net.core.{key}", f"{val} bytes" + (
                    "" if good else " - small UDP buffers drop bursts; consider: sudo sysctl -w "
                                    f"net.core.{key}=8388608")))
    if platform.system() == "Windows":
        lines.append(_line(None, "Windows firewall", "allow UDP in the domain port range and Python for multi-host runs"))
    print("\n".join(lines))
    if interfaces:
        print("\nCapture interfaces:\n" + list_interfaces())
    return 1 if bad else 0


def _smoke(dds) -> list[str]:
    """Two participants on a private domain must discover each other over UDPv4."""
    import time
    out = []
    try:
        qos = dds.DomainParticipantQos()
        qos.transport_builtin.mask = dds.TransportBuiltinMask.UDPv4
        qos.discovery.initial_peers = ["4@builtin.udpv4://127.0.0.1"]
        qos.discovery.multicast_receive_addresses = []
        a = dds.DomainParticipant(231, qos)
        b = dds.DomainParticipant(231, qos)
        t0 = time.time()
        found = False
        while time.time() - t0 < 10:
            if len(a.discovered_participants()) >= 1 and len(b.discovered_participants()) >= 1:
                found = True
                break
            time.sleep(0.05)
        dt = time.time() - t0
        out.append(_line(found, "participant creation + discovery (license OK)",
                         f"{dt * 1000:.0f} ms on domain 231" if found else "no discovery within 10 s"))
        a.close()
        b.close()
    except Exception as e:
        out.append(_line(False, "participant creation", f"{e} (license missing or invalid?)"))
    return out


def check_static(run_dir: str, timeout: float = 15.0) -> int:
    """Create every node of a generated run in one process with its real QoS and
    report whether all endpoints matched. Use it to verify static discovery (DPSE)
    on your Connext installation before a long matrix."""
    import time

    from .gen_xml import participant_profile_name, topic_profile_name
    from .util import read_json

    rd = Path(run_dir).resolve()
    plan = read_json(rd / "plan.json")
    xml = rd / plan["files"]["xml"]
    os.environ["NDDS_QOS_PROFILES"] = str(xml)
    import rti.connextdds as dds

    prov = dds.QosProvider(str(xml))
    nodes = [n for n in plan["nodes"] if not n["late"]][:12]
    created = []
    t0 = time.time()
    for n in nodes:
        p = dds.DomainParticipant(int(plan["domain_id"]), prov.participant_qos_from_profile(participant_profile_name(n["name"])))
        pub = dds.Publisher(p)
        sub = dds.Subscriber(p)
        eps = []
        for t in set(n["writes"]) | set(n["reads"]):
            dyn = prov.type(plan["model"]["topics"][t]["type_name"])
            topic = dds.DynamicData.Topic(p, t, dyn)
            if t in n["writes"]:
                eps.append(("w", t, dds.DynamicData.DataWriter(pub, topic, prov.datawriter_qos_from_profile(topic_profile_name(t)))))
            if t in n["reads"]:
                eps.append(("r", t, dds.DynamicData.DataReader(sub, topic, prov.datareader_qos_from_profile(topic_profile_name(t)))))
        created.append((n, p, eps))
    names = {n["name"] for n in nodes}
    ok = False
    while time.time() - t0 < timeout:
        missing = 0
        for n, p, eps in created:
            for side, t, e in eps:
                want = sum(1 for x in nodes if t in (x["reads"] if side == "w" else x["writes"]))
                have = e.publication_matched_status.current_count if side == "w" else e.subscription_matched_status.current_count
                missing += max(want - have, 0)
        if missing == 0:
            ok = True
            break
        time.sleep(0.1)
    print(_line(ok, f"{plan['variant']['discovery']} discovery with {len(nodes)} participants ({', '.join(sorted(names))})",
                f"all endpoints matched in {time.time() - t0:.2f} s" if ok else f"{missing} matches missing after {timeout:.0f} s"))
    for _, p, _ in created:
        p.close()
    return 0 if ok else 1


def which(name: str) -> str | None:
    return shutil.which(name)
