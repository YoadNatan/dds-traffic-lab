"""connext77/demo.py, the launcher of the plan's five demos: process handling
(shared start, kill and restart, timed actions, netem commands), the window
arithmetic over the nodes' timelines and over a capture. The nodes here are a
stub with the runner's command line and summary shape (the runner itself is
tested in test_connext77_runner.py)."""
import io
import json
import struct
import sys
from pathlib import Path

import pytest

KIT = Path(__file__).resolve().parent.parent / "connext77"
if str(KIT) not in sys.path:
    sys.path.insert(0, str(KIT))

import dds_generic_runner as R  # noqa: E402
import demo as D  # noqa: E402

STUB = Path(__file__).resolve().parent / "connext77_stub_runner.py"


@pytest.fixture
def fast(monkeypatch):
    monkeypatch.setattr(D, "START_DELAY", 0.4)
    monkeypatch.setattr(R, "LINGER_SEC", 0.0)


def _demo(tmp_path, *args) -> tuple[list[dict], str, Path]:
    out = tmp_path / "out"
    buf = io.StringIO()
    code = D.main([*args, "--runner", str(STUB), "--out-dir", str(out)], console=buf)
    assert code == 0, buf.getvalue()
    return json.loads((out / "demo_summary.json").read_text()), buf.getvalue(), out


def _argv(run_dir: Path) -> dict:
    return json.loads((run_dir / "run_info.json").read_text())["argv"]


# ---------------------------------------------------------------- helpers

def test_window_helpers():
    s = {"timeline": [{"t": 1, "cpu": 10.0, "received": {"A": 100}, "latency_ms": {"A": [1.0, 3.0]}},
                      {"t": 2, "cpu": 20.0, "received": {"A": 50}, "latency_ms": {"A": [1.0, 5.0]}},
                      {"t": 3, "cpu": 30.0, "received": {}, "latency_ms": {}}]}
    assert D.timeline_avg(s, "received", "A", 0, 2) == 75
    assert D.timeline_avg(s, "received", "A", 1, 3) == 25  # a second with nothing counts as 0
    assert D.timeline_avg(s, "cpu", None, 0, 3) == 20
    assert D.timeline_avg(s, "received", "A", 5, 9) is None and D.timeline_avg(None, "cpu", None, 0, 1) is None
    assert D.timeline_p99(s, "A", 0, 3) == 5.0 and D.timeline_p99(s, "A", 2, 3) is None
    assert D.change_pct(100, 40) == "-60%" and D.change_pct(None, 1) == "-" and D.change_pct(0, 1) == "-"
    t = D.table(["a", "bb"], [[1, 2.5], [None, 1234.5]])
    assert t.splitlines()[0].startswith("a") and "1,234.5" in t and "2.500" in t and " -" in t


def test_capture_windows_split_discovery_and_user_data(tmp_path):
    from ddslab import rtps
    from ddslab.pcapio import PcapWriter, ip_packets_for_udp
    cfg = R.load_scenario(R.DEFAULT_SCENARIO)  # domain 10: ports 9900-10149
    ep = cfg["streams"][0]
    t0 = 1_700_000_000.0
    prefix = struct.pack(">III", 0x0A000001, 0x1234, 1)
    hdr = rtps.build_header(prefix)
    spdp = hdr + rtps.build_data(0x000100C7, 0x000100C2, 1, rtps.build_spdp_payload("Edge_1", prefix, filler=300))
    user = hdr + rtps.build_data(R.reader_entity_id(ep), R.writer_entity_id(ep), 1, b"\x00\x01\x00\x00" + bytes(65))
    pkts = [(t0 + 0.2, 9900, spdp), (t0 + 0.4, 9900, spdp)] + [(t0 + 2 + i * 0.1, 9911, user) for i in range(20)]
    pcap = tmp_path / "c.pcap"
    with PcapWriter(pcap) as w:
        for i, (t, port, payload) in enumerate(pkts):
            for ipk in ip_packets_for_udp("127.0.0.1", 40000, "127.0.0.1", port, payload, i):
                w.write(t, ipk)
    win = D.capture_windows(pcap, cfg, t0, {"start": (0, 1), "data": (2, 4)}, 10)
    assert win["start"]["discovery_pkts"] == 2 and win["start"]["discovery_bytes"] == 2 * (len(spdp) + 28)
    assert win["start"]["user_data_mbps"] == 0
    assert win["data"]["discovery_pkts"] == 0 and win["data"]["pps"] == 10
    assert win["data"]["user_data_mbps"] == pytest.approx(10 * (len(user) + 28) * 8 / 1e6)
    assert set(win["data"]["topics_mbps"]) == {"EntityPicture"}  # known by its fixed writer id


# ---------------------------------------------------------------- the demos against the stub

def test_startup(fast, tmp_path):
    summ, console, out = _demo(tmp_path, "startup", "--edges", "2", "--duration", "1.5",
                               "--participant-qos", "Disc_2_Unicast_Peers", "--show", "events")
    s = summ[0]
    assert s["demo"] == "startup" and s["time_to_full_discovery_s"] == 0.1
    assert [r[0] for r in s["nodes"]] == ["Central_Node", "Edge_1", "Edge_2"]
    argv = _argv(out / "startup")
    starts = {a[a.index("--start-at") + 1] for a in argv.values()}
    assert len(starts) == 1  # one shared start
    for a in argv.values():
        assert a[a.index("--edges") + 1] == "2" and a[a.index("--participant-qos") + 1] == "Disc_2_Unicast_Peers"
    assert "all endpoints matched" in console and "Time to full discovery" in console
    assert "t=  1s] tick" not in console  # --show events: no per-second lines


def test_join_leave_kills_and_restarts_an_edge(fast, tmp_path, monkeypatch):
    monkeypatch.setenv("STUB_LEAVE_AT", "1.0")
    monkeypatch.setenv("STUB_REJOIN_AT", "2.0")
    summ, console, out = _demo(tmp_path, "join-leave", "--edges", "2", "--duration", "3.5",
                               "--leave-at", "1.0", "--rejoin-at", "2.0", "--show", "quiet")
    run = out / "join-leave"
    assert not (run / "Edge_2.json").exists()  # killed: never wrote its summary
    assert (run / "Edge_1.json").exists() and (run / "Edge_2_rejoin.json").exists()
    argv = _argv(run)
    rj = argv["Edge_2_rejoin"]
    assert "--start-at" not in rj and 1.0 <= float(rj[rj.index("--duration") + 1]) <= 1.6
    assert rj[rj.index("--participant-qos") + 1] == "Disc_1_Dynamic_Baseline,Liveliness_Tuned"
    assert rj[rj.index("--stream-qos") + 1] == "UnitStatus=QoS_Status_Liveliness_Tuned"
    rows = dict((r[0], r[1]) for r in summ[0]["rows"])
    assert rows["edge failure noticed by the central node after (s)"] == pytest.approx(0.5)
    assert rows["  how"] == "liveliness lost"
    assert rows["central node sees the edge again at (s)"] == pytest.approx(2.3)
    assert rows["rejoined edge: CentralCommand samples received"] == 10
    assert rows["  of them from history (TRANSIENT_LOCAL)"] == 10
    events = json.loads((run / "run_info.json").read_text())["events"]
    assert [e["event"] for e in events] == ["kill Edge_2", "restart Edge_2"]
    assert 0.9 <= events[0]["t_s"] <= 1.4 and 1.9 <= events[1]["t_s"] <= 2.4
    assert "Edge_2 killed" in console


def test_scaling_runs_one_system_per_step(fast, tmp_path):
    summ, _, out = _demo(tmp_path, "scaling", "--edges", "1", "--steps", "5,20", "--step-sec", "2.2",
                         "--show", "quiet")
    rows = summ[0]["rows"]
    assert [r[0] for r in rows] == [5, 20]
    assert rows[0][1] == 50 and rows[1][1] == 200  # sent/s at the hub
    assert rows[1][2] == 200 and rows[1][4] == 20.0  # recv/s per edge, hub CPU
    for n in (5, 20):
        a = _argv(out / "scaling" / f"entities_{n}")["Central_Node"]
        assert f"EntityPicture.instances={n}" in a


def test_degrade_with_netem_dry_run(fast, tmp_path):
    summ, console, out = _demo(tmp_path, "degrade", "--edges", "1", "--duration", "3.5", "--at", "1", "--until", "2",
                               "--netem-dry-run", "--rate-mbit", "2", "--loss-pct", "3", "--delay-ms", "40",
                               "--show", "quiet")
    s = summ[0]
    assert s["netem"]["apply"] == ["tc", "qdisc", "replace", "dev", "lo", "root", "netem",
                                   "delay", "40ms", "loss", "3%", "rate", "2mbit"]
    events = json.loads((out / "degrade" / "run_info.json").read_text())["events"]
    assert [e["event"].split()[2] for e in events] == ["replace", "del"]
    assert [r[0] for r in s["rows"]] == ["before", "during", "after"]
    assert "link degraded" in console and "link restored" in console


def test_qos_switch_writes_a_phased_scenario(fast, tmp_path):
    summ, _, out = _demo(tmp_path, "qos-switch", "--edges", "1", "--duration", "4.2", "--switch-at", "2",
                         "--show", "quiet")
    phased = json.loads((out / "qos-switch" / "scenario_phased.json").read_text())
    assert phased["phases"] == [{"at_sec": 2.0, "label": "optimized",
                                 "stream_qos": {"EntityPicture": "QoS_HighRate_Batched_Compressed"},
                                 "enable_cft": True}]
    assert all(Path(f).is_absolute() and Path(f).exists() for f in phased["xml_files"])
    rows = summ[0]["rows"]
    assert [r[0] for r in rows] == ["before", "after", "change"]
    assert rows[0][2] == 2000 and rows[1][2] == 1000 and rows[2][2] == "-50%"


def test_bad_windows_are_refused(fast, tmp_path):
    with pytest.raises(SystemExit):
        D.main(["join-leave", "--leave-at", "20", "--rejoin-at", "10", "--runner", str(STUB),
                "--out-dir", str(tmp_path)], console=io.StringIO())
