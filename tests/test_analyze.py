import copy
import shutil
import statistics

import pytest

from ddslab.analyze import CATS, analyze_pcap, analyze_run
from synthetic import MINI_MATRIX, MINI_MODEL, SEDP_CTRL_PER_PAIR, make_run

WARMUP, DURATION = 3.0, 12.0
SECS = DURATION - WARMUP


@pytest.fixture(scope="module")
def sim(tmp_path_factory):
    s = make_run(tmp_path_factory.mktemp("analyze"))
    s.metrics = analyze_run(s.run_dir)
    return s


def test_steady_totals_exact(sim):
    st = sim.metrics["steady"]
    assert st["window"] == [WARMUP, DURATION]
    n, b = sim.count(WARMUP, DURATION)
    assert st["total"]["pps"] == pytest.approx(n / SECS, rel=1e-12)
    assert st["total"]["ip_mbps"] == pytest.approx(b * 8 / SECS / 1e6, rel=1e-12)
    assert st["total"]["link_mbps"] == pytest.approx((b + 38 * n) * 8 / SECS / 1e6, rel=1e-12)


def test_categories(sim):
    cats = sim.metrics["steady"]["by_category"]
    assert set(cats) == set(CATS)
    for c in CATS:
        n, b = sim.count(WARMUP, DURATION, c)
        assert cats[c]["pps"] * SECS == pytest.approx(n), c          # a packet counts once, in its main category
        if c in ("spdp", "sedp", "discovery_control", "other", "builtin_other"):
            assert cats[c]["ip_mbps"] * SECS * 1e6 / 8 == pytest.approx(b), c
    # piggybacked heartbeats: their bytes move from user_data to user_control, the sum is unchanged
    nd, bd = sim.count(WARMUP, DURATION, "user_data")
    nc, bc = sim.count(WARMUP, DURATION, "user_control")
    both = (cats["user_data"]["ip_mbps"] + cats["user_control"]["ip_mbps"]) * SECS * 1e6 / 8
    assert both == pytest.approx(bd + bc)
    assert cats["user_control"]["ip_mbps"] * SECS * 1e6 / 8 > bc
    assert sum(c["share"] for c in cats.values()) == pytest.approx(1.0)


def test_topics_and_nodes(sim):
    st = sim.metrics["steady"]
    assert set(st["by_topic"]) == {"Track", "Order"}
    # Track: 3 sensors x 20 samples/s, each to 2 stations (+ the late one from t=6.6 s)
    track_pkts = sum(1 for p in sim.packets if p.topic == "Track" and p.cat == "user_data"
                     and WARMUP <= p.t - sim.start < DURATION)
    assert st["by_topic"]["Track"]["pps"] * SECS == pytest.approx(track_pkts)
    assert st["by_topic"]["Track"]["ctrl_ip_mbps"] == 0              # best effort
    assert st["by_topic"]["Order"]["ctrl_ip_mbps"] > 0
    assert set(st["by_node"]) == {"sensor_1", "sensor_2", "sensor_3", "station_1", "station_2", "station_late"}
    tx = sum(v["tx_ip_mbps"] for v in st["by_node"].values())
    rx = sum(v["rx_ip_mbps"] for v in st["by_node"].values())
    assert tx == pytest.approx(st["total"]["ip_mbps"]) and rx == pytest.approx(tx)
    assert st["unattributed_rx_ip_mbps"] == 0


def test_startup_and_discovery_volume(sim):
    s = sim.metrics["startup"]
    # node summaries: all matched 0.55 + 0.01 * src_id after start; 5 initial nodes
    assert s["system_all_matched_s"] == pytest.approx(0.60)
    assert s["nodes_matched"] == s["nodes"] == 5
    assert s["node_first_sample_s"]["min"] == pytest.approx(0.61)
    u = s["until_all_matched"]
    want = [sim.count(-5, 0.6, c) for c in ("spdp", "sedp", "discovery_control")]
    assert u["discovery_pkts"] == sum(n for n, _ in want)
    assert u["discovery_ip_bytes"] == sum(b for _, b in want)


def test_calibration_recovered(sim):
    cal = sim.metrics["calibration"]
    # the median announcement, minus the 4-byte encapsulation header
    assert cal["spdp_payload_bytes"] == statistics.median(sim.spdp_lens) - 4
    assert cal["sedp_payload_bytes"] == statistics.median(sim.sedp_lens) - 4
    assert cal["sedp_samples_per_msg"] == 1
    assert cal["sedp_control_msgs_per_pair"] == pytest.approx(SEDP_CTRL_PER_PAIR)
    assert cal["unicast_has_info_dst"] is True
    assert cal["acks_per_heartbeat"] == pytest.approx(1.0)
    assert 4.0 <= cal["hb_piggyback_every_msgs"] < 4.3                 # one HB per 4 reliable messages
    assert cal["data_inline_qos_bytes"] == 0


def test_names_late_join_and_delivery(sim):
    m = sim.metrics
    assert sorted(m["participants"].values()) == ["sensor_1", "sensor_2", "sensor_3", "station_1", "station_2",
                                                  "station_late"]
    lj = m["late_join"]
    assert lj["node"] == "station_late" and lj["start_rel_s"] == pytest.approx(6.0)
    assert lj["window"] == pytest.approx([6.0, 6.7])
    assert lj["extra_discovery_link_bytes"] > 0
    d = m["delivery"]
    assert d["Track"]["lost"] == 2 and d["Track"]["loss_pct"] == pytest.approx(100 * 2 / (d["Track"]["received"] + 2))
    assert d["Order"]["rate_achieved_pct"] == 100.0
    assert d["Track"]["latency_same_host"]["p50_ms"] == pytest.approx(0.35, rel=0.1)


def test_two_host_captures_are_not_double_counted(tmp_path, sim):
    mx = copy.deepcopy(MINI_MATRIX)
    mx["hosts"] = [{"name": "a", "agent": "http://127.0.0.1:7788", "roles": ["sensor"]},
                   {"name": "b", "agent": "http://127.0.0.1:7789", "roles": ["station"]}]
    s2 = make_run(tmp_path, MINI_MODEL, mx)
    cap = s2.run_dir / "capture_local.pcap"
    shutil.copy(cap, s2.run_dir / "capture_a.pcap")      # both hosts saw every packet (shared medium)
    cap.rename(s2.run_dir / "capture_b.pcap")
    m = analyze_run(s2.run_dir)
    assert m["steady"]["total"]["pps"] == pytest.approx(sim.metrics["steady"]["total"]["pps"])
    assert m["steady"]["total"]["ip_mbps"] == pytest.approx(sim.metrics["steady"]["total"]["ip_mbps"])


def test_any_capture_without_plan(sim):
    m = analyze_pcap([str(sim.run_dir / "capture_local.pcap")])
    assert m["capture"]["rtps_messages"] == len(sim.packets)
    st = m["steady"]
    assert st["total"]["pps"] * st["seconds"] == pytest.approx(len(sim.packets))
    assert "station_late" in m["participants"].values()
    # no plan: topic names come from the endpoint announcements (SEDP) in the capture
    assert set(st["by_topic"]) == {"Track", "Order"}


def _write(path, msgs):
    """msgs: [(t, src_ip, sport, dport, rtps bytes)]"""
    from ddslab.pcapio import PcapWriter, ip_packets_for_udp
    with PcapWriter(path) as w:
        for i, (t, src, sport, dport, payload) in enumerate(msgs):
            for ipk in ip_packets_for_udp(src, sport, "10.0.0.250", dport, payload, i):
                w.write(t, ipk)


def test_spdp2_style_announcement_counts_as_participant_discovery(tmp_path):
    from ddslab import rtps
    from ddslab.analyze import analyze_capture
    prefix = bytes.fromhex("0a0000010000aaaa00000001")
    pl = rtps.build_spdp_payload("radio_7", prefix, meta=[("10.0.0.7", 7410)], filler=200)
    # an RTI vendor builtin writer id that is not in the well-known list (as SPDP2 uses)
    msg = rtps.build_header(prefix) + rtps.build_data(0x00FF0187, 0x00FF0182, 1, pl)
    _write(tmp_path / "c.pcap", [(10.0, "10.0.0.7", 40000, 7410, msg)])
    st = analyze_capture([(str(tmp_path / "c.pcap"), None)])
    assert st.cat_pkts["spdp"].total() == 1 and st.cat_pkts["builtin_other"].total() == 0
    assert st.participants[prefix.hex()]["name"] == "radio_7"


def test_two_hosts_dedupe_by_sender_address(tmp_path):
    from ddslab import rtps
    from ddslab.analyze import analyze_capture
    mx = copy.deepcopy(MINI_MATRIX)
    mx["hosts"] = [{"name": "a", "address": "10.0.0.1", "agent": "http://10.0.0.1:7788", "roles": ["sensor"]},
                   {"name": "b", "address": "10.0.0.2", "agent": "http://10.0.0.2:7788", "roles": ["station"]}]
    s = make_run(tmp_path / "x", MINI_MODEL, mx)
    plan = s.plan
    track = plan["model"]["topics"]["Track"]
    msgs = []
    for k in range(10):  # no SPDP in these captures: the GUIDs are unknown, the sender's address decides
        src = "10.0.0.1" if k % 2 == 0 else "10.0.0.2"
        prefix = bytes([k]) * 12
        m = rtps.build_header(prefix) + rtps.build_data(track["reader_entity_id"], track["writer_entity_id"], k + 1,
                                                       b"\x00\x01\x00\x00" + bytes(100))
        msgs.append((100.0 + k, src, 40000, plan["nodes"][0]["ports"]["user_unicast"], m))
    _write(tmp_path / "capture_a.pcap", msgs)
    _write(tmp_path / "capture_b.pcap", msgs)
    st = analyze_capture([(str(tmp_path / "capture_a.pcap"), "a"), (str(tmp_path / "capture_b.pcap"), "b")], plan)
    assert st.datagrams == 10 and st.cat_pkts["user_data"].total() == 10
