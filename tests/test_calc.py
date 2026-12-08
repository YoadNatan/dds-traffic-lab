import json

import pytest

from ddslab.calc import calculate, datagram, sweep
from ddslab.constants import Calibration
from ddslab.matrix import Batching, Variant
from ddslab.model import Network, parse_model


def _stream(res, topic, role):
    return [s for s in res.streams if s.topic == topic and s.role == role][0]


def test_status_message_size_exact(template_model):
    res = calculate(template_model)
    st = _stream(res, "Status", "sensor")
    # RTPS 20 + INFO_TS 12 + INFO_DST 16 + DATA 24 + pad4(4 + 128) = 204 B UDP payload -> 232 B IP
    assert st.data_msg.ip_bytes == 232
    assert st.data_msg.link_bytes == 232 + 38
    assert st.remote_readers == 6 and st.samples_per_s == 500
    assert st.data_per_s.pkts == 500 * 6
    assert st.hb_per_s.pkts == 0                      # best effort: no heartbeats
    assert res.data_per_s.pkts == pytest.approx(10 * 3000 + 2 * 10 * 10 + 10 * (25 / 15) * 2)


def test_ip_fragmentation():
    net = Network(mtu=1500, link_overhead_bytes=38)
    assert datagram(1472, net).pkts == 1              # 1472 + 8 = 1480 fits
    f = datagram(1473, net)
    assert f.pkts == 2 and f.ip_bytes == 1473 + 8 + 2 * 20
    big = datagram(10_000, net)
    assert big.pkts == 7                              # 10008 / 1480 -> 7 fragments


def test_batching_packs_samples(template_model):
    v = Variant("b", batching=Batching(8192, 10))
    st = _stream(calculate(template_model, v), "Status", "sensor")
    assert st.samples_per_msg == pytest.approx(5.0)   # 500/s x 10 ms
    base = _stream(calculate(template_model), "Status", "sensor")
    assert st.data_per_s.pkts == pytest.approx(base.data_per_s.pkts / 5)
    assert st.data_per_s.ip_bytes < base.data_per_s.ip_bytes


def test_large_samples_fragment_into_data_frag():
    m = parse_model({"roles": {"a": 1, "b": 1}, "topics": {"Img": {
        "payload_bytes": 200_000, "rate_hz": 1, "publishers": ["a"], "subscribers": ["b"],
        "reliability": "best_effort"}}})
    st = _stream(calculate(m), "Img", "a")
    # 200 004 serialized bytes / 65 420 per DATA_FRAG message -> 3 full messages + 3 744 bytes
    assert st.data_msg.msgs == 4
    # a full 65 504-byte message is 45 IP fragments at MTU 1500, the rest 3
    assert st.data_msg.pkts == 3 * 45 + 3
    assert st.data_msg.ip_bytes > 200_000


def test_reliable_adds_control_traffic(template_model):
    res = calculate(template_model)
    cmd = _stream(res, "Command", "controller")
    assert cmd.reliable and cmd.hb_per_s.pkts > 0 and cmd.ack_per_s_per_reader.pkts > 0
    assert res.control_per_s.pkts > 0


def test_static_discovery_has_no_sedp(template_model):
    sdp = calculate(template_model, Variant("sdp"))
    st = calculate(template_model, Variant("st", discovery="static"))
    assert sdp.discovery.sedp_startup.ip_bytes > 0
    assert st.discovery.sedp_startup.ip_bytes == 0
    assert st.discovery.startup.ip_bytes < sdp.discovery.startup.ip_bytes
    # SPDP is the same in both
    assert st.discovery.spdp_startup.ip_bytes == sdp.discovery.spdp_startup.ip_bytes


def test_multicast_sends_one_copy(template_model):
    uni = _stream(calculate(template_model), "Status", "sensor")
    mc = _stream(calculate(template_model, Variant("mc", data_multicast=True)), "Status", "sensor")
    assert mc.data_per_s.pkts == pytest.approx(uni.data_per_s.pkts / 6)
    assert mc.data_msg.ip_bytes == uni.data_msg.ip_bytes - 16   # no INFO_DST


def test_budgets(template_model):
    res = calculate(template_model)
    assert [b["budget_mbps"] for b in res.budgets] == [2.0, 10.0, 100.0]
    steady = res.total_steady_per_s.link_mbps
    assert 2 < steady < 100                           # ~10 sensors x 6 readers x 500/s x 270 B
    b2, b100 = res.budgets[0], res.budgets[2]
    assert not b2["fits"] and b2["startup_discovery_min_s"] is None
    assert b100["fits"] and b100["steady_util"] == pytest.approx(steady / 100)
    assert b100["startup_discovery_min_s"] > 0


def test_late_join_includes_durable_replay(template_model):
    res = calculate(template_model, late_join_role="sensor")
    lj = res.late_join
    # a new sensor reads Command (transient_local, depth 1, 10 instances) from 2 controllers
    assert lj.replay_samples == 2 * 10
    assert lj.durable_replay.msgs == 20
    assert lj.total.ip_bytes == pytest.approx(lj.spdp.ip_bytes + lj.sedp.ip_bytes + lj.durable_replay.ip_bytes)


def test_calibration_file_overrides(tmp_path, template_model):
    p = tmp_path / "calibration.json"
    p.write_text(json.dumps({"calibration": {"spdp_payload_bytes": 1400, "unknown_field": 1}}))
    cal = Calibration.load(p)
    assert cal.spdp_payload_bytes == 1400 and cal.source == str(p)
    big = calculate(template_model, cal=cal).discovery.spdp_startup.ip_bytes
    small = calculate(template_model).discovery.spdp_startup.ip_bytes
    assert big > small


def test_sweep_is_monotonic(template_model):
    counts = [{"sensor": n, "controller": 2, "display": 4} for n in (1, 5, 10, 20, 40)]
    res = sweep(template_model, Variant("baseline"), Calibration(), counts)
    totals = [r.total_steady_per_s.link_mbps for r in res]
    startup = [r.discovery.startup.link_bytes for r in res]
    assert totals == sorted(totals) and len(set(totals)) == 5
    assert startup == sorted(startup)
    d = res[2].to_dict()
    json.dumps(d)                                     # serializable
    assert d["nodes"] == 16
