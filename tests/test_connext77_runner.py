"""The generic runner (connext77/dds_generic_runner.py): scenario handling,
QoS composition and sample generation with the real Connext API when it is
installed (no license needed for those), and whole hub + edge runs against
the in-process fake (tests/fakedds)."""
import io
import json
import random
import sys
import threading
import time
from pathlib import Path

import pytest
from conftest import have_rti

KIT = Path(__file__).resolve().parent.parent / "connext77"
if str(KIT) not in sys.path:
    sys.path.insert(0, str(KIT))

import dds_generic_runner as R  # noqa: E402

SCENARIO = KIT / "scenarios" / "scenario.json"


# ---------------------------------------------------------------- pure functions

def test_scenario_loads_with_overrides():
    cfg = R.load_scenario(SCENARIO, ["duration_sec=5", "EntityPicture.instances=1000", "EntityPicture.generator=\"static\""])
    assert cfg["duration_sec"] == 5
    ep = next(s for s in cfg["streams"] if s["topic"] == "EntityPicture")
    assert ep["instances"] == 1000 and ep["generator"] == "static"
    with pytest.raises(R.ScenarioError):
        R.load_scenario(SCENARIO, ["Nope.instances=1"])


def test_roles_and_expected_matches():
    cfg = R.load_scenario(SCENARIO)
    ep, st, cmd = cfg["streams"]
    assert R.publishes(ep, "hub") and R.subscribes(ep, "edge") and not R.publishes(ep, "edge")
    assert R.publishes(st, "edge") and R.subscribes(st, "hub")
    assert R.publishes(cmd, "pub") and R.subscribes(cmd, "sub")  # the plan's original roles
    # hub writes EntityPicture to 4 edges and reads UnitStatus from 4 edges; an edge sees 1 hub
    assert R.expected_matches(ep, "hub", 4, 1) == (4, 0)
    assert R.expected_matches(st, "hub", 4, 1) == (0, 4)
    assert R.expected_matches(ep, "edge", 4, 1) == (0, 1)
    assert R.expected_matches(ep, "pub", 4, 1) == (None, None)


def test_sectors_cover_the_area_without_overlap():
    cfg = R.load_scenario(SCENARIO)
    bounds = [R.sector_bounds(cfg, k, 4) for k in range(1, 5)]
    assert bounds == [(0, 250), (250, 500), (500, 750), (750, 1000)]
    expr, params = R.filter_for(cfg["streams"][0], cfg, "edge", 2, 4)
    assert expr == "pos_x >= %0 AND pos_x < %1" and params == ["250", "500"]


def test_peers_and_cds_addresses():
    assert R.peers_list("10.0.0.1, 10.0.0.2", None) == ["16@builtin.udpv4://10.0.0.1", "16@builtin.udpv4://10.0.0.2"]
    assert R.peers_list("4@builtin.udpv4://h", None, 8) == ["4@builtin.udpv4://h"]
    assert R.peers_list("x", "10.0.0.9") == ["rtps@udpv4://10.0.0.9:7400"]
    assert R.peers_list(None, "cds.lab:7411") == ["rtps@udpv4://cds.lab:7411"]
    assert R.peers_list(None, None) is None


def test_stream_qos_option():
    topics = ["EntityPicture", "UnitStatus"]
    assert R.parse_stream_qos(["QoS_X"], topics) == {"EntityPicture": "QoS_X", "UnitStatus": "QoS_X"}
    assert R.parse_stream_qos(["EntityPicture=QoS_A,UnitStatus=QoS_B"], topics) == {
        "EntityPicture": "QoS_A", "UnitStatus": "QoS_B"}
    with pytest.raises(R.ScenarioError):
        R.parse_stream_qos(["Other=QoS_A"], topics)


def test_entity_generator_moves_entities_inside_the_area():
    cfg = R.load_scenario(SCENARIO)
    stream = cfg["streams"][0]

    class Dyn:
        def members(self):
            return [type("M", (), {"name": n})() for n in (
                "entity_id", "source_id", "seq", "timestamp_ns", "pos_x", "pos_y", "pos_z", "vel_x", "vel_y",
                "vel_z", "classification", "identity", "quality")]

    g = R.make_generator(stream, cfg, Dyn(), 1, 4, random.Random(3))
    sample = {}
    g.init(sample)
    xs = []
    for k in range(200 * 20):  # 20 s of updates at 10 Hz
        g.fill(sample, k % 200 + 1, k * 0.0005)
        assert 0 <= sample["pos_x"] <= 1000 and 0 <= sample["pos_y"] <= 1000
        xs.append(sample["pos_x"])
    assert sample["seq"] == 20 and sample["source_id"] == 1
    assert len({round(x) for x in xs}) > 100  # values change: compression is measured on realistic data


# ---------------------------------------------------------------- real Connext API (no license needed)

@pytest.mark.skipif(not have_rti(), reason="rti.connext not installed")
def test_real_api_qos_composition_and_samples():
    import rti.connextdds as dds
    cfg = R.load_scenario(SCENARIO)
    prov, prof = R.make_provider(dds, R.xml_files(cfg), [R.qualify(p, cfg) for p in (
        "Disc_2_Unicast_Peers", "Transport_SHMEM_UDPv4", "Liveliness_Tuned")])
    pq = R.participant_qos(dds, prov, prof, "Edge_3", R.peers_list("10.0.0.1", None))
    assert pq.participant_name.name == "Edge_3"
    assert list(pq.discovery.initial_peers) == ["16@builtin.udpv4://10.0.0.1"]
    assert str(pq.transport_builtin.mask) == "00000011"
    assert pq.discovery_config.participant_liveliness_lease_duration.sec == 6
    sizes = {}
    for s in cfg["streams"]:
        wq = R.writer_qos(dds, prov, R.qualify(s["qos_profile"], cfg), s)
        rq = R.reader_qos(dds, prov, R.qualify(s["qos_profile"], cfg), s)
        assert wq.protocol.rtps_object_id == R.writer_object_id(s)
        assert rq.protocol.rtps_object_id == R.reader_object_id(s)
        dyn = prov.type(s["type"])
        g = R.make_generator(s, cfg, dyn, 2, 4, random.Random(1))
        sample = dds.DynamicData(dyn)
        g.init(sample)
        for k in range(30):
            g.fill(sample, k % g.instances + 1, 100.0 + k)
            g.stamp(sample)
        sizes[s["topic"]] = len(sample.to_cdr_buffer()) - 4
    assert sizes == {"EntityPicture": 65, "UnitStatus": 101, "CentralCommand": 105}


@pytest.mark.skipif(not have_rti(), reason="rti.connext not installed")
def test_real_api_has_everything_the_runner_calls():
    import rti.connextdds as dds
    needed = [
        (dds, ["QosProvider", "QosProviderParams", "DomainParticipantQos", "DataWriterQos", "DataReaderQos",
              "DomainParticipant", "Publisher", "Subscriber", "WaitSet", "DynamicData", "Filter", "StatusCondition",
              "ReadCondition", "DataState", "Duration", "StatusMask"]),
        (dds.QosProviderParams(), ["url_profile", "string_profile", "ignore_user_profile", "ignore_environment_profile",
                                  "ignore_resource_profile"]),
        (dds.DynamicData, ["Topic", "DataWriter", "DataReader", "ContentFilteredTopic"]),
        (dds.DynamicData.DataWriter, ["write", "close", "publication_matched_status", "offered_deadline_missed_status"]),
        (dds.DynamicData.DataReader, ["take", "close", "subscription_matched_status", "liveliness_changed_status",
                                     "requested_deadline_missed_status"]),
        (dds.DynamicData.ContentFilteredTopic, ["close"]),
        (dds.WaitSet, ["attach_condition", "detach_condition", "dispatch"]),
        (dds.StatusCondition, ["enabled_statuses", "set_handler"]),
        (dds.StatusMask, ["PUBLICATION_MATCHED", "SUBSCRIPTION_MATCHED", "OFFERED_DEADLINE_MISSED",
                         "LIVELINESS_CHANGED", "REQUESTED_DEADLINE_MISSED"]),
        (dds.LivelinessChangedStatus, ["alive_count", "not_alive_count", "alive_count_change", "not_alive_count_change"]),
        (dds.RequestedDeadlineMissedStatus, ["total_count", "total_count_change"]),
        (dds.OfferedDeadlineMissedStatus, ["total_count"]),
        (dds.DomainParticipant, ["close"]),
    ]
    missing = [f"{getattr(o, '__name__', type(o).__name__)}.{a}" for o, attrs in needed for a in attrs
               if not hasattr(o, a)]
    assert missing == []
    # the constructors the runner uses
    assert "handler: Callable" in dds.ReadCondition.__init__.__doc__
    assert "pub: rti.connextdds.Publisher" in dds.DynamicData.DataWriter.__init__.__doc__
    assert "subscriber: rti.connextdds.Subscriber, cft:" in dds.DynamicData.DataReader.__init__.__doc__
    assert "parameters: rti.connextdds.StringSeq" in dds.Filter.__init__.__doc__


# ---------------------------------------------------------------- whole runs against the fake

def _run_nodes(fake_dds, tmp_path, node_args: list[list[str]], monkeypatch) -> dict:
    monkeypatch.setattr(R, "LINGER_SEC", 0.3)
    start = time.time() + 0.3
    results, threads = {}, []
    for args in node_args:
        name = f"{args[1]}{args[3] if args[1] == 'edge' else ''}"
        out = tmp_path / f"{name}.json"
        argv = ["--scenario", str(SCENARIO), "--role", *args[1:], "--start-at", str(start), "--json-out", str(out)]
        buf = io.StringIO()
        th = threading.Thread(target=lambda a=argv, b=buf, n=name: results.__setitem__(
            n, (R.main(a, dds=fake_dds, out=b), b)))
        th.start()
        threads.append(th)
    for th in threads:
        th.join(timeout=30)
    return {n: (code, json.loads((tmp_path / f"{n}.json").read_text()), buf.getvalue())
            for n, (code, buf) in results.items()}


BASE = ["--edges", "2", "--duration", "2.5", "--set", "EntityPicture.instances=20",
        "--set", "CentralCommand.at_sec=[1.0]", "--set", "CentralCommand.count=5"]


def test_hub_and_edges_exchange_data(fake_dds, tmp_path, monkeypatch):
    res = _run_nodes(fake_dds, tmp_path, [
        ["--role", "hub", *BASE],
        ["--role", "edge", "--node-id", "1", *BASE],
        ["--role", "edge", "--node-id", "2", *BASE],
    ], monkeypatch)
    hub, e1, e2 = res["hub"][1], res["edge1"][1], res["edge2"][1]
    for code, summary, _ in res.values():
        assert code == 0, summary["errors"]
        assert summary["all_matched_s"] is not None and summary["discovery_s"] >= 0
    assert hub["node"] == "Central_Node" and e2["node"] == "Edge_2"
    assert hub["matched"]["w:EntityPicture"]["count"] == 2 and hub["matched"]["r:UnitStatus"]["count"] == 2
    assert e1["matched"]["r:EntityPicture"]["count"] == 1
    # every edge got (nearly) everything the hub sent: no filter
    sent = hub["sent"]["EntityPicture"]
    assert sent > 100
    for e in (e1, e2):
        assert e["received"]["EntityPicture"] >= sent - 40  # last samples may be in flight at the stop
        assert e["missing"]["EntityPicture"] == 0
        assert e["received"]["CentralCommand"] == 5
        assert e["latency_ms"]["EntityPicture"]["p99"] is not None
        assert e["sent"]["UnitStatus"] >= 1
    assert hub["received"]["UnitStatus"] >= 2
    assert hub["sent"]["CentralCommand"] == 5 and hub["target_sent"]["CentralCommand"] == 5
    assert hub["cpu_pct"]["avg"] is not None
    assert "edge nodes reporting: 2/2" in res["hub"][2]
    assert hub["liveliness_events"] and hub["liveliness_events"][-1]["alive"] == 2


def test_content_filter_splits_the_picture_by_sector(fake_dds, tmp_path, monkeypatch):
    res = _run_nodes(fake_dds, tmp_path, [
        ["--role", "hub", *BASE],
        ["--role", "edge", "--node-id", "1", *BASE, "--enable-cft"],
        ["--role", "edge", "--node-id", "2", *BASE, "--enable-cft"],
    ], monkeypatch)
    hub, e1, e2 = res["hub"][1], res["edge1"][1], res["edge2"][1]
    sent = hub["sent"]["EntityPicture"]
    got = e1["received"]["EntityPicture"] + e2["received"]["EntityPicture"]
    assert 0 < e1["received"]["EntityPicture"] < sent and 0 < e2["received"]["EntityPicture"] < sent
    assert sent - 40 <= got <= sent  # the two sectors split the area: each sample reaches exactly one edge
    assert e1["content_filters"]["EntityPicture"]["parameters"] == ["0", "500"]
    assert e2["content_filters"]["EntityPicture"]["parameters"] == ["500", "1000"]
    assert e1["missing_includes_filtered"]["EntityPicture"] is True


def test_phase_switches_qos_live(fake_dds, tmp_path, monkeypatch):
    scen = json.loads(SCENARIO.read_text())
    scen["phases"] = [{"at_sec": 1.2, "label": "optimized", "enable_cft": True,
                       "stream_qos": {"EntityPicture": "QoS_HighRate_Batched_Compressed"}}]
    scen["xml_files"] = [str((KIT / "scenarios" / f).resolve()) for f in scen["xml_files"]]
    p = tmp_path / "phased.json"
    p.write_text(json.dumps(scen))
    monkeypatch.setattr(R, "DEFAULT_SCENARIO", p)
    res = _run_nodes(fake_dds, tmp_path, [
        ["--role", "hub", *BASE, "--scenario", str(p)],
        ["--role", "edge", "--node-id", "1", *BASE, "--scenario", str(p)],
    ], monkeypatch)
    hub, e1 = res["hub"][1], res["edge1"][1]
    assert [ph["label"] for ph in hub["phases"]] == ["optimized"]
    assert hub["phases"][0]["changed"] == ["writer EntityPicture"]
    assert e1["phases"][0]["changed"] == ["reader EntityPicture"]
    assert hub["stream_qos"]["EntityPicture"] == "Connext77_Benchmark_Lib::QoS_HighRate_Batched_Compressed"
    assert e1["content_filters"]["EntityPicture"]["parameters"] == ["0", "500"]  # edge 1 of 2: the west half
    assert e1["received"]["EntityPicture"] > 0 and e1["matched"]["r:EntityPicture"]["count"] == 1
    assert "PHASE optimized" in res["edge1"][2]


def test_original_pub_sub_roles(fake_dds, tmp_path, monkeypatch):
    scen = KIT / "scenarios" / "scenario_pubsub.json"
    args = ["--duration", "2", "--set", "EntityPicture.instances=10", "--set", "CentralCommand.at_sec=[0.5]"]
    res = _run_nodes(fake_dds, tmp_path, [
        ["--role", "pub", "--scenario", str(scen), *args],
        ["--role", "sub", "--scenario", str(scen), "--enable-cft", *args],
    ], monkeypatch)
    pub, sub = res["pub"][1], res["sub"][1]
    assert set(pub["sent"]) == {"EntityPicture", "UnitStatus", "CentralCommand"} and not pub["received"]
    assert set(sub["received"]) == {"EntityPicture", "UnitStatus", "CentralCommand"} and not sub["sent"]
    assert sub["received"]["EntityPicture"] > 0  # static pos_x=250 passes the plan's filter
    assert sub["received"]["CentralCommand"] == 10
    assert pub["participant_qos"] == ["Connext77_Benchmark_Lib::Disc_1_Dynamic_Baseline"]
