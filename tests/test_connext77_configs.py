"""connext77/gen_configs.py: the static endpoint discovery XML (DPSE) and the
Cloud Discovery Service configuration. The static file must describe every node
with the names, rtps_object_ids and QoS profiles the runner itself uses; with
rti.connext installed it is loaded in the real 7.7 parser."""
import io
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
from conftest import have_rti

KIT = Path(__file__).resolve().parent.parent / "connext77"
if str(KIT) not in sys.path:
    sys.path.insert(0, str(KIT))

import dds_generic_runner as R  # noqa: E402
import gen_configs as G  # noqa: E402

SCENARIO = KIT / "scenarios" / "scenario.json"
PUBSUB = KIT / "scenarios" / "scenario_pubsub.json"


def _generate(tmp_path, *args) -> tuple[int, Path]:
    out = tmp_path / "StaticEndpoints.xml"
    code = G.main(["static", *args, "--out", str(out)])
    return code, out


def _participants(path: Path) -> dict:
    """{participant: {"w": {topic: (profile, id)}, "r": {topic: (profile, id, filter params)}}}"""
    root = ET.parse(path).getroot()
    out = {}
    for p in root.iter("domain_participant"):
        ends = {"w": {}, "r": {}}
        for w in p.iter("data_writer"):
            q = w.find("datawriter_qos")
            ends["w"][w.get("topic_ref")] = (q.get("base_name"), int(q.find("protocol/rtps_object_id").text))
        for r in p.iter("data_reader"):
            q = r.find("datareader_qos")
            params = [e.text for e in r.findall("content_filter/expression_parameters/element")]
            ends["r"][r.get("topic_ref")] = (q.get("base_name"), int(q.find("protocol/rtps_object_id").text), params)
        out[p.get("name")] = ends
    return out


def test_static_file_describes_every_node_as_the_runner_runs_it(tmp_path):
    code, out = _generate(tmp_path, "--edges", "3")
    assert code == 0
    parts = _participants(out)
    assert list(parts) == ["Central_Node", "Edge_1", "Edge_2", "Edge_3"]
    lib = "Connext77_Benchmark_Lib"
    hub = parts["Central_Node"]
    assert hub["w"] == {"EntityPicture": (f"{lib}::QoS_HighRate_Baseline", 0x100000),
                        "CentralCommand": (f"{lib}::QoS_Command_Reliable", 0x100002)}
    assert hub["r"] == {"UnitStatus": (f"{lib}::QoS_Status_Reliable", 0x200001, [])}
    for k in (1, 2, 3):
        e = parts[f"Edge_{k}"]
        assert e["w"] == {"UnitStatus": (f"{lib}::QoS_Status_Reliable", 0x100001)}
        assert set(e["r"]) == {"EntityPicture", "CentralCommand"}
    # the ids are the runner's own
    cfg = R.load_scenario(SCENARIO)
    for s in cfg["streams"]:
        assert R.writer_object_id(s) == 0x100000 + s["index"] and R.reader_object_id(s) == 0x200000 + s["index"]
        assert R.writer_entity_id(s) == (0x100000 + s["index"]) * 256 + 2


def test_static_file_is_self_contained(tmp_path):
    _, out = _generate(tmp_path, "--edges", "2")
    root = ET.parse(out).getroot()
    tags = [c.tag for c in root if isinstance(c.tag, str)]
    assert tags == ["types", "qos_library", "domain_library", "domain_participant_library"]
    src_profiles = [p.get("name") for p in ET.parse(KIT / "xml" / "USER_QOS_PROFILES.xml").getroot().iter("qos_profile")]
    assert [p.get("name") for p in root.iter("qos_profile")] == src_profiles
    dom = root.find("domain_library/domain")
    assert dom.get("domain_id") == "10"
    assert {t.get("name"): t.get("register_type_ref") for t in dom.findall("topic")} == {
        "EntityPicture": "GenericDemo::EntitySample", "UnitStatus": "GenericDemo::UnitStatusSample",
        "CentralCommand": "GenericDemo::CommandSample"}
    text = out.read_text()
    assert "--" not in text[text.index("<!--") + 4:text.index("-->")]  # the header comment stays valid XML


def test_static_file_follows_stream_qos_sets_and_filters(tmp_path):
    _, out = _generate(tmp_path, "--edges", "2", "--hubs", "2", "--enable-cft", "--domain", "33",
                       "--stream-qos", "EntityPicture=QoS_HighRate_Batched_Compressed")
    parts = _participants(out)
    assert list(parts) == ["Central_Node", "Central_Node_2", "Edge_1", "Edge_2"]
    prof = "Connext77_Benchmark_Lib::QoS_HighRate_Batched_Compressed"
    assert parts["Central_Node_2"]["w"]["EntityPicture"][0] == prof
    assert parts["Edge_1"]["r"]["EntityPicture"] == (prof, 0x200000, ["0", "500"])
    assert parts["Edge_2"]["r"]["EntityPicture"] == (prof, 0x200000, ["500", "1000"])
    assert parts["Edge_2"]["r"]["CentralCommand"][2] == []  # no filter on that stream
    assert ET.parse(out).getroot().find("domain_library/domain").get("domain_id") == "33"


def test_static_file_for_the_plans_pub_sub_scenario(tmp_path):
    _, out = _generate(tmp_path, "--scenario", str(PUBSUB))
    parts = _participants(out)
    assert list(parts) == ["Node_pub_1", "Node_sub_1"]
    assert set(parts["Node_pub_1"]["w"]) == {"EntityPicture", "UnitStatus", "CentralCommand"}
    assert not parts["Node_pub_1"]["r"] and not parts["Node_sub_1"]["w"]
    assert parts["Node_sub_1"]["r"]["UnitStatus"][0] == "Connext77_Benchmark_Lib::QoS_Status_Reliable_LowACK"


def test_unknown_topic_is_an_error(tmp_path, capsys):
    code, _ = _generate(tmp_path, "--stream-qos", "Nope=QoS_HighRate_Batched")
    assert code == 2 and "unknown topic" in capsys.readouterr().err


def test_cds_configuration(tmp_path):
    out = tmp_path / "cds.xml"
    assert G.main(["cds", "--port", "7600", "--out", str(out)]) == 0
    root = ET.parse(out).getroot()
    cds = root.find("cloud_discovery_service")
    assert cds.get("name") == "Connext77_CDS"
    assert cds.find("transport/element/alias").text == "builtin.udpv4"
    assert cds.find("transport/element/receive_port").text == "7600"
    assert R.peers_list(None, "10.0.0.5:7600") == ["rtps@udpv4://10.0.0.5:7600"]


# ---------------------------------------------------------------- the real 7.7 parser

@pytest.mark.skipif(not have_rti(), reason="rti.connext not installed")
def test_real_parser_accepts_the_generated_files(tmp_path):
    for args in (["--edges", "4", "--enable-cft"], ["--scenario", str(PUBSUB), "--enable-cft"],
                 ["--edges", "2", "--stream-qos", "QoS_Status_KeepAll"]):
        code, out = _generate(tmp_path, *args)
        assert code == 0 and G.check_with_connext(out) == "ok"
    bad = tmp_path / "bad.xml"
    bad.write_text(out.read_text().replace('topic_ref="UnitStatus"', 'topic_ref="NoSuchTopic"', 1))
    with pytest.raises(RuntimeError, match="rejected"):
        G.check_with_connext(bad)


@pytest.mark.skipif(not have_rti(), reason="rti.connext not installed")
def test_real_api_runner_qos_with_the_static_file(tmp_path):
    import rti.connextdds as dds
    _, out = _generate(tmp_path, "--edges", "2")
    cfg = R.load_scenario(SCENARIO)
    prov, prof = R.make_provider(dds, [str(out)], [R.qualify(p, cfg) for p in ("Disc_5_Static_DPSE", "Liveliness_Tuned")])
    pq = R.participant_qos(dds, prov, prof, "Edge_1", None, str(out))
    assert R.uses_dpse(pq) is True
    assert pq.property.get(R.STATIC_CONFIG_PROPERTY) == str(out)
    assert pq.discovery_config.participant_liveliness_lease_duration.sec == 6
    base = R.participant_qos(dds, prov, None, "Edge_1", None)
    assert R.uses_dpse(base) is False and not base.property.exists(R.STATIC_CONFIG_PROPERTY)
    assert prov.type("GenericDemo::EntitySample").name == "GenericDemo::EntitySample"


# ---------------------------------------------------------------- whole runs against the fake

def test_fake_run_with_static_endpoints(fake_dds, tmp_path, monkeypatch):
    monkeypatch.setenv("NDDS_QOS_PROFILES", "")
    monkeypatch.setattr(R, "LINGER_SEC", 0.2)
    _, xml = _generate(tmp_path, "--edges", "1")
    import threading
    import time
    start = time.time() + 0.3
    common = ["--edges", "1", "--duration", "1.5", "--participant-qos", "Disc_5_Static_DPSE",
              "--static-endpoints", str(xml), "--start-at", str(start), "--set", "EntityPicture.instances=10",
              "--set", "CentralCommand.at_sec=[0.5]"]
    bufs, codes = {}, {}

    def run(name, argv):
        bufs[name] = io.StringIO()
        codes[name] = R.main(argv + ["--json-out", str(tmp_path / f"{name}.json")], dds=fake_dds, out=bufs[name])

    ths = [threading.Thread(target=run, args=("hub", ["--role", "hub", *common])),
           threading.Thread(target=run, args=("edge", ["--role", "edge", "--node-id", "1", *common]))]
    for t in ths:
        t.start()
    for t in ths:
        t.join(timeout=20)
    assert codes == {"hub": 0, "edge": 0}
    import json
    edge = json.loads((tmp_path / "edge.json").read_text())
    assert edge["received"]["EntityPicture"] > 0 and edge["received"]["CentralCommand"] == 10
    assert "WARNING" not in bufs["edge"].getvalue()
    import os
    assert os.environ["NDDS_QOS_PROFILES"] == str(xml.resolve())


def test_runner_warns_when_static_file_and_profile_disagree(fake_dds, tmp_path, monkeypatch):
    monkeypatch.setenv("NDDS_QOS_PROFILES", "")
    monkeypatch.setattr(R, "LINGER_SEC", 0.1)
    _, xml = _generate(tmp_path, "--edges", "1")
    buf = io.StringIO()
    R.main(["--role", "hub", "--edges", "1", "--duration", "0.3", "--static-endpoints", str(xml)], dds=fake_dds, out=buf)
    assert "does not enable DPSE" in buf.getvalue()
    buf = io.StringIO()
    R.main(["--role", "hub", "--edges", "1", "--duration", "0.3", "--participant-qos", "Disc_5_Static_DPSE"],
           dds=fake_dds, out=buf)
    assert "DPSE without --static-endpoints" in buf.getvalue()
    assert R.main(["--role", "hub", "--static-endpoints", str(tmp_path / "missing.xml")], dds=fake_dds) == 2
