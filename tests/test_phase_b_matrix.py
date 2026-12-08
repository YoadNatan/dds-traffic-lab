"""The matrix settings added for the plan's phase A/B (compression, positive ACKs,
time-based filter, deadline and liveliness, participant liveliness, transports,
Cloud Discovery Service, payload contents, per-topic overrides): parsing, the
generated XML, the real 7.7 parser's view of it, the node and the report."""
import threading
import time
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
from conftest import have_rti

from ddslab.gen_xml import build_xml, validate_with_connext, write_run_files
from ddslab.matrix import MatrixError, load_matrix, parse_matrix, variant_from_dict
from ddslab.model import load_model, parse_model
from ddslab.node import Node
from ddslab.plan import build_plan
from ddslab.util import read_json, write_json

EX = Path(__file__).resolve().parent.parent / "examples" / "connext77_system"


@pytest.fixture(scope="module")
def system():
    return load_model(EX / "traffic_model.yaml")


def _plan(model, variant: dict, **matrix):
    m = parse_matrix(dict({"duration_sec": 20, "warmup_sec": 5, "variants": [variant]}, **matrix), model)
    return build_plan(model, m, m.runs(model)[0])


def _topic(root, name):
    return next(p for p in root.iter("qos_profile") if p.get("name") == f"topic_{name}")


def test_example_matrices_load(system):
    a = load_matrix(EX / "matrix_phase_a.yaml", system)
    assert [v.discovery for v in a.variants] == ["sdp", "sdp", "cds", "sdp2", "static"]
    assert len(a.runs(system)) == 5 * 4
    b = load_matrix(EX / "matrix_phase_b.yaml", system)
    assert len(b.variants) == 15 and len(b.runs(system)) == 30
    opt = next(v for v in b.variants if v.name == "optimized")
    assert opt.topics["EntityPicture"]["compression"].algorithm == "LZ4"
    assert opt.topics["EntityPicture"]["compression"].threshold == 1024


def test_topic_overrides_and_effective_settings(system):
    p = _plan(system, {"name": "v", "reliability": "reliable", "compression": "zlib", "deadline_ms": 4000,
                       "topics": {"EntityPicture": {"reliability": "best_effort", "compression": False,
                                                    "batching": True, "time_based_filter_ms": 250},
                                  "UnitStatus": {"disable_positive_acks": True, "history_depth": "all"}}})
    s = p["topic_settings"]
    assert s["EntityPicture"]["reliability"] == "best_effort" and s["EntityPicture"]["compression"] is None
    assert s["EntityPicture"]["batching"] == {"max_bytes": 8192, "flush_ms": 10.0}
    assert s["EntityPicture"]["time_based_filter_ms"] == 250 and s["EntityPicture"]["deadline_ms"] == 4000
    assert s["UnitStatus"]["reliability"] == "reliable"
    assert s["UnitStatus"]["compression"] == {"algorithm": "ZLIB", "threshold": 1024}
    assert s["UnitStatus"]["disable_positive_acks"] and s["UnitStatus"]["history_depth"] == "all"
    assert s["CentralCommand"]["batching"] is None and not s["CentralCommand"]["disable_positive_acks"]
    # plan.json round trip keeps everything
    v = variant_from_dict(p["variant"])
    assert v.to_dict() == p["variant"]
    assert "EntityPicture: time-based filter 250ms" in v.features() and "compression ZLIB >=1024B" in v.features()
    assert v.unmodeled() == ["compression", "time-based filter", "disable_positive_acks"]


def test_generated_xml_carries_the_settings(system):
    p = _plan(system, {"name": "v", "transport": "shmem_udpv4", "participant_liveliness": {"assert_sec": 2, "lease_sec": 6},
                       "topics": {"EntityPicture": {"compression": {"algorithm": "BZIP2", "threshold": 0},
                                                    "time_based_filter_ms": 500},
                                  "UnitStatus": {"disable_positive_acks": True, "deadline_ms": 3000,
                                                 "liveliness_lease_ms": 5000}}})
    root = ET.fromstring(build_xml(p))
    assert root.find(".//transport_builtin/mask").text == "SHMEM|UDPv4"
    dc = root.find(".//qos_profile[@name='participant_base']//discovery_config")
    assert dc.find("participant_liveliness_assert_period/sec").text == "2"
    assert dc.find("participant_liveliness_lease_duration/sec").text == "6"
    ep = _topic(root, "EntityPicture")
    assert ep.find("datawriter_qos/representation/compression_settings/compression_ids").text == "BZIP2"
    assert ep.find("datawriter_qos/representation/compression_settings/writer_compression_threshold").text == "0"
    assert ep.find("datareader_qos/time_based_filter/minimum_separation/nanosec").text == "500000000"
    st = _topic(root, "UnitStatus")
    for side in ("datawriter_qos", "datareader_qos"):
        assert st.find(f"{side}/protocol/disable_positive_acks").text == "true"
        assert st.find(f"{side}/deadline/period/sec").text == "3"
        assert st.find(f"{side}/liveliness/lease_duration/sec").text == "5"
        assert len(st.findall(f"{side}/protocol")) == 1  # one protocol element with the object id
    assert _topic(root, "CentralCommand").find(".//representation") is None


def test_cds_discovery_peers(system):
    p = _plan(system, {"name": "cds", "discovery": "cds", "cds_address": "10.1.2.3"})
    assert p["discovery"]["initial_peers"] == ["rtps@udpv4://10.1.2.3:7400"]
    assert p["discovery"]["multicast_receive_addresses"] == []
    root = ET.fromstring(build_xml(p))
    assert root.find(".//builtin_discovery_plugins").text == "SDP"
    assert [e.text for e in root.find(".//initial_peers")] == ["rtps@udpv4://10.1.2.3:7400"]


@pytest.mark.parametrize("bad,needle", [
    ({"compression": "SNAPPY"}, "compression.algorithm"),
    ({"compression": {"algorithm": "LZ4", "level": 3}}, "unknown"),
    ({"transport": "tcp"}, "transport"),
    ({"payload_fill": "noise"}, "payload_fill"),
    ({"participant_liveliness": {"assert_sec": 10, "lease_sec": 5}}, "shorter than lease_sec"),
    ({"topics": {"Nope": {"deadline_ms": 1}}}, "unknown topic"),
    ({"topics": {"UnitStatus": {"discovery": "static"}}}, "unknown"),
    ({"disable_positive_acks": "yes"}, "true or false"),
    ({"discovery": "cds", "cds_address": "a b"}, "HOST:PORT"),
])
def test_bad_settings(system, bad, needle):
    with pytest.raises(MatrixError) as e:
        parse_matrix({"variants": [dict({"name": "v"}, **bad)]}, system)
    assert needle in str(e.value)


@pytest.mark.skipif(not have_rti(), reason="rti.connext not installed")
def test_real_parser_applies_every_example_run(tmp_path, system):
    """Every run of both example matrices: the XML loads in Connext 7.7 and every setting is applied."""
    for name in ("matrix_phase_a.yaml", "matrix_phase_b.yaml"):
        m = load_matrix(EX / name, system)
        for run in m.runs(system):
            if run.network.shaped or ("__edges_" in run.run_id and not run.run_id.endswith("edges_4")):
                continue  # same XML as their unshaped / smallest twin
            plan = build_plan(system, m, run)
            files = write_run_files(plan, tmp_path / run.run_id)
            assert validate_with_connext(files["xml"], plan) == [], run.run_id


@pytest.mark.skipif(not have_rti(), reason="rti.connext not installed")
def test_real_parser_catches_a_missing_setting(tmp_path, system):
    plan = _plan(system, {"name": "v", "topics": {"UnitStatus": {"deadline_ms": 3000}}})
    files = write_run_files(plan, tmp_path / "r")
    plan["topic_settings"]["UnitStatus"]["deadline_ms"] = 2000  # the plan now asks for something else
    plan["topic_settings"]["EntityPicture"]["compression"] = {"algorithm": "LZ4", "threshold": 1024}
    problems = validate_with_connext(files["xml"], plan)
    assert any("UnitStatus: writer deadline" in p for p in problems)
    assert any("EntityPicture: compression ids" in p for p in problems)


# ---------------------------------------------------------------- the node

MODEL = {
    "system": {"name": "fill_test", "domain_id": 8},
    "roles": {"a": 1, "b": 1},
    "topics": {"T": {"payload_bytes": 60, "instances": 1, "rate_hz": 20, "publishers": ["a"], "subscribers": ["b"]}},
}


def _node_run(tmp_path, dds, variant):
    model = parse_model(MODEL)
    matrix = parse_matrix({"duration_sec": 1.0, "warmup_sec": 0.1, "linger_sec": 0.2, "variants": [variant]}, model)
    plan = build_plan(model, matrix, matrix.runs(model)[0])
    run_dir = tmp_path / variant["name"]
    files = write_run_files(plan, run_dir)
    start = time.time() + 0.2
    write_json(run_dir / "run.json", {"start_epoch": start})
    prov = dds.QosProvider(str(files["xml"]))
    nodes = [Node(dds, n, plan, prov, run_dir, start, {}) for n in plan["nodes"]]
    seen = []
    orig = dds.DynamicData.DataWriter.write

    def spy(self, sample):
        seen.append(dict(sample).get("pad"))
        return orig(self, sample)

    dds.DynamicData.DataWriter.write = spy
    try:
        ths = [threading.Thread(target=n.run) for n in nodes]
        for t in ths:
            t.start()
        for t in ths:
            t.join(timeout=10)
    finally:
        dds.DynamicData.DataWriter.write = orig
    return plan, nodes, seen, {n.name: read_json(run_dir / "nodes" / n.name / "summary.json") for n in nodes}


def test_node_payload_fill_cpu_and_static_property(tmp_path, fake_dds):
    _, _, seen, s = _node_run(tmp_path, fake_dds, {"name": "zeros"})
    assert seen and all(p is None for p in seen)  # pad left as allocated: zeros
    assert s["a_1"]["payload_fill"] == "zeros" and s["a_1"]["process_cpu_pct"] >= 0
    _, _, seen, _ = _node_run(tmp_path, fake_dds, {"name": "text", "payload_fill": "text"})
    pads = [p for p in seen if p is not None]
    assert pads and all(len(p) == 60 - 20 for p in pads) and len(set(pads)) > 1
    assert set(b"".join(pads)) <= set(b"0123456789 .,:-ABCDEFGHIJKLMNOPQRSTUVWXYZ")
    _, _, seen, _ = _node_run(tmp_path, fake_dds, {"name": "random", "payload_fill": "random"})
    assert len(set(b"".join(p for p in seen if p))) > 100  # all byte values
    plan, nodes, _, s = _node_run(tmp_path, fake_dds, {"name": "static", "discovery": "static"})
    q = nodes[0].participant.qos
    assert Path(q.property["dds.discovery.endpoint.lbediscovery.config_file"]).parts[-2:] == ("static", "ddslab.xml")
    assert all(x["errors"] == [] for x in s.values())
