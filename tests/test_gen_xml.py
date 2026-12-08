import xml.etree.ElementTree as ET

import pytest

from conftest import have_rti
from ddslab.gen_xml import build_xml, validate_with_connext, write_run_files
from ddslab.model import HEADER_BYTES
from ddslab.plan import build_plan


def _plans(model, matrix):
    return {r.run_id: build_plan(model, matrix, r) for r in matrix.runs(model)}


def test_xml_structure(template_model, template_matrix):
    plans = _plans(template_model, template_matrix)
    root = ET.fromstring(build_xml(plans["baseline"]))
    structs = {s.get("name"): s for s in root.iter("struct")}
    assert set(structs) == {"Status_T", "Command_T", "Event_T"}
    pad = [m for m in structs["Status_T"] if m.get("name") == "pad"][0]
    assert int(pad.get("arrayDimensions")) == 128 - HEADER_BYTES
    profiles = {p.get("name") for p in root.iter("qos_profile")}
    assert {"participant_base", "node_sensor_1", "node_display_late", "topic_Status"} <= profiles
    assert root.find(".//transport_builtin/mask").text == "UDPv4"
    assert root.find(".//discovery_config/builtin_discovery_plugins").text == "SDP"
    assert [e.text for e in root.find(".//initial_peers")] == ["16@builtin.udpv4://127.0.0.1"]
    ids = [int(e.text) for e in root.iter("rtps_object_id")]
    assert len(ids) == 6 and len(set(ids)) == 6
    assert root.find("domain_participant_library") is None
    assert root.find(".//batch") is None


def test_static_and_batching_variants(template_model, template_matrix):
    plans = _plans(template_model, template_matrix)
    st = ET.fromstring(build_xml(plans["static_discovery"]))
    assert st.find(".//builtin_discovery_plugins").text == "SPDP|DPSE"
    parts = st.findall("domain_participant_library/domain_participant")
    assert len(parts) == 17
    s1 = [p for p in parts if p.get("name") == "sensor_1"][0]
    assert sorted(w.get("topic_ref") for w in s1.iter("data_writer")) == ["Event", "Status"]
    b = ET.fromstring(build_xml(plans["batching"]))
    assert b.find(".//batch/enable").text == "true"
    assert b.find(".//batch/max_data_bytes").text == "8192"
    assert b.find(".//batch/max_flush_delay/nanosec").text == "10000000"


def test_raw_xml_snippets_are_injected(template_model):
    from ddslab.matrix import parse_matrix
    mx = parse_matrix({"variants": [{"name": "tuned",
                                     "writer_xml": "<writer_resource_limits><max_batches>4</max_batches></writer_resource_limits>"}]},
                      template_model)
    root = ET.fromstring(build_xml(build_plan(template_model, mx, mx.runs(template_model)[0])))
    assert root.find(".//datawriter_qos/writer_resource_limits/max_batches").text == "4"
    bad = parse_matrix({"variants": [{"name": "broken", "reader_xml": "<oops>"}]}, template_model)
    with pytest.raises(ValueError, match="invalid XML snippet"):
        build_xml(build_plan(template_model, bad, bad.runs(template_model)[0]))


@pytest.mark.skipif(not have_rti(), reason="rti.connextdds not installed")
def test_connext_parses_generated_xml(tmp_path, template_model, template_matrix):
    """The real Connext XML parser loads every variant (no license needed for QosProvider)."""
    for run_id, plan in _plans(template_model, template_matrix).items():
        files = write_run_files(plan, tmp_path / run_id)
        assert validate_with_connext(files["xml"], plan) == [], run_id
