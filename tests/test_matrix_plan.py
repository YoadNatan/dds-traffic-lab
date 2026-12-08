import pytest

from ddslab.matrix import MatrixError, parse_matrix
from ddslab.plan import MAX_PARTICIPANTS_PER_HOST, PlanError, build_plan, node_ports


def test_template_runs(template_model, template_matrix):
    runs = template_matrix.runs(template_model)
    assert [r.run_id for r in runs] == ["baseline", "batching", "static_discovery"]
    assert runs[1].variant.batching.max_bytes == 8192
    assert runs[2].variant.discovery == "static"


def test_plan_nodes_ports_and_expectations(template_model, template_matrix):
    run = template_matrix.runs(template_model)[0]
    plan = build_plan(template_model, template_matrix, run)
    nodes = {n["name"]: n for n in plan["nodes"]}
    assert len(nodes) == 17                                  # 10 + 2 + 4 + late display
    assert plan["discovery"]["initial_peers"] == ["16@builtin.udpv4://127.0.0.1"]
    # RTPS well-known ports: 7400 + 250*domain + 10/11 + 2*participant_id
    for n in nodes.values():
        assert n["ports"] == node_ports(10, n["participant_id"])
        assert n["ports"]["meta_unicast"] == 7400 + 250 * 10 + 10 + 2 * n["participant_id"]
    assert sorted(n["participant_id"] for n in nodes.values()) == list(range(17))
    s1 = nodes["sensor_1"]
    assert s1["writes"] == ["Status", "Event"] and s1["reads"] == ["Command"]
    assert s1["expect_writer_matches"] == {"Status": 6, "Event": 2}   # the late display is not expected
    assert s1["expect_reader_matches"] == {"Command": 2}
    late = nodes["display_late"]
    assert late["late"] and late["start_offset_sec"] == 30
    assert late["expect_reader_matches"] == {"Status": 10}
    assert len(late["expect_sources"]["Status"]) == 10
    # one process per node by default, the late joiner always alone
    assert len(plan["processes"]) == 17


def test_late_joiner_counts_itself():
    from ddslab.model import parse_model
    m = parse_model({"roles": {"peer": 3}, "topics": {"Chat": {
        "payload_bytes": 50, "rate_hz": 1, "publishers": ["peer"], "subscribers": ["peer"]}}})
    mx = parse_matrix({"duration_sec": 20, "warmup_sec": 2, "late_joiner": {"role": "peer", "at_sec": 5}}, m)
    plan = build_plan(m, mx, mx.runs(m)[0])
    nodes = {n["name"]: n for n in plan["nodes"]}
    # an initial peer expects the 3 initial peers (itself included: DDS matches local endpoints too)
    assert nodes["peer_1"]["expect_writer_matches"] == {"Chat": 3}
    # the late peer expects the initial ones plus itself
    assert nodes["peer_late"]["expect_writer_matches"] == {"Chat": 4}
    assert nodes["peer_late"]["expect_reader_matches"] == {"Chat": 4}


def test_too_many_participants_per_host(template_model):
    mx = parse_matrix({"scales": [{"name": "huge", "counts": {"sensor": MAX_PARTICIPANTS_PER_HOST}}]},
                      template_model)
    with pytest.raises(PlanError, match="port range"):
        build_plan(template_model, mx, mx.runs(template_model)[0])


def test_hosts_round_robin_and_ids(template_model):
    mx = parse_matrix({
        "hosts": [{"name": "a", "address": "10.0.0.1", "agent": "http://10.0.0.1:7788", "roles": ["sensor"]},
                  {"name": "b", "address": "10.0.0.2", "agent": "http://10.0.0.2:7788"}],
        "nodes_per_process": 4,
    }, template_model)
    plan = build_plan(template_model, mx, mx.runs(template_model)[0])
    on_a = [n for n in plan["nodes"] if n["host"] == "a"]
    on_b = [n for n in plan["nodes"] if n["host"] == "b"]
    assert len(on_a) == 5 and len(on_b) == 11                # sensors alternate a/b; others only b
    assert sorted(n["participant_id"] for n in on_b) == list(range(11))
    assert set(plan["discovery"]["initial_peers"]) == {"4@builtin.udpv4://10.0.0.1", "10@builtin.udpv4://10.0.0.2"}
    assert all(len(p["nodes"]) <= 4 for p in plan["processes"])
    assert sum(len(p["nodes"]) for p in plan["processes"]) == 16


def test_scale_names_and_net_in_run_id(template_model):
    mx = parse_matrix({"scales": [{"name": "s", "counts": {"sensor": 2}}, {"name": "x2", "factor": 2}],
                       "networks": [{"name": "radio", "rate_mbit": 2, "delay_ms": 20}]}, template_model)
    runs = mx.runs(template_model)
    assert [r.run_id for r in runs] == ["baseline__s__radio", "baseline__x2__radio"]
    assert runs[0].counts == {"sensor": 2, "controller": 2, "display": 4}
    assert runs[1].counts == {"sensor": 20, "controller": 4, "display": 8}


@pytest.mark.parametrize("bad,needle", [
    ({"variants": [{"name": ".."}]}, "start with a letter or digit"),
    ({"variants": [{"name": "a__b"}]}, "no '__'"),
    ({"variants": [{"name": "v", "discovery": "magic"}]}, "discovery"),
    ({"warmup_sec": 100, "duration_sec": 50}, "warmup_sec"),
    ({"late_joiner": {"role": "nobody", "at_sec": 5}}, "late_joiner.role"),
    ({"networks": [{"name": "n", "jitter_ms": 5}]}, "needs delay_ms"),
    ({"hosts": [{"name": "a"}, {"name": "b"}]}, "only one host may run without an agent"),
    ({"hosts": [{"name": "a", "agent": "ftp://x"}]}, "http://"),
    ({"variantz": []}, "did you mean 'variants'"),
])
def test_matrix_errors(template_model, bad, needle):
    with pytest.raises(MatrixError) as e:
        parse_matrix(bad, template_model)
    assert needle in "\n".join(e.value.errors)
