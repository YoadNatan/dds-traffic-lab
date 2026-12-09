"""The three load levels in examples/load_levels: they load, they share one matrix
and the same topics (so their reports compare), each level is heavier than the one
before it, and the real Connext parser accepts their XML."""
from pathlib import Path

import pytest
from conftest import have_rti

from ddslab.calc import calculate
from ddslab.gen_xml import validate_with_connext, write_run_files
from ddslab.matrix import load_matrix
from ddslab.model import load_model
from ddslab.plan import build_plan

EX = Path(__file__).resolve().parent.parent / "examples" / "load_levels"
LEVELS = ("small", "medium", "large")


@pytest.fixture(scope="module")
def levels():
    out = {}
    for name in LEVELS:
        model = load_model(EX / f"{name}.yaml")
        out[name] = (model, load_matrix(EX / "matrix.yaml", model))
    return out


def test_levels_share_topics_and_matrix(levels):
    topics = {name: sorted(m.topics) for name, (m, _) in levels.items()}
    assert topics["small"] == topics["medium"] == topics["large"] == ["Commands", "Imagery", "Status", "Tracks"]
    for model, matrix in levels.values():
        assert [v.name for v in matrix.variants] == ["static", "dynamic"]
        assert [v.discovery for v in matrix.variants] == ["static", "sdp"]
        assert matrix.late_joiner.role == "edge"
        assert matrix.start_spread_ms == 0
        assert len(matrix.runs(model)) == 2
    assert [levels[n][0].counts()["edge"] for n in LEVELS] == [4, 8, 16]
    assert len({levels[n][0].domain_id for n in LEVELS}) == 3


def test_each_level_is_heavier(levels):
    res = {n: calculate(m, mx.variants[0], late_join_role="edge") for n, (m, mx) in levels.items()}
    for key in (lambda r: r.total_steady_per_s.pkts, lambda r: r.total_steady_per_s.link_mbps,
                lambda r: r.discovery.startup.link_bytes, lambda r: r.late_join.total.link_bytes):
        values = [key(res[n]) for n in LEVELS]
        assert values == sorted(values) and len(set(values)) == 3, values


@pytest.mark.skipif(not have_rti(), reason="rti.connext not installed")
@pytest.mark.parametrize("name", LEVELS)
def test_connext_parser_accepts_levels(levels, name, tmp_path):
    model, matrix = levels[name]
    for run in matrix.runs(model):
        plan = build_plan(model, matrix, run)
        files = write_run_files(plan, tmp_path / run.run_id)
        assert validate_with_connext(files["xml"], plan) == []
