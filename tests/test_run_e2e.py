"""End to end: `run_matrix` generates files, launches real node processes
(`python -m ddslab node`) and analyzes and reports, with the fake
rti.connextdds (tests/fakedds) on PYTHONPATH instead of RTI Connext. The fake
only connects nodes inside one process, so every node shares one process."""
import os
import threading
from http.server import ThreadingHTTPServer

import pytest
import yaml

import ddslab.orchestrate as orch
from conftest import FAKE_DIR
from ddslab.agent import AgentState, make_handler
from ddslab.util import read_json

MODEL = {
    "system": {"name": "e2e", "domain_id": 9},
    "roles": {"sensor": 3, "station": 2},
    "topics": {
        "Track": {"payload_bytes": 100, "instances": 2, "rate_hz": 10, "publishers": ["sensor"],
                  "subscribers": ["station"], "reliability": "best_effort"},
        "Order": {"payload_bytes": 40, "instances": 1, "rate_hz": 5, "publishers": ["station"],
                  "subscribers": ["sensor"], "reliability": "reliable", "durability": "transient_local"},
    },
    "network": {"budgets_mbps": [1]},
}
MATRIX = {"duration_sec": 2, "warmup_sec": 0.5, "linger_sec": 0.5, "nodes_per_process": 50, "capture": False,
          "variants": [{"name": "baseline"}, {"name": "batching", "batching": {"max_bytes": 2048, "flush_ms": 5}}]}


def _files(tmp_path, matrix):
    mp, xp = tmp_path / "model.yaml", tmp_path / "matrix.yaml"
    mp.write_text(yaml.safe_dump(MODEL), encoding="utf-8")
    xp.write_text(yaml.safe_dump(matrix), encoding="utf-8")
    return str(mp), str(xp)


@pytest.fixture
def fake_env(monkeypatch):
    monkeypatch.setattr(orch, "have_rti", lambda: True)
    monkeypatch.setattr(orch, "validate_with_connext", lambda xml, plan: [])
    monkeypatch.setattr(orch, "_prep_seconds", lambda plan, distributed: 1.5)
    monkeypatch.setenv("PYTHONPATH", str(FAKE_DIR) + (os.pathsep + os.environ["PYTHONPATH"]
                                                      if os.environ.get("PYTHONPATH") else ""))


def _check_results(out, run_ids):
    for rid in run_ids:
        rd = out / "runs" / rid
        m = read_json(rd / "metrics.json")
        assert m is not None, rid
        s = m["startup"]
        assert s["nodes_matched"] == s["nodes"] == 5, rid
        d = m["delivery"]
        # 3 sensors x 20/s and 2 stations x 5/s for 2 s; every station gets every sensor's samples
        assert d["Track"]["sent"] == pytest.approx(3 * 20 * 2, abs=6), rid
        assert d["Track"]["received"] == pytest.approx(2 * d["Track"]["sent"], abs=6), rid
        assert d["Order"]["received"] == pytest.approx(3 * d["Order"]["sent"], abs=6), rid
        assert d["Track"]["lost"] == 0
        assert read_json(rd / "execution.json")["hosts"]
    html = (out / "report.html").read_text(encoding="utf-8")
    for rid in run_ids:
        assert rid in html


def test_local_run(tmp_path, fake_env):
    mp, xp = _files(tmp_path, MATRIX)
    out = tmp_path / "results"
    assert orch.run_matrix(mp, xp, str(out)) == 0
    _check_results(out, ["baseline", "batching"])
    assert read_json(out / "experiment.json")["runs"] == ["baseline", "batching"]
    assert (out / "traffic_model.yaml").exists() and (out / "matrix.yaml").exists()


def test_dry_run_and_only(tmp_path, fake_env):
    mp, xp = _files(tmp_path, MATRIX)
    out = tmp_path / "dry"
    assert orch.run_matrix(mp, xp, str(out), only=["batch*"], dry_run=True) == 0
    assert (out / "runs" / "batching" / "ddslab.xml").exists()
    assert not (out / "runs" / "baseline").exists()
    assert not (out / "runs" / "batching" / "run.json").exists()


def test_run_through_an_agent(tmp_path, fake_env):
    work = tmp_path / "agent_work"
    work.mkdir()
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(AgentState(work, "tok")))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        mx = dict(MATRIX, variants=[{"name": "baseline"}],
                  hosts=[{"name": "lab1", "agent": f"http://127.0.0.1:{httpd.server_address[1]}"}])
        mp, xp = _files(tmp_path, mx)
        out = tmp_path / "results"
        assert orch.run_matrix(mp, xp, str(out), token="tok") == 0
    finally:
        httpd.shutdown()
        httpd.server_close()
    _check_results(out, ["baseline"])
    # the node outputs came back from the agent's folder
    assert (out / "runs" / "baseline" / "nodes" / "sensor_1" / "summary.json").exists()
    assert (work / "baseline" / "nodes" / "sensor_1" / "summary.json").exists()
