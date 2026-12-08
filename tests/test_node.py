"""The node runner against the in-process fake of rti.connextdds (tests/fakedds):
matching, periodic and burst publishing, late joiner, loss and summaries."""
import threading
import time

import pytest

from ddslab.gen_xml import write_run_files
from ddslab.matrix import parse_matrix
from ddslab.model import parse_model
from ddslab.node import Node
from ddslab.plan import build_plan
from ddslab.util import read_json, read_jsonl, write_json

MODEL = {
    "system": {"name": "node_test", "domain_id": 7},
    "roles": {"sensor": 2, "station": 1},
    "topics": {
        "Track": {"payload_bytes": 60, "instances": 2, "rate_hz": 20, "publishers": ["sensor"],
                  "subscribers": ["station"], "reliability": "best_effort"},
        "Alarm": {"payload_bytes": 40, "pattern": "burst", "instances": 5,
                  "burst": {"count": 5, "interval_ms": 10, "at_sec": [0.3, 1.2]},
                  "publishers": ["sensor"], "subscribers": ["station"], "reliability": "reliable", "history_depth": 5},
        "Order": {"payload_bytes": 30, "instances": 1, "rate_hz": 10, "publishers": ["station"],
                  "subscribers": ["sensor"], "reliability": "reliable", "durability": "transient_local"},
    },
}
MATRIX = {"duration_sec": 1.6, "warmup_sec": 0.2, "linger_sec": 0.3, "late_joiner": {"role": "station", "at_sec": 0.8}}


def _run(tmp_path, dds):
    model = parse_model(MODEL)
    matrix = parse_matrix(MATRIX, model)
    plan = build_plan(model, matrix, matrix.runs(model)[0])
    run_dir = tmp_path / "run"
    files = write_run_files(plan, run_dir)
    start = time.time() + 0.3
    write_json(run_dir / "run.json", {"start_epoch": start, "host_offsets": {"local": 0.0}})
    prov = dds.QosProvider(str(files["xml"]))
    nodes = [Node(dds, n, plan, prov, run_dir, start, {"local": 0.0}) for n in plan["nodes"]]
    threads = [threading.Thread(target=n.run) for n in nodes]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=20)
    assert not any(t.is_alive() for t in threads)
    return run_dir, {n.name: read_json(run_dir / "nodes" / n.name / "summary.json") for n in nodes}


def test_nodes_publish_match_and_report(tmp_path, fake_dds):
    run_dir, s = _run(tmp_path, fake_dds)
    assert set(s) == {"sensor_1", "sensor_2", "station_1", "station_late"}
    for name, x in s.items():
        assert x["errors"] == [], name
        assert x["all_matched_s"] is not None and x["all_matched_s"] < 0.5, name
    # periodic: 2 instances x 20 Hz for 1.6 s
    for name in ("sensor_1", "sensor_2"):
        sent, target = s[name]["sent"]["Track"], s[name]["target_sent"]["Track"]
        assert target == pytest.approx(64, abs=2) and abs(sent - target) <= 2, name
        assert s[name]["sent"]["Alarm"] == s[name]["target_sent"]["Alarm"] == 10
        assert s[name]["received"]["Order"] > 0 and s[name]["lost"]["Order"] == 0
    st = s["station_1"]
    sent_track = s["sensor_1"]["sent"]["Track"] + s["sensor_2"]["sent"]["Track"]
    assert sent_track - 4 <= st["received"]["Track"] <= sent_track
    assert st["received"]["Alarm"] == 2 * 2 * 5          # 2 sensors x 2 bursts x 5 samples
    assert st["lost"] == {"Track": 0, "Alarm": 0}
    assert set(st["first_sample_s"]) == {"Track", "Alarm"} and "Track" in st["all_sources_s"]
    assert st["latency_hist_local"]["Track"] and not st["latency_hist_remote"]
    # the late station joined at 0.8 s: only the burst at 1.2 s reaches it
    late = s["station_late"]
    assert late["late"] and late["scheduled_start"] - s["station_1"]["scheduled_start"] == pytest.approx(0.8)
    assert late["received"]["Alarm"] == 2 * 5
    assert 0 < late["received"]["Track"] < st["received"]["Track"]
    assert late["matched"]["writers"]["Order"]["expected"] == 2
    ev = [e["ev"] for e in read_jsonl(run_dir / "nodes" / "station_1" / "events.jsonl")]
    for needed in ("participant_created", "endpoints_created", "all_matched", "first_sample", "stop_writing"):
        assert needed in ev, needed


def test_loss_from_sequence_gaps(tmp_path, fake_dds):
    fake_dds.DROP_EVERY = 4                              # the fake drops every 4th sample on each path
    _, s = _run(tmp_path, fake_dds)
    st = s["station_1"]
    got, lost = st["received"]["Track"], st["lost"]["Track"]
    assert got > 0 and lost == pytest.approx(got / 3, abs=4)   # 1 lost per 3 received, a tail drop is invisible
    assert st["lost"]["Alarm"] >= 2
