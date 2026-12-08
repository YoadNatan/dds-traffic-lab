import copy
import json
from html.parser import HTMLParser

import pytest
import yaml

from ddslab.calc import calculate
from ddslab.constants import Calibration
from ddslab.matrix import Batching, Variant
from ddslab.report import _clusters, _nice_ticks, _tick_labels, build_report, calc_report, capture_report, \
    merge_calibration
from ddslab.util import read_json, write_json
from synthetic import MINI_MATRIX, MINI_MODEL, make_run


class _Collect(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tips, self.json_scripts, self.text, self._in_json = [], [], [], False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if "data-tip" in a:
            self.tips.append(a["data-tip"])
        self._in_json = tag == "script" and a.get("type") == "application/json"

    def handle_endtag(self, tag):
        self._in_json = False

    def handle_data(self, data):
        if self._in_json:
            self.json_scripts.append(data)
        else:
            self.text.append(data)


def _check_html(path):
    html = path.read_text(encoding="utf-8")
    assert html.startswith("<!DOCTYPE html>")
    assert 'dir="rtl"' in html and 'lang="he"' in html
    c = _Collect()
    c.feed(html)
    for t in c.tips:
        json.loads(t)
    for s in c.json_scripts:
        json.loads(s)
    text = " ".join(c.text)
    for bad in ("nan", "NaN", "None", "inf "):
        assert f" {bad} " not in f" {text} ", bad
    return html, c


@pytest.fixture(scope="module")
def results(tmp_path_factory):
    root = tmp_path_factory.mktemp("results")
    mx = copy.deepcopy(MINI_MATRIX)
    mx["variants"] = [{"name": "baseline"}, {"name": "batching", "batching": {"max_bytes": 4096, "flush_ms": 5}}]
    (root / "traffic_model.yaml").write_text(yaml.safe_dump(MINI_MODEL), encoding="utf-8")
    (root / "matrix.yaml").write_text(yaml.safe_dump(mx), encoding="utf-8")
    write_json(root / "experiment.json", {"runs": ["baseline", "batching"]})
    make_run(root, MINI_MODEL, mx, run_index=0)
    make_run(root, MINI_MODEL, mx, run_index=1, lose=0)
    return root


def test_build_report(results):
    out = build_report(results)
    assert out == results / "report.html"
    html, c = _check_html(out)
    assert len(c.tips) >= 10                      # bar charts: a tooltip on every bar
    assert len(c.json_scripts) >= 2               # line charts: data for the crosshair tooltip
    for needle in ("baseline", "batching", "station_late", "Track", "Order", "Discovery"):
        assert needle in html, needle
    assert html.count("<svg") >= 6
    assert html.count("<summary>טבלת נתונים</summary>") >= 4               # a table view under the charts
    # metrics were computed on the way and the merged calibration was written
    assert (results / "runs" / "baseline" / "metrics.json").exists()
    cal = read_json(results / "calibration.json")
    assert cal["runs"] == ["baseline", "batching"]
    assert cal["calibration"]["spdp_payload_bytes"] > 0
    # a calculator can use it directly
    assert Calibration.load(results / "calibration.json").spdp_payload_bytes == cal["calibration"]["spdp_payload_bytes"]


def test_calc_report_sweep(tmp_path, template_model):
    res = []
    for v in (Variant("baseline"), Variant("batching", batching=Batching(8192, 10)), Variant("static", discovery="static")):
        for n in (2, 10, 40):
            counts = dict(template_model.counts(), sensor=n)
            res.append(calculate(template_model, v, counts, late_join_role="display"))
    path = calc_report(template_model, res, Calibration(), tmp_path / "calc.html")
    html, c = _check_html(path)
    assert html.count("<svg") >= 3 and len(c.tips) > 20
    for name in ("baseline", "batching", "static"):
        assert name in html


def test_calc_report_single(tmp_path, template_model):
    path = calc_report(template_model, [calculate(template_model)], Calibration(), tmp_path / "one.html")
    _check_html(path)


def test_capture_report(tmp_path):
    sim = make_run(tmp_path)
    from ddslab.analyze import analyze_pcap
    m = analyze_pcap([str(sim.run_dir / "capture_local.pcap")])
    html, c = _check_html(capture_report(m, tmp_path / "cap.html"))
    assert "capture_local.pcap" in html and len(c.json_scripts) >= 1


def test_nice_ticks_and_labels():
    ticks, step = _nice_ticks(0, 87)
    assert ticks[0] == 0 and ticks[-1] >= 87 and step == 20
    ticks, step = _nice_ticks(0, 0.034)
    assert step == pytest.approx(0.01) and _tick_labels(ticks, step)[1] == "0.01"
    ticks, step = _nice_ticks(0, 0)
    assert ticks[-1] > 0
    assert _tick_labels([0, 20000, 40000], 20000) == ["0", "20K", "40K"]
    assert _tick_labels([0, 2e7], 2e7) == ["0", "20M"]


def test_clusters():
    assert _clusters([100, 10, 12, 50, 51.5], 5) == [[1, 2], [3, 4], [0]]
    assert _clusters([], 5) == []


def test_merge_calibration_weights():
    merged = merge_calibration([
        ("a", {"spdp_payload_bytes": 700, "unicast_has_info_dst": True,
               "_samples": {"spdp_payload_bytes": 30, "unicast_has_info_dst": 10}}),
        ("b", {"spdp_payload_bytes": 800, "unicast_has_info_dst": False,
               "_samples": {"spdp_payload_bytes": 10, "unicast_has_info_dst": 30}}),
        ("c", None),
    ])
    assert merged["calibration"]["spdp_payload_bytes"] == pytest.approx(725)
    assert merged["calibration"]["unicast_has_info_dst"] is False
    assert merged["samples"]["spdp_payload_bytes"] == 40 and merged["runs"] == ["a", "b"]
    assert merge_calibration([("x", None)]) is None
