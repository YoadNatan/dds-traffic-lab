import json

import pytest

from conftest import TEMPLATES, have_rti
from ddslab.cli import main
from synthetic import make_run


@pytest.fixture
def workdir(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert main(["init", "."]) == 0
    return tmp_path


def test_init_does_not_overwrite(workdir, capsys):
    (workdir / "traffic_model.yaml").write_text("# mine\n")
    assert main(["init", "."]) == 0
    assert "not overwritten" in capsys.readouterr().out
    assert (workdir / "traffic_model.yaml").read_text(encoding="utf-8") == "# mine\n"
    assert main(["init", ".", "--force"]) == 0
    assert ((workdir / "traffic_model.yaml").read_text(encoding="utf-8")
            == (TEMPLATES / "traffic_model.yaml").read_text(encoding="utf-8"))


def test_check(workdir, capsys):
    assert main(["check", "traffic_model.yaml", "--matrix", "matrix.yaml"]) == 0
    out = capsys.readouterr().out
    assert "Status" in out and "baseline" in out and "static_discovery" in out


def test_model_errors_exit_2(workdir, capsys):
    (workdir / "bad.yaml").write_text("roles: {a: 1}\ntopics: {T: {payload_bytes: 10, rate_hz: 1, publishers: [b]}}\n")
    with pytest.raises(SystemExit) as e:
        main(["check", "bad.yaml"])
    assert e.value.code == 2
    assert "unknown role 'b'" in capsys.readouterr().err


def test_calc_json_html_and_sweep(workdir, capsys):
    assert main(["calc", "traffic_model.yaml", "--json", "c.json"]) == 0
    out = capsys.readouterr().out
    assert "per topic" in out and "budget 100 Mbps" in out
    data = json.loads((workdir / "c.json").read_text())
    res = data["results"] if isinstance(data, dict) else data
    assert res[0]["nodes"] == 16
    assert main(["calc", "traffic_model.yaml", "--matrix", "matrix.yaml", "--sweep", "sensor=1,10,20",
                 "--html", "sweep.html", "--json", "s.json"]) == 0
    assert (workdir / "sweep.html").stat().st_size > 10_000
    data = json.loads((workdir / "s.json").read_text())
    res = data["results"] if isinstance(data, dict) else data
    assert len(res) == 9                                              # 3 variants x 3 counts
    assert main(["calc", "traffic_model.yaml", "--factor", "0.5:2:0.5"]) == 0
    assert main(["calc", "--explain"]) == 0
    assert "spdp_payload_bytes" in capsys.readouterr().out


def test_gen_and_dry_run(workdir, capsys):
    assert main(["gen", "traffic_model.yaml", "--matrix", "matrix.yaml", "--out", "gen", "--only", "static*"]) == 0
    assert (workdir / "gen" / "static_discovery" / "ddslab.xml").exists()
    assert not (workdir / "gen" / "baseline").exists()
    out = capsys.readouterr().out
    assert ("Connext parser: OK" in out) if have_rti() else ("not checked" in out)
    assert main(["run", "traffic_model.yaml", "--matrix", "matrix.yaml", "--out", "res", "--dry-run"]) == 0
    assert sorted(p.name for p in (workdir / "res" / "runs").iterdir()) == ["baseline", "batching",
                                                                         "static_discovery"]


def test_perftest(workdir, capsys):
    assert main(["perftest", "traffic_model.yaml", "--topic", "Status", "--duration", "30"]) == 0
    out = capsys.readouterr().out
    assert "-pubRate 500" in out and "-dataLen 128" in out and "-bestEffort" in out and "-keyed" in out
    assert "for i in $(seq 0 9)" in out and "ForEach-Object" in out     # 10 publishers: loops
    assert "-numSubscribers 6" in out
    with pytest.raises(SystemExit):
        main(["perftest", "traffic_model.yaml", "--topic", "Nope"])


def test_analyze_capture_and_report(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    sim = make_run(tmp_path / "exp")
    cap = str(sim.run_dir / "capture_local.pcap")
    assert main(["analyze", "--pcap", cap, "--json", "m.json", "--html", "m.html"]) == 0
    out = capsys.readouterr().out
    assert "participants seen" in out and "sensor_1" in out
    assert json.loads((tmp_path / "m.json").read_text())["steady"]["total"]["pps"] > 0
    assert (tmp_path / "m.html").exists()
    assert main(["analyze", str(sim.run_dir)]) == 0
    assert (sim.run_dir / "metrics.json").exists() and (sim.run_dir / "calibration.json").exists()
    assert main(["report", str(tmp_path / "exp")]) == 0
    assert (tmp_path / "exp" / "report.html").exists()
    assert main(["analyze", str(tmp_path)]) == 2                      # not a run directory


def test_netem_dry_run(capsys):
    assert main(["netem", "apply", "--dev", "eth1", "--rate-mbit", "2", "--delay-ms", "30", "--jitter-ms", "5",
                 "--loss-pct", "0.5", "--dry-run"]) == 0
    assert capsys.readouterr().out.strip() == \
        "tc qdisc replace dev eth1 root netem delay 30ms 5ms loss 0.5% rate 2mbit"
    assert main(["netem", "clear", "--dev", "eth1", "--dry-run"]) == 0
    with pytest.raises(SystemExit):
        main(["netem", "apply", "--dry-run"])
