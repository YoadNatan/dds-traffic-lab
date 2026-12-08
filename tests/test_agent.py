import io
import threading
import zipfile
from http.server import ThreadingHTTPServer

import pytest

from ddslab.agent import AgentState, make_handler
from ddslab.orchestrate import AgentClient

TOKEN = "s3cret-token"


@pytest.fixture
def agent(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(AgentState(work, TOKEN)))
    th = threading.Thread(target=httpd.serve_forever, daemon=True)
    th.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}", work
    httpd.shutdown()
    httpd.server_close()


def test_info_and_clock(agent):
    url, _ = agent
    info = AgentClient(url, TOKEN).info()
    assert info["ddslab"] and "rti" in info and "netem" in info
    assert abs(info["clock_offset_s"]) < 1.0 and info["rtt_s"] >= 0


def test_token_required(agent):
    url, _ = agent
    with pytest.raises(RuntimeError, match="HTTP 403"):
        AgentClient(url, "wrong").info()
    with pytest.raises(RuntimeError, match="HTTP 403"):
        AgentClient(url, "").prepare("r1", {"plan.json": "{}"})


def test_only_known_files_and_safe_run_ids(agent):
    url, work = agent
    c = AgentClient(url, TOKEN)
    with pytest.raises(RuntimeError, match="file not allowed"):
        c.prepare("r1", {"../../evil.sh": "rm -rf /"})
    sentinel = work.parent / "keep.txt"
    sentinel.write_text("still here")
    for bad in ("bad$id", "..", ".hidden"):
        with pytest.raises(RuntimeError, match="HTTP 400"):
            c._req("POST", f"/runs/{bad}/files", {"files": {}})
    assert sentinel.exists() and work.exists()


def test_start_needs_files_and_known_host(agent):
    url, _ = agent
    c = AgentClient(url, TOKEN)
    with pytest.raises(RuntimeError, match="upload files first"):
        c.start("r2", {"host": "lab1", "start_epoch": 0})
    c.prepare("r2", {"plan.json": '{"hosts": [{"name": "lab1"}], "processes": []}'})
    with pytest.raises(RuntimeError, match="not in plan"):
        c.start("r2", {"host": "other", "start_epoch": 0})
    with pytest.raises(RuntimeError, match="HTTP 404"):
        c.status("never-started")


def test_results_zip_has_only_run_outputs(agent):
    url, work = agent
    c = AgentClient(url, TOKEN)
    c.prepare("r3", {"plan.json": "{}", "ddslab.xml": "<dds/>"})
    (work / "r3" / "nodes" / "n1").mkdir(parents=True)
    (work / "r3" / "nodes" / "n1" / "summary.json").write_text("{}")
    (work / "r3" / "capture_lab1.pcapng").write_bytes(b"x")
    with zipfile.ZipFile(io.BytesIO(c.results("r3"))) as z:
        assert sorted(z.namelist()) == ["capture_lab1.pcapng", "nodes/n1/summary.json"]
