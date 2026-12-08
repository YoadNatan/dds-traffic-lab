"""ddslab agent: runs nodes, capture and network shaping on a remote host for
the orchestrator. Start it on every test machine:

    ddslab agent --token SECRET            (listens on 0.0.0.0:7788)

The agent only ever starts `python -m ddslab node` for nodes of an uploaded
plan, the capture tool and tc; it never runs arbitrary commands. Every request
must carry the shared token (X-Ddslab-Token)."""
from __future__ import annotations

import hmac
import io
import json
import platform
import re
import secrets
import shutil
import socket
import sys
import threading
import time
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import __version__
from .capture import find_tool
from .netem import supported as netem_supported

# must not start with "." so "." and ".." (paths outside the work dir) are refused
RUN_ID = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,119}$")
ALLOWED_FILES = {"plan.json", "ddslab.xml"}
MAX_BODY = 64 * 1024 * 1024


class AgentState:
    def __init__(self, workdir: Path, token: str):
        self.workdir = workdir
        self.token = token
        self.runs: dict[str, dict] = {}
        self.lock = threading.Lock()


def make_handler(state: AgentState):
    from .orchestrate import HostExecutor
    from .util import read_json, write_json

    class Handler(BaseHTTPRequestHandler):
        server_version = f"ddslab-agent/{__version__}"

        def log_message(self, fmt, *args):  # quieter log
            sys.stderr.write(f"[agent {time.strftime('%H:%M:%S')}] {self.address_string()} {fmt % args}\n")

        def _send(self, code: int, body: dict | bytes, ctype: str = "application/json") -> None:
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _auth(self) -> bool:
            tok = self.headers.get("X-Ddslab-Token", "")
            if not hmac.compare_digest(tok, state.token):
                self._send(403, {"error": "bad token"})
                return False
            return True

        def _body(self) -> dict:
            n = int(self.headers.get("Content-Length") or 0)
            if n > MAX_BODY:
                raise ValueError("body too large")
            return json.loads(self.rfile.read(n).decode() or "{}") if n else {}

        def _run_dir(self, run_id: str) -> Path:
            if not RUN_ID.match(run_id):
                raise ValueError("bad run id")
            rd = (state.workdir / run_id).resolve()
            if rd.parent != state.workdir.resolve():
                raise ValueError("bad run id")
            return rd

        def do_GET(self):  # noqa: N802
            if not self._auth():
                return
            parts = [p for p in self.path.split("/") if p]
            try:
                if parts == ["info"]:
                    tool = find_tool()
                    try:
                        import rti.connextdds  # noqa: F401
                        rti_ok = True
                    except ImportError:
                        rti_ok = False
                    ok, why = netem_supported()
                    return self._send(200, {"time": time.time(), "hostname": socket.gethostname(),
                                            "os": platform.platform(), "python": sys.version.split()[0],
                                            "ddslab": __version__, "rti": rti_ok,
                                            "capture_tool": tool[0] if tool else None,
                                            "netem": ok, "netem_note": why})
                if len(parts) == 3 and parts[0] == "runs" and parts[2] == "status":
                    run = state.runs.get(parts[1])
                    if run is None:
                        return self._send(404, {"error": "unknown run"})
                    ex = run["executor"]
                    running = ex.running()
                    if not running and not run.get("stopped"):
                        run["result"] = ex.stop()
                        run["stopped"] = True
                    return self._send(200, {"running": running, "result": run.get("result")})
                if len(parts) == 3 and parts[0] == "runs" and parts[2] == "results":
                    rd = self._run_dir(parts[1])
                    buf = io.BytesIO()
                    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
                        for p in rd.rglob("*"):
                            rel = p.relative_to(rd).as_posix()
                            if p.is_file() and (rel.startswith("nodes/") or rel.startswith("procs/")
                                                or rel.startswith("capture_")):
                                z.write(p, rel)
                    return self._send(200, buf.getvalue(), "application/zip")
                return self._send(404, {"error": "not found"})
            except ValueError as e:
                return self._send(400, {"error": str(e)})

        def do_POST(self):  # noqa: N802
            if not self._auth():
                return
            parts = [p for p in self.path.split("/") if p]
            try:
                body = self._body()
                if len(parts) == 3 and parts[0] == "runs" and parts[2] == "files":
                    rd = self._run_dir(parts[1])
                    if rd.exists():
                        shutil.rmtree(rd)
                    rd.mkdir(parents=True)
                    for name, text in (body.get("files") or {}).items():
                        if name not in ALLOWED_FILES:
                            return self._send(400, {"error": f"file not allowed: {name}"})
                        (rd / name).write_text(text, encoding="utf-8")
                    return self._send(200, {"ok": True})
                if len(parts) == 3 and parts[0] == "runs" and parts[2] == "start":
                    rd = self._run_dir(parts[1])
                    plan = read_json(rd / "plan.json")
                    if plan is None:
                        return self._send(400, {"error": "upload files first"})
                    host = str(body.get("host"))
                    if host not in {h["name"] for h in plan["hosts"]}:
                        return self._send(400, {"error": f"host {host} not in plan"})
                    write_json(rd / "run.json", {"start_epoch": float(body["start_epoch"]),
                                                 "host_offsets": body.get("host_offsets") or {}})
                    cap = body.get("capture")
                    net = body.get("netem")
                    ex = HostExecutor(rd, plan, host, cap, net)
                    with state.lock:
                        old = state.runs.get(parts[1])
                        if old and old["executor"].running():
                            return self._send(409, {"error": "run already active"})
                        ex.start(float(body["start_epoch"]), float(body.get("capture_seconds") or 120))
                        state.runs[parts[1]] = {"executor": ex}
                    return self._send(200, {"ok": True, "processes": len(ex.procs), "notes": ex.notes})
                if len(parts) == 3 and parts[0] == "runs" and parts[2] == "abort":
                    run = state.runs.get(parts[1])
                    if run:
                        run["result"] = run["executor"].stop()
                        run["stopped"] = True
                    return self._send(200, {"ok": True})
                return self._send(404, {"error": "not found"})
            except (ValueError, KeyError, RuntimeError) as e:
                return self._send(400, {"error": f"{type(e).__name__}: {e}"})

    return Handler


def serve(bind: str = "0.0.0.0", port: int = 7788, token: str | None = None, workdir: str = "ddslab_agent_runs") -> None:
    if not token:
        token = secrets.token_urlsafe(16)
        print(f"generated token (pass it to the orchestrator with --token or DDSLAB_TOKEN): {token}")
    wd = Path(workdir).resolve()
    wd.mkdir(parents=True, exist_ok=True)
    state = AgentState(wd, token)
    httpd = ThreadingHTTPServer((bind, port), make_handler(state))
    print(f"ddslab agent {__version__} on {bind}:{port}, runs in {wd}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        for run in state.runs.values():
            if not run.get("stopped"):
                run["executor"].stop()
