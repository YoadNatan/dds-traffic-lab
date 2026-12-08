"""Run an experiment matrix: for every run generate files, start capture and
network shaping, launch the node processes (here and/or through agents on
other hosts), collect results and analyze them."""
from __future__ import annotations

import fnmatch
import io
import json
import os
import platform
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

from . import __version__
from . import netem as netem_mod
from .analyze import analyze_run
from .capture import Capture, bpf_filter, default_iface
from .gen_xml import validate_with_connext, write_run_files
from .matrix import Matrix, load_matrix
from .model import load_model
from .plan import build_plan
from .util import write_json


def log(msg: str) -> None:
    print(f"[ddslab {time.strftime('%H:%M:%S')}] {msg}", flush=True)


# --------------------------------------------------------------------------
# Execution on one host (used locally and by the agent)
# --------------------------------------------------------------------------

class HostExecutor:
    def __init__(self, run_dir: Path, plan: dict, host: str, capture_cfg: dict | None, netem_cfg: dict | None):
        self.run_dir = run_dir
        self.plan = plan
        self.host = host
        self.capture_cfg = capture_cfg or {}
        self.netem_cfg = netem_cfg
        self.procs: list[tuple[list[str], subprocess.Popen]] = []
        self.capture: Capture | None = None
        self.netem_dev: str | None = None
        self.notes: list[str] = []
        self.logs: list = []

    def groups(self) -> list[list[str]]:
        return [p["nodes"] for p in self.plan["processes"] if p["host"] == self.host]

    def start(self, start_epoch: float, capture_seconds: float) -> None:
        if self.capture_cfg.get("enabled"):
            lo, hi = self.plan["ports"]["range"]
            local_only = len([h for h in self.plan["hosts"] if h.get("node_count")]) <= 1
            iface = self.capture_cfg.get("iface") or default_iface(local_only)
            if not iface:
                raise RuntimeError("no capture interface: set capture.iface (or hosts[].capture_iface); "
                                   "list interfaces with: ddslab doctor --interfaces")
            out = self.run_dir / f"capture_{self.host}.pcapng"
            self.capture = Capture(out, iface, bpf_filter(lo, hi), int(self.capture_cfg.get("snaplen") or 0),
                                   capture_seconds, self.capture_cfg.get("tool"))
            self.capture.start()
            self.notes.append(f"capture: {self.capture.tool} on {iface}")
        if self.netem_cfg and self.netem_cfg.get("shaped"):
            dev = self.netem_cfg.get("dev") or "lo"
            netem_mod.apply(dev, self.netem_cfg)
            self.netem_dev = dev
            self.notes.append(f"netem on {dev}: {' '.join(netem_mod.netem_args(self.netem_cfg))}")
        env = dict(os.environ, PYTHONUNBUFFERED="1")
        pkg_root = str(Path(__file__).resolve().parent.parent)
        env["PYTHONPATH"] = pkg_root + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
        procs_dir = self.run_dir / "procs"
        procs_dir.mkdir(parents=True, exist_ok=True)
        for i, names in enumerate(self.groups()):
            cwd = procs_dir / f"{self.host}_{i}"
            cwd.mkdir(parents=True, exist_ok=True)
            logf = (cwd / "process.log").open("w")
            self.logs.append(logf)
            cmd = [sys.executable, "-m", "ddslab", "node", "--run-dir", str(self.run_dir), "--nodes", ",".join(names)]
            kwargs = {}
            if platform.system() == "Windows":
                kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP  # type: ignore[attr-defined]
            p = subprocess.Popen(cmd, cwd=str(cwd), env=env, stdout=logf, stderr=subprocess.STDOUT, **kwargs)
            self.procs.append((names, p))

    def running(self) -> bool:
        return any(p.poll() is None for _, p in self.procs)

    def wait(self, deadline: float) -> None:
        while self.running() and time.time() < deadline:
            time.sleep(0.25)

    def stop(self) -> dict:
        killed = []
        for names, p in self.procs:
            if p.poll() is None:
                p.kill()
                killed.append(names)
        for _, p in self.procs:
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                pass
        for f in self.logs:
            f.close()
        self.logs = []
        if self.capture is not None:
            self.capture.stop()
        if self.netem_dev:
            netem_mod.clear(self.netem_dev)
            self.netem_dev = None
        return {"exit_codes": {",".join(n): p.returncode for n, p in self.procs}, "killed": killed,
                "notes": self.notes}


# --------------------------------------------------------------------------
# Agent client
# --------------------------------------------------------------------------

class AgentClient:
    def __init__(self, url: str, token: str | None, timeout: float = 30.0):
        self.url = url.rstrip("/")
        self.token = token or os.environ.get("DDSLAB_TOKEN", "")
        self.timeout = timeout
        # agents sit on the test network: never send their traffic through an HTTP(S) proxy from the environment
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def _req(self, method: str, path: str, body: dict | None = None, raw: bool = False):
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(self.url + path, data=data, method=method)
        req.add_header("X-Ddslab-Token", self.token)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with self.opener.open(req, timeout=self.timeout) as r:
                payload = r.read()
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"agent {self.url}{path}: HTTP {e.code} {e.read()[:300]!r}") from None
        except urllib.error.URLError as e:
            raise RuntimeError(f"agent {self.url} unreachable: {e.reason}") from None
        return payload if raw else json.loads(payload.decode() or "{}")

    def info(self) -> dict:
        t1 = time.time()
        info = self._req("GET", "/info")
        t2 = time.time()
        info["clock_offset_s"] = info["time"] - (t1 + t2) / 2  # agent clock minus ours
        info["rtt_s"] = t2 - t1
        return info

    def prepare(self, run_id: str, files: dict[str, str]) -> None:
        self._req("POST", f"/runs/{run_id}/files", {"files": files})

    def start(self, run_id: str, body: dict) -> dict:
        return self._req("POST", f"/runs/{run_id}/start", body)

    def status(self, run_id: str) -> dict:
        return self._req("GET", f"/runs/{run_id}/status")

    def results(self, run_id: str) -> bytes:
        return self._req("GET", f"/runs/{run_id}/results", raw=True)

    def abort(self, run_id: str) -> None:
        try:
            self._req("POST", f"/runs/{run_id}/abort", {})
        except RuntimeError:
            pass


# --------------------------------------------------------------------------
# Running a matrix
# --------------------------------------------------------------------------

def _prep_seconds(plan: dict, distributed: bool) -> float:
    n = len(plan["processes"])
    return min(3.0 + 0.4 * n + (3.0 if distributed else 0.0), 90.0)


def execute_run(plan: dict, run_dir: Path, matrix: Matrix, no_capture: bool = False, token: str | None = None) -> dict:
    timing = plan["timing"]
    distributed = any(h.get("agent") for h in plan["hosts"] if h.get("node_count"))
    hosts = {h["name"]: h for h in plan["hosts"]}
    agents: dict[str, AgentClient] = {}
    offsets: dict[str, float] = {}
    for h in plan["hosts"]:
        if h.get("node_count") and h.get("agent"):
            c = AgentClient(h["agent"], token)
            info = c.info()
            offsets[h["name"]] = info["clock_offset_s"]
            agents[h["name"]] = c
            log(f"agent {h['name']}: {info.get('hostname')} clock offset {info['clock_offset_s'] * 1000:.1f} ms "
                f"(rtt {info['rtt_s'] * 1000:.1f} ms)")
    local_hosts = [h["name"] for h in plan["hosts"] if h.get("node_count") and not h.get("agent")]
    for h in local_hosts:
        offsets[h] = 0.0

    files = {"plan.json": (run_dir / "plan.json").read_text(encoding="utf-8"),
             plan["files"]["xml"]: (run_dir / plan["files"]["xml"]).read_text(encoding="utf-8")}
    for name, c in agents.items():
        c.prepare(plan["run_id"], files)

    prep = _prep_seconds(plan, distributed)
    start_epoch = time.time() + prep
    total = prep + float(timing["duration_sec"]) + float(timing.get("linger_sec", 3)) + 3.0
    write_json(run_dir / "run.json", {"start_epoch": start_epoch, "host_offsets": offsets,
                                      "ddslab_version": __version__, "orchestrator": platform.node()})
    cap_cfg = None
    if matrix.capture.enabled and not no_capture:
        cap_cfg = {"enabled": True, "iface": matrix.capture.iface, "snaplen": matrix.capture.snaplen,
                   "tool": matrix.capture.tool}
    net = plan["network"]
    shaped = any(net.get(k) for k in ("rate_mbit", "delay_ms", "jitter_ms", "loss_pct"))

    def netem_for(host: str) -> dict | None:
        if not shaped:
            return None
        return dict(net, shaped=True, dev=hosts[host].get("netem_dev") or ("lo" if not distributed else None))

    local_execs = []
    result = {"start_epoch": start_epoch, "hosts": {}}
    try:
        for name, c in agents.items():
            hcap = dict(cap_cfg, iface=hosts[name].get("capture_iface") or (cap_cfg or {}).get("iface")) if cap_cfg else None
            body = {"host": name, "start_epoch": start_epoch + offsets[name], "host_offsets": offsets,
                    "capture": hcap, "capture_seconds": total, "netem": netem_for(name)}
            if body["netem"] is not None and not body["netem"].get("dev"):
                raise RuntimeError(f"host {name}: set hosts[].netem_dev to shape its network")
            c.start(plan["run_id"], body)
        for h in local_hosts:
            hcap = dict(cap_cfg, iface=hosts[h].get("capture_iface") or cap_cfg.get("iface")) if cap_cfg else None
            ex = HostExecutor(run_dir, plan, h, hcap, netem_for(h))
            ex.start(start_epoch, total)
            local_execs.append(ex)
        log(f"run {plan['run_id']}: {len(plan['nodes'])} nodes, starts in {prep:.1f}s, "
            f"lasts {timing['duration_sec']:.0f}s")
        deadline = start_epoch + float(timing["duration_sec"]) + float(timing.get("linger_sec", 3)) + 30.0
        while time.time() < deadline:
            busy = any(ex.running() for ex in local_execs)
            for name, c in agents.items():
                st = c.status(plan["run_id"])
                busy = busy or st.get("running", False)
            if not busy:
                break
            time.sleep(1.0)
    finally:
        for ex in local_execs:
            result["hosts"][ex.host] = ex.stop()
        for name, c in agents.items():
            try:
                st = c.status(plan["run_id"])
                if st.get("running"):
                    c.abort(plan["run_id"])
                blob = c.results(plan["run_id"])
                root = run_dir.resolve()
                with zipfile.ZipFile(io.BytesIO(blob)) as z:
                    for member in z.namelist():
                        target = (run_dir / member).resolve()
                        if root not in target.parents:
                            continue  # never write outside this run's folder
                        target.parent.mkdir(parents=True, exist_ok=True)
                        target.write_bytes(z.read(member))
                result["hosts"][name] = st
            except RuntimeError as e:
                result["hosts"][name] = {"error": str(e)}
                log(f"agent {name}: {e}")
    write_json(run_dir / "execution.json", result)
    return result


def have_rti() -> bool:
    try:
        import rti.connextdds  # noqa: F401
        return True
    except ImportError:
        return False


def select_runs(runs, only: list[str] | None):
    if not only:
        return runs
    return [r for r in runs if any(fnmatch.fnmatch(r.run_id, pat) for pat in only)]


def run_matrix(model_path: str, matrix_path: str | None, out_dir: str, only: list[str] | None = None,
               dry_run: bool = False, no_capture: bool = False, token: str | None = None,
               keep_going: bool = True, make_report: bool = True) -> int:
    model = load_model(model_path)
    matrix = load_matrix(matrix_path, model)
    runs = select_runs(matrix.runs(model), only)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    shutil.copy(model_path, out / "traffic_model.yaml")
    if matrix_path:
        shutil.copy(matrix_path, out / "matrix.yaml")
    write_json(out / "experiment.json", {"model": str(model_path), "matrix": matrix_path, "runs": [r.run_id for r in runs],
                                         "created": time.strftime("%Y-%m-%dT%H:%M:%S"), "ddslab_version": __version__})
    rti_here = have_rti()
    failures = 0
    est = sum(matrix.duration_sec + matrix.linger_sec + 10 for _ in runs)
    log(f"{len(runs)} run(s), about {est / 60:.1f} min")
    for i, r in enumerate(runs, 1):
        run_dir = out / "runs" / r.run_id
        plan = build_plan(model, matrix, r)
        files = write_run_files(plan, run_dir)
        if rti_here:
            try:
                for p in validate_with_connext(files["xml"], plan):
                    log(f"XML check {r.run_id}: {p}")
            except Exception as e:  # the check is advisory; Connext itself reports real errors at run time
                log(f"XML check {r.run_id} skipped: {type(e).__name__}: {e}")
        if dry_run:
            log(f"[{i}/{len(runs)}] {r.run_id}: files written to {run_dir} (dry run)")
            continue
        if not rti_here and not any(h.agent for h in matrix.hosts):
            log("rti.connextdds is not installed here; install it (pip install rti.connext) or use agents")
            return 2
        log(f"[{i}/{len(runs)}] {r.run_id}")
        try:
            execute_run(plan, run_dir, matrix, no_capture=no_capture, token=token)
            metrics = analyze_run(run_dir)
            write_json(run_dir / "metrics.json", metrics)
            if metrics.get("calibration"):
                write_json(run_dir / "calibration.json", {"calibration": {
                    k: v for k, v in metrics["calibration"].items() if not k.startswith("_")},
                    "samples": metrics["calibration"].get("_samples", {}), "run": r.run_id})
            _print_run_summary(metrics)
        except Exception as e:
            failures += 1
            log(f"run {r.run_id} failed: {type(e).__name__}: {e}")
            if not keep_going:
                break
    if make_report and not dry_run:
        from .report import build_report
        path = build_report(out)
        log(f"report: {path}")
    return 1 if failures else 0


def _print_run_summary(m: dict) -> None:
    st = m.get("steady", {}).get("total", {})
    su = m.get("startup", {})
    parts = []
    if st.get("link_mbps") is not None:
        parts.append(f"steady {st['link_mbps']:.3f} Mbps link, {st['pps']:.0f} pps")
    if su.get("system_all_matched_s") is not None:
        parts.append(f"all matched after {su['system_all_matched_s']:.2f}s")
    elif su.get("nodes"):
        parts.append(f"matched {su.get('nodes_matched')}/{su.get('nodes')} nodes")
    ua = su.get("until_all_matched")
    if ua:
        parts.append(f"discovery until matched {ua['discovery_link_bytes'] / 1e3:.1f} kB")
    if m.get("incomplete_nodes"):
        parts.append(f"incomplete nodes: {', '.join(m['incomplete_nodes'][:5])}")
    log("  " + " | ".join(parts) if parts else "  (no metrics)")
