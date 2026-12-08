#!/usr/bin/env python3
"""The five scripted demos of the plan (section 6), on one machine.

Each demo starts the central node and N edge nodes (dds_generic_runner.py, one
process each, a shared start time), shows the central node's console live with
the other nodes' events, and ends with a summary table. With --capture it
records the domain's traffic (dumpcap / tshark / tcpdump) and adds bytes and
packets per second, split into discovery and user data, from the capture.

  python demo.py startup     --edges 4 [--participant-qos Disc_2_Unicast_Peers]
  python demo.py join-leave  --edges 4 [--leave-edge 4 --leave-at 15 --rejoin-at 30]
  python demo.py scaling     --edges 4 [--steps 10,100,1000 --step-sec 20]
  python demo.py degrade     --edges 4 [--dev lo --rate-mbit 1 --loss-pct 5 --delay-ms 50]   (Linux, root)
  python demo.py qos-switch  --edges 4 [--switch-at 20 --to QoS_HighRate_Batched_Compressed]
  python demo.py all         --edges 4

Every option of the runner that shapes the system can be given here and goes
to every node: --participant-qos, --stream-qos, --enable-cft, --peers, --cds,
--static-endpoints, --set, --domain. Results go to results/connext77/<demo>-<time>/:
one log and one JSON summary per node, the capture, and demo_summary.json.

For several machines run dds_generic_runner.py on each one with the same
--start-at (see README.md); this launcher is the single-machine version.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

import dds_generic_runner as R  # noqa: E402

RUNNER = HERE / "dds_generic_runner.py"
EVENT_WORDS = ("all endpoints matched", "LIVELINESS", "liveliness regained", "DEADLINE", "PHASE", "WARNING",
               "ERROR", "final:")
START_DELAY = 2.0   # seconds between launching the processes and the shared start
DEMOS = ("startup", "join-leave", "scaling", "degrade", "qos-switch")


# --------------------------------------------------------------------------
# Processes
# --------------------------------------------------------------------------

class Node:
    """One runner process; its output goes to a log file, and to the console when wanted."""

    def __init__(self, name: str, argv: list[str], log_path: Path, json_path: Path, echo: str, console):
        self.name, self.argv, self.log_path, self.json_path = name, argv, log_path, json_path
        self.echo = echo  # "all": every line, "events": event lines only, "none"
        self.console = console
        self.proc: subprocess.Popen | None = None
        self.reader: threading.Thread | None = None

    def start(self) -> "Node":
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        env = dict(os.environ, PYTHONUNBUFFERED="1", PYTHONIOENCODING="utf-8")
        self.proc = subprocess.Popen(self.argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                     encoding="utf-8", errors="replace", bufsize=1, env=env)
        self.reader = threading.Thread(target=self._pump, daemon=True)
        self.reader.start()
        return self

    def _pump(self) -> None:
        with self.log_path.open("a", encoding="utf-8") as log:
            for line in self.proc.stdout:  # type: ignore[union-attr]
                log.write(line)
                log.flush()
                if self.echo == "all" or (self.echo == "events" and any(w in line for w in EVENT_WORDS)):
                    self.console.write(line if line.startswith("[") or self.echo == "all" else f"[{self.name}] {line}")
                    self.console.flush()

    def kill(self) -> None:
        """An abrupt failure (no clean leave): the others must notice by liveliness / lease."""
        if self.proc and self.proc.poll() is None:
            self.proc.kill()

    def wait(self, timeout: float) -> int | None:
        if self.proc is None:
            return None
        try:
            code = self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            code = self.proc.wait(timeout=10)
        if self.reader:
            self.reader.join(timeout=5)
        return code

    def result(self) -> dict | None:
        try:
            return json.loads(self.json_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None


# --------------------------------------------------------------------------
# Window arithmetic on the runners' per-second timelines and on the capture
# --------------------------------------------------------------------------

def timeline_avg(summary: dict | None, field: str, topic: str | None, a: float, b: float) -> float | None:
    """Average per second of the timeline over the seconds ending in (a, b]: field "sent", "received"
    (per topic) or "cpu"."""
    if not summary:
        return None
    vals = []
    for rec in summary.get("timeline", []):
        if a < rec["t"] <= b:
            vals.append(rec.get("cpu", 0.0) if field == "cpu" else rec.get(field, {}).get(topic, 0))
    return sum(vals) / len(vals) if vals else None


def timeline_p99(summary: dict | None, topic: str, a: float, b: float) -> float | None:
    """Worst per-second P99 latency of a topic in (a, b]."""
    if not summary:
        return None
    vals = [rec["latency_ms"][topic][1] for rec in summary.get("timeline", [])
            if a < rec["t"] <= b and topic in rec.get("latency_ms", {})]
    return max(vals) if vals else None


def mean(xs):
    xs = [x for x in xs if x is not None]
    return sum(xs) / len(xs) if xs else None


def capture_windows(pcap: Path, cfg: dict, t0: float, windows: dict[str, tuple[float, float]], domain: int) -> dict:
    """Bytes and packets per second in each window (seconds after t0), by kind of traffic."""
    from ddslab.analyze import CATS, DISCOVERY_CATS, analyze_capture
    lo = 7400 + 250 * domain
    plan_like = {"model": {"topics": {s["topic"]: {"writer_entity_id": R.writer_entity_id(s)} for s in cfg["streams"]}},
                 "ports": {"range": [lo, lo + 249]}}
    st = analyze_capture([(str(pcap), None)], plan_like, t_ref=t0)
    out = {}
    for name, (a, b) in windows.items():
        secs = max(b - a, 1e-9)
        cat_b = {c: st.cat_bytes[c].total(a, b) for c in CATS if c in st.cat_bytes}
        cat_p = {c: st.cat_pkts[c].total(a, b) for c in CATS if c in st.cat_pkts}
        disc_b = sum(cat_b.get(c, 0) for c in DISCOVERY_CATS)
        out[name] = {
            "seconds": round(secs, 3),
            "total_mbps": sum(cat_b.values()) * 8 / secs / 1e6,
            "pps": sum(cat_p.values()) / secs,
            "user_data_mbps": cat_b.get("user_data", 0) * 8 / secs / 1e6,
            "reliability_ctrl_kbps": cat_b.get("user_control", 0) * 8 / secs / 1e3,
            "discovery_bytes": int(disc_b),
            "discovery_pkts": int(sum(cat_p.get(c, 0) for c in DISCOVERY_CATS)),
            "by_category_bytes": {c: int(v) for c, v in cat_b.items() if v},
            "topics_mbps": {t: st.topic_data_bytes[t].total(a, b) * 8 / secs / 1e6 for t in st.topic_data_bytes},
        }
    return out


def table(headers: list[str], rows: list[list]) -> str:
    def fmt(v):
        if v is None:
            return "-"
        if isinstance(v, float):
            return f"{v:,.3f}" if abs(v) < 10 else f"{v:,.1f}"
        return str(v)
    cells = [[fmt(v) for v in r] for r in rows]
    widths = [max(len(h), *(len(r[i]) for r in cells)) if cells else len(h) for i, h in enumerate(headers)]
    line = "  ".join(h.ljust(w) for h, w in zip(headers, widths))
    sep = "  ".join("-" * w for w in widths)
    return "\n".join([line, sep] + ["  ".join(c.ljust(w) if i == 0 else c.rjust(w)
                                               for i, (c, w) in enumerate(zip(r, widths))) for r in cells])


def change_pct(before: float | None, after: float | None) -> str:
    if before in (None, 0) or after is None:
        return "-"
    return f"{100.0 * (after - before) / before:+.0f}%"


# --------------------------------------------------------------------------
# The launcher
# --------------------------------------------------------------------------

class Demo:
    def __init__(self, args, out_dir: Path, console=sys.stdout):
        self.args = args
        self.out_dir = out_dir
        self.console = console
        self.cfg = R.load_scenario(args.scenario, args.set)
        self.edges = int(args.edges if args.edges is not None else self.cfg.get("edges", 4))
        self.domain = int(args.domain if args.domain is not None else self.cfg.get("domain_id", 0))
        self.ep = next((s for s in self.cfg["streams"] if s["topic"] == "EntityPicture"), self.cfg["streams"][0])

    def say(self, text: str = "") -> None:
        print(text, file=self.console, flush=True)

    # ---------------------------------------------------------------- argv
    def common_argv(self, extra_sets: list[str] = (), participant_qos: str | None = None,
                    stream_qos: list[str] | None = None, scenario: str | None = None) -> list[str]:
        a = self.args
        argv = ["--scenario", str(scenario or a.scenario), "--edges", str(self.edges), "--view", "auto"]
        pq = participant_qos or (",".join(a.participant_qos) if a.participant_qos else None)
        if pq:
            argv += ["--participant-qos", pq]
        for sq in (stream_qos if stream_qos is not None else (a.stream_qos or [])):
            argv += ["--stream-qos", sq]
        for flag, value in (("--peers", a.peers), ("--cds", a.cds), ("--static-endpoints", a.static_endpoints),
                            ("--domain", a.domain)):
            if value is not None:
                argv += [flag, str(value)]
        if a.enable_cft:
            argv.append("--enable-cft")
        for s in list(a.set) + list(extra_sets):
            argv += ["--set", s]
        return argv

    def node(self, run_dir: Path, role: str, k: int, common: list[str], duration: float, start_at: float | None,
             tag: str = "") -> Node:
        name = R.node_name(role, k) + tag
        argv = [self.args.python, str(self.args.runner), "--role", role, "--node-id", str(k), *common,
                "--duration", f"{duration:g}", "--json-out", str(run_dir / f"{name}.json")]
        if start_at is not None:
            argv += ["--start-at", f"{start_at:.3f}"]
        echo = "all" if role == "hub" and self.args.show != "events" else "events"
        if self.args.show == "quiet":
            echo = "none"
        return Node(name, argv, run_dir / f"{name}.log", run_dir / f"{name}.json", echo, self.console)

    # ---------------------------------------------------------------- one system run
    def run_system(self, run_dir: Path, duration: float, common: list[str], timeline=None) -> dict:
        """Start hub + edges at a shared time; timeline: [(sec after start, callable(ctx))] run on time."""
        run_dir.mkdir(parents=True, exist_ok=True)
        start_at = time.time() + START_DELAY
        cap = self._start_capture(run_dir, duration)
        nodes = {}
        for k in range(1, int(self.cfg.get("hubs", 1)) + 1):
            n = self.node(run_dir, "hub", k, common, duration, start_at)
            nodes[n.name] = n.start()
        for k in range(1, self.edges + 1):
            n = self.node(run_dir, "edge", k, common, duration, start_at)
            nodes[n.name] = n.start()
        ctx = {"start_at": start_at, "nodes": nodes, "run_dir": run_dir, "common": common, "duration": duration,
               "events": []}
        try:
            for at, action in sorted(timeline or [], key=lambda x: x[0]):
                wait = start_at + at - time.time()
                if wait > 0:
                    time.sleep(wait)
                ctx["events"].append({"t_s": round(time.time() - start_at, 3), "event": action(ctx)})
            for n in list(nodes.values()):
                n.wait(timeout=max(start_at + duration - time.time(), 0) + R.LINGER_SEC + 30)
        finally:
            for n in nodes.values():
                n.kill()
            if cap is not None:
                cap.stop()
        results = {name: n.result() for name, n in ctx["nodes"].items()}
        (run_dir / "run_info.json").write_text(json.dumps(
            {"start_epoch": start_at, "duration": duration, "events": ctx["events"],
             "argv": {name: n.argv for name, n in ctx["nodes"].items()}}, indent=2))
        return {"start_at": start_at, "results": results, "events": ctx["events"],
                "pcap": str(cap.out_file) if cap is not None else None}

    def _start_capture(self, run_dir: Path, duration: float):
        if not self.args.capture:
            return None
        from ddslab.capture import Capture, bpf_filter
        lo = 7400 + 250 * self.domain
        cap = Capture(run_dir / "capture.pcapng", self.args.iface, bpf_filter(lo, lo + 249),
                      duration_s=duration + START_DELAY + R.LINGER_SEC + 5)
        cap.start()
        return cap

    def windows_from_capture(self, run: dict, windows: dict) -> dict | None:
        if not run.get("pcap"):
            return None
        try:
            return capture_windows(Path(run["pcap"]), self.cfg, run["start_at"], windows, self.domain)
        except Exception as e:  # a capture problem must not hide the run's own results
            self.say(f"capture analysis failed: {e}")
            return None

    def edges_of(self, results: dict) -> list[dict]:
        return [r for n, r in sorted(results.items()) if r and r.get("role") == "edge" and not n.endswith("_rejoin")]

    def hub_of(self, results: dict) -> dict | None:
        return next((r for r in results.values() if r and r.get("role") == "hub"), None)

    # ================================================================ 1. startup
    def startup(self) -> dict:
        a = self.args
        duration = a.duration or 20.0
        self.say(f"=== 1. Startup: central node + {self.edges} edge nodes, {duration:g}s")
        run = self.run_system(self.out_dir / "startup", duration, self.common_argv())
        res = run["results"]
        rows = []
        for name, r in sorted(res.items(), key=lambda x: (x[1] or {}).get("role") != "hub"):
            if not r:
                rows.append([name, None, None, None, "no result"])
                continue
            rows.append([name, r.get("participant_created_s"), r.get("discovery_s"), r.get("all_matched_s"),
                         ", ".join(r.get("errors") or []) or "ok"])
        done = [r.get("all_matched_s") for r in res.values() if r]
        ttfd = max(done) if done and all(x is not None for x in done) and len(done) == len(res) else None
        self.say("\n" + table(["node", "participant created (s)", "discovery (s)", "all matched at (s)", "status"],
                              rows))
        self.say(f"\nTime to full discovery (all nodes matched, from the shared start): "
                 f"{'%.3f s' % ttfd if ttfd is not None else 'not reached'}")
        cap = None
        if run["pcap"]:
            end_disc = (ttfd or duration) + 1.0
            cap = self.windows_from_capture(run, {"discovery": (0.0, end_disc), "whole": (0.0, duration),
                                                  "steady": (min(end_disc + 1, duration - 1), duration)})
            if cap:
                d, w = cap["discovery"], cap["whole"]
                self.say(f"Discovery traffic until full discovery: {d['discovery_bytes']:,} bytes in "
                         f"{d['discovery_pkts']:,} packets; over the whole run: {w['discovery_bytes']:,} bytes")
                self.say(f"Steady state: {cap['steady']['total_mbps']:.3f} Mbps, {cap['steady']['pps']:.0f} packets/s")
        return {"demo": "startup", "time_to_full_discovery_s": ttfd, "nodes": rows, "capture": cap,
                "run_dir": str(self.out_dir / "startup")}

    # ================================================================ 2. join / leave / rejoin
    def join_leave(self) -> dict:
        a = self.args
        duration = a.duration or 45.0
        k = a.leave_edge or self.edges
        leave_at, rejoin_at = a.leave_at, a.rejoin_at
        if not 0 < leave_at < rejoin_at < duration:
            raise SystemExit("join-leave: need 0 < --leave-at < --rejoin-at < --duration")
        pq = ",".join(a.participant_qos) if a.participant_qos else \
            f"{self.cfg.get('participant_qos_profile', 'Disc_1_Dynamic_Baseline')},Liveliness_Tuned"
        sq = a.stream_qos if a.stream_qos else ["UnitStatus=QoS_Status_Liveliness_Tuned"]
        common = self.common_argv(participant_qos=pq, stream_qos=sq)
        run_dir = self.out_dir / "join-leave"
        self.say(f"=== 2. Join / leave / rejoin: Edge_{k} is killed at {leave_at:g}s and restarted at "
                 f"{rejoin_at:g}s ({duration:g}s, participant QoS {pq}, {', '.join(sq)})")

        def leave(ctx):
            ctx["nodes"][R.node_name("edge", k)].kill()
            self.say(f">>> t={time.time() - ctx['start_at']:.1f}s Edge_{k} killed (no clean leave)")
            return f"kill Edge_{k}"

        def rejoin(ctx):
            remaining = ctx["start_at"] + duration - time.time()
            n = self.node(run_dir, "edge", k, common, max(remaining, 1.0), None, tag="_rejoin")
            ctx["nodes"][n.name] = n.start()
            self.say(f">>> t={time.time() - ctx['start_at']:.1f}s Edge_{k} restarted")
            return f"restart Edge_{k}"

        run = self.run_system(run_dir, duration, common, [(leave_at, leave), (rejoin_at, rejoin)])
        res = run["results"]
        hub = self.hub_of(res) or {}
        ev = [e for e in hub.get("liveliness_events", []) if e.get("topic") == "UnitStatus"]
        lost = next((e for e in ev if e["t_s"] >= leave_at and e.get("not_alive_change", 0) > 0), None)
        unmatched = next((e for e in ev if e["t_s"] >= leave_at and e.get("alive_change", 0) < 0), None)
        detected = lost or unmatched
        back = next((e for e in ev if e["t_s"] >= rejoin_at and e.get("alive_change", 0) > 0), None)
        rj = res.get(R.node_name("edge", k) + "_rejoin") or {}
        live_cmds_after = sum(rec.get("sent", {}).get("CentralCommand", 0) for rec in hub.get("timeline", [])
                              if rec["t"] > rejoin_at)
        cmds = (rj.get("received") or {}).get("CentralCommand")
        from_history = None if cmds is None else max(cmds - live_cmds_after, 0)
        rows = [
            ["edge failure noticed by the central node after (s)",
             None if not detected else round(detected["t_s"] - leave_at, 3)],
            ["  how", None if not detected else ("liveliness lost" if detected is lost else "writer unmatched")],
            ["UnitStatus deadline misses at the central node", (hub.get("requested_deadline_missed") or {}).get("UnitStatus", 0)],
            ["rejoined edge: discovery time after restart (s)", rj.get("discovery_s")],
            ["central node sees the edge again at (s)", None if not back else back["t_s"]],
            ["rejoined edge: CentralCommand samples received", cmds],
            ["  of them from history (TRANSIENT_LOCAL)", from_history],
        ]
        self.say("\n" + table(["", "value"], rows))
        return {"demo": "join-leave", "edge": k, "leave_at": leave_at, "rejoin_at": rejoin_at, "rows": rows,
                "hub_liveliness_events": ev, "run_dir": str(run_dir)}

    # ================================================================ 3. load scaling
    def scaling(self) -> dict:
        a = self.args
        steps = [int(x) for x in str(a.steps).split(",") if x.strip()]
        step_sec = a.step_sec
        warm = min(5.0, step_sec / 3)
        rate = float(self.ep.get("rate_hz_per_instance", 1.0))
        self.say(f"=== 3. Load scaling: {self.ep['topic']} with {', '.join(map(str, steps))} entities at "
                 f"{rate:g} Hz, {step_sec:g}s per step")
        out_rows, steps_out = [], []
        for n_ent in steps:
            self.say(f"--- {n_ent} entities")
            run = self.run_system(self.out_dir / "scaling" / f"entities_{n_ent}", step_sec,
                                  self.common_argv(extra_sets=[f"{self.ep['topic']}.instances={n_ent}"]))
            res = run["results"]
            hub, edges = self.hub_of(res), self.edges_of(res)
            t = self.ep["topic"]
            sent = timeline_avg(hub, "sent", t, warm, step_sec)
            recv = mean([timeline_avg(e, "received", t, warm, step_sec) for e in edges])
            p99 = max([x for x in (timeline_p99(e, t, warm, step_sec) for e in edges) if x is not None], default=None)
            cap = self.windows_from_capture(run, {"steady": (warm, step_sec)})
            steady = (cap or {}).get("steady", {})
            row = [n_ent, sent, recv, p99, timeline_avg(hub, "cpu", None, warm, step_sec),
                   mean([timeline_avg(e, "cpu", None, warm, step_sec) for e in edges]),
                   steady.get("total_mbps"), steady.get("pps")]
            out_rows.append(row)
            steps_out.append({"entities": n_ent, "capture": cap, "run_dir": str(self.out_dir / "scaling" / f"entities_{n_ent}")})
        self.say("\n" + table(["entities", "sent/s (hub)", "recv/s per edge", "P99 ms (worst s)", "hub CPU %",
                               "edge CPU %", "Mbps (capture)", "packets/s"], out_rows))
        return {"demo": "scaling", "rows": out_rows, "steps": steps_out}

    # ================================================================ 4. link degradation
    def degrade(self) -> dict:
        a = self.args
        from ddslab import netem
        duration = a.duration or 45.0
        at, until = a.at, a.until
        if not 0 < at < until < duration:
            raise SystemExit("degrade: need 0 < --at < --until < --duration")
        cond = {"rate_mbit": a.rate_mbit, "delay_ms": a.delay_ms, "jitter_ms": a.jitter_ms, "loss_pct": a.loss_pct}
        cond = {k: v for k, v in cond.items() if v}
        apply_cmd, clear_cmd = netem.commands(a.dev, cond)
        if not a.netem_dry_run:
            ok, why = netem.supported()
            if not ok:
                raise SystemExit(f"degrade: {why} (or use --netem-dry-run to only print the commands)")
        self.say(f"=== 4. Link degradation on {a.dev}: {' '.join(netem.netem_args(cond))} from {at:g}s to {until:g}s")

        def degrade_on(ctx):
            netem.apply(a.dev, cond, dry_run=a.netem_dry_run)
            self.say(f">>> t={time.time() - ctx['start_at']:.1f}s link degraded: {' '.join(apply_cmd)}")
            return " ".join(apply_cmd)

        def degrade_off(ctx):
            netem.clear(a.dev, dry_run=a.netem_dry_run)
            self.say(f">>> t={time.time() - ctx['start_at']:.1f}s link restored: {' '.join(clear_cmd)}")
            return " ".join(clear_cmd)

        try:
            run = self.run_system(self.out_dir / "degrade", duration, self.common_argv(),
                                  [(at, degrade_on), (until, degrade_off)])
        finally:
            netem.clear(a.dev, dry_run=a.netem_dry_run)
        res = run["results"]
        hub, edges = self.hub_of(res), self.edges_of(res)
        # skip the seconds right after each change (queues drain, rates settle): 2 s, less in short windows
        windows = {"before": (min(3.0, at / 2), at), "during": (at + min(2.0, (until - at) / 2), until),
                   "after": (until + min(2.0, (duration - until) / 2), duration)}
        cap = self.windows_from_capture(run, windows)
        t = self.ep["topic"]
        rows = []
        for w, (wa, wb) in windows.items():
            c = (cap or {}).get(w, {})
            rows.append([w, f"{wa:g}-{wb:g}s", mean([timeline_avg(e, "received", t, wa, wb) for e in edges]),
                         max([x for x in (timeline_p99(e, t, wa, wb) for e in edges) if x is not None], default=None),
                         timeline_avg(hub, "received", "UnitStatus", wa, wb), c.get("total_mbps"),
                         c.get("reliability_ctrl_kbps")])
        self.say("\n" + table(["window", "seconds", f"{t} recv/s per edge", "P99 ms (worst s)",
                               "UnitStatus recv/s (hub)", "Mbps (capture)", "HB/ACKNACK kbps"], rows))
        missing = {e["node"]: e.get("missing") for e in edges}
        self.say(f"samples missing (sequence gaps) per edge: {missing}")
        return {"demo": "degrade", "netem": {"dev": a.dev, "apply": apply_cmd, "clear": clear_cmd,
                                             "dry_run": bool(a.netem_dry_run)},
                "rows": rows, "missing": missing, "capture": cap, "events": run["events"]}

    # ================================================================ 5. live QoS switch
    def qos_switch(self) -> dict:
        a = self.args
        duration = a.duration or 40.0
        sw = a.switch_at
        if not 0 < sw < duration:
            raise SystemExit("qos-switch: need 0 < --switch-at < --duration")
        t = self.ep["topic"]
        scen = json.loads(Path(a.scenario).read_text(encoding="utf-8"))
        scen["xml_files"] = R.xml_files(self.cfg) if not a.static_endpoints else scen.get("xml_files", [])
        scen["phases"] = [{"at_sec": sw, "label": "optimized", "stream_qos": {t: a.to}, "enable_cft": not a.no_cft}]
        run_dir = self.out_dir / "qos-switch"
        run_dir.mkdir(parents=True, exist_ok=True)
        phased = run_dir / "scenario_phased.json"
        phased.write_text(json.dumps(scen, indent=2))
        self.say(f"=== 5. Live QoS switch at {sw:g}s: {t} -> {a.to}" + ("" if a.no_cft else " + content filters"))
        run = self.run_system(run_dir, duration, self.common_argv(scenario=str(phased)))
        res = run["results"]
        hub, edges = self.hub_of(res), self.edges_of(res)
        windows = {"before": (min(3.0, sw / 2), sw), "after": (sw + min(3.0, (duration - sw) / 2), duration)}
        cap = self.windows_from_capture(run, windows)
        rows = []
        for w, (wa, wb) in windows.items():
            c = (cap or {}).get(w, {})
            rows.append([w, f"{wa:g}-{wb:g}s", mean([timeline_avg(e, "received", t, wa, wb) for e in edges]),
                         max([x for x in (timeline_p99(e, t, wa, wb) for e in edges) if x is not None], default=None),
                         timeline_avg(hub, "cpu", None, wa, wb), c.get("total_mbps"), c.get("pps")])
        if len(rows) == 2:
            rows.append(["change", ""] + [change_pct(b, f) for b, f in zip(rows[0][2:], rows[1][2:])])
        self.say("\n" + table(["window", "seconds", f"{t} recv/s per edge", "P99 ms (worst s)", "hub CPU %",
                               "Mbps (capture)", "packets/s"], rows))
        return {"demo": "qos-switch", "to": a.to, "cft": not a.no_cft, "rows": rows, "capture": cap,
                "phases": {n: (r or {}).get("phases") for n, r in res.items()}}


# --------------------------------------------------------------------------
# Command line
# --------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="The plan's five scripted demos on one machine")
    p.add_argument("demo", choices=DEMOS + ("all",))
    p.add_argument("--scenario", default=str(R.DEFAULT_SCENARIO))
    p.add_argument("--edges", type=int, help="number of edge nodes (default: scenario)")
    p.add_argument("--duration", type=float, help="seconds per run (default per demo: 20 / 45 / - / 45 / 40)")
    p.add_argument("--participant-qos", action="append", help="as on the runner, for every node")
    p.add_argument("--stream-qos", action="append", help="as on the runner, for every node")
    p.add_argument("--enable-cft", action="store_true")
    p.add_argument("--peers")
    p.add_argument("--cds")
    p.add_argument("--static-endpoints")
    p.add_argument("--domain", type=int)
    p.add_argument("--set", action="append", default=[], metavar="KEY=VALUE")
    p.add_argument("--capture", action="store_true", help="record the domain's traffic and report bytes / packets")
    p.add_argument("--iface", default="lo", help="capture interface (default lo: every node on this machine)")
    p.add_argument("--show", choices=("hub", "events", "quiet"), default="hub",
                   help="console: the central node's output and everyone's events (default), events only, or nothing")
    p.add_argument("--out-dir", help="default results/connext77/<demo>-<time>")
    p.add_argument("--python", default=sys.executable, help="interpreter that runs the nodes")
    p.add_argument("--runner", default=str(RUNNER), help=argparse.SUPPRESS)
    g = p.add_argument_group("join-leave")
    g.add_argument("--leave-edge", type=int, help="edge to kill (default: the last one)")
    g.add_argument("--leave-at", type=float, default=15.0)
    g.add_argument("--rejoin-at", type=float, default=30.0)
    g = p.add_argument_group("scaling")
    g.add_argument("--steps", default="10,100,1000", help="entity counts, one run each")
    g.add_argument("--step-sec", type=float, default=20.0)
    g = p.add_argument_group("degrade (Linux tc/netem, root or passwordless sudo)")
    g.add_argument("--dev", default="lo", help="interface to shape (lo: every node on this machine)")
    g.add_argument("--rate-mbit", type=float, default=1.0)
    g.add_argument("--delay-ms", type=float, default=50.0)
    g.add_argument("--jitter-ms", type=float, default=0.0)
    g.add_argument("--loss-pct", type=float, default=5.0)
    g.add_argument("--at", type=float, default=15.0, help="degrade from this second")
    g.add_argument("--until", type=float, default=35.0, help="restore at this second")
    g.add_argument("--netem-dry-run", action="store_true", help="print the tc commands, do not shape")
    g = p.add_argument_group("qos-switch")
    g.add_argument("--switch-at", type=float, default=20.0)
    g.add_argument("--to", default="QoS_HighRate_Batched_Compressed", help="profile of EntityPicture after the switch")
    g.add_argument("--no-cft", action="store_true", help="switch the QoS only, without content filters")
    return p


def main(argv: list[str] | None = None, console=sys.stdout) -> int:
    args = build_parser().parse_args(argv)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    out_dir = Path(args.out_dir) if args.out_dir else REPO / "results" / "connext77" / f"{args.demo}-{stamp}"
    try:
        demo = Demo(args, out_dir, console)
    except R.ScenarioError as e:
        print(f"scenario error: {e}", file=sys.stderr)
        return 2
    names = DEMOS if args.demo == "all" else (args.demo,)
    summaries = []
    for name in names:
        summaries.append(getattr(demo, name.replace("-", "_"))())
        demo.say()
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "demo_summary.json").write_text(json.dumps(summaries, indent=2, default=str))
    demo.say(f"results: {out_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
