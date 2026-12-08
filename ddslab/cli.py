"""ddslab command line."""
from __future__ import annotations

import argparse
import os
import shutil
import sys
from pathlib import Path

from . import __version__


def _model(path):
    from .model import ModelError, load_model
    try:
        return load_model(path)
    except ModelError as e:
        print(f"model errors in {path}:", file=sys.stderr)
        for line in e.errors:
            print(f"  - {line}", file=sys.stderr)
        raise SystemExit(2)
    except FileNotFoundError:
        raise SystemExit(f"model file not found: {path}")


def _matrix(path, model):
    from .matrix import MatrixError, load_matrix
    try:
        return load_matrix(path, model)
    except MatrixError as e:
        print(f"matrix errors in {path}:", file=sys.stderr)
        for line in e.errors:
            print(f"  - {line}", file=sys.stderr)
        raise SystemExit(2)
    except FileNotFoundError:
        raise SystemExit(f"matrix file not found: {path}")


# ---------------------------------------------------------------------------
def cmd_init(a) -> int:
    dst = Path(a.dir)
    dst.mkdir(parents=True, exist_ok=True)
    src = Path(__file__).parent / "templates"
    for name in ("traffic_model.yaml", "matrix.yaml"):
        target = dst / name
        if target.exists() and not a.force:
            print(f"exists, not overwritten: {target} (use --force)")
            continue
        shutil.copy(src / name, target)
        print(f"wrote {target}")
    print("next: fill traffic_model.yaml, then  ddslab check traffic_model.yaml  and  ddslab calc traffic_model.yaml")
    return 0


def cmd_check(a) -> int:
    from .model import describe_rate, fmt_rate
    from .util import table
    m = _model(a.model)
    counts = m.counts()
    print(f"model '{m.name}'  domain {m.domain_id}  nodes {m.total_nodes()}")
    print()
    print(table([[r.name, r.count, len(m.writes(r.name)), len(m.reads(r.name))] for r in m.roles.values()],
                ["role", "count", "writes", "reads"]))
    print()
    rows = []
    for t in m.topics.values():
        wn = m.writer_nodes(t, counts)
        rn = m.reader_nodes(t, counts)
        per = t.rate_per_writer()
        rows.append([t.name, t.payload_bytes, describe_rate(t), fmt_rate(per), wn, rn, fmt_rate(per * wn),
                     f"{per * wn * t.payload_bytes * 8 / 1e6:.3f}", t.reliability, t.durability,
                     "all" if t.history_depth is None else t.history_depth])
    print(table(rows, ["topic", "bytes", "pattern", "samples/s/writer", "writer nodes", "reader nodes",
                       "samples/s total", "payload Mbps", "reliability", "durability", "history"],
                "lrlrrrrrlll"))
    for w in m.warnings:
        print(f"warning: {w}")
    if a.matrix:
        mx = _matrix(a.matrix, m)
        runs = mx.runs(m)
        print(f"\nmatrix: {len(runs)} run(s), {mx.duration_sec:.0f}s each, hosts: "
              + ", ".join(h.name for h in mx.hosts))
        from .plan import PlanError, build_plan
        for r in runs:
            try:
                plan = build_plan(m, mx, r)
                print(f"  {r.run_id}: {len(plan['nodes'])} nodes in {len(plan['processes'])} process(es), "
                      f"discovery {r.variant.discovery}/{r.variant.discovery_peers}")
            except PlanError as e:
                print(f"  {r.run_id}: ERROR {e}")
                return 2
    return 0


def _parse_list(s: str) -> list[float]:
    out = []
    for part in s.split(","):
        part = part.strip()
        if ":" in part or ".." in part:
            lo, hi, *step = part.replace("..", ":").split(":")
            st = float(step[0]) if step else 1.0
            x = float(lo)
            while x <= float(hi) + 1e-9:
                out.append(x)
                x += st
        elif part:
            out.append(float(part))
    return out


def cmd_calc(a) -> int:
    from .calc import calculate
    from .constants import CALIBRATION_HELP, Calibration
    from .matrix import Variant
    from .util import fmt_bytes, fmt_mbps, fmt_s, table, write_json
    if a.explain:
        cal = Calibration.load(a.calibration)
        for k, v in cal.to_dict().items():
            if k != "source":
                print(f"{k:32s} {v!s:>10}  {CALIBRATION_HELP.get(k, '')}")
        return 0
    m = _model(a.model)
    cal = Calibration.load(a.calibration)
    variants = [Variant("baseline")]
    if a.matrix:
        mx = _matrix(a.matrix, m)
        variants = mx.variants
        late_role = mx.late_joiner.role if mx.late_joiner else None
    else:
        late_role = None
    late_role = a.late or late_role
    if a.variant:
        variants = [v for v in variants if v.name in a.variant]
        if not variants:
            raise SystemExit(f"no variant named {a.variant}")
    count_sets = []
    if a.sweep:
        role, _, vals = a.sweep.partition("=")
        if role not in m.roles:
            raise SystemExit(f"--sweep: unknown role '{role}'")
        for v in _parse_list(vals):
            c = m.counts()
            c[role] = int(v)
            count_sets.append(c)
    elif a.factor:
        import math
        for f in _parse_list(a.factor):
            count_sets.append({r: (int(math.ceil(c * f)) if c else 0) for r, c in m.counts().items()})
    else:
        count_sets = [m.counts()]
    results = []
    rows = []
    for v in variants:
        for c in count_sets:
            r = calculate(m, v, c, cal, late_join_role=late_role)
            results.append(r)
            d = r.discovery
            fit = ""
            if r.budgets:
                fit = " ".join(f"{b['budget_mbps']:g}:{'ok' if b['fits'] else 'NO'}" for b in r.budgets)
            rows.append([v.name, r.nodes, fmt_mbps(r.data_per_s.link_mbps), fmt_mbps(r.control_per_s.link_mbps),
                         fmt_mbps(r.discovery.steady_per_s.link_mbps), fmt_mbps(r.total_steady_per_s.link_mbps),
                         f"{r.total_steady_per_s.pkts:,.0f}", fmt_mbps(r.peak_data_per_s.link_mbps + r.control_per_s.link_mbps + d.steady_per_s.link_mbps),
                         fmt_bytes(d.startup.link_bytes), fmt_bytes(r.late_join.total.link_bytes) if r.late_join else "-",
                         fit])
    print(f"model '{m.name}', calibration: {cal.source}, link overhead {m.network.link_overhead_bytes} B/pkt, MTU {m.network.mtu}")
    print(table(rows, ["variant", "nodes", "data Mbps", "reliab. Mbps", "discov. Mbps", "total Mbps", "total pps",
                       "peak Mbps", "startup discovery", "late join", "budgets (Mbps)"], "lrrrrrrrrrl"))
    if len(results) == 1 or a.detail:
        for r in results[:1] if not a.detail else results:
            print(f"\n[{r.variant}, {r.nodes} nodes] per topic (per writer node):")
            print(table([[s.topic, s.role, s.remote_readers, "multicast" if s.multicast else "unicast",
                          f"{s.samples_per_s:,.1f}", f"{s.samples_per_msg:.1f}", f"{s.data_msg.ip_bytes:,.0f}",
                          fmt_mbps(s.data_per_s.link_mbps), f"{s.data_per_s.pkts:,.0f}",
                          f"{s.hb_per_s.msgs:,.1f}", f"{s.ack_per_s_per_reader.msgs * s.remote_readers:,.1f}"]
                         for s in r.streams],
                        ["topic", "writer role", "remote readers", "delivery", "samples/s", "samples/msg",
                         "IP bytes/msg", "Mbps", "pps", "HB/s", "ACKNACK/s"], "llrlrrrrrrr"))
            print("\nper node (one node of each role):")
            print(table([[role, x["nodes"], fmt_mbps(x["tx"].link_mbps), f"{x['tx'].pkts:,.0f}",
                          fmt_mbps(x["rx"].link_mbps), f"{x['rx'].pkts:,.0f}"]
                         for role, x in r.per_role.items() if x["nodes"]],
                        ["role", "nodes", "tx Mbps", "tx pps", "rx Mbps", "rx pps"]))
            for b in r.budgets:
                print(f"budget {b['budget_mbps']:g} Mbps: steady {b['steady_util'] * 100:.0f}%, peak "
                      f"{b['peak_util'] * 100:.0f}%, busiest node tx {b['max_node_tx_util'] * 100:.0f}% / rx "
                      f"{b['max_node_rx_util'] * 100:.0f}%, startup discovery needs at least "
                      f"{fmt_s(b['startup_discovery_min_s'])}"
                      + (f", late join at least {fmt_s(b.get('late_join_min_s'))}" if r.late_join else ""))
    print("\nEstimates: framing is exact; Connext-specific sizes are defaults until you calibrate "
          "(ddslab calc --explain, --calibration runs/<run>/calibration.json).")
    if any(r.discovery_mode in ("sdp2", "static2") for r in results):
        from .calc import SPDP2_NOTE
        print("Note: " + SPDP2_NOTE)
    unmodeled = {v.name: v.unmodeled() for v in variants if v.unmodeled()}
    if unmodeled:
        print("Not in these estimates (measure with `ddslab run`): "
              + "; ".join(f"{name}: {', '.join(u)}" for name, u in unmodeled.items()) + ".")
    if a.json:
        write_json(a.json, {"calibration": cal.to_dict(), "results": [r.to_dict() for r in results]})
        print(f"wrote {a.json}")
    if a.html:
        from .report import calc_report
        calc_report(m, results, cal, a.html)
        print(f"wrote {a.html}")
    return 0


def cmd_gen(a) -> int:
    from .gen_xml import validate_with_connext, write_run_files
    from .orchestrate import select_runs
    from .plan import build_plan
    m = _model(a.model)
    mx = _matrix(a.matrix, m)
    for r in select_runs(mx.runs(m), a.only):
        plan = build_plan(m, mx, r)
        files = write_run_files(plan, Path(a.out) / r.run_id)
        msg = f"{r.run_id}: {files['xml']}"
        try:
            probs = validate_with_connext(files["xml"], plan)
            msg += "  (Connext parser: " + ("OK" if not probs else "; ".join(probs)) + ")"
        except ImportError:
            msg += "  (rti.connextdds not installed: XML not checked)"
        print(msg)
    return 0


def cmd_run(a) -> int:
    from .orchestrate import run_matrix
    _matrix(a.matrix, _model(a.model))  # report model/matrix errors readably before starting
    return run_matrix(a.model, a.matrix, a.out, only=a.only, dry_run=a.dry_run, no_capture=a.no_capture,
                      token=a.token, keep_going=not a.stop_on_error, make_report=not a.no_report)


def cmd_node(a) -> int:
    from .node import run_nodes
    return run_nodes(a.run_dir, [n for n in a.nodes.split(",") if n])


def cmd_analyze(a) -> int:
    from .analyze import analyze_pcap, analyze_run
    from .util import write_json
    if a.pcap:
        metrics = analyze_pcap(a.pcap, a.plan, a.link_overhead)
        out = Path(a.json or "capture_metrics.json")
        write_json(out, metrics)
        _print_capture_summary(metrics)
        print(f"wrote {out}")
        if a.html:
            from .report import capture_report
            capture_report(metrics, a.html)
            print(f"wrote {a.html}")
        return 0
    rc = 0
    for rd in a.run_dirs:
        p = Path(rd)
        if not (p / "plan.json").exists():
            print(f"{rd}: not a run directory (plan.json missing)")
            rc = 2
            continue
        metrics = analyze_run(p, a.link_overhead)
        write_json(p / "metrics.json", metrics)
        if metrics.get("calibration"):
            write_json(p / "calibration.json", {"calibration": {k: v for k, v in metrics["calibration"].items()
                                                                if not k.startswith("_")},
                                                "samples": metrics["calibration"].get("_samples", {}),
                                                "run": metrics.get("run_id")})
        print(f"{rd}: metrics.json written")
        _print_capture_summary(metrics)
    return rc


def _print_capture_summary(m: dict) -> None:
    from .util import fmt_bytes, fmt_mbps, table
    st = m.get("steady")
    if not st:
        print("  no capture data")
        return
    tot = st["total"]
    print(f"  window {st['window'][0]:.1f}-{st['window'][1]:.1f}s: {fmt_mbps(tot['link_mbps'])} Mbps link, "
          f"{fmt_mbps(tot['ip_mbps'])} Mbps IP, {tot['pps']:,.0f} pps")
    rows = [[c, fmt_mbps(v["link_mbps"]), f"{v['pps']:,.1f}", f"{v['share'] * 100:.1f}%"]
            for c, v in st["by_category"].items() if v["ip_mbps"]]
    print(table(rows, ["category", "link Mbps", "pps", "bytes share"]))
    su = m.get("startup", {})
    ua = su.get("until_all_matched") or su.get("first_10s")
    if ua:
        label = "until all matched" if su.get("until_all_matched") else "first 10 s"
        print(f"  discovery {label}: {fmt_bytes(ua['discovery_link_bytes'])} in {ua['discovery_pkts']:,.0f} packets")
    names = [n for n in (m.get("participants") or {}).values() if n]
    if names:
        print(f"  participants seen: {', '.join(sorted(names)[:20])}{' ...' if len(names) > 20 else ''}")


def cmd_report(a) -> int:
    from .report import build_report
    path = build_report(Path(a.results), a.out)
    print(f"wrote {path}")
    return 0


def cmd_agent(a) -> int:
    from .agent import serve
    serve(a.bind, a.port, a.token, a.workdir)
    return 0


def cmd_doctor(a) -> int:
    from .doctor import check, check_static
    if a.check_static:
        return check_static(a.check_static)
    return check(interfaces=a.interfaces, dds_smoke=a.smoke)


def cmd_netem(a) -> int:
    from . import netem
    if a.action == "show":
        print(netem.show(a.dev))
        return 0
    if a.action == "clear":
        print(" ".join(netem.clear(a.dev, dry_run=a.dry_run)))
        return 0
    cond = {"rate_mbit": a.rate_mbit, "delay_ms": a.delay_ms, "jitter_ms": a.jitter_ms, "loss_pct": a.loss_pct,
            "limit_pkts": a.limit}
    if not netem.netem_args(cond):
        raise SystemExit("ddslab netem apply: give at least one of --rate-mbit, --delay-ms, --loss-pct")
    try:
        print(" ".join(netem.apply(a.dev, cond, dry_run=a.dry_run)))
    except netem.NetemError as e:
        print(f"netem: {e}", file=sys.stderr)
        return 1
    return 0


def cmd_perftest(a) -> int:
    from .model import ModelError
    from .perftest import perftest_commands
    m = _model(a.model)
    try:
        print(perftest_commands(m, a.topic, a.duration, a.subscribers, a.batch_bytes))
    except ModelError as e:
        raise SystemExit("; ".join(e.errors))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="ddslab", description="DDS traffic & discovery capacity lab (RTI Connext)")
    p.add_argument("--version", action="version", version=f"ddslab {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("init", help="copy the fill-in templates (traffic model + matrix) to a folder")
    s.add_argument("dir", nargs="?", default=".")
    s.add_argument("--force", action="store_true")
    s.set_defaults(fn=cmd_init)

    s = sub.add_parser("check", help="validate a traffic model (and matrix) and print derived rates")
    s.add_argument("model")
    s.add_argument("--matrix")
    s.set_defaults(fn=cmd_check)

    s = sub.add_parser("calc", help="estimate bandwidth, packets and discovery load without running DDS")
    s.add_argument("model", nargs="?")
    s.add_argument("--matrix", help="take variants (and late joiner) from a matrix file")
    s.add_argument("--variant", action="append", help="only these variants (repeatable)")
    s.add_argument("--factor", help="scale all role counts, e.g. 0.5,1,2,4 or 1:10:1")
    s.add_argument("--sweep", help="sweep one role's count, e.g. sensor=1,5,10,50 or sensor=10:100:10")
    s.add_argument("--late", help="estimate a late joiner of this role")
    s.add_argument("--calibration", help="calibration.json from a measured run")
    s.add_argument("--detail", action="store_true", help="per-topic and per-node tables for every result")
    s.add_argument("--json", help="write results as JSON")
    s.add_argument("--html", help="write an HTML report with charts")
    s.add_argument("--explain", action="store_true", help="list the calibration values and what they mean")
    s.set_defaults(fn=cmd_calc)

    s = sub.add_parser("gen", help="write the XML (types/QoS/static discovery) and plan for each run, without running")
    s.add_argument("model")
    s.add_argument("--matrix", required=True)
    s.add_argument("--out", default="generated")
    s.add_argument("--only", action="append", help="run id pattern (repeatable), e.g. 'batching*'")
    s.set_defaults(fn=cmd_gen)

    s = sub.add_parser("run", help="run the matrix: launch nodes, capture, shape, analyze, report")
    s.add_argument("model")
    s.add_argument("--matrix")
    s.add_argument("--out", required=True)
    s.add_argument("--only", action="append", help="run id pattern (repeatable)")
    s.add_argument("--dry-run", action="store_true", help="only generate files")
    s.add_argument("--no-capture", action="store_true")
    s.add_argument("--no-report", action="store_true")
    s.add_argument("--stop-on-error", action="store_true")
    s.add_argument("--token", help="agent token (or DDSLAB_TOKEN)")
    s.set_defaults(fn=cmd_run)

    s = sub.add_parser("node", help="(internal) run nodes of a generated run")
    s.add_argument("--run-dir", required=True)
    s.add_argument("--nodes", required=True)
    s.set_defaults(fn=cmd_node)

    s = sub.add_parser("analyze", help="analyze run directories, or any capture of a Connext system (--pcap)")
    s.add_argument("run_dirs", nargs="*")
    s.add_argument("--pcap", nargs="+", help="capture file(s) of any RTI Connext system")
    s.add_argument("--plan", help="plan.json to name topics/nodes (with --pcap)")
    s.add_argument("--link-overhead", type=float, default=None, help="bytes per packet added by the link (default 38)")
    s.add_argument("--json")
    s.add_argument("--html")
    s.set_defaults(fn=cmd_analyze)

    s = sub.add_parser("report", help="build the HTML comparison report of a results folder")
    s.add_argument("results")
    s.add_argument("--out")
    s.set_defaults(fn=cmd_report)

    s = sub.add_parser("agent", help="serve runs on this host for a remote orchestrator")
    s.add_argument("--bind", default="0.0.0.0")
    s.add_argument("--port", type=int, default=7788)
    s.add_argument("--token")
    s.add_argument("--workdir", default="ddslab_agent_runs")
    s.set_defaults(fn=cmd_agent)

    s = sub.add_parser("doctor", help="check Python, Connext/license, capture and shaping tools")
    s.add_argument("--interfaces", action="store_true", help="list capture interfaces")
    s.add_argument("--smoke", action="store_true", help="create two participants and time their discovery")
    s.add_argument("--check-static", metavar="RUN_DIR", help="verify discovery of a generated run (e.g. static)")
    s.set_defaults(fn=cmd_doctor)

    s = sub.add_parser("netem", help="apply/clear/show Linux tc netem shaping by hand")
    s.add_argument("action", choices=["apply", "clear", "show"])
    s.add_argument("--dev", default="lo")
    s.add_argument("--rate-mbit", type=float)
    s.add_argument("--delay-ms", type=float)
    s.add_argument("--jitter-ms", type=float)
    s.add_argument("--loss-pct", type=float)
    s.add_argument("--limit", type=int)
    s.add_argument("--dry-run", action="store_true")
    s.set_defaults(fn=cmd_netem)

    s = sub.add_parser("perftest", help="print RTI Perftest command lines that reproduce one topic")
    s.add_argument("model")
    s.add_argument("--topic", required=True)
    s.add_argument("--duration", type=int, default=60)
    s.add_argument("--subscribers", type=int, default=None, help="override the number of subscriber processes")
    s.add_argument("--batch-bytes", type=int, default=0, help="Perftest -batchSize (0 = no batching)")
    s.set_defaults(fn=cmd_perftest)
    return p


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):  # e.g. a Hebrew system name printed into a cp1252 pipe on Windows
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    args = build_parser().parse_args(argv)
    if args.cmd == "calc" and not args.explain and not args.model:
        raise SystemExit("ddslab calc: give a model file (or --explain)")
    try:
        return int(args.fn(args) or 0)
    except BrokenPipeError:  # output piped into head/less that closed early
        try:
            sys.stdout = open(os.devnull, "w")
        except OSError:
            pass
        return 0
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
