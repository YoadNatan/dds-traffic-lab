"""Stand-in for connext77/dds_generic_runner.py in the demo launcher tests: same
command line, same JSON summary shape, deterministic numbers, no DDS.

EntityPicture: the hub sends instances x 10 per second and each edge receives
all of it, half after a phase that switches content filters on. Env:
STUB_LEAVE_AT / STUB_REJOIN_AT make the hub report the liveliness events a
killed and restarted edge would cause."""
import argparse
import json
import os
import sys
import time

p = argparse.ArgumentParser()
p.add_argument("--role")
p.add_argument("--node-id", type=int, default=1)
p.add_argument("--edges", type=int, default=4)
p.add_argument("--duration", type=float, default=5)
p.add_argument("--start-at", type=float)
p.add_argument("--json-out")
p.add_argument("--scenario")
p.add_argument("--set", action="append", default=[])
args, _unknown = p.parse_known_args()

instances = 200
for s in args.set:
    if s.startswith("EntityPicture.instances="):
        instances = int(s.split("=", 1)[1])
phases = []
if args.scenario:
    phases = json.load(open(args.scenario)).get("phases", [])
switch = float(phases[0]["at_sec"]) if phases else None

name = "Central_Node" if args.role == "hub" else f"Edge_{args.node_id}"
if args.start_at and args.start_at > time.time():
    time.sleep(args.start_at - time.time())
t0 = args.start_at or time.time()
print(f"[{name}] participant created in 0.010s", flush=True)
print(f"[{name}] all endpoints matched 0.090s after creation", flush=True)

timeline = []
sec = 1
while time.time() < t0 + args.duration:
    wait = t0 + sec - time.time()
    if wait > 0:
        time.sleep(wait)
    rate = instances * 10
    if args.role == "hub":
        rec = {"t": sec, "cpu": 20.0, "sent": {"EntityPicture": rate, "CentralCommand": 0},
               "received": {"UnitStatus": args.edges}, "latency_ms": {"UnitStatus": [0.5, 1.0]}}
    else:
        got = rate // 2 if switch is not None and sec > switch else rate
        rec = {"t": sec, "cpu": 5.0, "sent": {"UnitStatus": 1}, "received": {"EntityPicture": got, "CentralCommand": 0},
               "latency_ms": {"EntityPicture": [1.0, 2.0 + sec / 10]}}
    timeline.append(rec)
    print(f"[{name} t={sec:3d}s] tick", flush=True)
    sec += 1

events = []
if args.role == "hub" and os.environ.get("STUB_LEAVE_AT"):
    la, ra = float(os.environ["STUB_LEAVE_AT"]), float(os.environ["STUB_REJOIN_AT"])
    events = [{"t_s": 0.1, "topic": "UnitStatus", "alive": args.edges, "not_alive": 0, "alive_change": args.edges,
               "not_alive_change": 0},
              {"t_s": la + 0.5, "topic": "UnitStatus", "alive": args.edges - 1, "not_alive": 1, "alive_change": -1,
               "not_alive_change": 1},
              {"t_s": ra + 0.3, "topic": "UnitStatus", "alive": args.edges, "not_alive": 0, "alive_change": 1,
               "not_alive_change": -1}]
    print(f"[{name}] LIVELINESS LOST on UnitStatus", flush=True)
received = {"CentralCommand": 10} if args.role == "edge" else {"UnitStatus": len(timeline) * args.edges}
summary = {"node": name, "role": args.role, "node_id": args.node_id, "t0_epoch": t0,
           "participant_created_s": 0.01, "all_matched_s": 0.1, "discovery_s": 0.09,
           "received": received, "missing": {"EntityPicture": 0} if args.role == "edge" else {},
           "liveliness_events": events, "requested_deadline_missed": {"UnitStatus": 2 if events else 0},
           "phases": [{"label": "optimized", "at_sec": switch}] if switch is not None else [],
           "timeline": timeline, "errors": [], "argv": sys.argv[1:]}
print(f"[{name}] final: sent ... received {received}", flush=True)
with open(args.json_out, "w") as f:
    json.dump(summary, f)
