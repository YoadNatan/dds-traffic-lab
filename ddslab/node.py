"""A load-generating DDS node (one DomainParticipant per node; several nodes
may share one Python process).

Started by the orchestrator (or an agent) as:
    python -m ddslab node --run-dir RUN --nodes sensor_1,sensor_2

It reads plan.json, run.json and ddslab.xml from RUN, waits for its scheduled
start, creates its participant, writers and readers, publishes at the model
rates and records:
  * when every endpoint reached its expected number of matches,
  * when the first sample (and a sample from every expected source) arrived,
  * samples sent / received / not delivered (sequence gaps), latency,
  * Connext protocol statistics per writer and reader.
Output: RUN/nodes/<node>/events.jsonl and summary.json
"""
from __future__ import annotations

import json
import os
import random
import threading
import time
import traceback
from pathlib import Path

from .model import HEADER_BYTES
from .util import lat_bucket, read_json, write_json

STATIC_CONFIG_PROPERTY = "dds.discovery.endpoint.lbediscovery.config_file"
TEXT_ALPHABET = b"0123456789 .,:-ABCDEFGHIJKLMNOPQRSTUVWXYZ"  # text-like: compresses to roughly 60-70%
PAD_POOL = 16

STATS_PERIOD_S = 1.0


def _now() -> float:
    return time.time()


class EventLog:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.f = path.open("a", encoding="utf-8", buffering=1)
        self.lock = threading.Lock()

    def write(self, ev: str, **fields) -> None:
        rec = {"t": _now(), "ev": ev}
        rec.update(fields)
        with self.lock:
            self.f.write(json.dumps(rec) + "\n")

    def close(self) -> None:
        with self.lock:
            self.f.close()


def _status_fields(status) -> dict:
    out = {}
    for name in dir(status):
        if name.startswith("_"):
            continue
        try:
            v = getattr(status, name)
        except Exception:  # pragma: no cover - depends on Connext
            continue
        if isinstance(v, bool) or callable(v):
            continue
        if isinstance(v, (int, float)):
            out[name] = v
    return out


class Node:
    def __init__(self, dds, spec: dict, plan: dict, provider, run_dir: Path, start_epoch: float,
                 host_offsets: dict[str, float]):
        self.dds = dds
        self.spec = spec
        self.plan = plan
        self.prov = provider
        self.name = spec["name"]
        self.dir = run_dir / "nodes" / self.name
        self.log = EventLog(self.dir / "events.jsonl")
        self.topics = plan["model"]["topics"]
        self.run_dir = run_dir
        self.payload_fill = (plan.get("variant") or {}).get("payload_fill") or "zeros"
        self.cpu0: tuple[float, float] | None = None
        timing = plan["timing"]
        self.start_at = start_epoch + float(spec.get("start_offset_sec", 0.0))
        self.end_at = start_epoch + float(timing["duration_sec"])
        self.close_at = self.end_at + float(timing.get("linger_sec", 3.0))
        self.stop_writing = threading.Event()
        self.stop_all = threading.Event()
        self.lock = threading.Lock()
        nodes = plan["nodes"]
        self.src_name = {n["src_id"]: n["name"] for n in nodes}
        self.src_host = {n["src_id"]: n["host"] for n in nodes}
        self.host_offsets = host_offsets
        self.my_offset = host_offsets.get(spec["host"], 0.0)
        # results
        self.t0: float | None = None
        self.sent = {t: 0 for t in spec["writes"]}
        self.target = {t: 0 for t in spec["writes"]}
        self.write_errors = {t: 0 for t in spec["writes"]}
        self.received = {t: 0 for t in spec["reads"]}
        self.lost = {t: 0 for t in spec["reads"]}
        self.dups = {t: 0 for t in spec["reads"]}
        self.last_seq: dict[tuple[str, int], int] = {}
        self.first_sample: dict[str, float] = {}
        self.first_from: dict[str, dict[str, float]] = {t: {} for t in spec["reads"]}
        self.all_sources: dict[str, float] = {}
        self.lat_local: dict[str, dict[int, int]] = {t: {} for t in spec["reads"]}
        self.lat_remote: dict[str, dict[int, int]] = {t: {} for t in spec["reads"]}
        self.matched_at: dict[str, float | None] = {}
        self.match_counts: dict[str, int] = {}
        self.all_matched: float | None = None
        self.errors: list[str] = []
        self.writers = {}
        self.readers = {}
        self.keep = []  # keep conditions/handlers alive

    # ------------------------------------------------------------------ setup
    def _create(self) -> None:
        dds = self.dds
        from .gen_xml import participant_profile_name, topic_profile_name

        self.t0 = _now()
        self.log.write("participant_create_begin")
        pqos = self.prov.participant_qos_from_profile(participant_profile_name(self.name))
        if self.plan["discovery"]["mode"] in ("static", "static2"):
            # Static endpoint discovery reads the endpoints of the other nodes from the run's XML. With the
            # Python API the plugin does not find that file by itself outside the default locations.
            pqos.property[STATIC_CONFIG_PROPERTY] = str(self.run_dir / self.plan["files"]["xml"])
        self.participant = dds.DomainParticipant(int(self.plan["domain_id"]), pqos)
        self.t_participant = _now()
        self.log.write("participant_created", instance_handle=str(self.participant.instance_handle))
        self.publisher = dds.Publisher(self.participant) if self.spec["writes"] else None
        self.subscriber = dds.Subscriber(self.participant) if self.spec["reads"] else None
        topics = {}
        for t in set(self.spec["writes"]) | set(self.spec["reads"]):
            dyn = self.prov.type(self.topics[t]["type_name"])
            topics[t] = (dds.DynamicData.Topic(self.participant, t, dyn), dyn)
        self.ws = dds.WaitSet()
        for t in self.spec["writes"]:
            topic, dyn = topics[t]
            wq = self.prov.datawriter_qos_from_profile(topic_profile_name(t))
            w = dds.DynamicData.DataWriter(self.publisher, topic, wq)
            self.writers[t] = (w, dyn)
            key = f"w:{t}"
            self.matched_at[key] = None
            self.match_counts[key] = 0
            sc = dds.StatusCondition(w)
            sc.enabled_statuses = dds.StatusMask.PUBLICATION_MATCHED
            sc.set_handler(self._pub_matched_handler(t, w))
            self.ws.attach_condition(sc)
            self.keep.append(sc)
        for t in self.spec["reads"]:
            topic, dyn = topics[t]
            rq = self.prov.datareader_qos_from_profile(topic_profile_name(t))
            r = dds.DynamicData.DataReader(self.subscriber, topic, rq)
            self.readers[t] = r
            key = f"r:{t}"
            self.matched_at[key] = None
            self.match_counts[key] = 0
            sc = dds.StatusCondition(r)
            sc.enabled_statuses = dds.StatusMask.SUBSCRIPTION_MATCHED
            sc.set_handler(self._sub_matched_handler(t, r))
            self.ws.attach_condition(sc)
            rc = dds.ReadCondition(r, dds.DataState.any, self._data_handler(t, r))
            self.ws.attach_condition(rc)
            self.keep += [sc, rc]
        self.log.write("endpoints_created", writers=list(self.writers), readers=list(self.readers))
        # endpoints that expect zero matches are matched already
        for key in self.matched_at:
            side, t = key.split(":", 1)
            exp = (self.spec["expect_writer_matches"] if side == "w" else self.spec["expect_reader_matches"]).get(t, 0)
            if exp == 0:
                self.matched_at[key] = _now()
        self._check_all_matched()

    def _expected(self, key: str) -> int:
        side, t = key.split(":", 1)
        return (self.spec["expect_writer_matches"] if side == "w" else self.spec["expect_reader_matches"]).get(t, 0)

    def _on_matched(self, key: str, topic: str, current: int, total: int, kind: str) -> None:
        now = _now()
        with self.lock:
            self.match_counts[key] = current
            exp = self._expected(key)
            first_time = self.matched_at[key] is None and current >= exp
            if first_time:
                self.matched_at[key] = now
        self.log.write(kind, topic=topic, current=current, total=total, expected=self._expected(key))
        if first_time:
            self._check_all_matched()

    def _check_all_matched(self) -> None:
        with self.lock:
            if self.all_matched is not None or any(v is None for v in self.matched_at.values()):
                return
            self.all_matched = _now()
        self.log.write("all_matched", after_s=self.all_matched - self.t0)

    def _pub_matched_handler(self, topic, writer):
        def handler(_cond):
            st = writer.publication_matched_status
            self._on_matched(f"w:{topic}", topic, st.current_count, st.total_count, "pub_matched")
        return handler

    def _sub_matched_handler(self, topic, reader):
        def handler(_cond):
            st = reader.subscription_matched_status
            self._on_matched(f"r:{topic}", topic, st.current_count, st.total_count, "sub_matched")
        return handler

    def _data_handler(self, topic, reader):
        expected_sources = set(self.spec["expect_sources"].get(topic, []))
        my_host = self.spec["host"]

        def handler(_cond):
            now_ns = time.time_ns()
            now = now_ns / 1e9
            got = 0
            for data, info in reader.take():
                if not info.valid:
                    continue
                got += 1
                src = int(data["src"])
                seq = int(data["seq"])
                ts = int(data["ts_ns"])
                key = (topic, src)
                last = self.last_seq.get(key)
                if last is None:
                    name = self.src_name.get(src, str(src))
                    self.first_from[topic][name] = now
                    if topic not in self.first_sample:
                        self.first_sample[topic] = now
                        self.log.write("first_sample", topic=topic, src=name, after_s=now - self.t0)
                    if topic not in self.all_sources and expected_sources and \
                            expected_sources.issubset(self.first_from[topic]):
                        self.all_sources[topic] = now
                        self.log.write("all_sources", topic=topic, after_s=now - self.t0)
                elif seq > last + 1:
                    self.lost[topic] += seq - last - 1
                elif seq <= last:
                    self.dups[topic] += 1
                if last is None or seq > last:
                    self.last_seq[key] = seq
                src_host = self.src_host.get(src)
                lat_ns = now_ns - ts
                if src_host == my_host:
                    h = self.lat_local[topic]
                else:
                    lat_ns -= int((self.my_offset - self.host_offsets.get(src_host, 0.0)) * 1e9)
                    h = self.lat_remote[topic]
                b = lat_bucket(max(lat_ns, 0) / 1000.0)
                h[b] = h.get(b, 0) + 1
            self.received[topic] += got
        return handler

    # --------------------------------------------------------------- publish
    def _pads(self, topic: str) -> list[bytes] | None:
        """Contents of the pad field: zeros (the default, compresses to almost nothing), text-like
        bytes or random bytes (incompressible). A small pool, reused, keeps the cost per write low."""
        pad = int(self.topics[topic]["wire_payload_bytes"]) - HEADER_BYTES
        if self.payload_fill == "zeros" or pad <= 0:
            return None
        rng = random.Random(self.spec["src_id"] * 1000 + int(self.topics[topic].get("index", 0)))
        if self.payload_fill == "random":
            return [rng.randbytes(pad) for _ in range(PAD_POOL)]
        return [bytes(rng.choices(TEXT_ALPHABET, k=pad)) for _ in range(PAD_POOL)]

    def _periodic(self, topic: str) -> None:
        w, dyn = self.writers[topic]
        t = self.topics[topic]
        instances = int(t["instances"])
        rate = instances * float(t["rate_hz"])
        sample = self.dds.DynamicData(dyn)
        sample["src"] = self.spec["src_id"]
        pads = self._pads(topic)
        start = time.perf_counter()
        wall_start = _now()
        self.target[topic] = int(round(rate * max(self.end_at - wall_start, 0)))
        tick = min(max(1.0 / rate, 0.002), 0.010)
        pending = 0.0
        seq = 0
        next_tick = start
        last = start
        while not self.stop_writing.is_set():
            now = time.perf_counter()
            pending += rate * (now - last)
            last = now
            n = int(pending)
            pending -= n
            for _ in range(n):
                seq += 1
                sample["id"] = (seq - 1) % instances + 1
                sample["seq"] = seq
                if pads:
                    sample["pad"] = pads[seq % PAD_POOL]
                sample["ts_ns"] = time.time_ns()
                try:
                    w.write(sample)
                    self.sent[topic] += 1
                except Exception as e:  # e.g. timeout: KEEP_ALL history full
                    self.write_errors[topic] += 1
                    if self.write_errors[topic] <= 3:
                        self.log.write("write_error", topic=topic, error=str(e)[:200])
            next_tick += tick
            delay = next_tick - time.perf_counter()
            if delay > 0:
                self.stop_writing.wait(delay)
            elif delay < -1.0:
                next_tick = time.perf_counter()  # far behind: do not try to catch up in a burst

    def _burst(self, topic: str) -> None:
        w, dyn = self.writers[topic]
        t = self.topics[topic]
        b = t["burst"]
        count = int(b["count"])
        interval = float(b.get("interval_ms") or 0) / 1000.0
        instances = int(t["instances"])
        node_start = self.start_at
        horizon = self.end_at - node_start
        if b.get("at_sec"):
            times = [x for x in sorted(b["at_sec"]) if 0 <= x < horizon]
        else:
            times, x = [], float(b.get("offset_sec") or 0)
            while x < horizon and b.get("every_sec"):
                times.append(x)
                x += float(b["every_sec"])
        # late joiners start mid-run: keep only bursts still ahead of them
        now_rel = _now() - node_start
        times = [x for x in times if x >= now_rel - 0.001]
        self.target[topic] = count * len(times)
        sample = self.dds.DynamicData(dyn)
        sample["src"] = self.spec["src_id"]
        pads = self._pads(topic)
        seq = 0
        for x in times:
            wait = node_start + x - _now()
            if wait > 0 and self.stop_writing.wait(wait):
                return
            for i in range(count):
                if self.stop_writing.is_set():
                    return
                seq += 1
                sample["id"] = (seq - 1) % instances + 1
                sample["seq"] = seq
                if pads:
                    sample["pad"] = pads[seq % PAD_POOL]
                sample["ts_ns"] = time.time_ns()
                try:
                    w.write(sample)
                    self.sent[topic] += 1
                except Exception as e:
                    self.write_errors[topic] += 1
                    if self.write_errors[topic] <= 3:
                        self.log.write("write_error", topic=topic, error=str(e)[:200])
                if interval > 0 and i + 1 < count:
                    if self.stop_writing.wait(interval):
                        return

    # ------------------------------------------------------------------- run
    def run(self) -> None:
        try:
            wait = self.start_at - _now()
            if wait > 0:
                time.sleep(wait)
            self._create()
            self.cpu0 = (time.process_time(), _now())
            pubs = []
            for t in self.spec["writes"]:
                fn = self._periodic if self.topics[t]["pattern"] == "periodic" else self._burst
                th = threading.Thread(target=self._guard, args=(fn, t), name=f"{self.name}-{t}", daemon=True)
                th.start()
                pubs.append(th)
            next_stats = _now() + STATS_PERIOD_S
            sec = 0
            while True:
                now = _now()
                if now >= self.end_at and not self.stop_writing.is_set():
                    self.stop_writing.set()
                    self.log.write("stop_writing")
                if now >= self.close_at:
                    break
                timeout = max(min(0.05, self.close_at - now), 0.001)
                self.ws.dispatch(self.dds.Duration(0, int(timeout * 1e9)))
                if _now() >= next_stats:
                    sec += 1
                    self.log.write("stats", sec=sec, sent=dict(self.sent), received=dict(self.received),
                                   lost=dict(self.lost))
                    next_stats += STATS_PERIOD_S
            self.stop_writing.set()
            for th in pubs:
                th.join(timeout=2.0)
            self._finish()
        except Exception as e:
            self.errors.append(f"{type(e).__name__}: {e}")
            self.log.write("error", error=str(e), trace=traceback.format_exc()[-2000:])
            self.stop_writing.set()
            self._write_summary()
        finally:
            self.log.close()

    def _guard(self, fn, topic):
        try:
            fn(topic)
        except Exception as e:  # keep the node alive; report the failure
            self.errors.append(f"publisher {topic}: {type(e).__name__}: {e}")
            self.log.write("error", topic=topic, error=str(e), trace=traceback.format_exc()[-2000:])

    def _finish(self) -> None:
        self.protocol = {"writers": {}, "readers": {}}
        for t, (w, _) in self.writers.items():
            try:
                self.protocol["writers"][t] = _status_fields(w.datawriter_protocol_status)
            except Exception as e:  # pragma: no cover
                self.errors.append(f"protocol status {t}: {e}")
        for t, r in self.readers.items():
            try:
                d = _status_fields(r.datareader_protocol_status)
                d["sample_lost_total"] = r.sample_lost_status.total_count
                self.protocol["readers"][t] = d
            except Exception as e:  # pragma: no cover
                self.errors.append(f"protocol status {t}: {e}")
        self._write_summary()
        try:
            self.participant.close()
        except Exception as e:  # pragma: no cover
            self.errors.append(f"close: {e}")

    def _write_summary(self) -> None:
        def rel(x):
            return None if (x is None or self.t0 is None) else x - self.t0

        writers = {}
        readers = {}
        for key, at in self.matched_at.items():
            side, t = key.split(":", 1)
            d = {"expected": self._expected(key), "reached_s": rel(at), "last_count": self.match_counts.get(key)}
            (writers if side == "w" else readers)[t] = d
        summary = {
            "node": self.name, "role": self.spec["role"], "host": self.spec["host"], "late": self.spec["late"],
            "participant_id": self.spec["participant_id"], "src_id": self.spec["src_id"],
            "t0": self.t0, "clock_offset": self.my_offset, "scheduled_start": self.start_at,
            "participant_created_s": rel(getattr(self, "t_participant", None)),
            "all_matched_s": rel(self.all_matched),
            "matched": {"writers": writers, "readers": readers},
            "first_sample_s": {t: rel(v) for t, v in self.first_sample.items()},
            "all_sources_s": {t: rel(v) for t, v in self.all_sources.items()},
            "first_from_s": {t: {s: rel(v) for s, v in d.items()} for t, d in self.first_from.items()},
            "sent": self.sent, "target_sent": self.target, "write_errors": self.write_errors,
            "received": self.received, "lost": self.lost, "duplicates": self.dups,
            "latency_hist_local": {t: h for t, h in self.lat_local.items() if h},
            "latency_hist_remote": {t: h for t, h in self.lat_remote.items() if h},
            "protocol": getattr(self, "protocol", {}),
            "payload_fill": self.payload_fill,
            # CPU of the whole process (all its nodes) from the end of set-up to now, in % of one core
            "process_cpu_pct": None if self.cpu0 is None else
            100.0 * (time.process_time() - self.cpu0[0]) / max(_now() - self.cpu0[1], 1e-6),
            "errors": self.errors,
        }
        write_json(self.dir / "summary.json", summary)


def run_nodes(run_dir: str | Path, node_names: list[str]) -> int:
    run_dir = Path(run_dir).resolve()
    plan = read_json(run_dir / "plan.json")
    if plan is None:
        raise SystemExit(f"{run_dir}/plan.json not found")
    run_info = read_json(run_dir / "run.json", {})
    xml = run_dir / plan["files"]["xml"]
    # Make the run's XML the default QoS file too (some discovery plugins read XML configuration)
    os.environ["NDDS_QOS_PROFILES"] = str(xml)
    try:
        import rti.connextdds as dds
    except ImportError as e:
        raise SystemExit("rti.connextdds is not installed: pip install rti.connext  "
                         f"(and set RTI_LICENSE_FILE). Details: {e}")
    provider = dds.QosProvider(str(xml))
    specs = {n["name"]: n for n in plan["nodes"]}
    missing = [n for n in node_names if n not in specs]
    if missing:
        raise SystemExit(f"unknown nodes: {missing}")
    start_epoch = float(run_info.get("start_epoch") or (_now() + 2.0))
    offsets = run_info.get("host_offsets", {}) or {}
    nodes = [Node(dds, specs[n], plan, provider, run_dir, start_epoch, offsets) for n in node_names]
    for n in nodes:
        n.log.write("process_start", pid=os.getpid(), nodes=node_names)
    threads = [threading.Thread(target=n.run, name=n.name) for n in nodes]
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    return 1 if any(n.errors for n in nodes) else 0
