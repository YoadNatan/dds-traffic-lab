"""Generate the Connext XML for one run: types, QoS profiles (one per node and
one per topic) and, for static endpoint discovery, an XML application library
that describes every participant and its endpoints.

Everything goes into a single file (ddslab.xml) so a node can load it as its
default QoS provider (NDDS_QOS_PROFILES) and nothing depends on load order."""
from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from .matrix import TRANSPORTS
from .model import HEADER_BYTES

LIB = "ddslab"
DOMAIN_LIB = "ddslab_domains"
PARTICIPANT_LIB = "ddslab_participants"

DISCOVERY_MASKS = {
    "sdp": "SDP",          # SPDP + SEDP (Connext default)
    "cds": "SDP",          # SPDP + SEDP, with the Cloud Discovery Service as the only initial peer
    "sdp2": "SDP2",        # SPDP2 + SEDP
    "static": "SPDP|DPSE",  # dynamic participants, static endpoints (no SEDP)
    "static2": "SPDP2|DPSE",
}


def _sub(parent: ET.Element, tag: str, text: str | int | float | None = None, **attrs) -> ET.Element:
    el = ET.SubElement(parent, tag, {k: str(v) for k, v in attrs.items()})
    if text is not None:
        el.text = str(text)
    return el


def _raw(parent: ET.Element, snippet: str, where: str) -> None:
    """Append raw XML elements given by the user (variant *_xml fields)."""
    if not snippet or not snippet.strip():
        return
    try:
        wrapper = ET.fromstring(f"<wrapper>{snippet}</wrapper>")
    except ET.ParseError as e:
        raise ValueError(f"{where}: invalid XML snippet: {e}") from None
    for child in list(wrapper):
        parent.append(child)


def _duration(parent: ET.Element, tag: str, seconds: float) -> None:
    el = _sub(parent, tag)
    sec = int(seconds)
    _sub(el, "sec", sec)
    _sub(el, "nanosec", int(round((seconds - sec) * 1e9)))


def participant_profile_name(node_name: str) -> str:
    return f"{LIB}::node_{node_name}"


def topic_profile_name(topic: str) -> str:
    return f"{LIB}::topic_{topic}"


def _types(root: ET.Element, plan: dict) -> None:
    types = _sub(root, "types")
    mod = _sub(types, "module", name="ddslab")
    for name, t in plan["model"]["topics"].items():
        st = _sub(mod, "struct", name=f"{name}_T", extensibility="final")
        _sub(st, "member", name="src", type="uint32", key="true")
        _sub(st, "member", name="id", type="uint32", key="true")
        _sub(st, "member", name="ts_ns", type="int64")
        _sub(st, "member", name="seq", type="uint32")
        pad = int(t["wire_payload_bytes"]) - HEADER_BYTES
        if pad > 0:
            _sub(st, "member", name="pad", type="octet", arrayDimensions=pad)


def _reliability(parent: ET.Element, kind: str) -> None:
    rel = _sub(parent, "reliability")
    _sub(rel, "kind", "RELIABLE_RELIABILITY_QOS" if kind == "reliable" else "BEST_EFFORT_RELIABILITY_QOS")


def _history(parent: ET.Element, depth, *, writer: bool) -> None:
    hist = _sub(parent, "history")
    if depth == "all":
        _sub(hist, "kind", "KEEP_ALL_HISTORY_QOS")
        rl = _sub(parent, "resource_limits")
        # Bounded memory: with KEEP_ALL a slow reader eventually blocks the writer,
        # which is what a real constrained system would see.
        _sub(rl, "max_samples", 10000 if writer else 100000)
    else:
        _sub(hist, "kind", "KEEP_LAST_HISTORY_QOS")
        _sub(hist, "depth", int(depth))


def _common_endpoint_qos(parent: ET.Element, s: dict) -> None:
    """Deadline and liveliness: the same on both sides (a reader must not ask for less than the writer offers)."""
    if s.get("deadline_ms"):
        dl = _sub(parent, "deadline")
        _duration(dl, "period", float(s["deadline_ms"]) / 1000.0)
    if s.get("liveliness_lease_ms"):
        lv = _sub(parent, "liveliness")
        _sub(lv, "kind", "AUTOMATIC_LIVELINESS_QOS")
        _duration(lv, "lease_duration", float(s["liveliness_lease_ms"]) / 1000.0)


def _participant_base(lib: ET.Element, plan: dict) -> None:
    variant = plan["variant"]
    disc = plan["discovery"]
    prof = _sub(lib, "qos_profile", name="participant_base")
    pq = _sub(prof, "domain_participant_qos")
    tb = _sub(pq, "transport_builtin")
    # UDPv4 by default, no shared memory: every byte goes through UDP and can be captured
    _sub(tb, "mask", TRANSPORTS[variant.get("transport") or "udpv4"])
    d = _sub(pq, "discovery")
    ip = _sub(d, "initial_peers")
    for peer in disc["initial_peers"]:
        _sub(ip, "element", peer)
    mra = _sub(d, "multicast_receive_addresses")
    for a in disc["multicast_receive_addresses"]:
        _sub(mra, "element", a)
    dc = _sub(pq, "discovery_config")
    _sub(dc, "builtin_discovery_plugins", DISCOVERY_MASKS[variant["discovery"]])
    pl = variant.get("participant_liveliness")
    if pl:
        _duration(dc, "participant_liveliness_assert_period", float(pl["assert_sec"]))
        _duration(dc, "participant_liveliness_lease_duration", float(pl["lease_sec"]))
    _raw(pq, variant.get("participant_xml", ""), f"variant {variant['name']}.participant_xml")


def _node_profiles(lib: ET.Element, plan: dict) -> None:
    for n in plan["nodes"]:
        prof = _sub(lib, "qos_profile", name=f"node_{n['name']}", base_name=f"{LIB}::participant_base")
        pq = _sub(prof, "domain_participant_qos")
        pn = _sub(pq, "participant_name")
        _sub(pn, "name", n["name"])
        wp = _sub(pq, "wire_protocol")
        _sub(wp, "participant_id", n["participant_id"])


def _topic_profiles(lib: ET.Element, plan: dict) -> None:
    variant = plan["variant"]
    for name, t in plan["model"]["topics"].items():
        s = plan["topic_settings"][name]
        prof = _sub(lib, "qos_profile", name=f"topic_{name}")

        w = _sub(prof, "datawriter_qos")
        _reliability(w, s["reliability"])
        dur = _sub(w, "durability")
        _sub(dur, "kind", "TRANSIENT_LOCAL_DURABILITY_QOS" if s["durability"] == "transient_local"
             else "VOLATILE_DURABILITY_QOS")
        _history(w, s["history_depth"], writer=True)
        proto = _sub(w, "protocol")
        _sub(proto, "rtps_object_id", t["writer_object_id"])
        if s.get("disable_positive_acks"):
            _sub(proto, "disable_positive_acks", "true")
        _common_endpoint_qos(w, s)
        if s.get("compression"):
            rep = _sub(w, "representation")
            cs = _sub(rep, "compression_settings")
            _sub(cs, "compression_ids", s["compression"]["algorithm"])
            _sub(cs, "writer_compression_threshold", int(s["compression"]["threshold"]))
        if s["batching"]:
            b = _sub(w, "batch")
            _sub(b, "enable", "true")
            _sub(b, "max_data_bytes", int(s["batching"]["max_bytes"]))
            _duration(b, "max_flush_delay", float(s["batching"]["flush_ms"]) / 1000.0)
        _raw(w, variant.get("writer_xml", ""), f"variant {variant['name']}.writer_xml")

        r = _sub(prof, "datareader_qos")
        _reliability(r, s["reliability"])
        dur = _sub(r, "durability")
        _sub(dur, "kind", "TRANSIENT_LOCAL_DURABILITY_QOS" if s["durability"] == "transient_local"
             else "VOLATILE_DURABILITY_QOS")
        _history(r, s["history_depth"], writer=False)
        proto = _sub(r, "protocol")
        _sub(proto, "rtps_object_id", t["reader_object_id"])
        if s.get("disable_positive_acks"):
            _sub(proto, "disable_positive_acks", "true")
        _common_endpoint_qos(r, s)
        if s.get("time_based_filter_ms"):
            tbf = _sub(r, "time_based_filter")
            _duration(tbf, "minimum_separation", float(s["time_based_filter_ms"]) / 1000.0)
        if s.get("multicast_address"):
            mc = _sub(r, "multicast")
            val = _sub(mc, "value")
            el = _sub(val, "element")
            _sub(el, "receive_address", s["multicast_address"])
        _raw(r, variant.get("reader_xml", ""), f"variant {variant['name']}.reader_xml")


def _static_application(root: ET.Element, plan: dict) -> None:
    """Describe every participant and its endpoints (XML application creation).
    Static endpoint discovery (DPSE) needs each participant's endpoints and their
    rtps_object_id to be known in advance; the names match participant_name."""
    dl = _sub(root, "domain_library", name=DOMAIN_LIB)
    dom = _sub(dl, "domain", name="test", domain_id=plan["domain_id"])
    for name, t in plan["model"]["topics"].items():
        _sub(dom, "register_type", name=t["type_name"], type_ref=t["type_name"])
    for name, t in plan["model"]["topics"].items():
        _sub(dom, "topic", name=name, register_type_ref=t["type_name"])
    pl = _sub(root, "domain_participant_library", name=PARTICIPANT_LIB)
    for n in plan["nodes"]:
        dp = _sub(pl, "domain_participant", name=n["name"], domain_ref=f"{DOMAIN_LIB}::test")
        _sub(dp, "participant_qos", base_name=participant_profile_name(n["name"]))
        if n["writes"]:
            pub = _sub(dp, "publisher", name="pub")
            for t in n["writes"]:
                dw = _sub(pub, "data_writer", name=f"{t}_writer", topic_ref=t)
                _sub(dw, "datawriter_qos", base_name=topic_profile_name(t))
        if n["reads"]:
            sub = _sub(dp, "subscriber", name="sub")
            for t in n["reads"]:
                dr = _sub(sub, "data_reader", name=f"{t}_reader", topic_ref=t)
                _sub(dr, "datareader_qos", base_name=topic_profile_name(t))


def build_xml(plan: dict) -> str:
    root = ET.Element("dds")
    root.append(ET.Comment(
        f" Generated by ddslab for run {plan['run_id']} (variant {plan['variant']['name']}). Do not edit: "
        "change the model/matrix and regenerate. "))
    _types(root, plan)
    lib = _sub(root, "qos_library", name=LIB)
    _participant_base(lib, plan)
    _node_profiles(lib, plan)
    _topic_profiles(lib, plan)
    if plan["variant"]["discovery"] in ("static", "static2"):
        _static_application(root, plan)
    if hasattr(ET, "indent"):
        ET.indent(root, space="  ")
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(root, encoding="unicode") + "\n"


def write_run_files(plan: dict, run_dir: Path) -> dict[str, Path]:
    import json
    run_dir.mkdir(parents=True, exist_ok=True)
    xml_path = run_dir / plan["files"]["xml"]
    xml_path.write_text(build_xml(plan), encoding="utf-8")
    plan_path = run_dir / "plan.json"
    plan_path.write_text(json.dumps(plan, indent=2), encoding="utf-8")
    return {"xml": xml_path, "plan": plan_path}


def validate_with_connext(xml_path: Path, plan: dict) -> list[str]:
    """Load the XML with the real Connext parser (no license needed) and check
    the values that matter. Returns a list of problems (empty = fine).
    Raises ImportError if rti.connextdds is not installed."""
    import rti.connextdds as dds  # noqa: WPS433 (optional dependency)

    problems: list[str] = []
    prov = dds.QosProvider(str(xml_path))
    for name, t in plan["model"]["topics"].items():
        try:
            dyn = prov.type(t["type_name"])
            sample = dds.DynamicData(dyn)
            size = len(sample.to_cdr_buffer()) - 4  # minus encapsulation header
            if size != t["wire_payload_bytes"]:
                problems.append(f"type {t['type_name']}: serialized size {size} != {t['wire_payload_bytes']}")
        except Exception as e:  # pragma: no cover - depends on Connext
            problems.append(f"type {t['type_name']}: {e}")
        try:
            wq = prov.datawriter_qos_from_profile(topic_profile_name(name))
            rq = prov.datareader_qos_from_profile(topic_profile_name(name))
            if wq.protocol.rtps_object_id != t["writer_object_id"]:
                problems.append(f"topic {name}: writer rtps_object_id not applied")
            if rq.protocol.rtps_object_id != t["reader_object_id"]:
                problems.append(f"topic {name}: reader rtps_object_id not applied")
            s = plan["topic_settings"][name]
            want_batch = bool(s["batching"])
            if bool(wq.batch.enable) != want_batch:
                problems.append(f"topic {name}: batching enable={wq.batch.enable}, expected {want_batch}")
            problems += _check_topic_extras(dds, name, s, wq, rq)
        except Exception as e:  # pragma: no cover
            problems.append(f"topic {name} QoS: {e}")
    for n in plan["nodes"]:
        try:
            pq = prov.participant_qos_from_profile(participant_profile_name(n["name"]))
            if pq.participant_name.name != n["name"]:
                problems.append(f"node {n['name']}: participant_name not applied")
            if pq.wire_protocol.participant_id != n["participant_id"]:
                problems.append(f"node {n['name']}: participant_id not applied")
            if list(pq.discovery.initial_peers) != plan["discovery"]["initial_peers"]:
                problems.append(f"node {n['name']}: initial_peers differ")
            want_mask = TRANSPORTS[plan["variant"].get("transport") or "udpv4"]
            if _mask_bits(pq.transport_builtin.mask) != _mask_bits(_transport_mask(dds, want_mask)):
                problems.append(f"node {n['name']}: transport mask {pq.transport_builtin.mask} != {want_mask}")
            pl = plan["variant"].get("participant_liveliness")
            if pl:
                dc = pq.discovery_config
                got = (_secs(dc.participant_liveliness_assert_period), _secs(dc.participant_liveliness_lease_duration))
                if got != (float(pl["assert_sec"]), float(pl["lease_sec"])):
                    problems.append(f"node {n['name']}: participant liveliness {got} not applied")
        except Exception as e:  # pragma: no cover
            problems.append(f"node {n['name']} QoS: {e}")
    return problems


def _secs(d) -> float:
    return round(d.sec + d.nanosec / 1e9, 6)


def _mask_bits(m) -> str:
    return str(m)


def _transport_mask(dds, text: str):
    """The mask the XML text stands for (SHMEM|UDPv4 ...), built from the API's flags."""
    out = None
    for part in text.split("|"):
        flag = getattr(dds.TransportBuiltinMask, part)
        out = flag if out is None else out | flag
    return out


def _check_topic_extras(dds, name: str, s: dict, wq, rq) -> list[str]:
    """The phase B settings, as the real parser applied them."""
    problems = []
    comp = s.get("compression")
    ids = str(wq.data_representation.compression_settings.compression_ids)
    want_ids = {None: 0, "ZLIB": 1, "BZIP2": 2, "LZ4": 4}[comp["algorithm"] if comp else None]
    if int(ids, 2) != want_ids:
        problems.append(f"topic {name}: compression ids {ids}, expected {comp}")
    if comp and wq.data_representation.compression_settings.writer_compression_threshold != int(comp["threshold"]):
        problems.append(f"topic {name}: compression threshold not applied")
    for side, q in (("writer", wq), ("reader", rq)):
        if bool(q.protocol.disable_positive_acks) != bool(s.get("disable_positive_acks")):
            problems.append(f"topic {name}: {side} disable_positive_acks not applied")
        if s.get("deadline_ms") and _secs(q.deadline.period) != round(float(s["deadline_ms"]) / 1000.0, 6):
            problems.append(f"topic {name}: {side} deadline not applied")
        if s.get("liveliness_lease_ms") and \
                _secs(q.liveliness.lease_duration) != round(float(s["liveliness_lease_ms"]) / 1000.0, 6):
            problems.append(f"topic {name}: {side} liveliness lease not applied")
    tbf = _secs(rq.time_based_filter.minimum_separation)
    if tbf != round(float(s.get("time_based_filter_ms") or 0) / 1000.0, 6):
        problems.append(f"topic {name}: time-based filter {tbf}s not applied")
    return problems
