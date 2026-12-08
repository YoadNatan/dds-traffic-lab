"""The Wireshark filters of connext77/wireshark_filters.py, run by tshark on a
synthetic capture shaped like Connext traffic. Skipped without tshark."""
import shutil
import struct
import subprocess
import sys
from pathlib import Path

import pytest

KIT = Path(__file__).resolve().parent.parent / "connext77"
if str(KIT) not in sys.path:
    sys.path.insert(0, str(KIT))

import dds_generic_runner as R  # noqa: E402
import wireshark_filters as W  # noqa: E402
from ddslab import rtps  # noqa: E402
from ddslab.pcapio import PcapWriter, ip_packets_for_udp  # noqa: E402

pytestmark = pytest.mark.skipif(shutil.which("tshark") is None, reason="tshark not installed")


@pytest.fixture(scope="module")
def capture(tmp_path_factory):
    cfg = R.load_scenario(R.DEFAULT_SCENARIO)
    ep, st, cmd = cfg["streams"]
    pa = struct.pack(">III", 0x0A000001, 0x1111, 1)
    pb = struct.pack(">III", 0x0A000002, 0x2222, 1)
    h = rtps.build_header(pa)
    s65 = b"\x00\x01\x00\x00" + bytes(65)
    ew, sw, sr, cw = R.writer_entity_id(ep), R.writer_entity_id(st), R.reader_entity_id(st), R.writer_entity_id(cmd)
    pkts = [  # frame number = position + 1
        ("spdp", h + rtps.build_data(0x000100C7, 0x000100C2, 1, rtps.build_spdp_payload("Edge_1", pa, filler=200))),
        ("spdp", h + rtps.build_data(0, 0x000100C2, 2, rtps.build_spdp_payload("Edge_1", pa, filler=200))),
        ("sedp", h + rtps.build_info_dst(pb) + rtps.build_data(0x000003C7, 0x000003C2, 1, rtps.build_sedp_payload(
            "EntityPicture", "GenericDemo::EntitySample", pa + struct.pack(">I", ew), filler=100))),
        ("sedp", h + rtps.build_heartbeat(0, 0x000003C2, 1, 3, 1)),
        ("sedp", h + rtps.build_acknack(0x000003C7, 0x000003C2, 4, 1)),
        ("live", h + rtps.build_data(0x000200C7, 0x000200C2, 1, b"\x00\x01\x00\x00" + bytes(24))),
        ("ep", h + rtps.build_info_ts(1.0) + rtps.build_data(0, ew, 1, s65)),
        ("ep", h + rtps.build_data_frag(0, ew, 2, 1, 1024, 4096, bytes(1024))),
        ("ep", h + rtps.build_data_batch(0, ew, 3, [bytes(65)] * 4)),
        ("st", h + rtps.build_data(sr, sw, 1, s65)),
        ("st_ctrl", h + rtps.build_heartbeat(0, sw, 1, 5, 1)),
        ("st_ack", h + rtps.build_acknack(sr, sw, 6, 1)),
        ("cmd", h + rtps.build_data(0, cw, 1, s65)),
    ]
    path = tmp_path_factory.mktemp("ws") / "connext_like.pcap"
    with PcapWriter(path) as w:
        for i, (_, payload) in enumerate(pkts):
            for ipk in ip_packets_for_udp("10.0.0.1", 40000, "10.0.0.2", 9911, payload, i):
                w.write(1_700_000_000.0 + i * 0.01, ipk)
    frames = {}
    for i, (kind, _) in enumerate(pkts, 1):
        frames.setdefault(kind, set()).add(i)
    return path, frames, cfg


def _match(path, flt) -> set[int]:
    r = subprocess.run(["tshark", "-r", str(path), "-Y", flt, "-T", "fields", "-e", "frame.number"],
                       capture_output=True, text=True)
    assert r.returncode == 0, f"{flt}: {r.stderr}"
    return {int(x) for x in r.stdout.split()}


def test_corrected_filters_classify_every_packet(capture):
    path, fr, cfg = capture
    f = W.all_filters(cfg)
    user = fr["ep"] | fr["st"] | fr["cmd"]
    disc = fr["spdp"] | fr["sedp"] | fr["live"]
    assert _match(path, f["all DDS traffic"]) == user | disc | fr["st_ctrl"] | fr["st_ack"]
    assert _match(path, f["user data (DATA, DATA_FRAG, DATA_BATCH)"]) == user
    assert _match(path, f["reliability control of user data (HEARTBEAT, ACKNACK, GAP, NACK_FRAG, "
                          "HEARTBEAT_FRAG)"]) == fr["st_ctrl"] | fr["st_ack"]
    assert _match(path, f["ACKNACK of user data only (disable_positive_acks)"]) == fr["st_ack"]
    assert _match(path, f["discovery and other builtin traffic"]) == disc
    assert _match(path, f["participant discovery (SPDP)"]) == fr["spdp"]
    assert _match(path, f["endpoint discovery (SEDP: data and its HEARTBEAT/ACKNACK)"]) == fr["sedp"]
    assert _match(path, f["liveliness (participant message)"]) == fr["live"]
    assert _match(path, f["topic EntityPicture (data and reliability)"]) == fr["ep"]
    assert _match(path, f["topic UnitStatus (data and reliability)"]) == fr["st"] | fr["st_ctrl"] | fr["st_ack"]
    assert _match(path, f["topic CentralCommand (data and reliability)"]) == fr["cmd"]
    assert _match(path, f["multicast"]) == set()


def test_what_the_plans_filters_miss(capture):
    path, fr, _ = capture
    data = _match(path, W.PLAN_FILTERS["plan: DATA"])
    assert not fr["ep"] <= data  # DATA_FRAG and DATA_BATCH missing
    assert data & (fr["spdp"] | fr["live"])  # and discovery DATA counted as data
    disc = _match(path, W.PLAN_FILTERS["plan: discovery"])
    assert not (fr["spdp"] | fr["sedp"]) <= disc  # submessages to an unknown reader missing
