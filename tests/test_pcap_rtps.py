import struct

import pytest

from ddslab import rtps
from ddslab.pcapio import (LINKTYPE_ETHERNET, LINKTYPE_LINUX_SLL, LINKTYPE_LINUX_SLL2, LINKTYPE_NULL, PcapError,
                           PcapWriter, ip_packets_for_udp, iter_udp, read_frames)

PREFIX = bytes(range(12))
PAYLOAD = b"RTPS" + b"\x02\x05\x01\x01" + PREFIX + b"x" * 40


def _ip(payload=PAYLOAD, sport=40000, dport=7410, ident=7):
    pkts = ip_packets_for_udp("10.0.0.1", sport, "10.0.0.2", dport, payload, ident)
    assert len(pkts) == 1
    return pkts[0]


def test_pcap_roundtrip(tmp_path):
    p = tmp_path / "a.pcap"
    with PcapWriter(p) as w:
        w.write(1_700_000_000.123456789, _ip())
        w.write(1_700_000_001.5, _ip(sport=40001))
    dgs = list(iter_udp(p))
    assert [d.sport for d in dgs] == [40000, 40001]
    assert dgs[0].payload == PAYLOAD and dgs[0].udp_len == len(PAYLOAD) and not dgs[0].truncated
    assert dgs[0].ts == pytest.approx(1_700_000_000.123456789, abs=1e-6)
    assert dgs[0].fragments == [(dgs[0].ts, 20 + 8 + len(PAYLOAD))]


def test_fragment_reassembly_out_of_order(tmp_path):
    big = b"RTPS" + b"\x02\x05\x01\x01" + PREFIX + bytes(i % 251 for i in range(5000))
    frags = ip_packets_for_udp("10.0.0.1", 40000, "10.0.0.2", 7411, big, 99)
    assert len(frags) == 4
    p = tmp_path / "f.pcap"
    with PcapWriter(p) as w:
        for i, f in enumerate(reversed(frags)):
            w.write(100.0 + i * 0.001, f)
    (dg,) = list(iter_udp(p))
    assert dg.payload == big and len(dg.fragments) == 4
    assert sum(ln for _, ln in dg.fragments) == len(big) + 8 + 4 * 20


def test_incomplete_fragments_reported_as_other(tmp_path):
    frags = ip_packets_for_udp("10.0.0.1", 40000, "10.0.0.2", 7411, b"x" * 4000, 5)
    p = tmp_path / "g.pcap"
    with PcapWriter(p) as w:
        w.write(1.0, frags[0])
    other = []
    assert list(iter_udp(p, on_other=lambda ts, ln: other.append(ln))) == []
    assert other == [len(frags[0])]


def _write_linktype(path, linktype, frame):
    with PcapWriter(path, linktype) as w:
        w.write(5.0, frame)


def test_link_types(tmp_path):
    ip = _ip()
    cases = {
        "sll": (LINKTYPE_LINUX_SLL, struct.pack("!HHH8sH", 4, 772, 6, b"\x00" * 8, 0x0800) + ip, True),
        "sll2": (LINKTYPE_LINUX_SLL2, struct.pack("!HHIHBB8s", 0x0800, 0, 1, 772, 0, 6, b"\x00" * 8) + ip, False),
        "null": (LINKTYPE_NULL, struct.pack("<I", 2) + ip, None),
        "vlan": (LINKTYPE_ETHERNET, b"\xaa" * 6 + b"\xbb" * 6 + b"\x81\x00\x00\x05\x08\x00" + ip, None),
    }
    for name, (lt, frame, _outgoing) in cases.items():
        p = tmp_path / f"{name}.pcap"
        _write_linktype(p, lt, frame)
        dgs = list(iter_udp(p))
        assert len(dgs) == 1, name
        assert dgs[0].payload == PAYLOAD, name
    # non-IPv4 frames are skipped
    p = tmp_path / "arp.pcap"
    _write_linktype(p, LINKTYPE_ETHERNET, b"\xaa" * 12 + b"\x08\x06" + b"\x00" * 28)
    assert list(iter_udp(p)) == []


def _pcapng(frames, linktype=LINKTYPE_ETHERNET, tsresol=9):
    def block(btype, body):
        body += b"\x00" * (-len(body) % 4)
        n = len(body) + 12
        return struct.pack("<II", btype, n) + body + struct.pack("<I", n)

    shb = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    opts = struct.pack("<HHB3x", 9, 1, tsresol) + struct.pack("<HH", 0, 0)
    idb = block(0x00000001, struct.pack("<HHI", linktype, 0, 0) + opts)
    out = shb + idb
    for ts_units, data in frames:
        out += block(0x00000006, struct.pack("<IIIII", 0, ts_units >> 32, ts_units & 0xFFFFFFFF, len(data), len(data))
                     + data)
    return out


def test_pcapng_with_nanosecond_resolution(tmp_path):
    eth = b"\xaa" * 6 + b"\xbb" * 6 + b"\x08\x00" + _ip()
    ts = 1_700_000_000_123_456_789
    p = tmp_path / "a.pcapng"
    p.write_bytes(_pcapng([(ts, eth), (ts + 1_000_000, eth)]))
    frames = list(read_frames(p))
    assert len(frames) == 2 and frames[0].linktype == LINKTYPE_ETHERNET
    assert frames[0].ts == pytest.approx(1_700_000_000.123456789, abs=1e-6)
    assert frames[1].ts - frames[0].ts == pytest.approx(0.001, abs=1e-6)
    assert [d.payload for d in iter_udp(p)] == [PAYLOAD, PAYLOAD]


def test_not_a_capture(tmp_path):
    p = tmp_path / "x.pcap"
    p.write_bytes(b"hello world, not a capture")
    with pytest.raises(PcapError):
        list(read_frames(p))


def test_rtps_parse_data_heartbeat_and_info():
    payload = b"\x00\x01\x00\x00" + bytes(100)
    msg = (rtps.build_header(PREFIX) + rtps.build_info_dst(bytes(12)) + rtps.build_info_ts(1000.5)
           + rtps.build_data(0x10000007, 0x10000002, 42, payload)
           + rtps.build_heartbeat(0x10000007, 0x10000002, 1, 42, 3))
    m = rtps.parse(msg)
    assert m.guid_prefix == PREFIX and m.vendor == 0x0101 and m.dst_prefix == bytes(12)
    kinds = [s.kind for s in m.submessages]
    assert kinds == [rtps.INFO_DST, rtps.INFO_TS, rtps.DATA, rtps.HEARTBEAT]
    ts, data, hb = m.submessages[1:]
    assert ts.timestamp == pytest.approx(1000.5)
    assert (data.reader_id, data.writer_id, data.sn, data.samples) == (0x10000007, 0x10000002, 42, 1)
    assert data.payload_len == len(payload) and data.payload is None      # user payload is not kept
    assert hb.writer_id == 0x10000002
    assert sum(s.length for s in m.submessages) == len(msg) - 20
    assert rtps.entity_family(0x10000002) == "user" and rtps.entity_family(0x000100C2) == "spdp"
    with pytest.raises(rtps.NotRtps):
        rtps.parse(b"XXXX" + bytes(30))


def test_rtps_batch_and_truncation():
    samples = [bytes(40), bytes(40), bytes(40)]
    msg = rtps.build_header(PREFIX) + rtps.build_data_batch(0, 0x10000002, 7, samples)
    (sm,) = rtps.parse(msg).submessages
    assert sm.kind == rtps.DATA_BATCH and sm.samples == 3 and sm.sn == 7
    cut = rtps.parse(msg[:60])
    assert cut.truncated


def test_spdp_and_sedp_payload_info():
    pl = rtps.build_spdp_payload("sensor_1", PREFIX, meta=[("10.1.2.3", 7410)], user=[("10.1.2.3", 7411)],
                                 filler=100)
    info = rtps.participant_info(pl)
    assert info == {"name": "sensor_1", "guid_prefix": PREFIX.hex(), "meta_locators": [("10.1.2.3", 7410)],
                    "user_locators": [("10.1.2.3", 7411)]}
    guid = PREFIX + struct.pack(">I", 0x10000002)
    e = rtps.endpoint_info(rtps.build_sedp_payload("Track", "ddslab::Track_T", guid))
    assert e == {"topic": "Track", "type": "ddslab::Track_T", "guid": guid.hex()}
    assert rtps.participant_info(b"\x12\x34" + bytes(10)) is None


def test_participant_announcement_detection():
    spdp = rtps.build_spdp_payload("p1", PREFIX, meta=[("10.0.0.1", 7410)])
    sedp = rtps.build_sedp_payload("T", "T_t", PREFIX + b"\x00\x00\x01\x02")
    assert rtps.announces_participant(spdp)
    assert not rtps.announces_participant(sedp)
    assert not rtps.announces_participant(None) and not rtps.announces_participant(b"\x00\x01\x00\x00" + bytes(8))
