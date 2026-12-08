"""Minimal pcap / pcapng reader and pcap writer (no dependencies).

Yields IPv4 packets from captures made by dumpcap, tshark, tcpdump or
Wireshark on Ethernet, Linux "any" (SLL/SLL2), raw IP and loopback (BSD/Npcap
NULL) interfaces, and reassembles fragmented UDP datagrams."""
from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Iterator

LINKTYPE_NULL = 0
LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_LOOP = 108
LINKTYPE_LINUX_SLL = 113
LINKTYPE_IPV4 = 228
LINKTYPE_LINUX_SLL2 = 276
_RAW_ALIASES = {12, 14}  # DLT_RAW on some BSDs


class PcapError(ValueError):
    pass


@dataclass
class Frame:
    ts: float          # seconds since epoch
    linktype: int
    data: bytes        # captured bytes (may be truncated by snaplen)
    orig_len: int


@dataclass
class IpPacket:
    ts: float
    src: str
    dst: str
    proto: int
    ip_len: int        # IPv4 total length (true size on the wire, even if truncated)
    ident: int
    more_frags: bool
    frag_offset: int   # bytes
    payload: bytes     # IP payload as captured (may be truncated)
    outgoing: bool | None = None  # SLL packet type when known


@dataclass
class UdpDatagram:
    ts: float          # time of the last fragment
    src: str
    sport: int
    dst: str
    dport: int
    payload: bytes     # UDP payload (RTPS message), possibly truncated
    udp_len: int       # UDP payload length from the header
    truncated: bool
    fragments: list    # [(ts, ip_len)] for every IP packet that carried it


def _read_pcap(f: BinaryIO, magic: bytes) -> Iterator[Frame]:
    if magic == b"\xd4\xc3\xb2\xa1":
        endian, nano = "<", False
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian, nano = ">", False
    elif magic == b"\x4d\x3c\xb2\xa1":
        endian, nano = "<", True
    elif magic == b"\xa1\xb2\x3c\x4d":
        endian, nano = ">", True
    else:
        raise PcapError("not a pcap file")
    hdr = f.read(20)
    if len(hdr) < 20:
        raise PcapError("truncated pcap header")
    _vmaj, _vmin, _tz, _sig, _snap, linktype = struct.unpack(endian + "HHiIII", hdr)
    linktype &= 0x0FFFFFFF
    div = 1e9 if nano else 1e6
    rec = struct.Struct(endian + "IIII")
    while True:
        h = f.read(16)
        if len(h) < 16:
            return
        sec, frac, incl, orig = rec.unpack(h)
        data = f.read(incl)
        if len(data) < incl:
            return  # truncated last record (capture killed mid-write)
        yield Frame(sec + frac / div, linktype, data, orig)


def _read_pcapng(f: BinaryIO) -> Iterator[Frame]:
    endian = "<"
    ifaces: list[tuple[int, float]] = []  # (linktype, ts units per second)
    first = True
    while True:
        head = f.read(8)
        if len(head) < 8:
            return
        if first:
            bom = f.read(4)
            if bom == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            else:
                raise PcapError("bad pcapng byte-order magic")
            btype, blen = struct.unpack(endian + "II", head)
            body = bom + f.read(blen - 12)
            first = False
        else:
            btype, blen = struct.unpack(endian + "II", head)
            if blen < 12:
                raise PcapError("corrupt pcapng block")
            body = f.read(blen - 8)
            if len(body) < blen - 8:
                return
        content = body[:-4] if len(body) >= 4 else body  # strip trailing length
        if btype == 0x0A0D0D0A:  # Section Header Block: new section resets interfaces
            ifaces = []
        elif btype == 0x00000001:  # Interface Description Block
            linktype, _res, _snap = struct.unpack(endian + "HHI", content[:8])
            tsres = 1e6
            opts = content[8:]
            i = 0
            while i + 4 <= len(opts):
                code, olen = struct.unpack(endian + "HH", opts[i:i + 4])
                val = opts[i + 4:i + 4 + olen]
                if code == 0:
                    break
                if code == 9 and olen >= 1:  # if_tsresol
                    b = val[0]
                    tsres = float(2 ** (b & 0x7F)) if b & 0x80 else float(10 ** b)
                i += 4 + ((olen + 3) & ~3)
            ifaces.append((linktype, tsres))
        elif btype == 0x00000006:  # Enhanced Packet Block
            if_id, ts_hi, ts_lo, cap, orig = struct.unpack(endian + "IIIII", content[:20])
            data = content[20:20 + cap]
            lt, res = ifaces[if_id] if if_id < len(ifaces) else (LINKTYPE_ETHERNET, 1e6)
            yield Frame(((ts_hi << 32) | ts_lo) / res, lt, data, orig)
        elif btype == 0x00000003:  # Simple Packet Block (no timestamp)
            (orig,) = struct.unpack(endian + "I", content[:4])
            lt, _ = ifaces[0] if ifaces else (LINKTYPE_ETHERNET, 1e6)
            yield Frame(0.0, lt, content[4:4 + orig], orig)
        # other blocks (name resolution, statistics, custom) are skipped


def read_frames(path: str | Path) -> Iterator[Frame]:
    with open(path, "rb") as f:
        magic = f.read(4)
        if magic == b"\x0a\x0d\x0d\x0a":
            f.seek(0)
            yield from _read_pcapng(f)
        else:
            yield from _read_pcap(f, magic)


def _ip_from_frame(fr: Frame) -> tuple[bytes, bool | None] | None:
    d, lt = fr.data, fr.linktype
    outgoing = None
    if lt == LINKTYPE_ETHERNET:
        if len(d) < 14:
            return None
        et = struct.unpack("!H", d[12:14])[0]
        off = 14
        while et in (0x8100, 0x88A8) and len(d) >= off + 4:  # VLAN tags
            et = struct.unpack("!H", d[off + 2:off + 4])[0]
            off += 4
        if et != 0x0800:
            return None
        return d[off:], outgoing
    if lt in (LINKTYPE_RAW, LINKTYPE_IPV4) or lt in _RAW_ALIASES:
        return d, outgoing
    if lt == LINKTYPE_NULL:
        if len(d) < 4:
            return None
        fam_le = struct.unpack("<I", d[:4])[0]
        fam_be = struct.unpack(">I", d[:4])[0]
        if 2 not in (fam_le, fam_be):
            return None
        return d[4:], outgoing
    if lt == LINKTYPE_LOOP:
        if len(d) < 4 or struct.unpack(">I", d[:4])[0] != 2:
            return None
        return d[4:], outgoing
    if lt == LINKTYPE_LINUX_SLL:
        if len(d) < 16:
            return None
        ptype = struct.unpack("!H", d[0:2])[0]
        if struct.unpack("!H", d[14:16])[0] != 0x0800:
            return None
        return d[16:], ptype == 4
    if lt == LINKTYPE_LINUX_SLL2:
        if len(d) < 20:
            return None
        if struct.unpack("!H", d[0:2])[0] != 0x0800:
            return None
        return d[20:], d[10] == 4
    return None


def _ip4(b: bytes) -> str:
    return f"{b[0]}.{b[1]}.{b[2]}.{b[3]}"


def iter_ipv4(path: str | Path) -> Iterator[IpPacket]:
    for fr in read_frames(path):
        r = _ip_from_frame(fr)
        if r is None:
            continue
        ip, outgoing = r
        if len(ip) < 20 or (ip[0] >> 4) != 4:
            continue
        ihl = (ip[0] & 0x0F) * 4
        total = struct.unpack("!H", ip[2:4])[0]
        if total == 0:  # TSO / offloaded on capture host: use captured length
            total = len(ip)
        ident = struct.unpack("!H", ip[4:6])[0]
        flags_frag = struct.unpack("!H", ip[6:8])[0]
        mf = bool(flags_frag & 0x2000)
        off = (flags_frag & 0x1FFF) * 8
        yield IpPacket(fr.ts, _ip4(ip[12:16]), _ip4(ip[16:20]), ip[9], total, ident, mf, off,
                       ip[ihl:total] if total <= len(ip) else ip[ihl:], outgoing)


def iter_udp(path: str | Path, on_other=None) -> Iterator[UdpDatagram]:
    """Yield UDP datagrams, reassembling IP fragments. `on_other(ts, ip_len)` is
    called for IPv4 packets that are not part of a UDP datagram (or never complete)."""
    pending: dict[tuple, dict] = {}
    for p in iter_ipv4(path):
        if p.proto != 17:
            if on_other:
                on_other(p.ts, p.ip_len)
            continue
        ihl_payload_len = p.ip_len - 20  # IP payload length (options are rare for UDP)
        if not p.more_frags and p.frag_offset == 0:
            if len(p.payload) < 8:
                if on_other:
                    on_other(p.ts, p.ip_len)
                continue
            sport, dport, ulen = struct.unpack("!HHH", p.payload[:6])
            data = p.payload[8:ulen] if ulen >= 8 else p.payload[8:]
            yield UdpDatagram(p.ts, p.src, sport, p.dst, dport, data, max(ulen - 8, 0),
                              len(data) < max(ulen - 8, 0), [(p.ts, p.ip_len)])
            continue
        key = (p.src, p.dst, p.ident, p.proto)
        st = pending.setdefault(key, {"parts": {}, "frags": [], "total": None, "first_ts": p.ts})
        st["parts"][p.frag_offset] = p.payload[:ihl_payload_len]
        st["frags"].append((p.ts, p.ip_len))
        if not p.more_frags:
            st["total"] = p.frag_offset + ihl_payload_len
        if st["total"] is not None:
            have = sum(len(v) for v in st["parts"].values())
            if have >= st["total"] or _contiguous(st["parts"], st["total"]):
                del pending[key]
                buf = bytearray()
                for off in sorted(st["parts"]):
                    chunk = st["parts"][off]
                    if off > len(buf):
                        buf.extend(b"\x00" * (off - len(buf)))
                    buf[off:off + len(chunk)] = chunk
                if len(buf) < 8:
                    continue
                sport, dport, ulen = struct.unpack("!HHH", bytes(buf[:6]))
                data = bytes(buf[8:ulen])
                trunc = any(len(v) < 1 for v in st["parts"].values()) or len(data) < ulen - 8
                yield UdpDatagram(p.ts, p.src, sport, p.dst, dport, data, max(ulen - 8, 0), trunc, st["frags"])
        # drop stale reassembly state (30 s)
        if len(pending) > 1000:
            for k in [k for k, v in pending.items() if p.ts - v["first_ts"] > 30]:
                v = pending.pop(k)
                if on_other:
                    for ts, ln in v["frags"]:
                        on_other(ts, ln)
    if on_other:
        for v in pending.values():
            for ts, ln in v["frags"]:
                on_other(ts, ln)


def _contiguous(parts: dict[int, bytes], total: int) -> bool:
    pos = 0
    for off in sorted(parts):
        if off > pos:
            return False
        pos = max(pos, off + len(parts[off]))
    return pos >= total


# --------------------------------------------------------------------------
# Writer (used by tests and the synthetic demo)
# --------------------------------------------------------------------------

def _csum(b: bytes) -> int:
    if len(b) % 2:
        b += b"\x00"
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def ip_packets_for_udp(src: str, sport: int, dst: str, dport: int, payload: bytes, ident: int,
                       mtu: int = 1500) -> list[bytes]:
    """Build IPv4 packet(s) for one UDP datagram, fragmenting at `mtu`."""
    s = bytes(int(x) for x in src.split("."))
    d = bytes(int(x) for x in dst.split("."))
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    per = (mtu - 20) // 8 * 8
    out = []
    off = 0
    while True:
        chunk = udp[off:off + per]
        more = off + per < len(udp)
        flags = (0x2000 if more else 0) | (off // 8)
        hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(chunk), ident & 0xFFFF, flags, 64, 17, 0, s, d)
        hdr = hdr[:10] + struct.pack("!H", _csum(hdr)) + hdr[12:]
        out.append(hdr + chunk)
        off += per
        if not more:
            break
    return out


class PcapWriter:
    def __init__(self, path: str | Path, linktype: int = LINKTYPE_RAW):
        self.f = open(path, "wb")
        self.linktype = linktype
        self.f.write(struct.pack("<IHHiIII", 0xA1B23C4D, 2, 4, 0, 0, 262144, linktype))  # nanosecond pcap

    def write(self, ts: float, data: bytes) -> None:
        sec = int(ts)
        ns = int(round((ts - sec) * 1e9))
        if ns >= 1_000_000_000:
            sec, ns = sec + 1, ns - 1_000_000_000
        self.f.write(struct.pack("<IIII", sec, ns, len(data), len(data)) + data)

    def close(self) -> None:
        self.f.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
