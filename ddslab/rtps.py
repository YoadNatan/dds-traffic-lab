"""RTPS message parser: enough of RTPS 2.x (plus RTI's DATA_BATCH) to classify
traffic, attribute it to endpoints and read participant names from SPDP."""
from __future__ import annotations

import struct
from dataclasses import dataclass, field

# Submessage ids (RTPS 2.x + RTI vendor-specific ones Wireshark knows)
PAD, ACKNACK, HEARTBEAT, GAP, INFO_TS, INFO_SRC, INFO_REPLY_IP4, INFO_DST, INFO_REPLY = (
    0x01, 0x06, 0x07, 0x08, 0x09, 0x0C, 0x0D, 0x0E, 0x0F)
NACK_FRAG, HEARTBEAT_FRAG, DATA, DATA_FRAG = 0x12, 0x13, 0x15, 0x16
ACKNACK_BATCH, DATA_BATCH, HEARTBEAT_BATCH = 0x17, 0x18, 0x19
ACKNACK_SESSION, HEARTBEAT_SESSION, APP_ACK, APP_ACK_CONF, HEARTBEAT_VIRTUAL = 0x1A, 0x1B, 0x1C, 0x1D, 0x1E
SEC_BODY, SEC_PREFIX, SEC_POSTFIX, SRTPS_PREFIX, SRTPS_POSTFIX = 0x30, 0x31, 0x32, 0x33, 0x34
RTI_CRC = 0x80

SUBMSG_NAMES = {
    PAD: "PAD", ACKNACK: "ACKNACK", HEARTBEAT: "HEARTBEAT", GAP: "GAP", INFO_TS: "INFO_TS",
    INFO_SRC: "INFO_SRC", INFO_REPLY_IP4: "INFO_REPLY_IP4", INFO_DST: "INFO_DST", INFO_REPLY: "INFO_REPLY",
    NACK_FRAG: "NACK_FRAG", HEARTBEAT_FRAG: "HEARTBEAT_FRAG", DATA: "DATA", DATA_FRAG: "DATA_FRAG",
    ACKNACK_BATCH: "ACKNACK_BATCH", DATA_BATCH: "DATA_BATCH", HEARTBEAT_BATCH: "HEARTBEAT_BATCH",
    ACKNACK_SESSION: "ACKNACK_SESSION", HEARTBEAT_SESSION: "HEARTBEAT_SESSION", APP_ACK: "APP_ACK",
    APP_ACK_CONF: "APP_ACK_CONF", HEARTBEAT_VIRTUAL: "HEARTBEAT_VIRTUAL", SEC_BODY: "SEC_BODY",
    SEC_PREFIX: "SEC_PREFIX", SEC_POSTFIX: "SEC_POSTFIX", SRTPS_PREFIX: "SRTPS_PREFIX",
    SRTPS_POSTFIX: "SRTPS_POSTFIX", RTI_CRC: "RTI_CRC",
}
DATA_KINDS = {DATA, DATA_FRAG, DATA_BATCH}
CONTROL_KINDS = {ACKNACK, HEARTBEAT, GAP, NACK_FRAG, HEARTBEAT_FRAG, ACKNACK_BATCH, HEARTBEAT_BATCH,
                 ACKNACK_SESSION, HEARTBEAT_SESSION, APP_ACK, APP_ACK_CONF, HEARTBEAT_VIRTUAL}
# submessages where the *reader* side entity is the relevant one
READER_SIDE = {ACKNACK, NACK_FRAG, ACKNACK_BATCH, ACKNACK_SESSION, APP_ACK}

# Well-known builtin entity ids (writer, reader)
ENTITY_NAMES = {
    0x000100C2: "spdp", 0x000100C7: "spdp",
    0x000003C2: "sedp_pub", 0x000003C7: "sedp_pub",
    0x000004C2: "sedp_sub", 0x000004C7: "sedp_sub",
    0x000002C2: "sedp_topic", 0x000002C7: "sedp_topic",
    0x000200C2: "participant_message", 0x000200C7: "participant_message",
    0x000300C3: "type_lookup", 0x000300C4: "type_lookup",
    0x000301C3: "type_lookup", 0x000301C4: "type_lookup",
    0xFF0003C2: "sedp_pub_secure", 0xFF0003C7: "sedp_pub_secure",
    0xFF0004C2: "sedp_sub_secure", 0xFF0004C7: "sedp_sub_secure",
    0xFF0200C2: "participant_message_secure", 0xFF0200C7: "participant_message_secure",
    0xFF0101C2: "spdp_secure", 0xFF0101C7: "spdp_secure",
    0x00020082: "rti_service_request", 0x00020087: "rti_service_request",
    0x00020182: "rti_locator_ping", 0x00020187: "rti_locator_ping",
}

# Parameter ids used from SPDP / SEDP payloads
PID_SENTINEL = 0x0001
PID_TOPIC_NAME = 0x0005
PID_TYPE_NAME = 0x0007
PID_DEFAULT_UNICAST_LOCATOR = 0x0031
PID_METATRAFFIC_UNICAST_LOCATOR = 0x0032
PID_PARTICIPANT_GUID = 0x0050
PID_ENTITY_NAME = 0x0062
PID_ENDPOINT_GUID = 0x005A


def is_builtin(entity_id: int) -> bool:
    kind = entity_id & 0xFF
    return (kind & 0xC0) == 0xC0 or (kind & 0x80) == 0x80


def entity_family(entity_id: int) -> str:
    """'user' for application endpoints, otherwise the builtin family name."""
    if not is_builtin(entity_id):
        return "user"
    return ENTITY_NAMES.get(entity_id, "builtin_other")


@dataclass
class Submessage:
    kind: int
    flags: int
    offset: int          # offset of the submessage header in the RTPS message
    length: int          # header (4) + body
    reader_id: int = 0
    writer_id: int = 0
    payload_len: int = 0     # serialized payload bytes carried (DATA / DATA_FRAG / DATA_BATCH)
    samples: int = 0         # samples started in this submessage
    first_frag: bool = False
    sn: int = 0
    payload: bytes | None = None   # serialized payload (DATA only, when complete)
    inline_qos_len: int = 0
    timestamp: float | None = None  # INFO_TS value (seconds)


@dataclass
class RtpsMessage:
    vendor: int
    guid_prefix: bytes
    submessages: list[Submessage] = field(default_factory=list)
    truncated: bool = False
    dst_prefix: bytes | None = None


class NotRtps(ValueError):
    pass


def _u32(b: bytes, off: int, le: bool) -> int:
    return struct.unpack_from("<I" if le else ">I", b, off)[0]


def _u16(b: bytes, off: int, le: bool) -> int:
    return struct.unpack_from("<H" if le else ">H", b, off)[0]


def _sn(b: bytes, off: int, le: bool) -> int:
    hi = struct.unpack_from("<i" if le else ">i", b, off)[0]
    lo = _u32(b, off + 4, le)
    return (hi << 32) | lo


def _skip_param_list(b: bytes, off: int, end: int, le: bool) -> int:
    """Return offset just after the PID_SENTINEL of an inline QoS list."""
    while off + 4 <= end:
        pid = _u16(b, off, le)
        plen = _u16(b, off + 2, le)
        off += 4
        if pid == PID_SENTINEL:
            return off
        off += plen
    return end


def parse(msg: bytes, keep_builtin_payload: bool = True) -> RtpsMessage:
    if len(msg) < 20 or msg[:4] not in (b"RTPS", b"RTPX"):
        raise NotRtps("not an RTPS message")
    vendor = struct.unpack_from(">H", msg, 6)[0]
    out = RtpsMessage(vendor, bytes(msg[8:20]))
    off = 20
    n = len(msg)
    while off + 4 <= n:
        kind = msg[off]
        flags = msg[off + 1]
        le = bool(flags & 0x01)
        olen = _u16(msg, off + 2, le)
        body = off + 4
        if olen == 0 and kind not in (PAD, INFO_TS):
            end = n  # last submessage extends to the end of the message
        else:
            end = body + olen
        if end > n:
            out.truncated = True
            end = n
        sm = Submessage(kind, flags, off, end - off)
        try:
            if kind in (DATA, DATA_FRAG, DATA_BATCH) and end - body >= 16:
                octets_to_qos = _u16(msg, body + 2, le)
                sm.reader_id = struct.unpack_from(">I", msg, body + 4)[0]
                sm.writer_id = struct.unpack_from(">I", msg, body + 8)[0]
                sm.sn = _sn(msg, body + 12, le) if end - body >= 20 else 0
                qos_start = body + 4 + octets_to_qos
                if kind == DATA:
                    pstart = qos_start
                    if flags & 0x02:  # Q: inline QoS
                        pstart = _skip_param_list(msg, qos_start, end, le)
                        sm.inline_qos_len = pstart - qos_start
                    if flags & 0x0C:  # D or K: serialized payload
                        sm.payload_len = max(end - pstart, 0)
                        sm.samples = 1 if flags & 0x04 else 0
                        if keep_builtin_payload and is_builtin(sm.writer_id) and not out.truncated:
                            sm.payload = bytes(msg[pstart:end])
                elif kind == DATA_FRAG:
                    frag_start = _u32(msg, body + 20, le) if end - body >= 24 else 0
                    pstart = qos_start
                    if flags & 0x02:
                        pstart = _skip_param_list(msg, qos_start, end, le)
                        sm.inline_qos_len = pstart - qos_start
                    sm.payload_len = max(end - pstart, 0)
                    sm.first_frag = frag_start == 1
                    sm.samples = 1 if sm.first_frag else 0
                else:  # DATA_BATCH (RTI): ... batchSN(8) firstSampleSN(8) offsetToLastSampleSN(4) batchSampleCount(4)
                    if end - body >= 40:
                        off_last = struct.unpack_from("<i" if le else ">i", msg, body + 28)[0]
                        count = _u32(msg, body + 32, le)
                        if 0 < count <= 1_000_000 and (off_last < 0 or count <= off_last + 1):
                            sm.samples = count
                        elif 0 <= off_last < 1_000_000:
                            sm.samples = off_last + 1
                        else:
                            sm.samples = 1
                    else:
                        sm.samples = 1
                    sm.payload_len = max(end - body - 40, 0)
            elif kind in (HEARTBEAT, ACKNACK, GAP, NACK_FRAG, HEARTBEAT_FRAG, HEARTBEAT_BATCH,
                          ACKNACK_BATCH, HEARTBEAT_VIRTUAL, APP_ACK) and end - body >= 8:
                sm.reader_id = struct.unpack_from(">I", msg, body)[0]
                sm.writer_id = struct.unpack_from(">I", msg, body + 4)[0]
            elif kind == INFO_DST and end - body >= 12:
                out.dst_prefix = bytes(msg[body:body + 12])
            elif kind == INFO_TS and not (flags & 0x02) and end - body >= 8:
                sec = struct.unpack_from("<i" if le else ">i", msg, body)[0]
                frac = _u32(msg, body + 4, le)
                sm.timestamp = sec + frac / 2 ** 32
        except struct.error:
            out.truncated = True
        out.submessages.append(sm)
        if end <= off:
            break
        off = end
    return out


def submessage_entity(sm: Submessage) -> int:
    """The entity id that identifies the stream a submessage belongs to (the
    writer: DATA/HEARTBEAT/GAP name it directly, ACKNACK/NACK_FRAG carry it too)."""
    return sm.writer_id or sm.reader_id


# --------------------------------------------------------------------------
# Parameter lists (SPDP / SEDP payloads)
# --------------------------------------------------------------------------

def parse_parameter_list(payload: bytes) -> dict[int, list[bytes]] | None:
    """Parse a PL_CDR serialized payload into {pid: [values]}; None if not a PL."""
    if len(payload) < 4:
        return None
    rep = struct.unpack_from(">H", payload, 0)[0]
    if rep in (0x0003, 0x0011):     # PL_CDR_LE, PL_CDR2_LE
        le = True
    elif rep in (0x0002, 0x0010):   # PL_CDR_BE, PL_CDR2_BE
        le = False
    else:
        return None
    out: dict[int, list[bytes]] = {}
    off = 4
    while off + 4 <= len(payload):
        pid = _u16(payload, off, le) & 0x3FFF
        plen = _u16(payload, off + 2, le)
        off += 4
        if pid == PID_SENTINEL:
            break
        out.setdefault(pid, []).append(bytes(payload[off:off + plen]))
        off += plen
    out[-1] = [b"LE" if le else b"BE"]
    return out


def pl_string(values: list[bytes] | None, le: bool) -> str | None:
    if not values:
        return None
    v = values[0]
    if len(v) < 4:
        return None
    n = struct.unpack_from("<I" if le else ">I", v, 0)[0]
    s = v[4:4 + n]
    return s.rstrip(b"\x00").decode("utf-8", errors="replace")


def pl_locators(values: list[bytes] | None, le: bool) -> list[tuple[str, int]]:
    out = []
    for v in values or []:
        if len(v) < 24:
            continue
        kind = struct.unpack_from("<i" if le else ">i", v, 0)[0]
        port = _u32(v, 4, le)
        addr = v[8:24]
        if kind == 1:  # UDPv4
            out.append((f"{addr[12]}.{addr[13]}.{addr[14]}.{addr[15]}", port))
    return out


def participant_info(payload: bytes) -> dict | None:
    """Name, GUID prefix and unicast locators from an SPDP DATA(p) payload."""
    pl = parse_parameter_list(payload)
    if pl is None:
        return None
    le = pl[-1][0] == b"LE"
    info = {"name": pl_string(pl.get(PID_ENTITY_NAME), le)}
    guid = pl.get(PID_PARTICIPANT_GUID)
    if guid and len(guid[0]) >= 12:
        info["guid_prefix"] = guid[0][:12].hex()
    info["meta_locators"] = pl_locators(pl.get(PID_METATRAFFIC_UNICAST_LOCATOR), le)
    info["user_locators"] = pl_locators(pl.get(PID_DEFAULT_UNICAST_LOCATOR), le)
    return info


def announces_participant(payload: bytes | None) -> bool:
    """True if a builtin DATA payload is a participant announcement (a parameter list with
    the participant GUID): SPDP, and SPDP2 whose builtin entity ids vary between versions."""
    if not payload:
        return False
    pl = parse_parameter_list(payload)
    return bool(pl) and PID_PARTICIPANT_GUID in pl and PID_ENDPOINT_GUID not in pl


def endpoint_info(payload: bytes) -> dict | None:
    pl = parse_parameter_list(payload)
    if pl is None:
        return None
    le = pl[-1][0] == b"LE"
    info = {"topic": pl_string(pl.get(PID_TOPIC_NAME), le), "type": pl_string(pl.get(PID_TYPE_NAME), le)}
    g = pl.get(PID_ENDPOINT_GUID)
    if g and len(g[0]) >= 16:
        info["guid"] = g[0][:16].hex()
    return info


# --------------------------------------------------------------------------
# Builders (tests and synthetic captures)
# --------------------------------------------------------------------------

def build_header(guid_prefix: bytes, vendor: int = 0x0101) -> bytes:
    return b"RTPS" + bytes([2, 5]) + struct.pack(">H", vendor) + guid_prefix


def build_submessage(kind: int, flags: int, body: bytes) -> bytes:
    flags |= 0x01  # little endian
    return struct.pack("<BBH", kind, flags, len(body)) + body


def _sn_bytes(sn: int) -> bytes:
    return struct.pack("<iI", sn >> 32, sn & 0xFFFFFFFF)


def build_info_ts(ts: float) -> bytes:
    sec = int(ts)
    return build_submessage(INFO_TS, 0, struct.pack("<iI", sec, int((ts - sec) * 2 ** 32)))


def build_info_dst(prefix: bytes) -> bytes:
    return build_submessage(INFO_DST, 0, prefix)


def build_data(reader: int, writer: int, sn: int, payload: bytes, inline_qos: bytes = b"") -> bytes:
    flags = 0x04 | (0x02 if inline_qos else 0)
    body = struct.pack("<HH", 0, 16) + struct.pack(">II", reader, writer) + _sn_bytes(sn) + inline_qos + payload
    body += b"\x00" * (-len(body) % 4)
    return build_submessage(DATA, flags, body)


def build_data_frag(reader: int, writer: int, sn: int, frag_start: int, frag_size: int, sample_size: int,
                    chunk: bytes) -> bytes:
    body = (struct.pack("<HH", 0, 28) + struct.pack(">II", reader, writer) + _sn_bytes(sn)
            + struct.pack("<IHHI", frag_start, 1, frag_size, sample_size) + chunk)
    body += b"\x00" * (-len(body) % 4)
    return build_submessage(DATA_FRAG, 0, body)


def build_data_batch(reader: int, writer: int, first_sn: int, samples: list[bytes]) -> bytes:
    n = len(samples)
    infos = b"".join(struct.pack("<I", 0) for _ in samples)
    data = b"".join(s + b"\x00" * (-len(s) % 4) for s in samples)
    body = (struct.pack("<HH", 0, 16) + struct.pack(">II", reader, writer) + _sn_bytes(first_sn)
            + _sn_bytes(first_sn) + struct.pack("<iI", n - 1, n) + struct.pack("<II", 0, len(infos))
            + infos + data)
    return build_submessage(DATA_BATCH, 0, body)


def build_heartbeat(reader: int, writer: int, first: int, last: int, count: int, final: bool = False) -> bytes:
    body = struct.pack(">II", reader, writer) + _sn_bytes(first) + _sn_bytes(last) + struct.pack("<I", count)
    return build_submessage(HEARTBEAT, 0x02 if final else 0, body)


def build_acknack(reader: int, writer: int, base: int, count: int) -> bytes:
    body = struct.pack(">II", reader, writer) + _sn_bytes(base) + struct.pack("<I", 0) + struct.pack("<I", count)
    return build_submessage(ACKNACK, 0x02, body)


def build_spdp_payload(name: str, guid_prefix: bytes, meta: list[tuple[str, int]] = (),
                       user: list[tuple[str, int]] = (), filler: int = 0) -> bytes:
    def param(pid: int, value: bytes) -> bytes:
        value += b"\x00" * (-len(value) % 4)
        return struct.pack("<HH", pid, len(value)) + value

    def loc(ip: str, port: int) -> bytes:
        return struct.pack("<iI", 1, port) + b"\x00" * 12 + bytes(int(x) for x in ip.split("."))

    nb = name.encode() + b"\x00"
    out = b"\x00\x03\x00\x00"
    out += param(PID_PARTICIPANT_GUID, guid_prefix + b"\x00\x00\x01\xc1")
    out += param(PID_ENTITY_NAME, struct.pack("<I", len(nb)) + nb)
    for ip, port in meta:
        out += param(PID_METATRAFFIC_UNICAST_LOCATOR, loc(ip, port))
    for ip, port in user:
        out += param(PID_DEFAULT_UNICAST_LOCATOR, loc(ip, port))
    if filler:
        out += param(0x8000, b"\x00" * filler)  # vendor-specific padding to a realistic size
    out += struct.pack("<HH", PID_SENTINEL, 0)
    return out


def build_sedp_payload(topic: str, type_name: str, guid: bytes, filler: int = 0) -> bytes:
    def param(pid: int, value: bytes) -> bytes:
        value += b"\x00" * (-len(value) % 4)
        return struct.pack("<HH", pid, len(value)) + value

    def s(x: str) -> bytes:
        b = x.encode() + b"\x00"
        return struct.pack("<I", len(b)) + b

    out = b"\x00\x03\x00\x00" + param(PID_ENDPOINT_GUID, guid) + param(PID_TOPIC_NAME, s(topic))
    out += param(PID_TYPE_NAME, s(type_name))
    if filler:
        out += param(0x8000, b"\x00" * filler)
    return out + struct.pack("<HH", PID_SENTINEL, 0)
