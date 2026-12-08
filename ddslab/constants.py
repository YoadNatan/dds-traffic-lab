"""Wire-format sizes and protocol defaults used by the calculator.

Two kinds of numbers live here:

* EXACT: sizes fixed by the RTPS 2.x specification (headers, submessages) and
  defaults read from Connext 7.7.0 QoS (discovery periods, heartbeat period).
* ESTIMATE: sizes that depend on your Connext version and configuration
  (participant/endpoint announcements, inline QoS, batch headers, how often a
  heartbeat rides along). Measure once with `ddslab run` and feed the result
  back with `ddslab calc --calibration results/.../calibration.json`.
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, fields
from pathlib import Path

# ---- EXACT: IP/UDP and RTPS 2.x framing (bytes) ---------------------------
IPV4_HEADER = 20
UDP_HEADER = 8
RTPS_HEADER = 20            # "RTPS" + version + vendor + guidPrefix(12)
INFO_TS = 12                # submessage header 4 + timestamp 8
INFO_DST = 16               # submessage header 4 + guidPrefix 12
DATA_FIXED = 24             # hdr 4 + extraFlags 2 + octetsToInlineQos 2 + readerId 4 + writerId 4 + SN 8
DATA_FRAG_FIXED = 36        # DATA fixed + fragmentStartingNum 4 + fragsInSubmsg 2 + fragSize 2 + sampleSize 4
ENCAPSULATION = 4           # CDR encapsulation header in serializedPayload
HEARTBEAT = 32              # hdr 4 + readerId 4 + writerId 4 + firstSN 8 + lastSN 8 + count 4
ACKNACK = 28                # hdr 4 + readerId 4 + writerId 4 + SNSet(base 8 + numBits 4) + count 4
GAP = 32
IP_FRAGMENT_PAYLOAD_ALIGN = 8

# ---- EXACT: Connext 7.7.0 defaults (read from DomainParticipantQos / DataWriterQos)
CONNEXT_DEFAULTS = {
    "initial_participant_announcements": 5,
    "min_initial_participant_announcement_period_s": 0.010,
    "max_initial_participant_announcement_period_s": 1.0,
    "participant_liveliness_assert_period_s": 30.0,
    "participant_liveliness_lease_duration_s": 100.0,
    "new_remote_participant_announcements": 2,
    "heartbeat_period_s": 0.2,
    "heartbeats_per_max_samples": 8,
    "writer_initial_samples": 32,
    "udpv4_message_size_max": 65507,
}


def pad4(n: int | float) -> float:
    return ((int(n) + 3) // 4) * 4


@dataclass
class Calibration:
    """Tunable estimates. Defaults are reasonable for Connext 7.x on UDPv4;
    replace them with measured values (calibration.json) when you have them."""
    # user data
    data_inline_qos_bytes: float = 0.0      # inline QoS per DATA submessage (e.g. key hash)
    unicast_has_info_dst: bool = True       # INFO_DST before submessages sent to one participant
    hb_piggyback_every_msgs: float = 4.0    # writer_initial_samples / heartbeats_per_max_samples
    heartbeat_period_s: float = 0.2         # periodic heartbeat while samples are unacknowledged
    acks_per_heartbeat: float = 1.0         # ACKNACKs a reliable reader sends per heartbeat
    acknack_bitmap_bytes: float = 4.0       # average bitmap length in ACKNACK
    batch_fixed_bytes: float = 56.0         # DATA_BATCH fixed part (incl. sample info list header)
    batch_per_sample_bytes: float = 8.0     # per-sample info inside a batch
    message_size_max: int = 65507           # UDPv4 transport message_size_max
    # discovery
    spdp_payload_bytes: float = 700.0       # participant announcement (DATA(p)) serialized size
    sedp_payload_bytes: float = 600.0       # endpoint announcement (DATA(w)/DATA(r)) serialized size
    sedp_samples_per_msg: float = 1.0       # endpoint announcements packed into one RTPS message
    sedp_control_msgs_per_pair: float = 6.0  # HEARTBEAT/ACKNACK (incl. preemptive) per ordered participant pair
    spdp_period_s: float = 30.0
    spdp_initial_announcements: float = 5.0
    spdp_new_remote_announcements: float = 2.0
    source: str = "defaults"

    @classmethod
    def load(cls, path: str | Path | None) -> "Calibration":
        if not path:
            return cls()
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        data = data.get("calibration", data)
        names = {f.name for f in fields(cls)}
        known = {k: v for k, v in data.items() if k in names and v is not None}
        cal = cls(**known)
        cal.source = str(path)
        return cal

    def to_dict(self) -> dict:
        return asdict(self)


# What each calibration field means (shown by `ddslab calc --explain`)
CALIBRATION_HELP = {
    "data_inline_qos_bytes": "ESTIMATE - inline QoS bytes per DATA (0 if Connext omits the key hash)",
    "unicast_has_info_dst": "ESTIMATE - INFO_DST (16 B) before unicast submessages",
    "hb_piggyback_every_msgs": "ESTIMATE - one heartbeat rides along every N data messages (reliable)",
    "heartbeat_period_s": "EXACT default 0.2 s (Connext 7.7 rtps_reliable_writer.heartbeat_period)",
    "acks_per_heartbeat": "ESTIMATE - ACKNACKs per heartbeat per reader",
    "acknack_bitmap_bytes": "ESTIMATE - average ACKNACK bitmap size",
    "batch_fixed_bytes": "ESTIMATE - fixed bytes of a DATA_BATCH submessage",
    "batch_per_sample_bytes": "ESTIMATE - per-sample info bytes in a batch",
    "message_size_max": "EXACT default 65507 (UDPv4); larger samples become DATA_FRAG",
    "spdp_payload_bytes": "ESTIMATE - participant announcement size (grows with locators/properties)",
    "sedp_payload_bytes": "ESTIMATE - endpoint announcement size (grows with QoS/type info)",
    "sedp_samples_per_msg": "ESTIMATE - endpoint announcements per RTPS message",
    "sedp_control_msgs_per_pair": "ESTIMATE - SEDP heartbeat/ACKNACK messages per participant pair",
    "spdp_period_s": "EXACT default 30 s (participant_liveliness_assert_period)",
    "spdp_initial_announcements": "EXACT default 5",
    "spdp_new_remote_announcements": "EXACT default 2",
}
