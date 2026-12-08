#!/usr/bin/env python3
"""Wireshark display filters for the measurements (Statistics > I/O Graphs:
one graph per filter, Y axis Bytes/s or Packets/s).

  python wireshark_filters.py [--scenario scenarios/scenario.json]

Checked with tshark 4.2 on a synthetic Connext-like capture (tests/test_connext77_wireshark.py).
Corrections to the plan's filters (section 6):

* DATA: rtps.sm.id == 0x15 misses DATA_FRAG (0x16) and DATA_BATCH (0x18): with
  batching on, the batches were not counted at all. It also counted the discovery
  DATA (SPDP, SEDP, liveliness), which are DATA submessages too.
* Discovery: the filter on rdEntityId misses every submessage sent to an unknown
  reader (0x00000000), which is how SPDP announcements and SEDP heartbeats often
  go. The writer id is set on every DATA, HEARTBEAT, ACKNACK and GAP, so the filters
  below classify by wrEntityId: entity kind below 0x40 is an application endpoint,
  0x80 and above a builtin one (discovery, liveliness, type lookup).
* Every topic has a fixed writer id (dds_generic_runner.py: 0x100000 + index), so
  one filter isolates a topic's data and its reliability traffic.

Filters work per packet: a packet with several submessages (DATA plus a piggyback
HEARTBEAT) matches each filter one of them matches. Sets need commas in Wireshark
4.x: {0x15, 0x16, 0x18}.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import dds_generic_runner as R  # noqa: E402

FILTERS = {
    "all DDS traffic": "rtps",
    "user data (DATA, DATA_FRAG, DATA_BATCH)": "rtps.sm.id in {0x15, 0x16, 0x18} && rtps.sm.wrEntityId.entityKind < 0x40",
    "reliability control of user data (HEARTBEAT, ACKNACK, GAP, NACK_FRAG, HEARTBEAT_FRAG)":
        "rtps.sm.id in {0x06, 0x07, 0x08, 0x12, 0x13, 0x17, 0x19} && rtps.sm.wrEntityId.entityKind < 0x40",
    "ACKNACK of user data only (disable_positive_acks)": "rtps.sm.id == 0x06 && rtps.sm.wrEntityId.entityKind < 0x40",
    "discovery and other builtin traffic": "rtps.sm.wrEntityId.entityKind >= 0x80",
    "participant discovery (SPDP)": "rtps.sm.wrEntityId == 0x000100c2",
    "endpoint discovery (SEDP: data and its HEARTBEAT/ACKNACK)": "rtps.sm.wrEntityId in {0x000003c2, 0x000004c2}",
    "liveliness (participant message)": "rtps.sm.wrEntityId == 0x000200c2",
    "multicast": "ip.dst >= 224.0.0.0 && ip.dst <= 239.255.255.255",
}

PLAN_FILTERS = {  # the plan's originals, kept to show what they miss
    "plan: DATA": "rtps.sm.id == 0x15",
    "plan: HEARTBEAT / ACKNACK": "rtps.sm.id == 0x07 || rtps.sm.id == 0x06",
    "plan: discovery": "rtps.param.id == 0x0005 || rtps.sm.rdEntityId == 0x000100c7 || "
                       "rtps.sm.rdEntityId == 0x000003c7 || rtps.sm.rdEntityId == 0x000004c7",
}


def topic_filters(cfg: dict) -> dict[str, str]:
    return {f"topic {s['topic']} (data and reliability)": f"rtps.sm.wrEntityId == 0x{R.writer_entity_id(s):08x}"
            for s in cfg["streams"]}


def all_filters(cfg: dict | None = None) -> dict[str, str]:
    out = dict(FILTERS)
    if cfg:
        out.update(topic_filters(cfg))
    return out


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Wireshark display filters for the connext77 measurements")
    p.add_argument("--scenario", default=str(R.DEFAULT_SCENARIO))
    args = p.parse_args(argv)
    cfg = R.load_scenario(args.scenario)
    for name, f in all_filters(cfg).items():
        print(f"{name}\n    {f}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
