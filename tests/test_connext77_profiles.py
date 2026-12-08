"""USER_QOS_PROFILES.xml of the connext77 kit: well formed everywhere, and with
rti.connext installed, every profile loads in the real 7.7 parser with the
values the README promises."""
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
from conftest import have_rti

KIT = Path(__file__).resolve().parent.parent / "connext77"
QOS_XML = KIT / "xml" / "USER_QOS_PROFILES.xml"
LIB = "Connext77_Benchmark_Lib"

PARTICIPANT_PROFILES = [
    "Disc_1_Dynamic_Baseline", "Disc_2_Unicast_Peers", "Disc_3_CloudDiscoveryService", "Disc_4_Optimized_77",
    "Disc_4b_SPDP2", "Disc_5_Static_DPSE", "Disc_5b_Static_LBED_Plugin",
    "Transport_UDPv4", "Transport_SHMEM_UDPv4", "Transport_UDPv4_WAN", "Liveliness_Default_77", "Liveliness_Tuned",
]
ENDPOINT_PROFILES = [
    "QoS_HighRate_Baseline", "QoS_HighRate_Reliable", "QoS_HighRate_Batched", "QoS_HighRate_Compressed_LZ4",
    "QoS_HighRate_Compressed_ZLIB", "QoS_HighRate_Compressed_BZIP2", "QoS_HighRate_TimeFiltered",
    "QoS_HighRate_Multicast", "QoS_HighRate_Batched_Compressed",
    "QoS_Status_Reliable", "QoS_Status_Volatile", "QoS_Status_BestEffort", "QoS_Status_KeepAll",
    "QoS_Status_Liveliness_Tuned", "QoS_Status_Reliable_LowACK",
    "QoS_Command_Reliable", "QoS_Command_Reliable_LowACK",
]


def test_profile_list_matches_the_file():
    root = ET.parse(QOS_XML).getroot()
    lib = root.find("qos_library")
    assert lib.get("name") == LIB
    names = [p.get("name") for p in lib.findall("qos_profile")]
    assert sorted(names) == sorted(PARTICIPANT_PROFILES + ENDPOINT_PROFILES)
    assert ">MASK_LZ4<" not in QOS_XML.read_text(encoding="utf-8")  # mentioned in a comment only
    assert "$(" not in QOS_XML.read_text(encoding="utf-8").split("-->", 1)[1]  # no env vars outside the header


@pytest.fixture(scope="module")
def prov():
    if not have_rti():
        pytest.skip("rti.connext not installed")
    import rti.connextdds as dds
    return dds.QosProvider(str(QOS_XML))


def _secs(d) -> float:
    return d.sec + d.nanosec / 1e9


def _mask(m) -> str:
    return str(m)


def pq(prov, name):
    return prov.participant_qos_from_profile(f"{LIB}::{name}")


def wq(prov, name):
    return prov.datawriter_qos_from_profile(f"{LIB}::{name}")


def rq(prov, name):
    return prov.datareader_qos_from_profile(f"{LIB}::{name}")


def test_discovery_profiles(prov):
    b = pq(prov, "Disc_1_Dynamic_Baseline")
    assert list(b.discovery.initial_peers) == ["builtin.udpv4://239.255.0.1"]
    assert list(b.discovery.multicast_receive_addresses) == ["builtin.udpv4://239.255.0.1"]
    assert _mask(b.discovery_config.builtin_discovery_plugins) == "00011"  # SPDP|SEDP
    assert _mask(b.transport_builtin.mask) == "00000001"  # UDPv4

    u = pq(prov, "Disc_2_Unicast_Peers")
    assert list(u.discovery.initial_peers) == ["16@builtin.udpv4://127.0.0.1"]
    assert list(u.discovery.multicast_receive_addresses) == []

    c = pq(prov, "Disc_3_CloudDiscoveryService")
    assert list(c.discovery.initial_peers) == ["rtps@udpv4://127.0.0.1:7400"]
    assert list(c.discovery.multicast_receive_addresses) == []

    o = pq(prov, "Disc_4_Optimized_77")
    assert _secs(o.discovery_config.participant_liveliness_assert_period) == 10
    assert _secs(o.discovery_config.participant_liveliness_lease_duration) == 30
    assert _mask(o.discovery_config.builtin_discovery_plugins) == "00011"

    s2 = pq(prov, "Disc_4b_SPDP2")
    assert _mask(s2.discovery_config.builtin_discovery_plugins) == "10010"  # SPDP2|SEDP
    assert _secs(s2.discovery_config.participant_liveliness_lease_duration) == 30

    st = pq(prov, "Disc_5_Static_DPSE")
    assert _mask(st.discovery_config.builtin_discovery_plugins) == "01001"  # SPDP|DPSE: no SEDP
    assert list(st.discovery.multicast_receive_addresses) == []

    lb = pq(prov, "Disc_5b_Static_LBED_Plugin")
    assert _mask(lb.discovery_config.builtin_discovery_plugins) == "00001"  # SPDP only
    assert lb.property.get("dds.discovery.endpoint.lbediscovery.library") == "rtilbedisc"


def test_transport_and_liveliness_profiles(prov):
    assert _mask(pq(prov, "Transport_SHMEM_UDPv4").transport_builtin.mask) == "00000011"
    assert _mask(pq(prov, "Transport_UDPv4_WAN").transport_builtin.mask) == "00010000"
    d = pq(prov, "Liveliness_Default_77").discovery_config
    default = pq(prov, "Transport_UDPv4").discovery_config  # nothing set: the real 7.7 defaults
    assert _secs(d.participant_liveliness_assert_period) == _secs(default.participant_liveliness_assert_period) == 30
    assert _secs(d.participant_liveliness_lease_duration) == _secs(default.participant_liveliness_lease_duration) == 100
    t = pq(prov, "Liveliness_Tuned").discovery_config
    assert (_secs(t.participant_liveliness_assert_period), _secs(t.participant_liveliness_lease_duration)) == (2, 6)


def test_high_rate_profiles(prov):
    import rti.connextdds as dds
    base = wq(prov, "QoS_HighRate_Baseline")
    assert base.reliability.kind == dds.ReliabilityKind.BEST_EFFORT
    assert base.history.depth == 1 and not base.batch.enable
    assert wq(prov, "QoS_HighRate_Reliable").reliability.kind == dds.ReliabilityKind.RELIABLE
    assert rq(prov, "QoS_HighRate_Reliable").reliability.kind == dds.ReliabilityKind.RELIABLE

    bat = wq(prov, "QoS_HighRate_Batched")
    assert bat.batch.enable and bat.batch.max_data_bytes == 8192 and _secs(bat.batch.max_flush_delay) == 0.01
    assert _mask(bat.data_representation.compression_settings.compression_ids) == "0000000000000000"

    bits = {"LZ4": "0000000000000100", "ZLIB": "0000000000000001", "BZIP2": "0000000000000010"}
    for alg, bit in bits.items():
        w = wq(prov, f"QoS_HighRate_Compressed_{alg}")
        assert w.batch.enable
        assert _mask(w.data_representation.compression_settings.compression_ids) == bit
        assert w.data_representation.compression_settings.writer_compression_threshold == 1024

    assert _secs(rq(prov, "QoS_HighRate_TimeFiltered").time_based_filter.minimum_separation) == 0.5
    assert _secs(rq(prov, "QoS_HighRate_Baseline").time_based_filter.minimum_separation) == 0
    mc = rq(prov, "QoS_HighRate_Multicast").transport_multicast.value
    assert [e.receive_address for e in mc] == ["239.255.10.1"]

    combo_w = wq(prov, "QoS_HighRate_Batched_Compressed")
    combo_r = rq(prov, "QoS_HighRate_Batched_Compressed")
    assert combo_w.batch.enable and _mask(combo_w.data_representation.compression_settings.compression_ids) == bits["LZ4"]
    assert _secs(combo_r.time_based_filter.minimum_separation) == 0.5


def test_status_and_command_profiles(prov):
    import rti.connextdds as dds
    r = wq(prov, "QoS_Status_Reliable")
    assert r.reliability.kind == dds.ReliabilityKind.RELIABLE
    assert r.durability.kind == dds.DurabilityKind.TRANSIENT_LOCAL
    assert not r.protocol.disable_positive_acks
    assert rq(prov, "QoS_Status_Volatile").durability.kind == dds.DurabilityKind.VOLATILE
    assert wq(prov, "QoS_Status_BestEffort").reliability.kind == dds.ReliabilityKind.BEST_EFFORT
    ka = wq(prov, "QoS_Status_KeepAll")
    assert ka.history.kind == dds.HistoryKind.KEEP_ALL and ka.resource_limits.max_samples == 1000

    lt = wq(prov, "QoS_Status_Liveliness_Tuned")
    assert _secs(lt.deadline.period) == 3 and _secs(lt.liveliness.lease_duration) == 5
    assert not lt.protocol.disable_positive_acks

    low_w = wq(prov, "QoS_Status_Reliable_LowACK")
    low_r = rq(prov, "QoS_Status_Reliable_LowACK")
    assert low_w.protocol.disable_positive_acks and low_r.protocol.disable_positive_acks
    assert _secs(low_w.deadline.period) == 3 and _secs(low_r.liveliness.lease_duration) == 5
    assert low_w.durability.kind == dds.DurabilityKind.TRANSIENT_LOCAL

    cmd = wq(prov, "QoS_Command_Reliable")
    assert cmd.reliability.kind == dds.ReliabilityKind.RELIABLE
    assert cmd.deadline.period == dds.Duration.infinite  # no deadline on an event-driven topic
    assert wq(prov, "QoS_Command_Reliable_LowACK").protocol.disable_positive_acks
