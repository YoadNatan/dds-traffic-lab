import copy

import pytest

from ddslab.model import HEADER_BYTES, ModelError, model_from_plan_dict, model_to_dict, parse_model
from synthetic import MINI_MODEL


def test_template_loads(template_model):
    m = template_model
    assert m.counts() == {"sensor": 10, "controller": 2, "display": 4}
    assert set(m.topics) == {"Status", "Command", "Event"}
    assert m.topics["Status"].rate_per_writer() == 500.0          # 50 instances x 10 Hz
    assert m.topics["Command"].rate_per_writer() == 10.0
    assert m.remote_readers(m.topics["Status"], "sensor") == 6    # 2 controllers + 4 displays
    assert m.network.budgets_mbps == [2.0, 10.0, 100.0]
    assert m.warnings == []


def test_burst_rates_and_times(template_model):
    ev = template_model.topics["Event"]
    assert ev.pattern == "burst"
    assert ev.burst.times(60) == [5.0, 20.0, 35.0, 50.0]
    assert ev.rate_per_writer() == pytest.approx(25 / 15)
    assert ev.peak_rate_per_writer() == pytest.approx(100.0)       # 10 ms apart
    at = parse_model({"roles": {"a": 1}, "topics": {"T": {
        "payload_bytes": 10, "pattern": "burst", "burst": {"count": 4, "at_sec": [30, 5, 90]},
        "publishers": ["a"], "subscribers": ["a"]}}}).topics["T"].burst
    assert at.times(60) == [5.0, 30.0]                             # sorted, inside the run
    assert at.avg_rate(60) == pytest.approx(8 / 60)


def test_entity_ids_are_fixed_and_distinct(template_model):
    ids = set()
    for t in template_model.topics.values():
        assert t.writer_entity_id & 0xFF == 0x02 and t.reader_entity_id & 0xFF == 0x07
        ids |= {t.writer_entity_id, t.reader_entity_id}
    assert len(ids) == 2 * len(template_model.topics)


def test_small_payload_is_padded_and_warned():
    d = copy.deepcopy(MINI_MODEL)
    d["topics"]["Track"]["payload_bytes"] = 8
    m = parse_model(d)
    assert m.topics["Track"].wire_payload_bytes == HEADER_BYTES
    assert any("measurement header" in w for w in m.warnings)


def test_all_errors_reported_with_hints():
    bad = {
        "system": {"name": "x", "domian_id": 1},
        "roles": {"sensor": {"count": 2}},
        "topics": {
            "A": {"payload_bytes": -5, "rate_hz": 10, "publishers": ["sensr"], "subscribers": ["sensor"],
                  "reliability": "sometimes"},
            "B": {"payload_bytes": 10, "pattern": "burst", "publishers": ["sensor"]},
        },
    }
    with pytest.raises(ModelError) as e:
        parse_model(bad)
    errs = "\n".join(e.value.errors)
    assert "did you mean 'domain_id'" in errs
    assert "unknown role 'sensr' (did you mean 'sensor'?)" in errs
    assert "topics.A.payload_bytes: must be >= 1" in errs
    assert "topics.A.reliability" in errs
    assert "topics.B.burst" in errs
    assert len(e.value.errors) >= 5


def test_round_trip_through_plan_dict():
    m = parse_model(MINI_MODEL)
    back = model_from_plan_dict(model_to_dict(m))
    assert back.counts() == m.counts()
    for name, t in m.topics.items():
        b = back.topics[name]
        assert (b.payload_bytes, b.instances, b.rate_hz, b.reliability, b.durability, b.history_depth) == \
            (t.payload_bytes, t.instances, t.rate_hz, t.reliability, t.durability, t.history_depth)
