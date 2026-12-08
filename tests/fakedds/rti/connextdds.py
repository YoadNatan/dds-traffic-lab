"""A tiny in-process stand-in for the parts of rti.connextdds that ddslab.node
uses. Endpoints of the same topic and domain match each other inside one
Python process; writes are delivered to matched readers' queues. Lets the
node runner and the orchestrator be tested without RTI Connext or a license.

Not a DDS implementation: no QoS, no discovery traffic, no network."""
from __future__ import annotations

import re
import threading
import time
import xml.etree.ElementTree as ET
from collections import deque
from types import SimpleNamespace

__version__ = "fake"

DROP_EVERY = 0          # >0: drop every Nth sample on each writer->reader path (to test loss accounting)


class _Bus:
    def __init__(self):
        self.lock = threading.RLock()
        self.cv = threading.Condition(self.lock)
        self.writers: list = []
        self.readers: list = []

    def notify(self):
        with self.cv:
            self.cv.notify_all()


BUS = _Bus()


def reset() -> None:
    global BUS, DROP_EVERY
    BUS = _Bus()
    DROP_EVERY = 0


class Duration:
    def __init__(self, sec: float = 0, nanosec: int = 0):
        self.seconds = float(sec) + nanosec / 1e9


class StatusMask:
    PUBLICATION_MATCHED = 1
    SUBSCRIPTION_MATCHED = 2
    OFFERED_DEADLINE_MISSED = 4
    LIVELINESS_CHANGED = 8
    REQUESTED_DEADLINE_MISSED = 16


class DataState:
    any = "any"


class TransportBuiltinMask:
    UDPv4 = 1


class _Member:
    def __init__(self, name: str):
        self.name = name


class _Type:
    def __init__(self, name: str, members: list[str] | None = None):
        self.name = name
        self._members = members

    def members(self) -> list:
        return [_Member(m) for m in (self._members or [])]


class _Mask:
    """str() gives the bits, as the real masks do."""

    def __init__(self, bits: str):
        self.bits = bits

    def __str__(self) -> str:
        return self.bits


def _participant_qos(profile=None):
    # profiles named *DPSE* enable static endpoint discovery (SPDP|DPSE), the others SPDP|SEDP
    plugins = _Mask("01001" if profile and "DPSE" in profile else "00011")
    return SimpleNamespace(profile=profile, participant_name=SimpleNamespace(name=""),
                           discovery=SimpleNamespace(initial_peers=[], multicast_receive_addresses=[]),
                           discovery_config=SimpleNamespace(builtin_discovery_plugins=plugins),
                           property={})


def _endpoint_qos(profile=None):
    return SimpleNamespace(profile=profile, protocol=SimpleNamespace(rtps_object_id=0))


class DomainParticipantQos(SimpleNamespace):
    def __init__(self):
        super().__init__(**vars(_participant_qos()))


class DataWriterQos(SimpleNamespace):
    def __init__(self):
        super().__init__(**vars(_endpoint_qos()))


class DataReaderQos(SimpleNamespace):
    def __init__(self):
        super().__init__(**vars(_endpoint_qos()))


class QosProviderParams:
    def __init__(self):
        self.url_profile = []
        self.string_profile = []
        self.ignore_user_profile = False
        self.ignore_environment_profile = False
        self.ignore_resource_profile = False


class QosProvider:
    """Records the files and reads struct member names from XML type files that exist."""

    def __init__(self, path):
        if isinstance(path, QosProviderParams):
            self.files = list(path.url_profile)
            self.strings = list(path.string_profile)
        else:
            self.files = [f for f in str(path).split(";") if f]
            self.strings = []
        self.path = path
        self.structs: dict[str, list[str]] = {}
        for f in self.files:
            try:
                root = ET.parse(f).getroot()
            except (OSError, ET.ParseError):
                continue
            for mod in root.iter("module"):
                for st in mod.findall("struct"):
                    self.structs[f"{mod.get('name')}::{st.get('name')}"] = [m.get("name") for m in st.findall("member")]

    def type(self, *names) -> _Type:
        name = names[-1]
        return _Type(name, self.structs.get(name))

    def participant_qos_from_profile(self, name: str):
        return _participant_qos(name)

    def datawriter_qos_from_profile(self, name: str):
        return _endpoint_qos(name)

    def datareader_qos_from_profile(self, name: str):
        return _endpoint_qos(name)


class Filter:
    def __init__(self, expression: str, parameters=None):
        self.expression = expression
        self.parameters = [str(p) for p in (parameters or [])]

    def matches(self, sample: dict) -> bool:
        expr = re.sub(r"%(\d+)", lambda m: self.parameters[int(m.group(1))], self.expression)
        expr = re.sub(r"\bAND\b", " and ", expr)
        expr = re.sub(r"\bOR\b", " or ", expr)
        expr = expr.replace("<>", "!=")
        expr = re.sub(r"(?<![<>!=])=(?!=)", "==", expr)
        return bool(eval(expr, {"__builtins__": {}}, dict(sample)))  # test-only fake


class _Matched:
    def __init__(self):
        self.current_count = 0
        self.total_count = 0


class _Lost:
    total_count = 0


class _Deadline:
    def __init__(self):
        self.total_count = 0
        self.total_count_change = 0
        self.last_instance_handle = None


class _Liveliness:
    def __init__(self):
        self.alive_count = 0
        self.not_alive_count = 0
        self.alive_count_change = 0
        self.not_alive_count_change = 0


class _Protocol:
    def __init__(self):
        self.pushed_sample_count = 0
        self.received_sample_count = 0


class DomainParticipant:
    def __init__(self, domain_id: int, qos=None):
        self.domain_id = int(domain_id)
        self.qos = qos
        self.instance_handle = f"fake-participant-{id(self):x}"
        self.endpoints: list = []

    def close(self) -> None:
        with BUS.lock:
            for e in list(self.endpoints):
                e._unmatch_all()
                if e in BUS.writers:
                    BUS.writers.remove(e)
                if e in BUS.readers:
                    BUS.readers.remove(e)
            self.endpoints.clear()
        BUS.notify()


class Publisher:
    def __init__(self, participant: DomainParticipant):
        self.participant = participant


class Subscriber:
    def __init__(self, participant: DomainParticipant):
        self.participant = participant


class _Topic:
    def __init__(self, participant: DomainParticipant, name: str, dyn):
        self.participant = participant
        self.name = name
        self.filter = None

    def close(self) -> None:
        pass


class _ContentFilteredTopic:
    def __init__(self, topic: _Topic, name: str, contentfilter: Filter):
        self.participant = topic.participant
        self.name = topic.name  # matches writers of the related topic
        self.cft_name = name
        self.filter = contentfilter
        self.closed = False

    def close(self) -> None:
        self.closed = True


class _Endpoint:
    def __init__(self, parent, topic: _Topic):
        self.participant = parent.participant
        self.topic = topic.name
        self.filter = getattr(topic, "filter", None)
        self.domain = parent.participant.domain_id
        self.peers: list = []
        self.status_conditions: list = []
        self.participant.endpoints.append(self)

    def close(self) -> None:
        with BUS.lock:
            self._unmatch_all()
            if self in BUS.writers:
                BUS.writers.remove(self)
            if self in BUS.readers:
                BUS.readers.remove(self)
            if self in self.participant.endpoints:
                self.participant.endpoints.remove(self)
        BUS.notify()

    def _signal(self) -> None:
        for c in self.status_conditions:
            c.triggered = True

    def _unmatch_all(self) -> None:
        for p in list(self.peers):
            p.peers.remove(self)
            p._matched_status().current_count -= 1
            if isinstance(p, _Reader):
                p._live.alive_count -= 1
                p._live.alive_count_change -= 1
            p._signal()
        self.peers.clear()


class _Writer(_Endpoint):
    def __init__(self, publisher: Publisher, topic: _Topic, qos=None):
        super().__init__(publisher, topic)
        self.publication_matched_status = _Matched()
        self.offered_deadline_missed_status = _Deadline()
        self.datawriter_protocol_status = _Protocol()
        self.counts: dict[int, int] = {}
        with BUS.lock:
            BUS.writers.append(self)
            for r in BUS.readers:
                if r.topic == self.topic and r.domain == self.domain:
                    _match(self, r)
        BUS.notify()

    def _matched_status(self):
        return self.publication_matched_status

    def write(self, sample) -> None:
        data = dict(sample)
        with BUS.lock:
            self.datawriter_protocol_status.pushed_sample_count += 1
            for r in list(self.peers):
                n = self.counts.get(id(r), 0) + 1
                self.counts[id(r)] = n
                if DROP_EVERY and n % DROP_EVERY == 0:
                    continue
                if r.filter is not None and not r.filter.matches(data):
                    continue
                r.queue.append(dict(data))
                r.datareader_protocol_status.received_sample_count += 1
        BUS.notify()


class _Reader(_Endpoint):
    def __init__(self, subscriber: Subscriber, topic: _Topic, qos=None):
        super().__init__(subscriber, topic)
        self.subscription_matched_status = _Matched()
        self.datareader_protocol_status = _Protocol()
        self.sample_lost_status = _Lost()
        self._live = _Liveliness()
        self.requested_deadline_missed_status = _Deadline()
        self.queue: deque = deque()
        with BUS.lock:
            BUS.readers.append(self)
            for w in BUS.writers:
                if w.topic == self.topic and w.domain == self.domain:
                    _match(w, self)
        BUS.notify()

    def _matched_status(self):
        return self.subscription_matched_status

    @property
    def liveliness_changed_status(self):
        st = _Liveliness()
        st.alive_count, st.not_alive_count = self._live.alive_count, self._live.not_alive_count
        st.alive_count_change, st.not_alive_count_change = self._live.alive_count_change, self._live.not_alive_count_change
        self._live.alive_count_change = self._live.not_alive_count_change = 0
        return st

    def take(self) -> list:
        with BUS.lock:
            items = list(self.queue)
            self.queue.clear()
        return [(d, _Info()) for d in items]


class _Info:
    valid = True


def _match(w: _Writer, r: _Reader) -> None:
    w.peers.append(r)
    r.peers.append(w)
    r._live.alive_count += 1
    r._live.alive_count_change += 1
    for e in (w, r):
        st = e._matched_status()
        st.current_count += 1
        st.total_count += 1
        e._signal()


class DynamicData(dict):
    def __init__(self, dyn=None):
        super().__init__()
        self._fields = set(dyn._members) if getattr(dyn, "_members", None) else None

    def __setitem__(self, key, value):
        if self._fields is not None and key not in self._fields:
            raise KeyError(f"no member {key!r} in this type")
        super().__setitem__(key, value)

    Topic = _Topic
    ContentFilteredTopic = _ContentFilteredTopic
    DataWriter = _Writer
    DataReader = _Reader


class StatusCondition:
    def __init__(self, entity: _Endpoint):
        self.entity = entity
        self.enabled_statuses = 0
        self.handler = None
        self.triggered = entity._matched_status().current_count > 0
        entity.status_conditions.append(self)

    def set_handler(self, handler) -> None:
        self.handler = handler


class ReadCondition:
    def __init__(self, reader: _Reader, state, handler=None):
        self.reader = reader
        self.handler = handler

    @property
    def triggered(self) -> bool:
        return bool(self.reader.queue)


class WaitSet:
    def __init__(self):
        self.conditions: list = []

    def attach_condition(self, cond) -> None:
        self.conditions.append(cond)

    def detach_condition(self, cond) -> None:
        if cond in self.conditions:
            self.conditions.remove(cond)

    def dispatch(self, timeout: Duration) -> None:
        deadline = time.time() + timeout.seconds
        with BUS.cv:
            while True:
                active = [c for c in self.conditions if c.triggered]
                if active:
                    break
                left = deadline - time.time()
                if left <= 0:
                    return
                BUS.cv.wait(left)
        for c in active:
            if isinstance(c, StatusCondition):
                c.triggered = False
            if c.handler is not None:
                c.handler(c)
