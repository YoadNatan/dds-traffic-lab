"""A tiny in-process stand-in for the parts of rti.connextdds that ddslab.node
uses. Endpoints of the same topic and domain match each other inside one
Python process; writes are delivered to matched readers' queues. Lets the
node runner and the orchestrator be tested without RTI Connext or a license.

Not a DDS implementation: no QoS, no discovery traffic, no network."""
from __future__ import annotations

import threading
import time
from collections import deque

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


class DataState:
    any = "any"


class TransportBuiltinMask:
    UDPv4 = 1


class _Type:
    def __init__(self, name: str):
        self.name = name


class QosProvider:
    def __init__(self, path: str):
        self.path = path

    def type(self, name: str) -> _Type:
        return _Type(name)

    def participant_qos_from_profile(self, name: str) -> dict:
        return {"profile": name}

    def datawriter_qos_from_profile(self, name: str) -> dict:
        return {"profile": name}

    def datareader_qos_from_profile(self, name: str) -> dict:
        return {"profile": name}


class _Matched:
    def __init__(self):
        self.current_count = 0
        self.total_count = 0


class _Lost:
    total_count = 0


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


class _Endpoint:
    def __init__(self, parent, topic: _Topic):
        self.participant = parent.participant
        self.topic = topic.name
        self.domain = parent.participant.domain_id
        self.peers: list = []
        self.status_conditions: list = []
        self.participant.endpoints.append(self)

    def _signal(self) -> None:
        for c in self.status_conditions:
            c.triggered = True

    def _unmatch_all(self) -> None:
        for p in list(self.peers):
            p.peers.remove(self)
            p._matched_status().current_count -= 1
            p._signal()
        self.peers.clear()


class _Writer(_Endpoint):
    def __init__(self, publisher: Publisher, topic: _Topic, qos=None):
        super().__init__(publisher, topic)
        self.publication_matched_status = _Matched()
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
                r.queue.append(dict(data))
                r.datareader_protocol_status.received_sample_count += 1
        BUS.notify()


class _Reader(_Endpoint):
    def __init__(self, subscriber: Subscriber, topic: _Topic, qos=None):
        super().__init__(subscriber, topic)
        self.subscription_matched_status = _Matched()
        self.datareader_protocol_status = _Protocol()
        self.sample_lost_status = _Lost()
        self.queue: deque = deque()
        with BUS.lock:
            BUS.readers.append(self)
            for w in BUS.writers:
                if w.topic == self.topic and w.domain == self.domain:
                    _match(w, self)
        BUS.notify()

    def _matched_status(self):
        return self.subscription_matched_status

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
    for e in (w, r):
        st = e._matched_status()
        st.current_count += 1
        st.total_count += 1
        e._signal()


class DynamicData(dict):
    def __init__(self, dyn=None):
        super().__init__()

    Topic = _Topic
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
