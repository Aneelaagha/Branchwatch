"""Correlation engine. A pure function: topology + events + clock in, findings out.

It is declarative: it recomputes every finding from the event history, so the result does not depend
on the order events arrived in, and replaying the same events is always safe.
"""
import math
from dataclasses import dataclass
from datetime import datetime, timedelta

TAMPER_WINDOW = timedelta(minutes=5)       # cameras dying this soon after a door alarm look deliberate
REPEAT_WINDOW = timedelta(minutes=10)
OUTAGE_AFTER = timedelta(minutes=10)       # a camera offline this long becomes an incident
BLACKOUT_ESCALATE = timedelta(minutes=15)

STATE_RULES = {"CAMERA_OUTAGE", "CAMERA_BLACKOUT"}   # these close themselves when the condition clears


@dataclass(frozen=True)
class Ev:
    seq: int
    event_id: str
    device_id: str
    kind: str
    at: datetime


@dataclass(frozen=True)
class Topology:
    doors: frozenset
    cameras: dict            # camera id -> frozenset of door ids it watches


@dataclass(frozen=True)
class Finding:
    rule: str
    priority: int            # 1 critical .. 4 informational
    subject: str
    key: str                 # stable identity, so the same situation is never reported twice
    summary: str
    evidence: tuple
    active: bool
    opened_at: datetime
    closed_at: datetime | None = None


def _intervals(events):
    """Offline intervals per camera as (start, end|None, start_seq, end_seq)."""
    open_at, out = {}, {}
    for e in events:
        if e.kind == "camera_offline" and e.device_id not in open_at:
            open_at[e.device_id] = e
        elif e.kind == "camera_online" and e.device_id in open_at:
            s = open_at.pop(e.device_id)
            out.setdefault(e.device_id, []).append((s.at, e.at, s.seq, e.seq))
    for cam, s in open_at.items():
        out.setdefault(cam, []).append((s.at, None, s.seq, None))
    return out


def _offline_at(intervals, cam, t) -> bool:
    return any(s <= t and (end is None or t < end) for s, end, _, _ in intervals.get(cam, ()))


def evaluate(topo: Topology, events, as_of: datetime) -> list[Finding]:
    events = sorted((e for e in events if e.at <= as_of), key=lambda e: (e.at, e.event_id))
    iv = _intervals(events)
    findings: list[Finding] = []
    forced = [e for e in events if e.kind == "door_forced"]

    for d in forced:                                              # door alarms
        covering = sorted(c for c, doors in topo.cameras.items() if d.device_id in doors)
        watching = [c for c in covering if not _offline_at(iv, c, d.at)]
        if watching:
            findings.append(Finding("DOOR_ALARM", 2, d.device_id, f"DOOR_ALARM:{d.event_id}",
                                    f"Door {d.device_id} forced; camera {watching[0]} is recording",
                                    (d.seq,), True, d.at))
        elif covering:
            blind = tuple(ss for c in covering for s, e, ss, _ in iv.get(c, ()) if s <= d.at and (e is None or d.at < e))
            findings.append(Finding("UNWITNESSED_ENTRY", 1, d.device_id, f"UNWITNESSED_ENTRY:{d.event_id}",
                                    f"Door {d.device_id} forced while every camera covering it was offline "
                                    f"({', '.join(covering)})", (d.seq, *blind), True, d.at))
        else:
            findings.append(Finding("DOOR_ALARM", 2, d.device_id, f"DOOR_ALARM:{d.event_id}",
                                    f"Door {d.device_id} forced; no camera covers this door",
                                    (d.seq,), True, d.at))

        for cam, spans in sorted(iv.items()):                     # alarm, then cameras go dark
            hit = next((sp for sp in spans if d.at <= sp[0] <= d.at + TAMPER_WINDOW), None)
            if hit:
                findings.append(Finding("TAMPER_SEQUENCE", 1, d.device_id, f"TAMPER_SEQUENCE:{d.event_id}",
                                        f"Door {d.device_id} forced, then camera {cam} went offline within 5 minutes",
                                        (d.seq, hit[2]), True, hit[0]))
                break

    for e in events:
        if e.kind == "door_held_open":
            findings.append(Finding("DOOR_HELD", 3, e.device_id, f"DOOR_HELD:{e.event_id}",
                                    f"Door {e.device_id} held open", (e.seq,), True, e.at))

    by_door: dict[str, list[Ev]] = {}
    for d in forced:
        by_door.setdefault(d.device_id, []).append(d)
    for door, evs in by_door.items():                             # repeated alarms
        cluster = [evs[0]]
        for e in evs[1:] + [None]:
            if e is not None and e.at - cluster[-1].at <= REPEAT_WINDOW:
                cluster.append(e)
                continue
            if len(cluster) >= 2:
                findings.append(Finding("REPEATED_DOOR_ALARM", 1 if len(cluster) >= 3 else 2, door,
                                        f"REPEATED_DOOR_ALARM:{door}:{cluster[0].event_id}",
                                        f"Door {door} forced {len(cluster)} times within 10 minutes",
                                        tuple(c.seq for c in cluster), True, cluster[0].at))
            cluster = [e] if e is not None else []

    for cam, spans in iv.items():                                 # single-camera outages
        for start, end, s_seq, e_seq in spans:
            if (end or as_of) - start < OUTAGE_AFTER:
                continue
            sole = [d for d in topo.cameras.get(cam, ()) if all(c == cam for c, ds in topo.cameras.items() if d in ds)]
            findings.append(Finding("CAMERA_OUTAGE", 2 if sole else 3, cam, f"CAMERA_OUTAGE:{cam}:{start.isoformat()}",
                                    f"Camera {cam} offline" + (f"; door {sole[0]} has no other coverage" if sole else ""),
                                    tuple(x for x in (s_seq, e_seq) if x), end is None, start + OUTAGE_AFTER, end))

    if len(topo.cameras) >= 2:                                    # many cameras down at once
        need = max(2, math.ceil(len(topo.cameras) / 2))
        marks = sorted({t for spans in iv.values() for s, e, _, _ in spans for t in (s, e) if t})
        start = None
        for t in marks + [None]:
            at = t or as_of
            down = [c for c in topo.cameras if _offline_at(iv, c, at)] if t else []
            if t is not None and start is None and len(down) >= need:
                start, ev = t, tuple(sp[2] for c in down for sp in iv.get(c, ()) if sp[0] <= t and (sp[1] is None or t < sp[1]))
            elif start is not None and (t is None or len(down) < need):
                end = t
                span = (end or as_of) - start
                findings.append(Finding("CAMERA_BLACKOUT", 1 if span >= BLACKOUT_ESCALATE else 2, "branch",
                                        f"CAMERA_BLACKOUT:{start.isoformat()}",
                                        f"{need}+ of {len(topo.cameras)} cameras offline at once",
                                        ev, end is None, start, end))
                start = None
    return findings
