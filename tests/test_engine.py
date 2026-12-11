import random
from datetime import datetime, timedelta, timezone

from branchwatch.engine import Ev, Topology, evaluate

T0 = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
TOPO = Topology(frozenset({"front", "vault"}),
                {"c1": frozenset({"front"}), "c2": frozenset({"front"}), "c3": frozenset({"vault"})})


def ev(n, device, kind, minute):
    return Ev(n, f"e{n}", device, kind, T0 + timedelta(minutes=minute))


def run(events, minutes=30):
    return evaluate(TOPO, events, T0 + timedelta(minutes=minutes))


def rules(findings):
    return {f.rule: f for f in findings}


def test_alarm_with_a_camera_recording_is_priority_2():
    out = run([ev(0, "c1", "camera_online", -5), ev(1, "front", "door_forced", 0)])
    assert rules(out)["DOOR_ALARM"].priority == 2


def test_one_camera_down_but_another_recording_is_still_witnessed():
    out = rules(run([ev(1, "c1", "camera_offline", -5), ev(2, "front", "door_forced", 0)]))
    assert out["DOOR_ALARM"].priority == 2 and "UNWITNESSED_ENTRY" not in out


def test_alarm_while_every_covering_camera_is_offline_is_critical():
    out = rules(run([ev(1, "c1", "camera_offline", -5), ev(2, "c2", "camera_offline", -4), ev(3, "front", "door_forced", 0)]))
    assert out["UNWITNESSED_ENTRY"].priority == 1
    assert {1, 2, 3} <= set(out["UNWITNESSED_ENTRY"].evidence)


def test_alarm_then_cameras_die_inside_five_minutes_is_tamper():
    out = rules(run([ev(1, "front", "door_forced", 0), ev(2, "c3", "camera_offline", 3)]))
    assert out["TAMPER_SEQUENCE"].priority == 1


def test_cameras_dying_after_the_window_is_not_tamper():
    assert "TAMPER_SEQUENCE" not in rules(run([ev(1, "front", "door_forced", 0), ev(2, "c3", "camera_offline", 6)]))


def test_repeated_alarms_escalate_with_count():
    two = rules(run([ev(1, "front", "door_forced", 0), ev(2, "front", "door_forced", 4)]))
    three = rules(run([ev(1, "front", "door_forced", 0), ev(2, "front", "door_forced", 4), ev(3, "front", "door_forced", 8)]))
    spaced = rules(run([ev(1, "front", "door_forced", 0), ev(2, "front", "door_forced", 20)]))
    assert two["REPEATED_DOOR_ALARM"].priority == 2 and three["REPEATED_DOOR_ALARM"].priority == 1
    assert "REPEATED_DOOR_ALARM" not in spaced


def test_outage_needs_ten_minutes_and_sole_coverage_raises_priority():
    assert "CAMERA_OUTAGE" not in rules(run([ev(1, "c1", "camera_offline", 0)], minutes=9))
    shared = rules(run([ev(1, "c1", "camera_offline", 0)], minutes=11))["CAMERA_OUTAGE"]
    sole = rules(run([ev(1, "c3", "camera_offline", 0)], minutes=11))["CAMERA_OUTAGE"]
    assert shared.priority == 3 and sole.priority == 2 and shared.active


def test_outage_that_ended_is_reported_closed():
    f = rules(run([ev(1, "c1", "camera_offline", 0), ev(2, "c1", "camera_online", 12)]))["CAMERA_OUTAGE"]
    assert not f.active and f.closed_at == T0 + timedelta(minutes=12)


def test_blackout_starts_at_half_the_cameras_and_escalates_when_it_lasts():
    down = [ev(1, "c1", "camera_offline", 0), ev(2, "c2", "camera_offline", 1)]
    early = [f for f in run(down, minutes=5) if f.rule == "CAMERA_BLACKOUT"]
    late = [f for f in run(down, minutes=20) if f.rule == "CAMERA_BLACKOUT"]
    assert len(early) == 1 and early[0].priority == 2 and early[0].active
    assert late[0].priority == 1
    healed = [f for f in run(down + [ev(3, "c1", "camera_online", 6)], minutes=20) if f.rule == "CAMERA_BLACKOUT"]
    assert not healed[0].active


def test_result_does_not_depend_on_arrival_order():
    events = [ev(1, "c1", "camera_offline", 0), ev(2, "c2", "camera_offline", 1), ev(3, "front", "door_forced", 3),
              ev(4, "c1", "camera_online", 14), ev(5, "front", "door_forced", 5), ev(6, "c3", "camera_offline", 6)]
    shape = lambda fs: sorted((f.rule, f.priority, f.key, f.active) for f in fs)
    baseline = shape(run(events))
    for seed in range(20):
        shuffled = events[:]
        random.Random(seed).shuffle(shuffled)
        assert shape(run(shuffled)) == baseline
