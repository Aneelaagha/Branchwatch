"""Demo topology and scripted attack scenarios (only mounted when BRANCHWATCH_DEMO=1)."""
import uuid
from datetime import datetime, timedelta, timezone

SEED = {
    "downtown": {"name": "Downtown Main", "doors": ["front", "back", "vault"],
                 "cameras": {"cam-lobby": ["front"], "cam-hall": ["front", "back"], "cam-vault": ["vault"], "cam-dock": ["back"]}},
    "airport": {"name": "Airport Kiosk", "doors": ["entry", "atm-room"],
                "cameras": {"cam-entry": ["entry"], "cam-atm": ["atm-room"]}},
    "harbor": {"name": "Harbor Street", "doors": ["front", "safe"],
               "cameras": {"cam-front": ["front"], "cam-safe": ["safe"], "cam-lot": []}},
}


def scenario_events(branch: str, name: str, topo) -> list[dict]:
    now = datetime.now(timezone.utc)
    cams, doors = sorted(topo.cameras), sorted(topo.doors)
    if not doors and name != "recover":
        return []
    door = doors[-1] if doors else None
    covering = sorted(c for c, d in topo.cameras.items() if door in d)

    def ev(device, kind, ago_s=0):
        return {"event_id": f"demo-{uuid.uuid4().hex[:12]}", "branch_id": branch, "device_id": device,
                "kind": kind, "occurred_at": (now - timedelta(seconds=ago_s)).isoformat()}

    if name == "door_alarm":
        return [ev(doors[0], "door_forced")]
    if name == "held_open":
        return [ev(doors[0], "door_held_open")]
    if name == "tamper":
        return [ev(door, "door_forced", 60)] + [ev(c, "camera_offline", 20) for c in (covering or cams)[:1]]
    if name == "unwitnessed":
        return [ev(c, "camera_offline", 120) for c in covering] + [ev(door, "door_forced", 30)]
    if name == "blackout":
        return [ev(c, "camera_offline", 45) for c in cams]
    if name == "outage":
        return [ev(cams[0], "camera_offline", 11 * 60)] if cams else []
    return [ev(c, "camera_online") for c in cams]       # recover
