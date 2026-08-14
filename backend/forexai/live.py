"""
ForeXAI — live device telemetry.

Real desktop/phone agents (see ``backend/live_agent/agent.py`` and
``backend/forexai/static/checkin.html``) report partial 14-feature "today so
far" snapshots here. This module scores each snapshot with the *same*
trained model + scaler that already power the offline pipeline and
``/api/score`` — no retraining, no separate model — and keeps a small
registry of connected devices so the UI can show them updating in real time.

Mirrors the shape of ``advisory.py``: plain functions that take `model`/
`scaler` as parameters rather than reaching for globals, backed by a JSON
state file under ``backend/artifacts/`` persisted the same way
``advisory.STATE_PATH`` (``response_state.json``) already is.
"""
from __future__ import annotations

import json
import threading
from datetime import datetime, timezone

import numpy as np

from . import config as C
from .main import risk_band

STATE_PATH = C.ARTIFACTS_DIR / "live_state.json"

#: how many {at, probability} points to keep per device
HISTORY_LIMIT = 200
#: a device with no heartbeat in this long reads as offline
DEFAULT_ONLINE_AFTER_SECONDS = 60

_STATE_LOCK = threading.Lock()


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _now_iso() -> str:
    return _now().isoformat()


def _today() -> str:
    # Local calendar day — matches the pipeline's naive-local business-hours
    # logic (C.WORK_START_HOUR / C.WORK_END_HOUR), not UTC.
    return datetime.now().strftime("%Y-%m-%d")


def _threshold() -> float:
    """Escalation threshold from the trained pipeline — same fallback `/api/score` uses."""
    det = json.loads(C.DETECTIONS_PATH.read_text(encoding="utf-8")) \
        if C.DETECTIONS_PATH.exists() else {}
    return float(det.get("threshold", C.DEFAULT_CONFIG.decision_threshold))


# --------------------------------------------------------------------------- #
# Persisted device registry
# --------------------------------------------------------------------------- #
def _blank_state() -> dict:
    return {"devices": {}}


def load_state() -> dict:
    if not STATE_PATH.exists():
        return _blank_state()
    try:
        data = json.loads(STATE_PATH.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return _blank_state()
    if not isinstance(data, dict) or not isinstance(data.get("devices"), dict):
        return _blank_state()
    return data


def _save_state(state: dict) -> None:
    STATE_PATH.write_text(json.dumps(state, indent=2), encoding="utf-8")


# --------------------------------------------------------------------------- #
# Ingestion + scoring
# --------------------------------------------------------------------------- #
def ingest(device_id: str, device_name: str, kind: str,
          features: dict[str, float], model, scaler) -> dict:
    """
    Score one device's "today so far" snapshot and update its registry entry.

    Unlike the `/api/score` sandbox (which 422s on any missing feature key),
    this is deliberately lenient: any of the 14 `C.FEATURES` absent from
    `features` defaults to 0.0. Real devices are partial-sensor by design — a
    desktop agent scoped to session+USB activity only ever reports 6 of 14; a
    phone check-in reports 1-2. That partiality is the point (more connected
    devices contribute more signal), so it must not be a validation error the
    way a malformed what-if score would be.
    """
    today = _today()
    clean = {f: float(features.get(f, 0.0)) for f in C.FEATURES}

    x_raw = np.array([clean[f] for f in C.FEATURES], dtype=float)
    x_scaled = scaler.transform(x_raw.reshape(1, -1))
    prob = float(model.predict_proba(x_scaled)[0])
    threshold = _threshold()

    with _STATE_LOCK:
        state = load_state()
        existing = state["devices"].get(device_id)
        history = list(existing["history"]) if existing else []
        first_seen = existing["first_seen"] if existing else _now_iso()

        # Defensive day-rollover backstop — the agent resets its own counters
        # at local midnight too, but a stale/duplicate post shouldn't
        # resurrect yesterday's counts under today's date.
        if existing and existing.get("day") != today:
            history = []

        history.append({"at": _now_iso(), "probability": prob})
        history = history[-HISTORY_LIMIT:]

        entry = {
            "device_id": device_id,
            "device_name": device_name or device_id,
            "kind": kind,
            "first_seen": first_seen,
            "last_seen": _now_iso(),
            "day": today,
            "features": clean,
            "probability": prob,
            "risk_band": risk_band(prob),
            "history": history,
        }
        state["devices"][device_id] = entry
        _save_state(state)

    return {
        "device_id": device_id,
        "probability": prob,
        "risk_band": risk_band(prob),
        "threshold": threshold,
        "would_flag": prob >= threshold,
        "features": clean,
        "day": today,
    }


# --------------------------------------------------------------------------- #
# Reads
# --------------------------------------------------------------------------- #
def _online(last_seen: str, online_after_seconds: int) -> bool:
    try:
        last = datetime.fromisoformat(last_seen)
    except ValueError:
        return False
    return (_now() - last).total_seconds() <= online_after_seconds


def list_devices(online_after_seconds: int = DEFAULT_ONLINE_AFTER_SECONDS) -> list[dict]:
    """Device summaries (no history payload), most recently active first."""
    state = load_state()
    threshold = _threshold()
    out = [
        {**{k: v for k, v in d.items() if k != "history"},
         "online": _online(d["last_seen"], online_after_seconds),
         "threshold": threshold}
        for d in state["devices"].values()
    ]
    out.sort(key=lambda d: d["last_seen"], reverse=True)
    return out


def get_device(device_id: str,
              online_after_seconds: int = DEFAULT_ONLINE_AFTER_SECONDS) -> dict | None:
    """Full device detail including history, for the drill-down view."""
    state = load_state()
    d = state["devices"].get(device_id)
    if d is None:
        return None
    return {**d, "online": _online(d["last_seen"], online_after_seconds),
            "threshold": _threshold()}


def forget_device(device_id: str) -> bool:
    """Remove one device from the registry. Returns whether it existed."""
    with _STATE_LOCK:
        state = load_state()
        existed = state["devices"].pop(device_id, None) is not None
        if existed:
            _save_state(state)
        return existed


def reset_all() -> None:
    with _STATE_LOCK:
        _save_state(_blank_state())
