"""
ForeXAI — response advisory layer.

The detector answers "how anomalous is this user-day?". This module answers the
question an operator actually has: *who is affected, what did they do, and what
should I switch on right now?*

It derives four operator-facing objects from the trained model plus the
persisted user-day table:

* **roster**   — every monitored user with a plain-language status
* **alerts**   — one per user with flagged activity, carrying the behavioural
                 signals that raised it and the protective actions to take
* **history**  — a chronological feed of everything the system has observed
* **state**    — which alerts were acknowledged and which protections applied

Everything is derived on demand and cached against the artifact mtimes, so it
stays in step with the pipeline without needing a re-run.
"""
from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from typing import Any

import numpy as np
import pandas as pd

from . import config as C
from .main import risk_band

STATE_PATH = C.ARTIFACTS_DIR / "response_state.json"

# --------------------------------------------------------------------------- #
# Status vocabulary — what the roster and the dashboard speak
# --------------------------------------------------------------------------- #
#: ordered most-severe first; the roster sorts by this
STATUS_ORDER = ("action_required", "elevated", "watch", "normal")

STATUS_META: dict[str, dict[str, str]] = {
    "action_required": {
        "label": "Action required",
        "tone": "critical",
        "meaning": "Behaviour crossed the escalation threshold. Protections should "
                   "be applied to this account now.",
    },
    "elevated": {
        "label": "Elevated",
        "tone": "high",
        "meaning": "Sustained deviation from the account's own baseline. Review "
                   "and consider tightening controls.",
    },
    "watch": {
        "label": "Watch",
        "tone": "medium",
        "meaning": "Mild anomalies. No action needed yet — monitoring continues.",
    },
    "normal": {
        "label": "Normal",
        "tone": "low",
        "meaning": "Activity is consistent with the account's baseline.",
    },
}


# --------------------------------------------------------------------------- #
# Protective-action catalogue
# --------------------------------------------------------------------------- #
#: Each action is something an admin can actually switch on. `category` groups
#: them in the UI; `priority` drives ordering and the "immediate" call-out.
ACTIONS: dict[str, dict[str, str]] = {
    "email-dlp": {
        "id": "email-dlp",
        "title": "Turn on email DLP + attachment quarantine",
        "detail": "Hold outbound mail carrying attachments over 10 MB or matching "
                  "sensitive-content rules for review before delivery.",
        "category": "Email protection",
        "priority": "immediate",
    },
    "email-external-hold": {
        "id": "email-external-hold",
        "title": "Restrict mail to non-corporate domains",
        "detail": "Require manager approval for messages this account sends outside "
                  f"{C.CORPORATE_DOMAIN}, and log recipients for the investigation.",
        "category": "Email protection",
        "priority": "immediate",
    },
    "email-forward-block": {
        "id": "email-forward-block",
        "title": "Disable auto-forwarding rules",
        "detail": "Remove and block mailbox rules that forward mail to personal or "
                  "external addresses — a common silent exfiltration path.",
        "category": "Email protection",
        "priority": "high",
    },
    "endpoint-usb-block": {
        "id": "endpoint-usb-block",
        "title": "Block USB mass storage on this account",
        "detail": "Deny write access to removable media until the activity is "
                  "cleared. Read-only exceptions can be granted per device.",
        "category": "Endpoint control",
        "priority": "immediate",
    },
    "endpoint-media-encrypt": {
        "id": "endpoint-media-encrypt",
        "title": "Enforce removable-media encryption",
        "detail": "Require managed encryption on any device this account attaches, "
                  "so copied data stays recoverable and traceable.",
        "category": "Endpoint control",
        "priority": "high",
    },
    "identity-mfa": {
        "id": "identity-mfa",
        "title": "Require MFA re-authentication",
        "detail": "Step up to multi-factor on every logon, and force it again for "
                  "any access outside "
                  f"{C.WORK_START_HOUR:02d}:00–{C.WORK_END_HOUR:02d}:00.",
        "category": "Account security",
        "priority": "immediate",
    },
    "identity-session-reset": {
        "id": "identity-session-reset",
        "title": "Force password reset and revoke sessions",
        "detail": "Invalidate active tokens and sign the account out everywhere. "
                  "Protects against both insider misuse and a stolen credential.",
        "category": "Account security",
        "priority": "immediate",
    },
    "identity-offhours": {
        "id": "identity-offhours",
        "title": "Restrict off-hours and weekend access",
        "detail": "Limit logons to business hours unless an on-call exception is "
                  "recorded; alert on every exception used.",
        "category": "Account security",
        "priority": "high",
    },
    "identity-host-scope": {
        "id": "identity-host-scope",
        "title": "Pin the account to its known hosts",
        "detail": "Deny interactive logon on machines outside the user's normal "
                  "set — this is the fastest way to stop lateral movement.",
        "category": "Account security",
        "priority": "high",
    },
    "data-label-lock": {
        "id": "data-label-lock",
        "title": "Apply sensitivity labels to touched files",
        "detail": "Label and access-restrict the sensitive documents this account "
                  "opened, so copies stay protected outside the network.",
        "category": "Data protection",
        "priority": "high",
    },
    "data-audit-copy": {
        "id": "data-audit-copy",
        "title": "Audit recent file copies",
        "detail": "Reconstruct what left the endpoint over the flagged window and "
                  "preserve the file list as evidence.",
        "category": "Data protection",
        "priority": "routine",
    },
    "network-web-filter": {
        "id": "network-web-filter",
        "title": "Block cloud-drop and job-board categories",
        "detail": "Filter the site categories this account visited (file-drop, "
                  "paste and recruitment sites) and alert on further attempts.",
        "category": "Network control",
        "priority": "high",
    },
    "process-hr-review": {
        "id": "process-hr-review",
        "title": "Open a joint HR / security review",
        "detail": "Pair the technical evidence with an HR conversation before any "
                  "confrontation — required for a defensible outcome.",
        "category": "Process",
        "priority": "routine",
    },
    "process-monitor": {
        "id": "process-monitor",
        "title": "Keep enhanced monitoring for 30 days",
        "detail": "Retain full logging for this account and re-review if any "
                  "further day crosses the threshold.",
        "category": "Process",
        "priority": "routine",
    },
}

#: Which protections a given behavioural signal justifies.
SIGNAL_ACTIONS: dict[str, tuple[str, ...]] = {
    "external_email_count": ("email-external-hold", "email-dlp", "email-forward-block"),
    "email_attachment_mb": ("email-dlp", "email-forward-block"),
    "email_sent_count": ("email-dlp",),
    "device_connect_count": ("endpoint-usb-block", "endpoint-media-encrypt"),
    "after_hours_device_count": ("endpoint-usb-block", "identity-offhours"),
    "file_to_removable_count": ("endpoint-usb-block", "data-audit-copy"),
    "sensitive_file_count": ("data-label-lock", "data-audit-copy"),
    "file_event_count": ("data-audit-copy",),
    "after_hours_logon_count": ("identity-offhours", "identity-mfa"),
    "weekend_logon_count": ("identity-offhours",),
    "distinct_pcs_used": ("identity-host-scope", "identity-session-reset"),
    "logon_count": ("identity-mfa",),
    "suspicious_site_visits": ("network-web-filter", "process-hr-review"),
    "http_request_count": ("network-web-filter",),
}

#: Always recommended once an account has crossed the escalation threshold.
BASELINE_ACTIONS = ("identity-mfa", "identity-session-reset", "process-monitor")

PRIORITY_RANK = {"immediate": 0, "high": 1, "routine": 2}

#: Short, non-jargon summary of what a raised signal means for this account.
SIGNAL_PLAIN: dict[str, str] = {
    "logon_count": "signed in far more often than usual",
    "after_hours_logon_count": "signed in outside business hours",
    "weekend_logon_count": "worked at the weekend, against their own pattern",
    "distinct_pcs_used": "used more machines than they normally do",
    "device_connect_count": "attached removable storage",
    "after_hours_device_count": "attached removable storage out of hours",
    "file_event_count": "moved an unusual volume of files",
    "file_to_removable_count": "copied files onto removable media",
    "sensitive_file_count": "opened an unusual number of sensitive documents",
    "http_request_count": "generated an unusual amount of web traffic",
    "suspicious_site_visits": "visited file-drop or job-board sites",
    "email_sent_count": "sent well above their normal mail volume",
    "external_email_count": "emailed people outside the company",
    "email_attachment_mb": "sent an unusually large volume of attachments",
}


# --------------------------------------------------------------------------- #
# Persisted operator state (acknowledgements + applied protections)
# --------------------------------------------------------------------------- #
_STATE_LOCK = threading.Lock()


def _blank_state() -> dict[str, dict]:
    return {"acknowledged": {}, "applied": {}, "dismissed": {}}


def load_state() -> dict[str, dict]:
    if not STATE_PATH.exists():
        return _blank_state()
    try:
        data = json.loads(STATE_PATH.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return _blank_state()
    base = _blank_state()
    base.update({k: v for k, v in data.items() if k in base and isinstance(v, dict)})
    return base


def _save_state(state: dict) -> None:
    STATE_PATH.write_text(json.dumps(state, indent=2), encoding="utf-8")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def acknowledge_alert(user: str, note: str = "") -> dict:
    with _STATE_LOCK:
        state = load_state()
        state["acknowledged"][user] = {"at": _now(), "note": note}
        _save_state(state)
    return state["acknowledged"][user]


def set_action(user: str, action_id: str, applied: bool) -> dict:
    if action_id not in ACTIONS:
        raise KeyError(action_id)
    with _STATE_LOCK:
        state = load_state()
        per_user = state["applied"].setdefault(user, {})
        if applied:
            per_user[action_id] = {"at": _now()}
        else:
            per_user.pop(action_id, None)
        _save_state(state)
        return dict(per_user)


def reset_state() -> None:
    with _STATE_LOCK:
        _save_state(_blank_state())


# --------------------------------------------------------------------------- #
# Scored dataset (cached against artifact mtimes)
# --------------------------------------------------------------------------- #
_CACHE: dict[str, Any] = {"stamp": None, "value": None}
_CACHE_LOCK = threading.Lock()


def _stamp() -> tuple[float, float]:
    return (C.MODEL_PATH.stat().st_mtime if C.MODEL_PATH.exists() else 0.0,
            C.DATASET_CSV.stat().st_mtime if C.DATASET_CSV.exists() else 0.0)


def _build(model, scaler) -> dict[str, Any]:
    """Score every user-day and roll the result up per user."""
    frame = pd.read_csv(C.DATASET_CSV)
    raw = frame[C.FEATURES].to_numpy(dtype=float)
    probs = np.asarray(model.predict_proba(scaler.transform(raw)), dtype=float)

    det = json.loads(C.DETECTIONS_PATH.read_text(encoding="utf-8")) \
        if C.DETECTIONS_PATH.exists() else {}
    threshold = float(det.get("threshold", 0.5))

    days = frame["day"].astype(str).str.slice(0, 10).to_numpy()
    users = frame["user"].astype(str).to_numpy()
    labels = frame["label"].to_numpy(dtype=int) if "label" in frame else np.zeros(len(frame), int)
    scenarios = frame["scenario"].astype(str).to_numpy() if "scenario" in frame \
        else np.full(len(frame), "", dtype=object)

    pop_mean = {f: float(raw[:, i].mean()) for i, f in enumerate(C.FEATURES)}
    pop_p95 = {f: float(np.percentile(raw[:, i], 95)) for i, f in enumerate(C.FEATURES)}

    roster: list[dict] = []
    for user in sorted(set(users)):
        m = users == user
        pm = probs[m]
        peak = int(np.argmax(pm))
        flagged_mask = pm >= threshold
        n_flagged = int(flagged_mask.sum())
        user_days = days[m]

        # The evidence window: the days that actually raised the account. Falls
        # back to the single worst day so every profile has something to show.
        window = flagged_mask if n_flagged else (np.arange(len(pm)) == peak)
        window_raw = raw[m][window]

        signals = _signals(window_raw, pop_mean, pop_p95)
        status = _status(float(pm.max()), n_flagged, threshold)

        roster.append({
            "user": user,
            "status": status,
            "status_label": STATUS_META[status]["label"],
            "risk_band": risk_band(float(pm.max())),
            "max_probability": float(pm.max()),
            "mean_probability": float(pm.mean()),
            "active_days": int(m.sum()),
            "days_flagged": n_flagged,
            "peak_day": str(user_days[peak]),
            "first_flagged": str(user_days[flagged_mask][0]) if n_flagged else None,
            "last_flagged": str(user_days[flagged_mask][-1]) if n_flagged else None,
            "true_insider": bool(labels[m].sum() > 0),
            "scenario": next((s for s in scenarios[m] if s and s != "nan"), ""),
            "signals": signals,
            "headline": _headline(user, signals, status),
            "flagged_days": [
                {"day": str(d), "probability": float(p), "risk_band": risk_band(float(p))}
                for d, p in zip(user_days[flagged_mask], pm[flagged_mask])
            ] if n_flagged else [],
            "trend": [
                {"day": str(d), "probability": float(p)}
                for d, p in zip(user_days, pm)
            ],
        })

    roster.sort(key=lambda r: (STATUS_ORDER.index(r["status"]), -r["max_probability"]))

    counts = {s: 0 for s in STATUS_ORDER}
    for r in roster:
        counts[r["status"]] += 1

    return {
        "threshold": threshold,
        "generated_at": _now(),
        "roster": roster,
        "status_counts": counts,
        "total_users": len(roster),
        "total_user_days": int(len(frame)),
        "total_flagged": int((probs >= threshold).sum()),
        "population_mean": pop_mean,
        "date_range": [str(days.min()), str(days.max())],
    }


def scored(model, scaler) -> dict[str, Any]:
    """Cached roster build; recomputed whenever the artifacts change."""
    stamp = _stamp()
    with _CACHE_LOCK:
        if _CACHE["stamp"] == stamp and _CACHE["value"] is not None:
            return _CACHE["value"]
    value = _build(model, scaler)
    with _CACHE_LOCK:
        _CACHE.update(stamp=stamp, value=value)
    return value


def invalidate() -> None:
    with _CACHE_LOCK:
        _CACHE.update(stamp=None, value=None)


# --------------------------------------------------------------------------- #
# Signal + status derivation
# --------------------------------------------------------------------------- #
def _signals(window_raw: np.ndarray, pop_mean: dict[str, float],
             pop_p95: dict[str, float], top: int = 5) -> list[dict]:
    """
    Which behaviours stand out over the evidence window.

    Ranked by how far the observed mean sits above the population mean, with a
    small floor so a feature that is merely non-zero (a single USB connect in a
    population that never uses one) still surfaces.
    """
    if not len(window_raw):
        return []
    out: list[dict] = []
    for i, f in enumerate(C.FEATURES):
        observed = float(window_raw[:, i].mean())
        base = pop_mean[f]
        if observed <= 0:
            continue
        ratio = observed / base if base > 1e-9 else float("inf")
        # Either well above the crowd, or above the 95th percentile outright.
        if ratio < 1.6 and observed <= pop_p95[f]:
            continue
        out.append({
            "feature": f,
            "label": C.FEATURE_META[f]["label"],
            "category": C.FEATURE_META[f]["category"],
            "observed": observed,
            "baseline": base,
            "ratio": None if ratio == float("inf") else round(ratio, 2),
            "plain": SIGNAL_PLAIN[f],
            "forensic": C.FEATURE_META[f]["forensic"],
        })
    out.sort(key=lambda s: -(s["ratio"] if s["ratio"] is not None else 1e6))
    return out[:top]


def _status(max_p: float, n_flagged: int, threshold: float) -> str:
    """
    Triage tier for an account.

    A single borderline day is a review item, not an incident — an account only
    reaches *action required* on a repeat crossing or a near-certain single day.
    On the reference dataset that keeps every confirmed insider in the top tier
    while cutting the queue roughly in half.
    """
    if n_flagged >= 2 or max_p >= 0.995:
        return "action_required"
    if n_flagged >= 1 or max_p >= 0.70:
        return "elevated"
    if max_p >= 0.40:
        return "watch"
    return "normal"


def _headline(user: str, signals: list[dict], status: str) -> str:
    if status == "normal":
        return f"{user} is behaving in line with their baseline."
    if not signals:
        return f"{user} deviated from their baseline on at least one day."
    parts = [s["plain"] for s in signals[:2]]
    joined = " and ".join(parts)
    lead = "Account flagged" if status == "action_required" else "Account drifting"
    return f"{lead} — {user} {joined}."


# --------------------------------------------------------------------------- #
# Actions
# --------------------------------------------------------------------------- #
def actions_for(entry: dict, applied: dict[str, dict]) -> list[dict]:
    """The protective actions this account's signals justify, most urgent first."""
    wanted: list[str] = []
    reasons: dict[str, list[str]] = {}

    for sig in entry["signals"]:
        for aid in SIGNAL_ACTIONS.get(sig["feature"], ()):
            if aid not in wanted:
                wanted.append(aid)
            reasons.setdefault(aid, []).append(sig["label"])

    if entry["status"] == "action_required":
        for aid in BASELINE_ACTIONS:
            if aid not in wanted:
                wanted.append(aid)
                reasons.setdefault(aid, []).append("Escalation threshold crossed")

    out = [{
        **ACTIONS[aid],
        "because": reasons.get(aid, []),
        "applied": aid in applied,
        "applied_at": applied.get(aid, {}).get("at"),
    } for aid in wanted]

    out.sort(key=lambda a: (PRIORITY_RANK[a["priority"]], a["title"]))
    return out


# --------------------------------------------------------------------------- #
# Public builders
# --------------------------------------------------------------------------- #
def build_alerts(data: dict, state: dict | None = None) -> dict:
    """One alert per account that needs attention, newest activity first."""
    state = state or load_state()
    ack = state["acknowledged"]
    applied_all = state["applied"]

    alerts = []
    for entry in data["roster"]:
        # An alert needs an actual threshold crossing (or a near-certain day) —
        # a merely drifting account belongs on the watchlist, not in the queue.
        if entry["status"] != "action_required" and not entry["days_flagged"]:
            continue
        user = entry["user"]
        applied = applied_all.get(user, {})
        acts = actions_for(entry, applied)
        outstanding = [a for a in acts if not a["applied"]]
        alerts.append({
            "alert_id": f"ALR-{user}",
            "user": user,
            # Severity follows the triage tier, not the raw band — above the
            # operating threshold every score is "critical", which tells an
            # operator nothing. Repetition is what separates the tiers.
            "severity": "critical" if entry["days_flagged"] >= 3
                        else "high" if entry["status"] == "action_required" else "medium",
            "status": entry["status"],
            "status_label": entry["status_label"],
            "headline": entry["headline"],
            "risk_band": entry["risk_band"],
            "peak_probability": entry["max_probability"],
            "days_flagged": entry["days_flagged"],
            "first_seen": entry["first_flagged"] or entry["peak_day"],
            "last_seen": entry["last_flagged"] or entry["peak_day"],
            "peak_day": entry["peak_day"],
            "scenario": entry["scenario"],
            "confirmed": entry["true_insider"],
            "signals": entry["signals"],
            "actions": acts,
            "actions_total": len(acts),
            "actions_outstanding": len(outstanding),
            "next_action": outstanding[0] if outstanding else None,
            "acknowledged": user in ack,
            "acknowledged_at": ack.get(user, {}).get("at"),
            "protected": bool(acts) and not outstanding,
        })

    alerts.sort(key=lambda a: (a["acknowledged"], -a["peak_probability"]))

    return {
        "generated_at": data["generated_at"],
        "threshold": data["threshold"],
        "counts": {
            "total": len(alerts),
            "critical": sum(1 for a in alerts if a["severity"] == "critical"),
            "high": sum(1 for a in alerts if a["severity"] == "high"),
            "medium": sum(1 for a in alerts if a["severity"] == "medium"),
            "unacknowledged": sum(1 for a in alerts if not a["acknowledged"]),
            "unprotected": sum(1 for a in alerts if a["actions_outstanding"]),
        },
        "alerts": alerts,
    }


def build_history(data: dict, state: dict | None = None, limit: int = 400) -> dict:
    """
    Chronological record of what happened, newest first.

    Detections, acknowledgements and applied protections share one feed so the
    report reads as a single narrative rather than three disconnected tables.
    """
    state = state or load_state()
    events: list[dict] = []

    for entry in data["roster"]:
        user = entry["user"]
        for d in entry["flagged_days"]:
            top = entry["signals"][0]["label"] if entry["signals"] else "Behavioural anomaly"
            events.append({
                "id": f"DET-{user}-{d['day']}",
                "type": "detection",
                "at": d["day"],
                "user": user,
                "severity": d["risk_band"],
                "title": f"{user} flagged — {d['risk_band']} risk",
                "detail": f"Threat score {d['probability']:.3f}. Leading signal: {top}.",
                "probability": d["probability"],
            })

    for user, meta in state["acknowledged"].items():
        events.append({
            "id": f"ACK-{user}",
            "type": "acknowledgement",
            "at": str(meta.get("at", ""))[:10],
            "at_full": meta.get("at"),
            "user": user,
            "severity": "info",
            "title": f"Alert for {user} acknowledged",
            "detail": meta.get("note") or "Analyst confirmed the alert was reviewed.",
        })

    for user, acts in state["applied"].items():
        for aid, meta in acts.items():
            events.append({
                "id": f"ACT-{user}-{aid}",
                "type": "protection",
                "at": str(meta.get("at", ""))[:10],
                "at_full": meta.get("at"),
                "user": user,
                "severity": "resolved",
                "title": f"{ACTIONS.get(aid, {}).get('title', aid)} — {user}",
                "detail": ACTIONS.get(aid, {}).get("detail", ""),
            })

    events.sort(key=lambda e: (e["at"], e["type"]), reverse=True)
    return {
        "generated_at": data["generated_at"],
        "total": len(events),
        "counts": {
            "detection": sum(1 for e in events if e["type"] == "detection"),
            "acknowledgement": sum(1 for e in events if e["type"] == "acknowledgement"),
            "protection": sum(1 for e in events if e["type"] == "protection"),
        },
        "events": events[:limit],
    }
