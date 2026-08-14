"""
ForeXAI — HTTP API.

Serves the artifacts produced by the four-stage pipeline to the React client,
runs the pipeline on demand in a background thread, and exposes live scoring +
on-demand SHAP/LIME explanation for arbitrary feature vectors.

Run with::

    uvicorn forexai.api:app --reload --port 8000
"""
from __future__ import annotations

import json
import logging
import threading
from datetime import datetime, timezone
from typing import Any

import numpy as np
import pandas as pd
from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field

from . import advisory
from . import config as C
from . import live
from . import main as pipeline_mod
from .data_preprocessing import has_real_cert
from .explainability import ForensicExplainer
from .model import load_model

log = logging.getLogger("forexai.api")

app = FastAPI(
    title="ForeXAI API",
    version="1.0.0",
    description="Explainable deep learning for insider threat detection and "
                "forensic log investigation.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


# --------------------------------------------------------------------------- #
# Artifact access
# --------------------------------------------------------------------------- #
def _read_json(path, what: str) -> Any:
    if not path.exists():
        raise HTTPException(
            status_code=409,
            detail=f"{what} not available yet — run the pipeline first "
                   f"(POST /api/pipeline/run).")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=500,
                            detail=f"{what} is corrupt: {exc}") from exc


# --------------------------------------------------------------------------- #
# Pipeline runner (single-flight background thread)
# --------------------------------------------------------------------------- #
class PipelineRunner:
    """Guarantees only one pipeline run at a time and reports its status."""

    def __init__(self) -> None:
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self.last_summary: dict | None = None
        self.last_error: str | None = None

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self, cfg: C.PipelineConfig) -> bool:
        with self._lock:
            if self.running:
                return False
            self.last_error = None
            self._thread = threading.Thread(
                target=self._run, args=(cfg,), name="forexai-pipeline", daemon=True)
            self._thread.start()
            return True

    def _run(self, cfg: C.PipelineConfig) -> None:
        try:
            self.last_summary = pipeline_mod.run_pipeline(cfg)
            log.info("pipeline finished: %s", self.last_summary)
        except BaseException as exc:                              # noqa: BLE001
            self.last_error = f"{type(exc).__name__}: {exc}"
            log.exception("pipeline run failed")


RUNNER = PipelineRunner()

#: Lazily-loaded model + explainer for the live scoring endpoints.
_LIVE: dict[str, Any] = {"model": None, "scaler": None, "explainer": None, "stamp": None}
_LIVE_LOCK = threading.Lock()


def _artifact_stamp() -> float | None:
    return C.MODEL_PATH.stat().st_mtime if C.MODEL_PATH.exists() else None


def get_live_model():
    """Load (and cache) the trained model, reloading when the artifact changes."""
    stamp = _artifact_stamp()
    if stamp is None:
        raise HTTPException(status_code=409,
                            detail="No trained model yet — run the pipeline first.")
    with _LIVE_LOCK:
        if _LIVE["model"] is None or _LIVE["stamp"] != stamp:
            model, scaler = load_model()
            _LIVE.update(model=model, scaler=scaler, explainer=None, stamp=stamp)
            log.info("loaded model artifact (stamp=%s)", stamp)
        return _LIVE["model"], _LIVE["scaler"]


def get_live_explainer() -> ForensicExplainer:
    """
    Build the on-demand explainer.

    Uses the persisted user-day table as both the SHAP background and the LIME
    training distribution, so a single artifact set is enough to explain any
    hypothetical feature vector without re-running the pipeline.
    """
    model, scaler = get_live_model()
    with _LIVE_LOCK:
        if _LIVE["explainer"] is not None:
            return _LIVE["explainer"]

    if not C.DATASET_CSV.exists():
        raise HTTPException(status_code=409,
                            detail="user_days.csv missing — run the pipeline first.")

    frame = pd.read_csv(C.DATASET_CSV)
    raw = frame[C.FEATURES].to_numpy(dtype=float)
    y = frame["label"].to_numpy(dtype=int) if "label" in frame.columns \
        else np.zeros(len(frame), dtype=int)

    rng = np.random.default_rng(42)
    sub = rng.choice(len(raw), size=min(4000, len(raw)), replace=False)
    raw_sub, y_sub = raw[sub], y[sub]
    scaled_sub = scaler.transform(raw_sub)

    cfg = C.ExplainConfig()
    # Live explanations must feel interactive; trim the sampling budgets.
    cfg.shap_background = 40
    cfg.shap_nsamples = 220
    cfg.lime_num_samples = 1200

    ex = ForensicExplainer(model, scaled_sub, scaled_sub, y_sub, C.FEATURES,
                           cfg, scaler, X_train_raw=raw_sub)
    with _LIVE_LOCK:
        _LIVE["explainer"] = ex
    return ex


# --------------------------------------------------------------------------- #
# Schemas
# --------------------------------------------------------------------------- #
class RunRequest(BaseModel):
    epochs: int | None = Field(None, ge=1, le=500)
    n_explain: int | None = Field(None, ge=1, le=40)
    shap_nsamples: int | None = Field(None, ge=50, le=4000)
    lime_num_samples: int | None = Field(None, ge=200, le=20000)
    n_users: int | None = Field(None, ge=20, le=1500)
    n_days: int | None = Field(None, ge=20, le=500)
    n_insiders: int | None = Field(None, ge=2, le=120)
    seed: int | None = Field(None, ge=0, le=10_000)

    def to_config(self) -> C.PipelineConfig:
        cfg = C.PipelineConfig()
        if self.epochs is not None:
            cfg.train.epochs = self.epochs
        if self.seed is not None:
            cfg.train.seed = self.seed
            cfg.synthetic.seed = self.seed
        if self.n_explain is not None:
            cfg.explain.n_explain = self.n_explain
        if self.shap_nsamples is not None:
            cfg.explain.shap_nsamples = self.shap_nsamples
        if self.lime_num_samples is not None:
            cfg.explain.lime_num_samples = self.lime_num_samples
        if self.n_users is not None:
            cfg.synthetic.n_users = self.n_users
        if self.n_days is not None:
            cfg.synthetic.n_days = self.n_days
        if self.n_insiders is not None:
            cfg.synthetic.n_insiders = self.n_insiders
        return cfg


class ScoreRequest(BaseModel):
    """A hypothetical user-day expressed in raw (unscaled) feature units."""
    features: dict[str, float]
    explain: bool = True

    def vector(self) -> np.ndarray:
        missing = [f for f in C.FEATURES if f not in self.features]
        if missing:
            raise HTTPException(status_code=422,
                                detail=f"missing features: {missing}")
        return np.array([float(self.features[f]) for f in C.FEATURES], dtype=float)


# --------------------------------------------------------------------------- #
# Meta endpoints
# --------------------------------------------------------------------------- #
@app.get("/api/health")
def health() -> dict:
    """Cheap readiness probe — tells the UI which artifacts exist."""
    return {
        "status": "ok",
        "version": "1.0.0",
        "server_time": datetime.now(timezone.utc).isoformat(),
        "pipeline_running": RUNNER.running,
        "real_cert_data_present": has_real_cert(),
        "artifacts": {
            "model": C.MODEL_PATH.exists(),
            "metrics": C.METRICS_PATH.exists(),
            "detections": C.DETECTIONS_PATH.exists(),
            "explanations": C.EXPLANATIONS_PATH.exists(),
            "forensic_report": C.FORENSIC_REPORT_PATH.exists(),
        },
        "last_error": RUNNER.last_error,
    }


@app.get("/api/features")
def features() -> dict:
    """The 14-feature contract with labels and forensic interpretation."""
    return {
        "count": C.N_FEATURES,
        "features": [
            {"name": f, "index": i, **C.FEATURE_META[f]} for i, f in enumerate(C.FEATURES)
        ],
        "business_hours": {"start": C.WORK_START_HOUR, "end": C.WORK_END_HOUR},
        "sensitive_extensions": list(C.SENSITIVE_EXTENSIONS),
        "suspicious_domains": list(C.SUSPICIOUS_DOMAINS),
    }


@app.get("/api/config")
def get_config() -> dict:
    cfg = C.DEFAULT_CONFIG.to_dict()
    cfg["stages"] = [{"key": k, "name": n, "description": d}
                     for k, n, d in pipeline_mod.STAGES]
    return cfg


# --------------------------------------------------------------------------- #
# Pipeline endpoints
# --------------------------------------------------------------------------- #
@app.post("/api/pipeline/run")
def run(req: RunRequest | None = None) -> dict:
    started = RUNNER.start((req or RunRequest()).to_config())
    if not started:
        raise HTTPException(status_code=409, detail="A pipeline run is already in progress.")
    return {"started": True, "message": "Pipeline started — poll /api/pipeline/status."}


@app.get("/api/pipeline/status")
def status() -> dict:
    if C.STATUS_PATH.exists():
        state = json.loads(C.STATUS_PATH.read_text(encoding="utf-8"))
    else:
        state = {"state": "idle", "stages": [
            {"key": k, "name": n, "description": d, "status": "pending", "logs": []}
            for k, n, d in pipeline_mod.STAGES]}
    state["running"] = RUNNER.running
    state["last_summary"] = RUNNER.last_summary
    state["last_error"] = RUNNER.last_error
    return state


# --------------------------------------------------------------------------- #
# Result endpoints
# --------------------------------------------------------------------------- #
@app.get("/api/overview")
def overview() -> dict:
    """Everything the dashboard's first paint needs, in one round-trip."""
    metrics = _read_json(C.METRICS_PATH, "Metrics")
    det = _read_json(C.DETECTIONS_PATH, "Detections")
    report_exists = C.FORENSIC_REPORT_PATH.exists()

    users = det["users"]
    return {
        "generated_at": metrics["generated_at"],
        "dataset": metrics["dataset"],
        "model": {
            "architecture": metrics["model"]["architecture"],
            "epochs_run": metrics["model"]["epochs_run"],
            "best_epoch": metrics["model"]["best_epoch"],
            "best_val_auc": metrics["model"]["best_val_auc"],
            "pos_weight": metrics["model"]["pos_weight"],
            "stopped_early": metrics["model"]["stopped_early"],
            "device": metrics["model"]["device"],
        },
        "performance": {
            k: metrics["test"][k]
            for k in ("roc_auc", "pr_auc", "precision", "recall", "f1", "accuracy",
                      "balanced_accuracy", "mcc", "specificity", "false_positive_rate",
                      "confusion_matrix", "threshold", "n", "n_positive", "n_flagged")
        },
        "threshold": metrics["threshold"],
        "detections": {
            "total_user_days": det["total_user_days"],
            "total_flagged": det["total_flagged"],
            "threshold": det["threshold"],
            "risk_bands": det["risk_bands"],
            "risk_distribution": det["risk_distribution"],
            "timeline": det["timeline"],
            "top_users": users[:12],
            "confirmed_insiders": sum(1 for u in users if u["true_insider"]),
        },
        "explainability": {
            "mean_agreement": metrics["explainability"]["mean_agreement"],
            "global_feature_importance": metrics["explainability"]["global_feature_importance"],
            "per_instance_agreement": metrics["explainability"]["per_instance_agreement"],
            "config": metrics["explainability"]["config"],
        },
        "forensic_report_available": report_exists,
    }


@app.get("/api/metrics")
def metrics_endpoint() -> dict:
    return _read_json(C.METRICS_PATH, "Metrics")


@app.get("/api/detections")
def detections(
    limit: int = Query(200, ge=1, le=600),
    offset: int = Query(0, ge=0),
    band: str | None = Query(None, pattern="^(critical|high|medium|low)$"),
    split: str | None = Query(None, pattern="^(train|validation|test)$"),
    user: str | None = None,
    min_probability: float = Query(0.0, ge=0.0, le=1.0),
    only_true_positives: bool = False,
    sort: str = Query("probability", pattern="^(probability|day|user)$"),
) -> dict:
    """The investigation queue, filterable and paginated."""
    det = _read_json(C.DETECTIONS_PATH, "Detections")
    items: list[dict] = det["items"]

    if band:
        items = [i for i in items if i["risk_band"] == band]
    if split:
        items = [i for i in items if i["split"] == split]
    if user:
        needle = user.strip().lower()
        items = [i for i in items if needle in i["user"].lower()]
    if min_probability > 0:
        items = [i for i in items if i["probability"] >= min_probability]
    if only_true_positives:
        items = [i for i in items if i["ground_truth"] == 1]

    if sort == "probability":
        items.sort(key=lambda i: -i["probability"])
    elif sort == "day":
        items.sort(key=lambda i: (i["day"], -i["probability"]))
    else:
        items.sort(key=lambda i: (i["user"], i["day"]))

    total = len(items)
    return {
        "threshold": det["threshold"],
        "total_user_days": det["total_user_days"],
        "total_flagged": det["total_flagged"],
        "matched": total,
        "offset": offset,
        "limit": limit,
        "items": items[offset: offset + limit],
        "risk_bands": det["risk_bands"],
    }


@app.get("/api/detections/timeline")
def timeline() -> dict:
    det = _read_json(C.DETECTIONS_PATH, "Detections")
    return {"threshold": det["threshold"], "timeline": det["timeline"]}


@app.get("/api/users")
def users(limit: int = Query(60, ge=1, le=200)) -> dict:
    det = _read_json(C.DETECTIONS_PATH, "Detections")
    return {"threshold": det["threshold"], "users": det["users"][:limit]}


@app.get("/api/users/{user_id}")
def user_detail(user_id: str) -> dict:
    """Per-user behavioural history — powers the drill-down chart."""
    if not C.DATASET_CSV.exists():
        raise HTTPException(status_code=409, detail="Dataset missing — run the pipeline.")
    frame = pd.read_csv(C.DATASET_CSV)
    sub = frame[frame["user"].astype(str) == user_id]
    if sub.empty:
        raise HTTPException(status_code=404, detail=f"Unknown user {user_id}")

    model, scaler = get_live_model()
    probs = model.predict_proba(scaler.transform(sub[C.FEATURES].to_numpy(dtype=float)))

    det = _read_json(C.DETECTIONS_PATH, "Detections")
    threshold = det["threshold"]

    days = [
        {
            "day": str(row["day"])[:10],
            # positional index into user_days.csv — lets the UI deep-link
            # straight into the investigation view for this exact user-day
            "row_index": int(idx),
            "instance_id": f"UD-{int(idx):06d}",
            "probability": float(p),
            "risk_band": pipeline_mod.risk_band(float(p)),
            "ground_truth": int(row["label"]),
            "flagged": bool(p >= threshold),
            "features": {f: float(row[f]) for f in C.FEATURES},
        }
        for (idx, row), p in zip(sub.iterrows(), probs)
    ]
    days.sort(key=lambda d: d["day"])

    means = sub[C.FEATURES].mean()
    pop_means = frame[C.FEATURES].mean()
    return {
        "user": user_id,
        "threshold": threshold,
        "active_days": len(days),
        "days_flagged": int((probs >= threshold).sum()),
        "max_probability": float(probs.max()),
        "mean_probability": float(probs.mean()),
        "true_insider": bool(sub["label"].sum() > 0),
        "scenario": next((str(s) for s in sub["scenario"].dropna().unique() if str(s)), ""),
        "days": days,
        "baseline_comparison": [
            {
                "feature": f,
                "label": C.FEATURE_META[f]["label"],
                "user_mean": float(means[f]),
                "population_mean": float(pop_means[f]),
                "ratio": float(means[f] / pop_means[f]) if pop_means[f] else 0.0,
            }
            for f in C.FEATURES
        ],
    }


@app.get("/api/explanations")
def explanations() -> dict:
    return _read_json(C.EXPLANATIONS_PATH, "Explanations")


@app.get("/api/explanations/{instance_id}")
def explanation(instance_id: str) -> dict:
    data = _read_json(C.EXPLANATIONS_PATH, "Explanations")
    for e in data["explanations"]:
        if e["instance_id"].lower() == instance_id.lower():
            return e
    raise HTTPException(status_code=404,
                        detail=f"No stored explanation for {instance_id}. "
                               f"Use POST /api/explain/{instance_id} to compute one.")


@app.post("/api/explain/instance/{row_index}")
def explain_instance(row_index: int) -> dict:
    """
    Compute a fresh dual SHAP/LIME explanation for any user-day in the dataset.

    This is what makes every row in the detection queue investigable, not just
    the handful the pipeline pre-explained.
    """
    if not C.DATASET_CSV.exists():
        raise HTTPException(status_code=409, detail="Dataset missing — run the pipeline.")
    frame = pd.read_csv(C.DATASET_CSV)
    if not 0 <= row_index < len(frame):
        raise HTTPException(status_code=404, detail=f"row_index out of range: {row_index}")

    row = frame.iloc[row_index]
    raw_row = {f: float(row[f]) for f in C.FEATURES}
    x_raw = np.array([raw_row[f] for f in C.FEATURES], dtype=float)

    _model, scaler = get_live_model()
    ex = get_live_explainer()
    out = ex.explain(scaler.transform(x_raw.reshape(1, -1))[0], raw_row, x_raw=x_raw)

    out.update({
        "instance_id": f"UD-{row_index:06d}",
        "row_index": row_index,
        "user": str(row["user"]),
        "day": str(row["day"])[:10],
        "ground_truth": int(row["label"]),
        "scenario": str(row["scenario"]) if pd.notna(row.get("scenario")) else "",
        "observed": raw_row,
        "risk_band": pipeline_mod.risk_band(out["prediction"]),
        "computed_live": True,
    })
    return out


@app.post("/api/score")
def score(req: ScoreRequest) -> dict:
    """
    Score an arbitrary hypothetical user-day, optionally with explanations.

    Powers the "what-if" analyst sandbox: change a feature, see the probability
    and the attributions move.
    """
    x_raw = req.vector()
    model, scaler = get_live_model()
    x_scaled = scaler.transform(x_raw.reshape(1, -1))
    prob = float(model.predict_proba(x_scaled)[0])

    det = json.loads(C.DETECTIONS_PATH.read_text(encoding="utf-8")) \
        if C.DETECTIONS_PATH.exists() else {"threshold": 0.5}
    threshold = det.get("threshold", 0.5)

    out = {
        "probability": prob,
        "risk_band": pipeline_mod.risk_band(prob),
        "threshold": threshold,
        "would_escalate": prob >= threshold,
        "features": {f: float(v) for f, v in zip(C.FEATURES, x_raw)},
    }

    if req.explain:
        ex = get_live_explainer()
        full = ex.explain(x_scaled[0], out["features"], x_raw=x_raw)
        out.update({"shap": full["shap"], "lime": full["lime"],
                    "agreement": full["agreement"], "drivers": full["drivers"],
                    "narrative": full["narrative"]})
    return out


# --------------------------------------------------------------------------- #
# Operator console — status roster, alerts, protective actions, history
# --------------------------------------------------------------------------- #
def _advisory() -> dict:
    """Scored roster for every monitored account (cached against artifacts)."""
    model, scaler = get_live_model()
    if not C.DATASET_CSV.exists():
        raise HTTPException(status_code=409,
                            detail="user_days.csv missing — run the pipeline first.")
    return advisory.scored(model, scaler)


class ProtectionRequest(BaseModel):
    applied: bool = True


class AcknowledgeRequest(BaseModel):
    note: str = ""


@app.get("/api/summary")
def summary() -> dict:
    """Everything the dashboard shows, in one round-trip."""
    data = _advisory()
    state = advisory.load_state()
    alerts = advisory.build_alerts(data, state)
    metrics = _read_json(C.METRICS_PATH, "Metrics")
    det = _read_json(C.DETECTIONS_PATH, "Detections")

    return {
        "generated_at": data["generated_at"],
        "threshold": data["threshold"],
        "monitoring": {
            "users": data["total_users"],
            "user_days": data["total_user_days"],
            "flagged_user_days": data["total_flagged"],
            "date_start": data["date_range"][0],
            "date_end": data["date_range"][1],
            "source": metrics["dataset"]["source"],
        },
        "status_counts": data["status_counts"],
        "status_meta": advisory.STATUS_META,
        "alerts": {
            "counts": alerts["counts"],
            "top": alerts["alerts"][:5],
        },
        "detection_quality": {
            "precision": metrics["test"]["precision"],
            "recall": metrics["test"]["recall"],
            "roc_auc": metrics["test"]["roc_auc"],
            "f1": metrics["test"]["f1"],
        },
        "timeline": det["timeline"],
        "risk_bands": det["risk_bands"],
        "confirmed_insiders": sum(1 for r in data["roster"] if r["true_insider"]),
        "protections_applied": sum(len(v) for v in state["applied"].values()),
        "report_available": C.FORENSIC_REPORT_PATH.exists(),
    }


@app.get("/api/roster")
def roster(
    q: str | None = None,
    status: str | None = Query(None, pattern="^(action_required|elevated|watch|normal)$"),
    limit: int = Query(400, ge=1, le=2000),
    offset: int = Query(0, ge=0),
) -> dict:
    """Every monitored account with its plain-language status."""
    data = _advisory()
    state = advisory.load_state()
    rows = data["roster"]

    if status:
        rows = [r for r in rows if r["status"] == status]
    if q:
        needle = q.strip().lower()
        rows = [r for r in rows
                if needle in r["user"].lower() or needle in r["headline"].lower()]

    items = []
    for r in rows[offset: offset + limit]:
        applied = state["applied"].get(r["user"], {})
        items.append({
            **{k: v for k, v in r.items() if k not in ("trend", "flagged_days")},
            "protections_applied": len(applied),
            "acknowledged": r["user"] in state["acknowledged"],
        })

    return {
        "threshold": data["threshold"],
        "generated_at": data["generated_at"],
        "total_users": data["total_users"],
        "matched": len(rows),
        "offset": offset,
        "limit": limit,
        "status_counts": data["status_counts"],
        "status_meta": advisory.STATUS_META,
        "items": items,
    }


@app.get("/api/alerts")
def alerts() -> dict:
    """Active alerts with the protective actions each one calls for."""
    return advisory.build_alerts(_advisory())


@app.get("/api/risk/{user_id}")
def user_risk(user_id: str) -> dict:
    """Per-account risk picture: what happened, and what to switch on."""
    data = _advisory()
    entry = next((r for r in data["roster"] if r["user"].lower() == user_id.lower()), None)
    if entry is None:
        raise HTTPException(status_code=404, detail=f"Unknown user {user_id}")

    state = advisory.load_state()
    applied = state["applied"].get(entry["user"], {})
    acts = advisory.actions_for(entry, applied)
    outstanding = [a for a in acts if not a["applied"]]

    return {
        "threshold": data["threshold"],
        "population_mean": data["population_mean"],
        "user": {**entry, "status_meaning": advisory.STATUS_META[entry["status"]]["meaning"]},
        "actions": acts,
        "actions_outstanding": len(outstanding),
        "protection_score": 0.0 if not acts else round(1 - len(outstanding) / len(acts), 3),
        "acknowledged": entry["user"] in state["acknowledged"],
        "acknowledged_at": state["acknowledged"].get(entry["user"], {}).get("at"),
    }


@app.post("/api/alerts/{user_id}/acknowledge")
def acknowledge(user_id: str, req: AcknowledgeRequest | None = None) -> dict:
    return {"user": user_id,
            "acknowledged": advisory.acknowledge_alert(user_id, (req or AcknowledgeRequest()).note)}


@app.post("/api/protections/{user_id}/{action_id}")
def set_protection(user_id: str, action_id: str, req: ProtectionRequest | None = None) -> dict:
    try:
        applied = advisory.set_action(user_id, action_id,
                                      (req or ProtectionRequest()).applied)
    except KeyError:
        raise HTTPException(status_code=404, detail=f"Unknown action '{action_id}'") from None
    return {"user": user_id, "applied": applied}


@app.post("/api/protections/reset")
def reset_protections() -> dict:
    advisory.reset_state()
    return {"reset": True}


@app.get("/api/history")
def history(limit: int = Query(300, ge=1, le=2000)) -> dict:
    """Chronological feed of detections, acknowledgements and protections."""
    return advisory.build_history(_advisory(), limit=limit)


@app.get("/api/report")
def report() -> dict:
    return _read_json(C.FORENSIC_REPORT_PATH, "Forensic report")


@app.get("/api/report/download")
def report_download() -> FileResponse:
    if not C.FORENSIC_REPORT_PATH.exists():
        raise HTTPException(status_code=409, detail="No forensic report yet.")
    return FileResponse(C.FORENSIC_REPORT_PATH, media_type="application/json",
                        filename="forensic_report.json")


@app.get("/api/plots/{name}")
def plot(name: str) -> FileResponse:
    allowed = {
        "shap_summary": C.SHAP_SUMMARY_PLOT,
        "roc_curve": C.ROC_PLOT,
        "pr_curve": C.PR_PLOT,
        "training_history": C.HISTORY_PLOT,
    }
    path = allowed.get(name)
    if path is None:
        raise HTTPException(status_code=404, detail=f"Unknown plot '{name}'. "
                                                   f"Available: {sorted(allowed)}")
    if not path.exists():
        raise HTTPException(status_code=409, detail=f"Plot '{name}' not rendered yet.")
    return FileResponse(path, media_type="image/png")


# --------------------------------------------------------------------------- #
# Live device telemetry — real desktop/phone agents, not the offline dataset
# --------------------------------------------------------------------------- #
class LiveIngestRequest(BaseModel):
    """A real device's own 14-feature snapshot for 'today so far'."""
    device_id: str = Field(..., min_length=1, max_length=128)
    device_name: str = Field(..., min_length=1, max_length=128)
    kind: str = Field("desktop", pattern="^(desktop|phone|other)$")
    #: Partial by design — see `live.ingest`. Any of the 14 missing default to 0.
    features: dict[str, float] = Field(default_factory=dict)


@app.post("/api/live/ingest")
def live_ingest(req: LiveIngestRequest) -> dict:
    """Score one real device's current snapshot and update its registry entry."""
    model, scaler = get_live_model()
    return live.ingest(req.device_id, req.device_name, req.kind, req.features, model, scaler)


@app.get("/api/live/devices")
def live_devices() -> dict:
    """Every device that has ever checked in, most recently active first."""
    return {"devices": live.list_devices()}


@app.get("/api/live/devices/{device_id}")
def live_device_detail(device_id: str) -> dict:
    """One device's full detail, including its scored history."""
    device = live.get_device(device_id)
    if device is None:
        raise HTTPException(status_code=404, detail=f"Unknown device {device_id}")
    return device


@app.post("/api/live/devices/{device_id}/explain")
def live_device_explain(device_id: str) -> dict:
    """Fresh dual SHAP/LIME explanation for a device's current snapshot."""
    device = live.get_device(device_id)
    if device is None:
        raise HTTPException(status_code=404, detail=f"Unknown device {device_id}")

    raw_row = device["features"]
    x_raw = np.array([raw_row[f] for f in C.FEATURES], dtype=float)
    _model, scaler = get_live_model()
    ex = get_live_explainer()
    out = ex.explain(scaler.transform(x_raw.reshape(1, -1))[0], raw_row, x_raw=x_raw)

    out.update({
        "device_id": device_id,
        "device_name": device["device_name"],
        "risk_band": pipeline_mod.risk_band(out["prediction"]),
    })
    return out


@app.delete("/api/live/devices/{device_id}")
def live_device_forget(device_id: str) -> dict:
    """Remove a device from the registry (demo hygiene)."""
    return {"device_id": device_id, "forgotten": live.forget_device(device_id)}


@app.get("/api/live/baseline")
def live_baseline() -> dict:
    """Population feature means from the trained dataset — 'this device vs baseline'."""
    data = _advisory()
    return {"population_mean": data["population_mean"], "threshold": data["threshold"]}


@app.get("/live/checkin")
def live_checkin_page() -> FileResponse:
    """Self-contained phone check-in page — a second live device, on request."""
    if not C.CHECKIN_HTML_PATH.exists():
        raise HTTPException(status_code=404, detail="Check-in page not installed.")
    return FileResponse(C.CHECKIN_HTML_PATH, media_type="text/html")


@app.get("/")
def root() -> JSONResponse:
    return JSONResponse({
        "name": "ForeXAI API",
        "version": "1.0.0",
        "docs": "/docs",
        "endpoints": sorted(
            r.path for r in app.routes if getattr(r, "path", "").startswith("/api")),
    })
