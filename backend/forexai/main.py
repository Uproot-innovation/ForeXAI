"""
ForeXAI — Stage 4: Output Layer.

Orchestrates the four-stage pipeline and combines everything into the
investigator-facing artifacts:

* ``metrics.json``          — ROC-AUC, PR-AUC, precision/recall, ROC & PR curves
* ``detections.json``       — the triage queue, threat timeline and per-user roll-up
* ``explanations.json``     — dual SHAP/LIME rationale per explained instance
* ``forensic_report.json``  — the report an investigator actually files
* ``plots/*.png``           — SHAP summary (beeswarm), ROC, PR, training history

Run directly with ``python -m forexai.main``.
"""
from __future__ import annotations

import hashlib
import json
import logging
import time
from datetime import datetime, timezone

import matplotlib
matplotlib.use("Agg")                      # headless rendering
import matplotlib.pyplot as plt            # noqa: E402
import numpy as np                         # noqa: E402
import shap                                # noqa: E402
from sklearn.metrics import (              # noqa: E402
    average_precision_score, confusion_matrix, matthews_corrcoef,
    precision_recall_curve, roc_auc_score, roc_curve,
)

from . import config as C                                       # noqa: E402
from .data_preprocessing import build_dataset                   # noqa: E402
from .explainability import explain_flagged                     # noqa: E402
from .model import save_model, select_threshold, train_model    # noqa: E402

log = logging.getLogger("forexai.main")

STAGES = [
    ("data", "Data Layer", "Ingest CERT logs → 14-feature user-day vectors"),
    ("model", "Model Layer", "Train DNN 128→64→32→1 with class-weighted BCE"),
    ("xai", "Explainability Layer", "SHAP KernelExplainer + LIME + agreement score"),
    ("output", "Output Layer", "Metrics, plots and forensic_report.json"),
]


# --------------------------------------------------------------------------- #
# Progress tracking (the API polls the status file)
# --------------------------------------------------------------------------- #
class StatusTracker:
    """Writes a JSON heartbeat so the UI can render live pipeline progress."""

    def __init__(self, path=C.STATUS_PATH):
        self.path = path
        self.t0 = time.time()
        self.state = {
            "state": "running",
            "started_at": datetime.now(timezone.utc).isoformat(),
            "finished_at": None,
            "current_stage": None,
            "elapsed_s": 0.0,
            "error": None,
            "stages": [{"key": k, "name": n, "description": d, "status": "pending",
                        "logs": [], "elapsed_s": None} for k, n, d in STAGES],
        }
        self._stage_t0: float | None = None
        self.flush()

    # -- internals ---------------------------------------------------------- #
    def _stage(self, key: str) -> dict:
        return next(s for s in self.state["stages"] if s["key"] == key)

    def flush(self) -> None:
        self.state["elapsed_s"] = round(time.time() - self.t0, 2)
        try:
            self.path.write_text(json.dumps(self.state, indent=2), encoding="utf-8")
        except OSError:                                          # pragma: no cover
            pass

    # -- api ---------------------------------------------------------------- #
    def begin(self, key: str) -> None:
        self._stage_t0 = time.time()
        self.state["current_stage"] = key
        self._stage(key)["status"] = "running"
        self.flush()

    def log(self, key: str, message: str) -> None:
        st = self._stage(key)
        st["logs"].append({"t": round(time.time() - self.t0, 2), "message": message})
        log.info("[%s] %s", key, message)
        self.flush()

    def end(self, key: str) -> None:
        st = self._stage(key)
        st["status"] = "complete"
        st["elapsed_s"] = round(time.time() - (self._stage_t0 or time.time()), 2)
        self.flush()

    def fail(self, key: str, exc: BaseException) -> None:
        self._stage(key)["status"] = "failed"
        self.state.update(state="failed", error=f"{type(exc).__name__}: {exc}",
                          finished_at=datetime.now(timezone.utc).isoformat())
        self.flush()

    def done(self) -> None:
        self.state.update(state="complete", current_stage=None,
                          finished_at=datetime.now(timezone.utc).isoformat())
        self.flush()

    def stage_logger(self, key: str):
        return lambda message: self.log(key, message)


# --------------------------------------------------------------------------- #
# Metrics
# --------------------------------------------------------------------------- #
def _thin(arr: np.ndarray, n: int = 220) -> np.ndarray:
    """Down-sample a curve to ~n points so the JSON payload stays small."""
    if len(arr) <= n:
        return np.arange(len(arr))
    return np.unique(np.linspace(0, len(arr) - 1, n).astype(int))


def headline_metrics(y: np.ndarray, p: np.ndarray, threshold: float) -> dict:
    y = np.asarray(y).astype(int)
    p = np.asarray(p, dtype=float)
    pred = (p >= threshold).astype(int)

    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    spec = tn / (tn + fp) if tn + fp else 0.0
    two_class = len(np.unique(y)) > 1

    return {
        "roc_auc": float(roc_auc_score(y, p)) if two_class else None,
        "pr_auc": float(average_precision_score(y, p)) if two_class else None,
        "precision": float(prec),
        "recall": float(rec),
        "f1": float(f1),
        "specificity": float(spec),
        "accuracy": float((tn + tp) / len(y)),
        "balanced_accuracy": float((rec + spec) / 2),
        "mcc": float(matthews_corrcoef(y, pred)) if two_class else 0.0,
        "false_positive_rate": float(fp / (fp + tn)) if fp + tn else 0.0,
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "n": int(len(y)),
        "n_positive": int(y.sum()),
        "n_flagged": int(pred.sum()),
        "threshold": float(threshold),
    }


def curve_payload(y: np.ndarray, p: np.ndarray) -> dict:
    fpr, tpr, rt = roc_curve(y, p)
    keep = _thin(fpr)
    prec, rec, pt = precision_recall_curve(y, p)
    keep_p = _thin(prec)

    sweep = []
    for th in np.round(np.linspace(0.02, 0.98, 49), 4):
        pred = (p >= th).astype(int)
        tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
        pr = tp / (tp + fp) if tp + fp else 0.0
        rc = tp / (tp + fn) if tp + fn else 0.0
        sweep.append({
            "threshold": float(th), "precision": float(pr), "recall": float(rc),
            "f1": float(2 * pr * rc / (pr + rc)) if pr + rc else 0.0,
            "flagged": int(pred.sum()), "tp": int(tp), "fp": int(fp), "fn": int(fn),
        })

    return {
        "roc_curve": [{"fpr": float(fpr[i]), "tpr": float(tpr[i])} for i in keep],
        "pr_curve": [{"recall": float(rec[i]), "precision": float(prec[i])} for i in keep_p],
        "threshold_sweep": sweep,
    }


# --------------------------------------------------------------------------- #
# Plots
# --------------------------------------------------------------------------- #
PLOT_BG = "#fcfcfb"
INK = "#0b0b0b"
MUTED = "#898781"
GRID = "#e1e0d9"
BLUE = "#2a78d6"
ORANGE = "#eb6834"


def _style(ax) -> None:
    ax.set_facecolor(PLOT_BG)
    ax.grid(True, color=GRID, linewidth=1, linestyle="-", alpha=0.9)
    ax.set_axisbelow(True)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color("#c3c2b7")
    ax.tick_params(colors=MUTED, labelsize=9)
    ax.xaxis.label.set_color(INK)
    ax.yaxis.label.set_color(INK)


def plot_shap_summary(shap_matrix: np.ndarray, raw_values: np.ndarray,
                      path=C.SHAP_SUMMARY_PLOT) -> None:
    """SHAP beeswarm over the most suspicious instances."""
    labels = [C.FEATURE_META[f]["label"] for f in C.FEATURES]
    plt.figure(figsize=(9, 6.5), facecolor=PLOT_BG)
    shap.summary_plot(shap_matrix, features=raw_values, feature_names=labels,
                      show=False, plot_size=None, max_display=C.N_FEATURES)
    fig = plt.gcf()
    fig.patch.set_facecolor(PLOT_BG)
    for ax in fig.axes:
        ax.set_facecolor(PLOT_BG)
        ax.tick_params(colors=MUTED, labelsize=9)
    plt.title("SHAP feature attribution — flagged user-days", color=INK,
              fontsize=12, loc="left", pad=12)
    plt.tight_layout()
    plt.savefig(path, dpi=150, facecolor=PLOT_BG)
    plt.close("all")


def plot_roc(y: np.ndarray, p: np.ndarray, auc: float, path=C.ROC_PLOT) -> None:
    fpr, tpr, _ = roc_curve(y, p)
    fig, ax = plt.subplots(figsize=(6, 5), facecolor=PLOT_BG)
    _style(ax)
    ax.plot([0, 1], [0, 1], color=MUTED, linewidth=1)
    ax.plot(fpr, tpr, color=BLUE, linewidth=2, solid_capstyle="round")
    ax.set_xlabel("False positive rate")
    ax.set_ylabel("True positive rate")
    ax.set_title(f"ROC curve — AUC {auc:.4f}", color=INK, fontsize=12, loc="left", pad=12)
    ax.set_xlim(-0.01, 1.01)
    ax.set_ylim(-0.01, 1.01)
    fig.tight_layout()
    fig.savefig(path, dpi=150, facecolor=PLOT_BG)
    plt.close(fig)


def plot_pr(y: np.ndarray, p: np.ndarray, ap: float, path=C.PR_PLOT) -> None:
    prec, rec, _ = precision_recall_curve(y, p)
    base = float(np.mean(y))
    fig, ax = plt.subplots(figsize=(6, 5), facecolor=PLOT_BG)
    _style(ax)
    ax.axhline(base, color=MUTED, linewidth=1)
    ax.plot(rec, prec, color=ORANGE, linewidth=2, solid_capstyle="round")
    ax.set_xlabel("Recall")
    ax.set_ylabel("Precision")
    ax.set_title(f"Precision–Recall — AP {ap:.4f} (base rate {base:.4f})",
                 color=INK, fontsize=12, loc="left", pad=12)
    ax.set_ylim(-0.01, 1.01)
    fig.tight_layout()
    fig.savefig(path, dpi=150, facecolor=PLOT_BG)
    plt.close(fig)


def plot_history(history: list[dict], best_epoch: int, path=C.HISTORY_PLOT) -> None:
    ep = [h["epoch"] for h in history]
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(11, 4.2), facecolor=PLOT_BG)
    _style(a1)
    _style(a2)
    a1.plot(ep, [h["train_loss"] for h in history], color=BLUE, linewidth=2, label="train")
    a1.plot(ep, [h["val_loss"] for h in history], color=ORANGE, linewidth=2, label="validation")
    a1.set_xlabel("Epoch")
    a1.set_ylabel("Weighted BCE loss")
    a1.set_title("Loss", color=INK, fontsize=11, loc="left")
    a1.legend(frameon=False, labelcolor=INK, fontsize=9)

    a2.plot(ep, [h["val_auc"] for h in history], color=BLUE, linewidth=2, label="val ROC-AUC")
    a2.plot(ep, [h["val_ap"] for h in history], color=ORANGE, linewidth=2, label="val PR-AUC")
    a2.axvline(best_epoch, color=MUTED, linewidth=1)
    a2.set_xlabel("Epoch")
    a2.set_ylabel("Score")
    a2.set_title(f"Validation (early stop @ epoch {best_epoch})", color=INK,
                 fontsize=11, loc="left")
    a2.legend(frameon=False, labelcolor=INK, fontsize=9)

    fig.tight_layout()
    fig.savefig(path, dpi=150, facecolor=PLOT_BG)
    plt.close(fig)


# --------------------------------------------------------------------------- #
# Detections + forensic report
# --------------------------------------------------------------------------- #
def risk_band(p: float) -> str:
    if p >= 0.90:
        return "critical"
    if p >= 0.70:
        return "high"
    if p >= 0.40:
        return "medium"
    return "low"


def build_detections(dataset, probs_all: np.ndarray, threshold: float,
                     max_items: int = 600) -> dict:
    """Triage queue + threat timeline + per-user roll-up over every user-day."""
    frame = dataset.frame
    split = np.full(len(frame), "train", dtype=object)
    split[dataset.idx_val] = "validation"
    split[dataset.idx_test] = "test"

    flagged = np.where(probs_all >= threshold)[0]
    order = flagged[np.argsort(-probs_all[flagged])][:max_items]

    items = []
    for row_idx in order:
        row = frame.iloc[int(row_idx)]
        p = float(probs_all[row_idx])
        items.append({
            "instance_id": f"UD-{int(row_idx):06d}",
            "row_index": int(row_idx),
            "user": str(row["user"]),
            "day": row["day"].strftime("%Y-%m-%d"),
            "probability": p,
            "risk_band": risk_band(p),
            "ground_truth": int(row["label"]),
            "scenario": str(row.get("scenario", "") or ""),
            "split": str(split[row_idx]),
            "features": {f: float(row[f]) for f in C.FEATURES},
        })

    # ---- threat timeline (every day, not just flagged) -------------------- #
    days = frame["day"].dt.strftime("%Y-%m-%d").to_numpy()
    labels = frame["label"].to_numpy()
    timeline = []
    for day in sorted(set(days)):
        m = days == day
        timeline.append({
            "day": day,
            "user_days": int(m.sum()),
            "flagged": int((probs_all[m] >= threshold).sum()),
            "true_insider_days": int(labels[m].sum()),
            "max_probability": float(probs_all[m].max()),
            "mean_probability": float(probs_all[m].mean()),
        })

    # ---- per-user roll-up -------------------------------------------------- #
    users = frame["user"].to_numpy()
    rows = []
    for user in sorted(set(users)):
        m = users == user
        pm = probs_all[m]
        rows.append({
            "user": str(user),
            "max_probability": float(pm.max()),
            "mean_probability": float(pm.mean()),
            "active_days": int(m.sum()),
            "days_flagged": int((pm >= threshold).sum()),
            "true_insider": bool(labels[m].sum() > 0),
            "scenario": next((str(s) for s in frame.loc[m, "scenario"].unique() if s), ""),
            "risk_band": risk_band(float(pm.max())),
        })
    rows.sort(key=lambda r: -r["max_probability"])

    edges = np.linspace(0, 1, 21)
    hist, _ = np.histogram(probs_all, bins=edges)

    bands = {b: 0 for b in ("critical", "high", "medium", "low")}
    for p in probs_all:
        bands[risk_band(float(p))] += 1

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "threshold": float(threshold),
        "total_user_days": int(len(frame)),
        "total_flagged": int((probs_all >= threshold).sum()),
        "returned_items": len(items),
        "items": items,
        "timeline": timeline,
        "users": rows[:80],
        "risk_bands": bands,
        "risk_distribution": [
            {"bin_start": float(edges[i]), "bin_end": float(edges[i + 1]),
             "count": int(hist[i])} for i in range(len(hist))
        ],
    }


def build_forensic_report(xai: dict, metrics: dict, dataset, threshold: float) -> dict:
    """
    Assemble ``forensic_report.json`` — the investigator-facing artifact pairing
    each flagged instance's prediction confidence with its dual SHAP/LIME
    rationale, plus a chain-of-custody block for evidential integrity.
    """
    now = datetime.now(timezone.utc)
    cases = []

    for e in xai["explanations"]:
        evidence = [
            {
                "feature": d["feature"],
                "label": d["label"],
                "category": d["category"],
                "observed_value": d["observed_value"],
                "shap_value": round(d["shap_value"], 6),
                "lime_weight": round(d["lime_weight"], 6),
                "shap_rank": d["shap_rank"],
                "lime_rank": d["lime_rank"],
                "direction": d["direction"],
                "corroborated_by_both_methods": d["corroborated"],
                "forensic_meaning": d["forensic_meaning"],
            }
            for d in e["drivers"][:8]
        ]

        payload = json.dumps({"i": e["instance_id"], "p": round(e["prediction"], 8),
                              "e": evidence}, sort_keys=True)
        digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()

        p = e["prediction"]
        band = risk_band(p)
        cases.append({
            "case_id": f"FX-{now.strftime('%Y%m%d')}-{e['rank']:03d}",
            "instance_id": e["instance_id"],
            "row_index": e["row_index"],
            "subject_user": e["user"],
            "activity_date": e["day"],
            "prediction_confidence": round(p, 6),
            "risk_band": band,
            "escalate": bool(p >= threshold),
            "ground_truth_label": e["ground_truth"],
            "ground_truth_scenario": e["scenario"],
            "verdict_statement": (
                f"User {e['user']} on {e['day']} scored {p * 100:.2f}% insider-threat "
                f"probability ({band} risk), above the operating threshold of "
                f"{threshold:.3f}."
            ),
            "narrative": e["narrative"],
            "evidence": evidence,
            "observed_features": e["observed"],
            "shap": {
                "explainer": "KernelExplainer (model-agnostic)",
                "base_value": round(e["shap"]["base_value"], 6),
                "prediction": round(e["shap"]["prediction"], 6),
                "additivity_check": round(e["shap"]["sum_check"], 6),
                "values": {k: round(v, 6) for k, v in e["shap"]["values"].items()},
            },
            "lime": {
                "explainer": "LimeTabularExplainer",
                "intercept": round(e["lime"]["intercept"], 6),
                "local_surrogate_r2": round(e["lime"]["local_r2"], 6),
                "local_prediction": round(e["lime"]["local_prediction"], 6),
                "feature_units": e["lime"].get("units", "raw"),
                "conditions": [
                    {"condition": c["condition"],
                     "readable": c.get("readable", c["condition"]),
                     "weight": round(c["weight"], 6)}
                    for c in e["lime"]["conditions"][:8]
                ],
            },
            "cross_method_agreement": e["agreement"],
            "chain_of_custody": {
                "evidence_sha256": digest,
                "data_source": dataset.meta["source"],
                "pipeline": [name for _k, name, _d in STAGES],
                "framework_version": "ForeXAI 1.0.0",
                "generated_at": now.isoformat(),
            },
        })

    agree = [c["cross_method_agreement"]["score"] for c in cases]
    corroborated_total = sum(
        1 for c in cases for ev in c["evidence"] if ev["corroborated_by_both_methods"])

    return {
        "report_id": f"FOREXAI-{now.strftime('%Y%m%d-%H%M%S')}",
        "title": "ForeXAI Forensic Investigation Report — Insider Threat Detection",
        "generated_at": now.isoformat(),
        "framework": {
            "name": "ForeXAI",
            "version": "1.0.0",
            "model": metrics["model"]["architecture"],
            "explainers": ["SHAP KernelExplainer", "LIME LimeTabularExplainer"],
            "decision_threshold": float(threshold),
            "threshold_criterion": metrics["threshold"]["criterion"],
        },
        "dataset": dataset.meta,
        "model_performance": {
            k: metrics["test"][k]
            for k in ("roc_auc", "pr_auc", "precision", "recall", "f1",
                      "accuracy", "balanced_accuracy", "mcc", "confusion_matrix")
        },
        "summary": {
            "cases_documented": len(cases),
            "critical_cases": sum(1 for c in cases if c["risk_band"] == "critical"),
            "confirmed_by_ground_truth": sum(1 for c in cases if c["ground_truth_label"] == 1),
            "mean_cross_method_agreement": round(float(np.mean(agree)), 4) if agree else 0.0,
            "corroborated_evidence_items": corroborated_total,
            "scenarios_observed": sorted({c["ground_truth_scenario"] for c in cases
                                          if c["ground_truth_scenario"]}),
        },
        "admissibility_note": (
            "Every conclusion in this report is traceable to named behavioural features "
            "with signed, additive attributions from two independent explainability "
            "methods. Feature values are reproducible from the source logs, and each "
            "case carries a SHA-256 digest of its evidence table."
        ),
        "cases": cases,
    }


# --------------------------------------------------------------------------- #
# Pipeline
# --------------------------------------------------------------------------- #
def run_pipeline(cfg: C.PipelineConfig | None = None,
                 tracker: StatusTracker | None = None) -> dict:
    """Execute all four stages and write every artifact. Returns a summary dict."""
    cfg = cfg or C.DEFAULT_CONFIG
    tr = tracker or StatusTracker()

    try:
        # ---------------- Stage 1: data ----------------------------------- #
        tr.begin("data")
        dataset = build_dataset(cfg, progress=tr.stage_logger("data"))
        tr.end("data")

        # ---------------- Stage 2: model ---------------------------------- #
        tr.begin("model")
        result = train_model(dataset.X_train, dataset.y_train,
                            dataset.X_val, dataset.y_val,
                            cfg.train, progress=tr.stage_logger("model"))
        model = result.model

        tr.log("model", "Scoring every split")
        p_val = model.predict_proba(dataset.X_val)
        p_test = model.predict_proba(dataset.X_test)
        p_all = model.predict_proba(
            dataset.scaler.transform(dataset.frame[C.FEATURES].to_numpy(dtype=np.float64)))

        thr = select_threshold(dataset.y_val, p_val)
        threshold = thr["selected"]
        tr.log("model", f"Operating threshold {threshold:.3f} "
                        f"({thr['criterion']}) → val precision "
                        f"{thr['at_selected']['precision']:.3f}, "
                        f"recall {thr['at_selected']['recall']:.3f}")

        save_model(model, dataset.scaler)
        tr.log("model", f"Saved model → {C.MODEL_PATH.name} and scaler → {C.SCALER_PATH.name}")
        tr.end("model")

        # ---------------- Stage 3: explainability -------------------------- #
        tr.begin("xai")
        xai = explain_flagged(model, dataset, p_test, cfg.explain,
                             progress=tr.stage_logger("xai"))
        tr.end("xai")

        # ---------------- Stage 4: output ---------------------------------- #
        tr.begin("output")
        tr.log("output", "Computing performance metrics")
        metrics = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "dataset": dataset.meta,
            "model": result.to_dict(),
            "threshold": thr,
            "test": {**headline_metrics(dataset.y_test, p_test, threshold),
                     **curve_payload(dataset.y_test, p_test)},
            "validation": headline_metrics(dataset.y_val, p_val, threshold),
            "explainability": {
                "mean_agreement": xai["mean_agreement"],
                "config": xai["config"],
                "global_feature_importance": xai["global"],
                "per_instance_agreement": [
                    {"instance_id": e["instance_id"], "user": e["user"], "day": e["day"],
                     "probability": e["prediction"],
                     "agreement": e["agreement"]["score"],
                     "verdict": e["agreement"]["verdict"],
                     "top_k_overlap": e["agreement"]["top_k_overlap"],
                     "sign_agreement": e["agreement"]["sign_agreement"],
                     "rank_correlation": e["agreement"]["rank_correlation"]}
                    for e in xai["explanations"]
                ],
            },
        }
        C.METRICS_PATH.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
        tr.log("output", f"ROC-AUC {metrics['test']['roc_auc']:.4f} · "
                         f"PR-AUC {metrics['test']['pr_auc']:.4f} · "
                         f"precision {metrics['test']['precision']:.3f} · "
                         f"recall {metrics['test']['recall']:.3f}")

        tr.log("output", "Building detection queue, timeline and user roll-up")
        detections = build_detections(dataset, p_all, threshold)
        C.DETECTIONS_PATH.write_text(json.dumps(detections, indent=2), encoding="utf-8")
        tr.log("output", f"{detections['total_flagged']:,} of "
                         f"{detections['total_user_days']:,} user-days flagged")

        tr.log("output", "Writing dual SHAP/LIME explanations")
        C.EXPLANATIONS_PATH.write_text(json.dumps(
            {"generated_at": metrics["generated_at"],
             "mean_agreement": xai["mean_agreement"],
             "config": xai["config"],
             "global_feature_importance": xai["global"],
             "explanations": [{k: v for k, v in e.items()} for e in xai["explanations"]]},
            indent=2), encoding="utf-8")

        tr.log("output", "Rendering SHAP summary, ROC, PR and training-history plots")
        raw_rows = dataset.frame.iloc[dataset.idx_test[xai["shap_matrix_rows"]]][C.FEATURES]
        plot_shap_summary(xai["shap_matrix"], raw_rows.to_numpy(dtype=float))
        plot_roc(dataset.y_test, p_test, metrics["test"]["roc_auc"])
        plot_pr(dataset.y_test, p_test, metrics["test"]["pr_auc"])
        plot_history(result.history, result.best_epoch)

        tr.log("output", "Assembling forensic_report.json")
        report = build_forensic_report(xai, metrics, dataset, threshold)
        C.FORENSIC_REPORT_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
        tr.log("output", f"Report {report['report_id']} — "
                         f"{report['summary']['cases_documented']} cases, "
                         f"mean agreement {report['summary']['mean_cross_method_agreement']:.3f}")
        tr.end("output")

        tr.done()
        return {
            "report_id": report["report_id"],
            "roc_auc": metrics["test"]["roc_auc"],
            "pr_auc": metrics["test"]["pr_auc"],
            "precision": metrics["test"]["precision"],
            "recall": metrics["test"]["recall"],
            "threshold": threshold,
            "flagged": detections["total_flagged"],
            "cases": len(report["cases"]),
            "mean_agreement": xai["mean_agreement"],
            "elapsed_s": tr.state["elapsed_s"],
        }

    except BaseException as exc:                                # pragma: no cover
        key = tr.state.get("current_stage") or "data"
        tr.fail(key, exc)
        log.exception("pipeline failed in stage %s", key)
        raise


def main() -> None:                                             # pragma: no cover
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
                        datefmt="%H:%M:%S")
    print("\n" + "=" * 74)
    print("  ForeXAI — Explainable Deep Learning for Insider Threat Detection")
    print("=" * 74 + "\n")
    summary = run_pipeline()
    print("\n" + "-" * 74)
    for k, v in summary.items():
        print(f"  {k:>16} : {v}")
    print("-" * 74)
    print(f"\n  Artifacts written to {C.ARTIFACTS_DIR}\n")


if __name__ == "__main__":                                      # pragma: no cover
    main()
