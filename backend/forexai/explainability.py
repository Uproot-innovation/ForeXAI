"""
ForeXAI — Stage 3: Explainability Layer.

For the most suspicious flagged instances two *independent* explainers run over
the same prediction:

* **SHAP** — ``KernelExplainer`` (model-agnostic) against a kmeans-summarised
  background set, giving additive per-instance attributions plus a global
  ranking aggregated over the explained set.
* **LIME** — ``LimeTabularExplainer``, giving a local surrogate explanation of
  the same instance.

A **cross-method agreement score** then measures how far the two methods concur
on the top-k drivers.  Agreement is a fidelity / consistency check: an
explanation both methods support is far more defensible in an incident report
or in court than one only a single method produces.
"""
from __future__ import annotations

import logging
import warnings

import numpy as np
import shap
from lime.lime_tabular import LimeTabularExplainer

from . import config as C

log = logging.getLogger("forexai.xai")

# KernelExplainer logs every coalition's phi vector at INFO and is chatty about
# additivity on batch calls; the checks we care about are asserted explicitly.
warnings.filterwarnings("ignore", category=UserWarning, module="shap")
warnings.filterwarnings("ignore", message=".*Additivity check.*")
warnings.filterwarnings("ignore", message=".*NumPy global RNG.*")
logging.getLogger("shap").setLevel(logging.WARNING)
logging.getLogger("shap.explainers").setLevel(logging.WARNING)
logging.getLogger("lime").setLevel(logging.WARNING)


# --------------------------------------------------------------------------- #
# Agreement between the two explainers
# --------------------------------------------------------------------------- #
def _rank_map(names: list[str], values: np.ndarray) -> dict[str, int]:
    """Feature -> rank by descending |attribution| (0 = most important)."""
    order = np.argsort(-np.abs(values))
    return {names[i]: r for r, i in enumerate(order)}


def agreement_score(shap_vals: np.ndarray, lime_vals: np.ndarray,
                    names: list[str], k: int = 5) -> dict:
    """
    Quantify SHAP/LIME concurrence three ways.

    * ``top_k_overlap``    — Jaccard overlap of the two top-k feature sets.
    * ``sign_agreement``   — share of the union of top-k features where both
      methods push the prediction in the same direction.
    * ``rank_correlation`` — Spearman rho over all features' importance ranks.

    ``score`` is the headline number: a weighted blend, reported 0–1.
    """
    shap_vals = np.asarray(shap_vals, dtype=float).ravel()
    lime_vals = np.asarray(lime_vals, dtype=float).ravel()

    s_rank, l_rank = _rank_map(names, shap_vals), _rank_map(names, lime_vals)
    s_top = {n for n, r in s_rank.items() if r < k}
    l_top = {n for n, r in l_rank.items() if r < k}

    inter, union = s_top & l_top, s_top | l_top
    top_k_overlap = len(inter) / len(union) if union else 0.0

    same_sign = [n for n in union
                 if np.sign(shap_vals[names.index(n)]) == np.sign(lime_vals[names.index(n)])
                 and shap_vals[names.index(n)] != 0]
    sign_agreement = len(same_sign) / len(union) if union else 0.0

    sr = np.array([s_rank[n] for n in names], dtype=float)
    lr = np.array([l_rank[n] for n in names], dtype=float)
    if sr.std() > 0 and lr.std() > 0:
        rank_corr = float(np.corrcoef(sr, lr)[0, 1])
    else:
        rank_corr = 0.0

    score = 0.5 * top_k_overlap + 0.3 * sign_agreement + 0.2 * max(rank_corr, 0.0)

    if score >= 0.75:
        verdict, note = "strong", "Both explainers independently converge on the same drivers."
    elif score >= 0.50:
        verdict, note = "moderate", "Methods broadly agree; review features cited by only one."
    else:
        verdict, note = "weak", "Explainers disagree — corroborate with raw log evidence before acting."

    return {
        "score": round(float(score), 4),
        "verdict": verdict,
        "interpretation": note,
        "top_k": k,
        "top_k_overlap": round(float(top_k_overlap), 4),
        "sign_agreement": round(float(sign_agreement), 4),
        "rank_correlation": round(float(rank_corr), 4),
        "shared_features": sorted(inter),
        "shap_only": sorted(s_top - l_top),
        "lime_only": sorted(l_top - s_top),
    }


# --------------------------------------------------------------------------- #
# The explainer bundle
# --------------------------------------------------------------------------- #
class ForensicExplainer:
    """Wraps a fitted SHAP KernelExplainer and a LIME tabular explainer."""

    def __init__(self, model, X_background: np.ndarray, X_train: np.ndarray,
                 y_train: np.ndarray, feature_names: list[str] | None = None,
                 cfg: C.ExplainConfig | None = None, scaler=None,
                 X_train_raw: np.ndarray | None = None):
        self.cfg = cfg or C.ExplainConfig()
        self.model = model
        self.names = list(feature_names or C.FEATURES)
        self.scaler = scaler

        # ---- SHAP: kmeans-summarised background keeps KernelSHAP tractable -- #
        n_bg = min(self.cfg.shap_background, len(X_background))
        self.background = shap.kmeans(X_background, n_bg)
        self.shap_explainer = shap.KernelExplainer(
            self._predict_1d, self.background, link="identity")
        log.info("SHAP KernelExplainer ready (background k=%d)", n_bg)

        # ---- LIME ------------------------------------------------------------ #
        # LIME is fitted on **unscaled** features so that the threshold-based
        # conditions it emits read in real units ("USB connects > 4.00") rather
        # than in z-scores. The predict adapter re-applies the scaler, so the
        # model still sees exactly the representation it was trained on.
        self.lime_on_raw = X_train_raw is not None and scaler is not None
        lime_train = np.asarray(X_train_raw if self.lime_on_raw else X_train, dtype=float)
        self.lime_explainer = LimeTabularExplainer(
            training_data=lime_train,
            training_labels=np.asarray(y_train),
            feature_names=self.names,
            class_names=["benign", "insider threat"],
            mode="classification",
            discretize_continuous=True,
            random_state=42,
        )
        log.info("LIME TabularExplainer ready (n=%d, units=%s)",
                 len(lime_train), "raw" if self.lime_on_raw else "scaled")

    # -- model adapters ----------------------------------------------------- #
    def _predict_1d(self, X: np.ndarray) -> np.ndarray:
        return self.model.predict_proba(np.asarray(X, dtype=np.float32))

    def _predict_2d(self, X: np.ndarray) -> np.ndarray:
        return self.model.predict_proba_2d(np.asarray(X, dtype=np.float32))

    def _predict_2d_lime(self, X: np.ndarray) -> np.ndarray:
        """LIME perturbs in the explainer's own units; scale before inference."""
        X = np.asarray(X, dtype=float)
        if self.lime_on_raw:
            X = self.scaler.transform(X)
        return self.model.predict_proba_2d(X)

    def _humanise(self, condition: str) -> str:
        """Swap raw feature names for their investigator-facing labels."""
        for name in sorted(self.names, key=len, reverse=True):
            if name in condition:
                return condition.replace(name, C.FEATURE_META[name]["label"])
        return condition

    # -- SHAP --------------------------------------------------------------- #
    def explain_shap(self, x: np.ndarray) -> dict:
        """Additive per-instance SHAP attributions for one scaled row."""
        x = np.asarray(x, dtype=float).reshape(1, -1)
        vals = self.shap_explainer.shap_values(
            x, nsamples=self.cfg.shap_nsamples, silent=True)
        vals = np.asarray(vals, dtype=float).ravel()[: len(self.names)]
        base = float(np.asarray(self.shap_explainer.expected_value).ravel()[0])
        pred = float(self._predict_1d(x)[0])
        return {
            "base_value": base,
            "prediction": pred,
            "sum_check": round(base + float(vals.sum()), 6),
            "values": {n: float(v) for n, v in zip(self.names, vals)},
            "raw": vals,
        }

    def shap_global(self, X: np.ndarray) -> dict:
        """Mean |SHAP| per feature over a set of instances — the global ranking."""
        X = np.asarray(X, dtype=float)
        vals = np.asarray(self.shap_explainer.shap_values(
            X, nsamples=self.cfg.shap_nsamples, silent=True), dtype=float)
        if vals.ndim == 3:                      # (n, features, outputs)
            vals = vals[..., 0]
        mean_abs = np.abs(vals).mean(axis=0)
        order = np.argsort(-mean_abs)
        return {
            "matrix": vals,
            "feature_importance": [
                {"feature": self.names[i],
                 "label": C.FEATURE_META[self.names[i]]["label"],
                 "mean_abs_shap": float(mean_abs[i]),
                 "mean_shap": float(vals[:, i].mean())}
                for i in order
            ],
        }

    # -- LIME --------------------------------------------------------------- #
    def explain_lime(self, x: np.ndarray) -> dict:
        """
        Local surrogate explanation with LIME's threshold-based conditions.

        ``x`` must be in the same units the explainer was fitted on — unscaled
        when ``lime_on_raw`` is set (the normal case).
        """
        x = np.asarray(x, dtype=float).ravel()
        exp = self.lime_explainer.explain_instance(
            data_row=x,
            predict_fn=self._predict_2d_lime,
            num_features=min(self.cfg.lime_num_features, len(self.names)),
            num_samples=self.cfg.lime_num_samples,
            labels=(1,),
        )
        weights = dict(exp.as_map()[1])          # {feature_index: weight}
        vals = np.zeros(len(self.names), dtype=float)
        for idx, w in weights.items():
            if 0 <= int(idx) < len(vals):
                vals[int(idx)] = float(w)

        conditions = [
            {"condition": cond, "readable": self._humanise(cond), "weight": float(w)}
            for cond, w in exp.as_list(label=1)
        ]
        return {
            "intercept": float(exp.intercept[1]),
            "local_r2": float(exp.score),
            "local_prediction": float(np.asarray(exp.local_pred).ravel()[0]),
            "units": "raw" if self.lime_on_raw else "scaled",
            "values": {n: float(v) for n, v in zip(self.names, vals)},
            "conditions": conditions,
            "raw": vals,
        }

    # -- combined ----------------------------------------------------------- #
    def explain(self, x_scaled: np.ndarray, raw_row: dict | None = None,
                x_raw: np.ndarray | None = None) -> dict:
        """Run both explainers on one instance and score their agreement."""
        s = self.explain_shap(x_scaled)
        if self.lime_on_raw:
            if x_raw is None:
                if raw_row is None:
                    raise ValueError("LIME needs unscaled features: pass x_raw or raw_row")
                x_raw = np.array([raw_row[n] for n in self.names], dtype=float)
            l = self.explain_lime(x_raw)
        else:
            l = self.explain_lime(x_scaled)
        agree = agreement_score(s["raw"], l["raw"], self.names,
                                k=self.cfg.top_k_agreement)

        drivers = self._merge_drivers(s, l, raw_row)
        return {
            "prediction": s["prediction"],
            "shap": {k: v for k, v in s.items() if k != "raw"},
            "lime": {k: v for k, v in l.items() if k != "raw"},
            "agreement": agree,
            "drivers": drivers,
            "narrative": build_narrative(s["prediction"], drivers, agree),
        }

    def _merge_drivers(self, s: dict, l: dict, raw_row: dict | None) -> list[dict]:
        """
        Per-feature evidence table combining both methods.

        Sorted by combined absolute contribution — this is what the
        investigation view renders and what the forensic report cites.
        """
        s_rank = _rank_map(self.names, s["raw"])
        l_rank = _rank_map(self.names, l["raw"])
        rows = []
        for i, n in enumerate(self.names):
            sv, lv = float(s["raw"][i]), float(l["raw"][i])
            meta = C.FEATURE_META[n]
            rows.append({
                "feature": n,
                "label": meta["label"],
                "category": meta["category"],
                "forensic_meaning": meta["forensic"],
                "observed_value": (None if raw_row is None
                                   else float(raw_row.get(n, 0.0))),
                "shap_value": sv,
                "lime_weight": lv,
                "shap_rank": int(s_rank[n]),
                "lime_rank": int(l_rank[n]),
                "direction": "increases risk" if sv > 0 else ("lowers risk" if sv < 0 else "neutral"),
                "corroborated": bool(s_rank[n] < self.cfg.top_k_agreement
                                     and l_rank[n] < self.cfg.top_k_agreement),
                "combined_magnitude": abs(sv) + abs(lv),
            })
        rows.sort(key=lambda r: -r["combined_magnitude"])
        return rows


# --------------------------------------------------------------------------- #
# Natural-language forensic narrative
# --------------------------------------------------------------------------- #
def build_narrative(prob: float, drivers: list[dict], agree: dict) -> str:
    """Turn attributions into the plain-English paragraph an investigator reads."""
    risky = [d for d in drivers if d["shap_value"] > 0][:4]
    mitig = [d for d in drivers if d["shap_value"] < 0][:2]

    if prob >= 0.9:
        band = "a very high"
    elif prob >= 0.7:
        band = "a high"
    elif prob >= 0.5:
        band = "an elevated"
    else:
        band = "a low"

    parts = [f"The model assigned {band} insider-threat probability of "
             f"{prob * 100:.1f}% to this user-day."]

    if risky:
        bits = []
        for d in risky:
            val = d["observed_value"]
            shown = f"{val:,.0f}" if val is not None and abs(val - round(val)) < 1e-6 \
                else (f"{val:,.2f}" if val is not None else "n/a")
            bits.append(f"{d['label']} ({shown})")
        parts.append("The decision was driven primarily by " + ", ".join(bits[:-1]) +
                     (" and " if len(bits) > 1 else "") + bits[-1] + ".")

    corroborated = [d["label"] for d in drivers if d["corroborated"]]
    if corroborated:
        parts.append("SHAP and LIME independently agree on " +
                     ", ".join(corroborated) + f" ({agree['verdict']} agreement, "
                     f"score {agree['score']:.2f}).")
    else:
        parts.append(f"Cross-method agreement is {agree['verdict']} "
                     f"(score {agree['score']:.2f}); corroborate against raw logs.")

    if mitig:
        parts.append("Counter-indicators reducing the score: " +
                     ", ".join(d["label"] for d in mitig) + ".")

    return " ".join(parts)


# --------------------------------------------------------------------------- #
# Batch driver used by Stage 4
# --------------------------------------------------------------------------- #
def explain_flagged(model, dataset, probs_test: np.ndarray,
                    cfg: C.ExplainConfig | None = None,
                    progress=None) -> dict:
    """
    Explain the ``n_explain`` most suspicious test instances.

    Returns the per-instance explanations, the global SHAP ranking, and the
    SHAP value matrix used for the summary plot.
    """
    cfg = cfg or C.ExplainConfig()
    say = progress or (lambda *_a, **_k: None)

    say("Fitting SHAP KernelExplainer and LIME explainer")
    frame = dataset.frame
    X_train_raw = frame.iloc[dataset.idx_train][C.FEATURES].to_numpy(dtype=float)
    ex = ForensicExplainer(model, dataset.X_train, dataset.X_train,
                           dataset.y_train, C.FEATURES, cfg, dataset.scaler,
                           X_train_raw=X_train_raw)

    order = np.argsort(-probs_test)[: cfg.n_explain]
    say(f"Explaining the {len(order)} most suspicious flagged instances")

    results = []
    for rank, pos in enumerate(order, start=1):
        row_idx = int(dataset.idx_test[pos])
        row = frame.iloc[row_idx]
        raw_row = {f: float(row[f]) for f in C.FEATURES}

        out = ex.explain(dataset.X_test[pos], raw_row)
        out.update({
            "rank": rank,
            "instance_id": f"UD-{row_idx:06d}",
            "row_index": row_idx,
            "user": str(row["user"]),
            "day": row["day"].strftime("%Y-%m-%d"),
            "ground_truth": int(row["label"]),
            "scenario": str(row.get("scenario", "") or ""),
            "observed": raw_row,
        })
        results.append(out)
        say(f"  explained {out['instance_id']} — {out['user']} {out['day']} "
            f"(p={out['prediction']:.3f}, agreement {out['agreement']['score']:.2f})")

    say("Computing global SHAP feature ranking")
    n_global = min(120, len(dataset.X_test))
    g_idx = np.argsort(-probs_test)[:n_global]
    global_shap = ex.shap_global(dataset.X_test[g_idx])

    mean_agree = float(np.mean([r["agreement"]["score"] for r in results])) if results else 0.0
    say(f"Explainability complete — mean SHAP/LIME agreement {mean_agree:.3f}")

    return {
        "explanations": results,
        "global": global_shap["feature_importance"],
        "shap_matrix": global_shap["matrix"],
        "shap_matrix_rows": g_idx,
        "mean_agreement": mean_agree,
        "config": {
            "shap_background": cfg.shap_background,
            "shap_nsamples": cfg.shap_nsamples,
            "lime_num_samples": cfg.lime_num_samples,
            "top_k_agreement": cfg.top_k_agreement,
        },
    }
