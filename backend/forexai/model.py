"""
ForeXAI — Stage 2: Model Layer.

A feed-forward deep neural network (128 -> 64 -> 32 -> 1) with BatchNorm and
Dropout on every hidden block and a sigmoid output.  Because insider-days are a
small minority class, training minimises a **class-weighted binary
cross-entropy** and stops early on **validation ROC-AUC** rather than loss.

Output: a trained classifier plus per-instance threat probabilities.
"""
from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field

import joblib
import numpy as np
import torch
import torch.nn as nn
from sklearn.metrics import average_precision_score, roc_auc_score

from . import config as C

log = logging.getLogger("forexai.model")

DEVICE = torch.device("cuda" if torch.cuda.is_available() else "cpu")


# --------------------------------------------------------------------------- #
# Network
# --------------------------------------------------------------------------- #
class ThreatDNN(nn.Module):
    """
    Deep neural network for insider-threat scoring.

    ``in_features -> 128 -> 64 -> 32 -> 1``.  Each hidden block is
    ``Linear -> BatchNorm1d -> ReLU -> Dropout``.  The head emits a single
    logit; ``sigmoid`` is applied in :meth:`predict_proba` so training can use
    the numerically stable ``BCEWithLogitsLoss``.
    """

    def __init__(self, in_features: int = C.N_FEATURES,
                 hidden: tuple[int, ...] = (128, 64, 32),
                 dropout: float = 0.30) -> None:
        super().__init__()
        layers: list[nn.Module] = []
        prev = in_features
        for h in hidden:
            layers += [nn.Linear(prev, h), nn.BatchNorm1d(h), nn.ReLU(), nn.Dropout(dropout)]
            prev = h
        layers.append(nn.Linear(prev, 1))
        self.net = nn.Sequential(*layers)
        self.in_features = in_features
        self.hidden = tuple(hidden)
        self.dropout = dropout

    def forward(self, x: torch.Tensor) -> torch.Tensor:      # -> logits (N,)
        return self.net(x).squeeze(-1)

    # -- inference helpers -------------------------------------------------- #
    @torch.no_grad()
    def predict_proba(self, X: np.ndarray, batch: int = 4096) -> np.ndarray:
        """Threat probability per row. Accepts scaled features, returns ``(N,)``."""
        self.eval()
        X = np.asarray(X, dtype=np.float32)
        if X.ndim == 1:
            X = X.reshape(1, -1)
        out: list[np.ndarray] = []
        for i in range(0, len(X), batch):
            t = torch.from_numpy(X[i:i + batch]).to(DEVICE)
            out.append(torch.sigmoid(self(t)).cpu().numpy())
        return np.concatenate(out) if out else np.zeros(0, dtype=np.float32)

    def predict_proba_2d(self, X: np.ndarray) -> np.ndarray:
        """``(N, 2)`` ``[P(benign), P(threat)]`` — the shape LIME expects."""
        p = self.predict_proba(X).reshape(-1, 1)
        return np.hstack([1.0 - p, p])

    def architecture(self) -> dict:
        total = sum(p.numel() for p in self.parameters())
        return {
            "layers": [self.in_features, *self.hidden, 1],
            "hidden_activation": "ReLU",
            "normalisation": "BatchNorm1d",
            "dropout": self.dropout,
            "output_activation": "Sigmoid",
            "trainable_parameters": int(total),
        }


# --------------------------------------------------------------------------- #
# Training
# --------------------------------------------------------------------------- #
@dataclass
class TrainResult:
    model: ThreatDNN
    history: list[dict] = field(default_factory=list)
    best_epoch: int = 0
    best_val_auc: float = 0.0
    pos_weight: float = 1.0
    stopped_early: bool = False
    epochs_run: int = 0

    def to_dict(self) -> dict:
        return {
            "architecture": self.model.architecture(),
            "history": self.history,
            "best_epoch": self.best_epoch,
            "best_val_auc": self.best_val_auc,
            "pos_weight": self.pos_weight,
            "stopped_early": self.stopped_early,
            "epochs_run": self.epochs_run,
            "device": str(DEVICE),
            "loss": "class-weighted BCEWithLogits",
            "optimizer": "Adam",
            "early_stopping_monitor": "val_roc_auc",
        }


def train_model(X_train: np.ndarray, y_train: np.ndarray,
                X_val: np.ndarray, y_val: np.ndarray,
                cfg: C.TrainConfig | None = None,
                progress=None) -> TrainResult:
    """Train the DNN with class-weighted BCE and early stopping on val AUC."""
    cfg = cfg or C.TrainConfig()
    say = progress or (lambda *_a, **_k: None)

    torch.manual_seed(cfg.seed)
    np.random.seed(cfg.seed)

    Xtr = torch.from_numpy(np.asarray(X_train, dtype=np.float32))
    ytr = torch.from_numpy(np.asarray(y_train, dtype=np.float32))
    Xva = np.asarray(X_val, dtype=np.float32)
    yva = np.asarray(y_val, dtype=np.int64)

    n_pos = float(ytr.sum().item())
    n_neg = float(len(ytr) - n_pos)
    pos_weight = max(n_neg / max(n_pos, 1.0), 1.0)
    say(f"Class imbalance {int(n_neg)}:{int(n_pos)} — pos_weight={pos_weight:.1f}")

    model = ThreatDNN(in_features=Xtr.shape[1], hidden=cfg.hidden,
                      dropout=cfg.dropout).to(DEVICE)
    criterion = nn.BCEWithLogitsLoss(
        pos_weight=torch.tensor(pos_weight, dtype=torch.float32, device=DEVICE))
    opt = torch.optim.Adam(model.parameters(), lr=cfg.lr, weight_decay=cfg.weight_decay)
    sched = torch.optim.lr_scheduler.ReduceLROnPlateau(opt, mode="max", factor=0.5, patience=6)

    ds = torch.utils.data.TensorDataset(Xtr, ytr)
    loader = torch.utils.data.DataLoader(ds, batch_size=cfg.batch_size, shuffle=True,
                                         drop_last=len(ds) > cfg.batch_size)

    history: list[dict] = []
    best_auc, best_state, best_epoch, bad = -1.0, None, 0, 0
    stopped_early = False

    say(f"Training DNN {list(model.architecture()['layers'])} on {DEVICE}")
    for epoch in range(1, cfg.epochs + 1):
        model.train()
        running, seen = 0.0, 0
        for xb, yb in loader:
            xb, yb = xb.to(DEVICE), yb.to(DEVICE)
            opt.zero_grad(set_to_none=True)
            loss = criterion(model(xb), yb)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 5.0)
            opt.step()
            running += loss.item() * len(xb)
            seen += len(xb)
        train_loss = running / max(seen, 1)

        # ---- validation ---------------------------------------------------- #
        p_val = model.predict_proba(Xva)
        with torch.no_grad():
            v_logit = torch.from_numpy(
                np.log(np.clip(p_val, 1e-7, 1 - 1e-7) / (1 - np.clip(p_val, 1e-7, 1 - 1e-7)))
            ).float().to(DEVICE)
            val_loss = criterion(v_logit,
                                 torch.from_numpy(yva.astype(np.float32)).to(DEVICE)).item()
        val_auc = float(roc_auc_score(yva, p_val)) if len(np.unique(yva)) > 1 else 0.5
        val_ap = float(average_precision_score(yva, p_val)) if len(np.unique(yva)) > 1 else 0.0

        history.append({"epoch": epoch, "train_loss": round(train_loss, 5),
                        "val_loss": round(val_loss, 5), "val_auc": round(val_auc, 5),
                        "val_ap": round(val_ap, 5),
                        "lr": opt.param_groups[0]["lr"]})
        sched.step(val_auc)

        if val_auc > best_auc + 1e-5:
            best_auc, best_epoch, bad = val_auc, epoch, 0
            best_state = {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}
        else:
            bad += 1

        if epoch % 10 == 0 or epoch == 1:
            say(f"epoch {epoch:>3}/{cfg.epochs}  loss={train_loss:.4f}  "
                f"val_auc={val_auc:.4f}  val_ap={val_ap:.4f}")

        if bad >= cfg.patience:
            stopped_early = True
            say(f"Early stopping at epoch {epoch} — best val AUC {best_auc:.4f} "
                f"(epoch {best_epoch})")
            break

    if best_state is not None:
        model.load_state_dict(best_state)

    say(f"Training complete — best validation ROC-AUC {best_auc:.4f}")
    return TrainResult(model=model, history=history, best_epoch=best_epoch,
                       best_val_auc=float(best_auc), pos_weight=float(pos_weight),
                       stopped_early=stopped_early, epochs_run=len(history))


# --------------------------------------------------------------------------- #
# Operating point
# --------------------------------------------------------------------------- #
def select_threshold(y_val: np.ndarray, p_val: np.ndarray,
                     beta: float = 2.0) -> dict:
    """
    Choose the decision threshold on the **validation** split.

    Class-weighted BCE deliberately inflates positive scores, so 0.5 is not a
    meaningful operating point.  Forensic triage prefers recall — an insider
    missed is far costlier than an analyst-hour spent clearing a false
    positive — so the default maximises F-beta with ``beta=2``.

    Returns the chosen threshold plus two reference points (best-F1 and the
    lowest threshold reaching 90% precision) so the UI can offer alternatives.
    """
    y = np.asarray(y_val).astype(int)
    p = np.asarray(p_val, dtype=float)
    grid = np.unique(np.round(np.linspace(0.01, 0.999, 400), 4))

    def _stats(th: float) -> dict:
        pred = (p >= th).astype(int)
        tp = int(((pred == 1) & (y == 1)).sum())
        fp = int(((pred == 1) & (y == 0)).sum())
        fn = int(((pred == 0) & (y == 1)).sum())
        prec = tp / (tp + fp) if tp + fp else 0.0
        rec = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
        b2 = beta ** 2
        fb = ((1 + b2) * prec * rec / (b2 * prec + rec)) if (b2 * prec + rec) else 0.0
        return {"threshold": float(th), "precision": prec, "recall": rec,
                "f1": f1, "fbeta": fb, "tp": tp, "fp": fp, "fn": fn}

    stats = [_stats(t) for t in grid]
    best_fb = max(stats, key=lambda s: (s["fbeta"], s["recall"]))
    best_f1 = max(stats, key=lambda s: (s["f1"], s["recall"]))
    hi_prec = next((s for s in stats if s["precision"] >= 0.90 and s["tp"] > 0), None)

    return {
        "selected": best_fb["threshold"],
        "criterion": f"max F{beta:g} on validation split",
        "beta": beta,
        "at_selected": best_fb,
        "best_f1": best_f1,
        "high_precision": hi_prec,
    }


# --------------------------------------------------------------------------- #
# Persistence
# --------------------------------------------------------------------------- #
def save_model(model: ThreatDNN, scaler, path=C.MODEL_PATH,
               scaler_path=C.SCALER_PATH) -> None:
    torch.save({"state_dict": model.state_dict(),
                "in_features": model.in_features,
                "hidden": list(model.hidden),
                "dropout": model.dropout}, path)
    joblib.dump(scaler, scaler_path)
    log.info("saved model -> %s", path)


def load_model(path=C.MODEL_PATH, scaler_path=C.SCALER_PATH):
    """Return ``(model, scaler)`` restored from disk, both ready for inference."""
    if not path.exists():
        raise FileNotFoundError(f"no trained model at {path} — run the pipeline first")
    ckpt = torch.load(path, map_location=DEVICE, weights_only=True)
    model = ThreatDNN(in_features=ckpt["in_features"],
                      hidden=tuple(ckpt["hidden"]),
                      dropout=ckpt["dropout"]).to(DEVICE)
    model.load_state_dict(ckpt["state_dict"])
    model.eval()
    scaler = joblib.load(scaler_path) if scaler_path.exists() else None
    return model, scaler


if __name__ == "__main__":  # pragma: no cover
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    from .data_preprocessing import build_dataset

    ds = build_dataset(progress=lambda m: print("  ·", m))
    res = train_model(ds.X_train, ds.y_train, ds.X_val, ds.y_val,
                      progress=lambda m: print("  ·", m))
    p = res.model.predict_proba(ds.X_test)
    print("test AUC", roc_auc_score(ds.y_test, p))
    print(json.dumps(res.model.architecture(), indent=2))
