"""
ForeXAI — Stage 1: Data Layer.

Ingests raw CERT Insider Threat logs (logon.csv, device.csv, http.csv,
email.csv, file.csv) and aggregates event-level records into **user-day
behavioural vectors** of 14 features.  Ground-truth insider labels are joined
in from ``data/answers/``.

If real CERT files are absent, a synthetic CERT-like generator produces
event logs with the same schema so the pipeline always runs end to end.

Output: scaled train / validation / test splits plus the un-scaled frame that
the forensic layer quotes raw evidence values from.
"""
from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

from . import config as C

log = logging.getLogger("forexai.data")

RAW_FILES = ("logon", "device", "http", "email", "file")


# --------------------------------------------------------------------------- #
# Result container
# --------------------------------------------------------------------------- #
@dataclass
class Dataset:
    """Everything downstream stages need from the data layer."""
    frame: pd.DataFrame            # user-day rows: user, day, 14 features, label
    X_train: np.ndarray
    X_val: np.ndarray
    X_test: np.ndarray
    y_train: np.ndarray
    y_val: np.ndarray
    y_test: np.ndarray
    idx_train: np.ndarray          # positional index back into `frame`
    idx_val: np.ndarray
    idx_test: np.ndarray
    scaler: StandardScaler
    source: str                    # "cert" | "synthetic"
    meta: dict

    @property
    def features(self) -> list[str]:
        return C.FEATURES


# --------------------------------------------------------------------------- #
# Raw-log discovery
# --------------------------------------------------------------------------- #
def discover_cert_files(raw_dir: Path = C.RAW_DIR) -> dict[str, Path]:
    """Locate CERT csvs, tolerating release suffixes (e.g. ``logon_r4.2.csv``)."""
    found: dict[str, Path] = {}
    if not raw_dir.exists():
        return found
    for stem in RAW_FILES:
        matches = sorted(raw_dir.glob(f"{stem}*.csv"))
        if matches:
            found[stem] = matches[0]
    return found


def has_real_cert(raw_dir: Path = C.RAW_DIR) -> bool:
    """A logon log is the minimum viable real dataset."""
    return "logon" in discover_cert_files(raw_dir)


# --------------------------------------------------------------------------- #
# Synthetic CERT-like generator (fallback)
# --------------------------------------------------------------------------- #
def _rand_pc(rng: np.random.Generator, pool: list[str], home: str, wander: float) -> str:
    return home if rng.random() > wander else str(rng.choice(pool))


#: Benign personas that deliberately *mimic* insider signatures.  Without them
#: the classes separate perfectly and both the metrics and the explanations
#: become meaningless.  Each entry is (weight, description).
PERSONAS: dict[str, tuple[float, str]] = {
    "standard":    (0.58, "Regular office hours, low USB, mostly internal mail"),
    "night_shift": (0.07, "Routinely works 19:00–03:00 — looks like after-hours access"),
    "field_sales": (0.09, "Heavy external mail with large attachments"),
    "it_admin":    (0.05, "Many distinct hosts, frequent USB, sensitive file types"),
    "researcher":  (0.07, "Very high file volume incl. .zip/.sql, weekend work"),
    "job_seeker":  (0.07, "Browses job boards — leaving, but not stealing"),
    "power_usb":   (0.07, "Legitimate removable-media workflow (media/design team)"),
}


def generate_synthetic_logs(cfg: C.SyntheticConfig | None = None,
                            progress=None) -> dict[str, pd.DataFrame]:
    """
    Produce CERT-schema event logs for ``n_users`` over ``n_days``.

    Insider behaviour follows three of the documented CERT scenarios:

    * ``exfil-removable`` — after-hours logons + USB spike + copies to removable media
    * ``disgruntled``     — job-site browsing, sabotage-style executable activity
    * ``ip-theft-email``  — bulk attachments mailed to personal/external domains

    Two properties make the result a fair benchmark rather than a toy:

    1. Malicious activity is confined to a short window per insider and follows a
       **triangular ramp**, so the first and last malicious days are only
       marginally abnormal — the model has to earn its recall.
    2. A share of *benign* users are drawn from :data:`PERSONAS` that mimic
       insider signatures (night shift, field sales, IT admins, job seekers), so
       the classes genuinely overlap and false positives are possible.
    """
    cfg = cfg or C.SyntheticConfig()
    say = progress or (lambda *_a, **_k: None)
    rng = np.random.default_rng(cfg.seed)

    users = [f"ACM{1000 + i}" for i in range(cfg.n_users)]
    pcs = [f"PC-{2000 + i}" for i in range(cfg.n_users)]
    days = pd.date_range(cfg.start_date, periods=cfg.n_days, freq="D")

    # ---- persona assignment ---------------------------------------------- #
    names = list(PERSONAS)
    weights = np.array([PERSONAS[n][0] for n in names], dtype=float)
    weights /= weights.sum()
    persona = rng.choice(names, size=cfg.n_users, p=weights)

    chattiness = rng.gamma(3.0, 3.0, cfg.n_users)
    browsiness = rng.gamma(4.0, 12.0, cfg.n_users)

    # ---- choose insiders + their malicious windows ------------------------ #
    scenarios = ["exfil-removable", "disgruntled", "ip-theft-email"]
    insider_ids = rng.choice(cfg.n_users, size=cfg.n_insiders, replace=False)
    insiders: dict[str, dict] = {}
    for k, uid in enumerate(insider_ids):
        scen = scenarios[k % len(scenarios)]
        window = int(rng.integers(5, 12))
        start = int(rng.integers(cfg.n_days // 4, cfg.n_days - window - 1))
        insiders[users[uid]] = {
            "scenario": scen,
            "start": days[start],
            "end": days[start + window - 1],
            "window": window,
            # deliberately modest peak intensity: subtle, not cartoonish
            "peak": float(rng.uniform(0.45, 0.95)),
        }

    def _intensity(ins: dict, day: pd.Timestamp) -> float:
        """Triangular ramp across the malicious window (quiet start, quiet end)."""
        w = max(ins["window"] - 1, 1)
        k = int((day - ins["start"]).days)
        tri = 1.0 - abs(2.0 * k / w - 1.0)          # 0 -> 1 -> 0
        return float(max(0.25, ins["peak"] * (0.45 + 0.55 * tri)))

    say(f"Generating {cfg.n_users} users × {cfg.n_days} days "
        f"({cfg.n_insiders} insiders across 3 CERT scenarios)")

    logon, device, http, email, file_ = [], [], [], [], []
    eid = 0
    # Emit ~5 heartbeats so the pipeline view keeps moving during generation.
    step = max(1, cfg.n_users // 5)

    def _ts(day: pd.Timestamp, hour: float) -> str:
        base = day + pd.Timedelta(hours=float(hour))
        return base.strftime("%m/%d/%Y %H:%M:%S")

    for ui, user in enumerate(users):
        if ui and ui % step == 0:
            say(f"  … {ui}/{cfg.n_users} users simulated ({eid:,} events so far)")
        home_pc = pcs[ui]
        ins = insiders.get(user)
        per = str(persona[ui])

        # Persona baselines — these overlap the malicious ranges on purpose.
        base_usb = {"power_usb": 2.4, "it_admin": 1.5, "researcher": 0.5}.get(per, 0.10)
        base_files = {"researcher": 22.0, "it_admin": 8.0, "power_usb": 9.0}.get(per, 3.0)
        base_rem_p = {"power_usb": 0.35, "it_admin": 0.12, "researcher": 0.05}.get(per, 0.01)
        base_ext_p = {"field_sales": 0.62, "standard": 0.10}.get(per, 0.10)
        base_att_p = {"field_sales": 0.60, "researcher": 0.30}.get(per, 0.18)
        base_sus_l = {"job_seeker": 2.2}.get(per, 0.0)
        base_pcs_p = {"it_admin": 0.55}.get(per, 0.04)
        late_p = {"night_shift": 0.88, "researcher": 0.30, "it_admin": 0.25}.get(per, 0.10)
        weekend_p = {"researcher": 0.45, "it_admin": 0.35, "night_shift": 0.30}.get(per, 0.08)

        for day in days:
            weekend = day.dayofweek >= 5
            mal = bool(ins and ins["start"] <= day <= ins["end"])
            scen = ins["scenario"] if mal else None
            I = _intensity(ins, day) if mal else 0.0

            if weekend and rng.random() > (weekend_p if not mal else 0.55):
                continue

            # ---------------- logon / logoff ------------------------------- #
            n_logon = 1 + int(rng.poisson(0.5))
            if mal:
                n_logon += int(rng.poisson(1.1 * I))
            for _ in range(n_logon):
                late = rng.random() < late_p
                if mal and rng.random() < 0.30 + 0.35 * I:
                    hour = rng.uniform(19.2, 23.5) if rng.random() < 0.72 else rng.uniform(1.0, 5.5)
                elif late:
                    hour = rng.uniform(19.0, 23.0) if per == "night_shift" else rng.uniform(19.0, 21.5)
                else:
                    hour = rng.normal(8.6, 1.1)
                hour = float(np.clip(hour, 0.05, 23.9))
                pc = _rand_pc(rng, pcs, home_pc, base_pcs_p + (0.18 * I if mal else 0.0))
                eid += 1
                logon.append((f"{{E{eid}}}", _ts(day, hour), user, pc, "Logon"))
                eid += 1
                logon.append((f"{{E{eid}}}", _ts(day, min(hour + rng.uniform(1, 7), 23.95)),
                              user, pc, "Logoff"))

            # ---------------- device (USB) --------------------------------- #
            n_dev = int(rng.poisson(base_usb))
            if mal and scen == "exfil-removable":
                n_dev += int(rng.poisson(2.6 * I))
            elif mal:
                n_dev += int(rng.poisson(0.5 * I))
            for _ in range(n_dev):
                after = (mal and rng.random() < 0.45 + 0.3 * I) or rng.random() < late_p
                hour = float(rng.uniform(19.5, 23.5)) if after \
                    else float(np.clip(rng.normal(13, 3), 7, 18.5))
                eid += 1
                device.append((f"{{E{eid}}}", _ts(day, hour), user, home_pc, "Connect"))
                eid += 1
                device.append((f"{{E{eid}}}", _ts(day, min(hour + rng.uniform(0.2, 2.0), 23.95)),
                               user, home_pc, "Disconnect"))

            # ---------------- file ----------------------------------------- #
            n_file = max(0, int(rng.poisson(base_files)))
            if mal and scen == "exfil-removable":
                n_file += int(rng.poisson(11.0 * I))
            elif mal and scen == "ip-theft-email":
                n_file += int(rng.poisson(4.5 * I))
            elif mal:
                n_file += int(rng.poisson(2.5 * I))
            rem_p = base_rem_p + (0.45 * I if (mal and scen == "exfil-removable") else 0.0)
            for _ in range(n_file):
                to_rem = rng.random() < rem_p
                if mal and scen == "disgruntled" and rng.random() < 0.5:
                    ext = rng.choice([".exe", ".dll", ".zip"])
                elif mal and rng.random() < 0.55:
                    ext = rng.choice([".doc", ".pdf", ".zip", ".sql", ".csv"])
                elif per == "researcher":
                    ext = rng.choice([".csv", ".sql", ".zip", ".pdf", ".txt"],
                                     p=[0.3, 0.2, 0.2, 0.15, 0.15])
                elif per == "it_admin":
                    ext = rng.choice([".exe", ".dll", ".zip", ".txt"], p=[0.3, 0.25, 0.2, 0.25])
                else:
                    ext = rng.choice([".doc", ".pdf", ".txt", ".jpg", ".xls"],
                                     p=[0.25, 0.2, 0.3, 0.15, 0.10])
                after = (mal and rng.random() < 0.5) or rng.random() < late_p
                hour = float(rng.uniform(19.5, 23.5)) if after \
                    else float(np.clip(rng.normal(12, 3), 7, 18.5))
                eid += 1
                file_.append((f"{{E{eid}}}", _ts(day, hour), user, home_pc,
                              f"{rng.integers(1000, 9999)}{ext}",
                              "TRUE" if to_rem else "FALSE", "FALSE"))

            # ---------------- http ----------------------------------------- #
            n_http = max(0, int(rng.poisson(browsiness[ui])))
            for _ in range(n_http):
                site = rng.choice(["news.com", "wikipedia.org", "intranet.dtaa.com",
                                   "stackoverflow.com", "weather.com"])
                hour = float(np.clip(rng.normal(12, 3.5), 6.5, 20))
                eid += 1
                http.append((f"{{E{eid}}}", _ts(day, hour), user, home_pc,
                             f"http://{site}/{rng.integers(100, 999)}"))

            n_sus = int(rng.poisson(base_sus_l)) if base_sus_l else 0
            if mal and scen == "disgruntled":
                n_sus += int(rng.poisson(3.4 * I))
            elif mal:
                n_sus += int(rng.poisson(1.0 * I))
            elif rng.random() < 0.04:
                n_sus += int(rng.poisson(1.0))
            for _ in range(n_sus):
                site = rng.choice(["jobhuntersbible.com", "monster.com", "indeed.com",
                                   "wikileaks.org", "dropbox.com", "pastebin.com"])
                after = (mal and rng.random() < 0.55) or rng.random() < late_p
                hour = float(rng.uniform(19, 23.5)) if after else float(rng.uniform(9, 18))
                eid += 1
                http.append((f"{{E{eid}}}", _ts(day, hour), user, home_pc,
                             f"http://{site}/{rng.integers(100, 999)}"))

            # ---------------- email ---------------------------------------- #
            n_mail = max(0, int(rng.poisson(chattiness[ui] / 3.0)))
            if mal and scen == "ip-theft-email":
                n_mail += int(rng.poisson(3.0 * I))
            ext_p = min(0.95, base_ext_p + (0.35 * I if (mal and scen == "ip-theft-email") else 0.0))
            for _ in range(n_mail):
                external = rng.random() < ext_p
                dom = rng.choice(["gmail.com", "yahoo.com", "hotmail.com", "aol.com"]) \
                    if external else C.CORPORATE_DOMAIN
                if mal and scen == "ip-theft-email":
                    n_att = int(rng.poisson(0.8 + 1.4 * I))
                else:
                    n_att = int(rng.poisson(base_att_p))
                big = (mal and scen == "ip-theft-email") or per == "field_sales"
                size = int(rng.integers(1_500, 25_000)) + n_att * int(
                    rng.integers(250_000, 3_200_000) if big else rng.integers(20_000, 400_000))
                after = (mal and rng.random() < 0.5) or rng.random() < late_p
                hour = float(rng.uniform(19, 23.5)) if after \
                    else float(np.clip(rng.normal(11, 3), 7, 19))
                eid += 1
                email.append((f"{{E{eid}}}", _ts(day, hour), user, home_pc,
                              f"recipient{rng.integers(1, 400)}@{dom}",
                              f"{user.lower()}@{C.CORPORATE_DOMAIN}", size, n_att))

    logs = {
        "logon": pd.DataFrame(logon, columns=["id", "date", "user", "pc", "activity"]),
        "device": pd.DataFrame(device, columns=["id", "date", "user", "pc", "activity"]),
        "http": pd.DataFrame(http, columns=["id", "date", "user", "pc", "url"]),
        "file": pd.DataFrame(file_, columns=["id", "date", "user", "pc", "filename",
                                             "to_removable_media", "from_removable_media"]),
        "email": pd.DataFrame(email, columns=["id", "date", "user", "pc", "to", "from",
                                              "size", "attachments"]),
    }
    answers = pd.DataFrame(
        [
            {
                "dataset": "synthetic",
                "scenario": v["scenario"],
                "user": u,
                "start": v["start"].strftime("%m/%d/%Y %H:%M:%S"),
                "end": v["end"].strftime("%m/%d/%Y %H:%M:%S"),
            }
            for u, v in insiders.items()
        ]
    )
    logs["_answers"] = answers
    logs["_personas"] = pd.DataFrame({"user": users, "persona": persona})
    log.info("synthetic logs: %s", {k: len(v) for k, v in logs.items()})
    return logs


# --------------------------------------------------------------------------- #
# Loading
# --------------------------------------------------------------------------- #
def _parse_cert_dates(s: pd.Series) -> pd.Series:
    """CERT stamps look like ``01/02/2010 07:11:45``; fall back to inference."""
    out = pd.to_datetime(s, format="%m/%d/%Y %H:%M:%S", errors="coerce")
    if out.isna().mean() > 0.30:
        out = pd.to_datetime(s, errors="coerce", format="mixed")
    return out


def load_logs(raw_dir: Path = C.RAW_DIR,
              synth_cfg: C.SyntheticConfig | None = None,
              progress=None) -> tuple[dict[str, pd.DataFrame], str]:
    """Return ``(logs, source)`` where source is ``"cert"`` or ``"synthetic"``."""
    say = progress or (lambda *_a, **_k: None)
    files = discover_cert_files(raw_dir)
    if "logon" not in files:
        log.warning("no CERT logs in %s — using synthetic CERT-like generator", raw_dir)
        say("No CERT logs found — falling back to the synthetic CERT-like generator")
        return generate_synthetic_logs(synth_cfg, progress=progress), "synthetic"

    log.info("real CERT logs detected: %s", sorted(files))
    say(f"Real CERT logs detected: {', '.join(sorted(files))}")
    logs: dict[str, pd.DataFrame] = {}
    for stem, path in files.items():
        df = pd.read_csv(path, low_memory=False)
        df.columns = [c.strip().lower() for c in df.columns]
        logs[stem] = df
        say(f"  … read {path.name} ({len(df):,} events)")
    return logs, "cert"


def load_answers(answers_dir: Path = C.ANSWERS_DIR,
                 embedded: pd.DataFrame | None = None) -> pd.DataFrame:
    """
    Read CERT ground truth.

    Supports the ``answers/insiders.csv`` manifest (columns: user, start, end,
    scenario) and per-scenario answer files.  Returns a normalised frame with
    ``user | scenario | start | end``.
    """
    frames: list[pd.DataFrame] = []

    if answers_dir.exists():
        for path in sorted(answers_dir.glob("*.csv")):
            try:
                df = pd.read_csv(path, low_memory=False)
            except Exception as exc:                       # pragma: no cover
                log.warning("unreadable answer file %s: %s", path, exc)
                continue
            df.columns = [c.strip().lower() for c in df.columns]
            if "user" not in df.columns:
                # Per-scenario CERT answer files are headerless event dumps;
                # the user id is the 4th comma-separated field.
                try:
                    raw = pd.read_csv(path, header=None, low_memory=False)
                    if raw.shape[1] >= 4:
                        df = pd.DataFrame({"user": raw.iloc[:, 3].astype(str)})
                        df["scenario"] = path.stem
                        df["start"] = pd.NaT
                        df["end"] = pd.NaT
                    else:
                        continue
                except Exception:
                    continue
            keep = df[[c for c in ("user", "scenario", "start", "end", "details")
                       if c in df.columns]].copy()
            if "scenario" not in keep.columns:
                keep["scenario"] = path.stem
            for col in ("start", "end"):
                if col not in keep.columns:
                    keep[col] = pd.NaT
            frames.append(keep[["user", "scenario", "start", "end"]])

    if not frames and embedded is not None:
        frames.append(embedded[["user", "scenario", "start", "end"]].copy())

    if not frames:
        return pd.DataFrame(columns=["user", "scenario", "start", "end"])

    out = pd.concat(frames, ignore_index=True)
    out["user"] = out["user"].astype(str).str.strip()
    for col in ("start", "end"):
        out[col] = _parse_cert_dates(out[col].astype(str))
    return out


# --------------------------------------------------------------------------- #
# Event -> user-day aggregation
# --------------------------------------------------------------------------- #
def _prep(df: pd.DataFrame) -> pd.DataFrame:
    """Attach parsed timestamp, calendar day, hour and weekend/after-hours flags."""
    out = df.copy()
    out.columns = [c.strip().lower() for c in out.columns]
    out["ts"] = _parse_cert_dates(out["date"])
    out = out.dropna(subset=["ts"])
    out["day"] = out["ts"].dt.normalize()
    out["hour"] = out["ts"].dt.hour
    out["user"] = out["user"].astype(str).str.strip()
    out["is_weekend"] = out["ts"].dt.dayofweek >= 5
    out["after_hours"] = (out["hour"] < C.WORK_START_HOUR) | (out["hour"] >= C.WORK_END_HOUR)
    return out


def _agg(df: pd.DataFrame, named: dict) -> pd.DataFrame:
    if df.empty:
        return pd.DataFrame(columns=["user", "day", *named.keys()])
    return df.groupby(["user", "day"], observed=True).agg(**named).reset_index()


def aggregate_user_days(logs: dict[str, pd.DataFrame], progress=None) -> pd.DataFrame:
    """Collapse event-level logs into one row per (user, day) with 14 features."""
    say = progress or (lambda *_a, **_k: None)
    parts: list[pd.DataFrame] = []

    # ---- logon ------------------------------------------------------------ #
    if "logon" in logs and len(logs["logon"]):
        say(f"  … aggregating logon ({len(logs['logon']):,} events)")
        d = _prep(logs["logon"])
        if "activity" in d.columns:
            d = d[d["activity"].astype(str).str.lower().str.startswith("logon")]
        d["_ah"] = d["after_hours"].astype("int64")
        d["_we"] = d["is_weekend"].astype("int64")
        pc_col = "pc" if "pc" in d.columns else None
        named = {"logon_count": ("ts", "size"),
                 "after_hours_logon_count": ("_ah", "sum"),
                 "weekend_logon_count": ("_we", "sum")}
        if pc_col:
            named["distinct_pcs_used"] = (pc_col, "nunique")
        parts.append(_agg(d, named))

    # ---- device (USB) ----------------------------------------------------- #
    if "device" in logs and len(logs["device"]):
        say(f"  … aggregating device ({len(logs['device']):,} events)")
        d = _prep(logs["device"])
        if "activity" in d.columns:
            act = d["activity"].astype(str).str.lower()
            # r4.2 uses Connect/Disconnect; r5.2+ may use file-tree rows.
            if act.str.contains("connect").any():
                d = d[act.str.fullmatch("connect")]
        d["_ah"] = d["after_hours"].astype("int64")
        parts.append(_agg(d, {"device_connect_count": ("ts", "size"),
                              "after_hours_device_count": ("_ah", "sum")}))

    # ---- file ------------------------------------------------------------- #
    if "file" in logs and len(logs["file"]):
        say(f"  … aggregating file ({len(logs['file']):,} events)")
        d = _prep(logs["file"])
        if "to_removable_media" in d.columns:
            d["_rem"] = (d["to_removable_media"].astype(str).str.upper()
                         .isin(("TRUE", "1", "YES", "T"))).astype("int64")
        else:
            # r4.2 has no removable flag: infer from the destination path.
            src = d["filename"].astype(str) if "filename" in d.columns else pd.Series("", index=d.index)
            d["_rem"] = src.str.contains(r"^[R-Z]:|removable|usb", case=False,
                                         regex=True, na=False).astype("int64")
        fn = d["filename"].astype(str).str.lower() if "filename" in d.columns \
            else pd.Series("", index=d.index)
        d["_sens"] = fn.str.endswith(C.SENSITIVE_EXTENSIONS).astype("int64")
        parts.append(_agg(d, {"file_event_count": ("ts", "size"),
                              "file_to_removable_count": ("_rem", "sum"),
                              "sensitive_file_count": ("_sens", "sum")}))

    # ---- http ------------------------------------------------------------- #
    if "http" in logs and len(logs["http"]):
        say(f"  … aggregating http ({len(logs['http']):,} events)")
        d = _prep(logs["http"])
        url = d["url"].astype(str).str.lower() if "url" in d.columns \
            else pd.Series("", index=d.index)
        pattern = "|".join(C.SUSPICIOUS_DOMAINS)
        d["_sus"] = url.str.contains(pattern, regex=True, na=False).astype("int64")
        parts.append(_agg(d, {"http_request_count": ("ts", "size"),
                              "suspicious_site_visits": ("_sus", "sum")}))

    # ---- email ------------------------------------------------------------ #
    if "email" in logs and len(logs["email"]):
        say(f"  … aggregating email ({len(logs['email']):,} events)")
        d = _prep(logs["email"])
        recips = pd.Series("", index=d.index, dtype="object")
        for col in ("to", "cc", "bcc"):
            if col in d.columns:
                recips = recips.str.cat(d[col].astype(str).fillna(""), sep=";")
        recips = recips.str.lower()
        # External = at least one recipient outside the corporate domain.
        n_at = recips.str.count("@")
        n_internal = recips.str.count(C.CORPORATE_DOMAIN.replace(".", r"\."))
        d["_ext"] = ((n_at - n_internal) > 0).astype("int64")
        if "size" in d.columns:
            d["_mb"] = pd.to_numeric(d["size"], errors="coerce").fillna(0) / 1_048_576.0
        else:
            d["_mb"] = 0.0
        if "attachments" in d.columns:
            att = pd.to_numeric(d["attachments"], errors="coerce")
            if att.isna().all():  # r5.2 stores attachment name strings
                att = d["attachments"].astype(str).str.count(";").add(1).where(
                    d["attachments"].astype(str).str.len() > 2, 0)
            d["_mb"] = d["_mb"] * (att.fillna(0) > 0).astype(float)
        parts.append(_agg(d, {"email_sent_count": ("ts", "size"),
                              "external_email_count": ("_ext", "sum"),
                              "email_attachment_mb": ("_mb", "sum")}))

    if not parts:
        raise RuntimeError("no usable event logs — cannot build user-day features")

    frame = parts[0]
    for p in parts[1:]:
        frame = frame.merge(p, on=["user", "day"], how="outer")

    for feat in C.FEATURES:
        if feat not in frame.columns:
            frame[feat] = 0.0
        frame[feat] = pd.to_numeric(frame[feat], errors="coerce").fillna(0.0).astype("float64")

    frame["day"] = pd.to_datetime(frame["day"])
    frame = frame.sort_values(["day", "user"]).reset_index(drop=True)
    return frame[["user", "day", *C.FEATURES]]


def attach_labels(frame: pd.DataFrame, answers: pd.DataFrame) -> pd.DataFrame:
    """
    Join CERT ground truth onto user-days.

    A user-day is labelled malicious (1) when it falls inside that user's
    documented malicious window.  When a window is unavailable (some answer
    files list only event ids) every active day for a flagged user is labelled.
    """
    out = frame.copy()
    out["label"] = 0
    out["scenario"] = ""

    if answers.empty:
        log.warning("no ground truth found — labels will be all-zero")
        return out

    for user, grp in answers.groupby("user"):
        mask_user = out["user"] == user
        if not mask_user.any():
            continue
        for _, row in grp.iterrows():
            start, end = row["start"], row["end"]
            if pd.isna(start) or pd.isna(end):
                mask = mask_user
            else:
                mask = mask_user & out["day"].between(
                    pd.Timestamp(start).normalize(), pd.Timestamp(end).normalize())
            out.loc[mask, "label"] = 1
            out.loc[mask, "scenario"] = str(row.get("scenario", "") or "")

    return out


# --------------------------------------------------------------------------- #
# Splitting + scaling
# --------------------------------------------------------------------------- #
def build_dataset(cfg: C.PipelineConfig | None = None,
                  raw_dir: Path = C.RAW_DIR,
                  progress=None) -> Dataset:
    """Run the whole data layer and return scaled stratified splits."""
    cfg = cfg or C.DEFAULT_CONFIG
    say = progress or (lambda *_a, **_k: None)

    say("Loading raw event logs")
    logs, source = load_logs(raw_dir, cfg.synthetic, progress=say)

    say("Reading ground-truth insider answers")
    answers = load_answers(C.ANSWERS_DIR, embedded=logs.get("_answers"))

    say("Aggregating events into user-day behavioural vectors")
    frame = aggregate_user_days(
        {k: v for k, v in logs.items() if not k.startswith("_")}, progress=say)

    say("Joining insider labels")
    frame = attach_labels(frame, answers)

    y = frame["label"].to_numpy(dtype=np.int64)
    X = frame[C.FEATURES].to_numpy(dtype=np.float64)
    idx = np.arange(len(frame))

    if y.sum() < 6:
        raise RuntimeError(
            f"only {int(y.sum())} malicious user-days found — check data/answers/")

    say("Creating stratified train / validation / test splits")
    tc = cfg.train
    idx_tr, idx_te = train_test_split(
        idx, test_size=tc.test_size, random_state=tc.seed, stratify=y)
    val_frac = tc.val_size / (1.0 - tc.test_size)
    idx_tr, idx_va = train_test_split(
        idx_tr, test_size=val_frac, random_state=tc.seed, stratify=y[idx_tr])

    say("Fitting StandardScaler on the training split only")
    scaler = StandardScaler().fit(X[idx_tr])
    Xs = scaler.transform(X)

    n_users = int(frame["user"].nunique())
    meta = {
        "source": source,
        "n_user_days": int(len(frame)),
        "n_users": n_users,
        "n_days": int(frame["day"].nunique()),
        "date_start": frame["day"].min().strftime("%Y-%m-%d"),
        "date_end": frame["day"].max().strftime("%Y-%m-%d"),
        "n_features": C.N_FEATURES,
        "features": C.FEATURES,
        "n_malicious_user_days": int(y.sum()),
        "n_insiders": int(frame.loc[frame["label"] == 1, "user"].nunique()),
        "malicious_rate": float(y.mean()),
        "scenarios": sorted(x for x in frame.loc[frame["label"] == 1, "scenario"].unique() if x),
        "split_sizes": {"train": int(len(idx_tr)), "val": int(len(idx_va)),
                        "test": int(len(idx_te))},
        "raw_event_counts": {k: int(len(v)) for k, v in logs.items() if not k.startswith("_")},
    }

    C.META_PATH.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    frame.to_csv(C.DATASET_CSV, index=False)

    say(f"Data layer complete — {len(frame):,} user-days, "
        f"{int(y.sum())} malicious ({y.mean() * 100:.2f}%)")

    return Dataset(
        frame=frame,
        X_train=Xs[idx_tr], X_val=Xs[idx_va], X_test=Xs[idx_te],
        y_train=y[idx_tr], y_val=y[idx_va], y_test=y[idx_te],
        idx_train=idx_tr, idx_val=idx_va, idx_test=idx_te,
        scaler=scaler, source=source, meta=meta,
    )


if __name__ == "__main__":  # pragma: no cover
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    ds = build_dataset(progress=lambda m: print("  ·", m))
    print(json.dumps(ds.meta, indent=2))
