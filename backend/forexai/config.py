"""
ForeXAI — central configuration.

Every stage of the pipeline reads its paths, feature contract and
hyper-parameters from here so the four layers stay decoupled.
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from pathlib import Path

# --------------------------------------------------------------------------- #
# Paths
# --------------------------------------------------------------------------- #
BACKEND_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BACKEND_DIR / "data"
RAW_DIR = DATA_DIR / "raw"          # drop real CERT csvs here
ANSWERS_DIR = DATA_DIR / "answers"  # CERT ground-truth answer files
ARTIFACTS_DIR = BACKEND_DIR / "artifacts"
PLOTS_DIR = ARTIFACTS_DIR / "plots"
STATIC_DIR = BACKEND_DIR / "forexai" / "static"     # served files, e.g. the phone check-in page

for _d in (RAW_DIR, ANSWERS_DIR, ARTIFACTS_DIR, PLOTS_DIR):
    _d.mkdir(parents=True, exist_ok=True)

# Artifact filenames -------------------------------------------------------- #
MODEL_PATH = ARTIFACTS_DIR / "model.pt"
SCALER_PATH = ARTIFACTS_DIR / "scaler.joblib"
DATASET_PATH = ARTIFACTS_DIR / "user_days.parquet"
DATASET_CSV = ARTIFACTS_DIR / "user_days.csv"
SPLITS_PATH = ARTIFACTS_DIR / "splits.npz"
META_PATH = ARTIFACTS_DIR / "dataset_meta.json"
METRICS_PATH = ARTIFACTS_DIR / "metrics.json"
DETECTIONS_PATH = ARTIFACTS_DIR / "detections.json"
EXPLANATIONS_PATH = ARTIFACTS_DIR / "explanations.json"
FORENSIC_REPORT_PATH = ARTIFACTS_DIR / "forensic_report.json"
STATUS_PATH = ARTIFACTS_DIR / "pipeline_status.json"
CHECKIN_HTML_PATH = STATIC_DIR / "checkin.html"     # phone check-in page, served at /live/checkin

SHAP_SUMMARY_PLOT = PLOTS_DIR / "shap_summary.png"
ROC_PLOT = PLOTS_DIR / "roc_curve.png"
PR_PLOT = PLOTS_DIR / "pr_curve.png"
HISTORY_PLOT = PLOTS_DIR / "training_history.png"

# --------------------------------------------------------------------------- #
# Feature contract — 14 user-day behavioural features
# --------------------------------------------------------------------------- #
FEATURES: list[str] = [
    "logon_count",
    "after_hours_logon_count",
    "weekend_logon_count",
    "distinct_pcs_used",
    "device_connect_count",
    "after_hours_device_count",
    "file_event_count",
    "file_to_removable_count",
    "sensitive_file_count",
    "http_request_count",
    "suspicious_site_visits",
    "email_sent_count",
    "external_email_count",
    "email_attachment_mb",
]

N_FEATURES = len(FEATURES)

#: Human-readable labels + forensic interpretation, surfaced in the UI and in
#: the natural-language narrative of the forensic report.
FEATURE_META: dict[str, dict[str, str]] = {
    "logon_count": {
        "label": "Logon events",
        "category": "Authentication",
        "forensic": "Total workstation logons for the day. Extreme values suggest "
                    "credential sharing or automated access.",
    },
    "after_hours_logon_count": {
        "label": "After-hours logons",
        "category": "Authentication",
        "forensic": "Logons outside 07:00–19:00. A classic precursor to "
                    "unsupervised data collection.",
    },
    "weekend_logon_count": {
        "label": "Weekend logons",
        "category": "Authentication",
        "forensic": "Saturday/Sunday access. Correlates with deliberate avoidance "
                    "of colleague observation.",
    },
    "distinct_pcs_used": {
        "label": "Distinct hosts used",
        "category": "Authentication",
        "forensic": "Number of unique machines authenticated to. Lateral movement "
                    "indicator when it exceeds the user's baseline.",
    },
    "device_connect_count": {
        "label": "USB connects",
        "category": "Removable media",
        "forensic": "Removable-media attach events. The primary physical "
                    "exfiltration channel.",
    },
    "after_hours_device_count": {
        "label": "After-hours USB connects",
        "category": "Removable media",
        "forensic": "Removable media attached outside business hours — high "
                    "evidentiary weight for intentional exfiltration.",
    },
    "file_event_count": {
        "label": "File operations",
        "category": "File activity",
        "forensic": "Volume of file reads/writes/copies observed by the endpoint agent.",
    },
    "file_to_removable_count": {
        "label": "Copies to removable media",
        "category": "File activity",
        "forensic": "Files written from a host to removable media. Direct evidence "
                    "of data egress.",
    },
    "sensitive_file_count": {
        "label": "Sensitive file types",
        "category": "File activity",
        "forensic": "Touches on high-risk extensions (.doc/.pdf/.zip/.exe). "
                    "Distinguishes bulk IP theft from routine work.",
    },
    "http_request_count": {
        "label": "HTTP requests",
        "category": "Web activity",
        "forensic": "Web traffic volume for the day; establishes the browsing baseline.",
    },
    "suspicious_site_visits": {
        "label": "Suspicious site visits",
        "category": "Web activity",
        "forensic": "Visits to job boards, cloud-drop and leak sites. Signals "
                    "intent and imminent departure.",
    },
    "email_sent_count": {
        "label": "Emails sent",
        "category": "Email",
        "forensic": "Outbound message count; the denominator for external-mail ratio.",
    },
    "external_email_count": {
        "label": "External recipients",
        "category": "Email",
        "forensic": "Mail sent to non-corporate domains. Primary network "
                    "exfiltration channel.",
    },
    "email_attachment_mb": {
        "label": "Attachment volume (MB)",
        "category": "Email",
        "forensic": "Total attachment payload emailed out. Quantifies the size of "
                    "a potential data loss event.",
    },
}

# --------------------------------------------------------------------------- #
# Business-hours definition used by the aggregator
# --------------------------------------------------------------------------- #
WORK_START_HOUR = 7
WORK_END_HOUR = 19

SENSITIVE_EXTENSIONS = (".doc", ".docx", ".pdf", ".zip", ".exe", ".dll", ".sql", ".csv")

SUSPICIOUS_DOMAINS = (
    "wikileaks", "job", "career", "monster", "indeed", "linkedin/jobs",
    "dropbox", "mega.nz", "pastebin", "wetransfer", "hotjobs", "simplyhired",
    "lucasbros", "recruit",
)

CORPORATE_DOMAIN = "dtaa.com"


# --------------------------------------------------------------------------- #
# Hyper-parameters
# --------------------------------------------------------------------------- #
@dataclass
class TrainConfig:
    """Stage-2 hyper-parameters (DNN 128 -> 64 -> 32 -> 1)."""
    hidden: tuple[int, ...] = (128, 64, 32)
    dropout: float = 0.30
    lr: float = 1e-3
    weight_decay: float = 1e-5
    batch_size: int = 256
    epochs: int = 120
    patience: int = 15           # early stopping on validation AUC
    seed: int = 42
    val_size: float = 0.15
    test_size: float = 0.20


@dataclass
class ExplainConfig:
    """Stage-3 hyper-parameters."""
    n_explain: int = 12          # most-suspicious flagged instances to explain
    shap_background: int = 60    # kmeans-summarised background set size
    shap_nsamples: int = 400     # KernelExplainer coalition samples
    lime_num_samples: int = 2000
    lime_num_features: int = 14
    top_k_agreement: int = 5     # top-k overlap used for the agreement score


@dataclass
class SyntheticConfig:
    """Fallback CERT-like generator."""
    n_users: int = 260
    n_days: int = 160
    n_insiders: int = 22
    start_date: str = "2010-01-04"
    seed: int = 7


@dataclass
class PipelineConfig:
    train: TrainConfig = field(default_factory=TrainConfig)
    explain: ExplainConfig = field(default_factory=ExplainConfig)
    synthetic: SyntheticConfig = field(default_factory=SyntheticConfig)
    #: probability above which a user-day is escalated to the investigation queue
    decision_threshold: float = 0.50

    def to_dict(self) -> dict:
        return asdict(self)


DEFAULT_CONFIG = PipelineConfig()
