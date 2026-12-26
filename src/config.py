"""Central configuration for the Intelligent Cyber Threat Detection & SDN Mitigation System."""

from pathlib import Path
import os

PROJECT_ROOT = Path(__file__).resolve().parent.parent

DATA_DIR = PROJECT_ROOT / "data"
RAW_DATA_DIR = DATA_DIR / "raw"
PROCESSED_DATA_DIR = DATA_DIR / "processed"
ARTIFACTS_DIR = PROJECT_ROOT / "artifacts"
REPORTS_DIR = PROJECT_ROOT / "experiments" / "reports"
PLOTS_DIR = PROJECT_ROOT / "experiments" / "plots"
PCAP_DIR = PROJECT_ROOT / "pcaps"
LOGS_DIR = PROJECT_ROOT / "logs"

# Ensure key runtime directories exist
for _dir in (
    RAW_DATA_DIR,
    PROCESSED_DATA_DIR,
    ARTIFACTS_DIR,
    REPORTS_DIR,
    PLOTS_DIR,
    PCAP_DIR,
    LOGS_DIR,
):
    _dir.mkdir(parents=True, exist_ok=True)

# Saved artifact paths
MODEL_PATH = ARTIFACTS_DIR / "cnn_lstm_model.pt"
SCALER_PATH = ARTIFACTS_DIR / "feature_scaler.joblib"
LABEL_ENCODER_PATH = ARTIFACTS_DIR / "label_encoder.joblib"
SELECTED_FEATURES_PATH = ARTIFACTS_DIR / "selected_features.json"
PREPROCESSING_CONFIG_PATH = ARTIFACTS_DIR / "preprocessing_config.json"
EVALUATION_REPORT_PATH = REPORTS_DIR / "model_evaluation.json"
TELEMETRY_DB_PATH = LOGS_DIR / "telemetry.db"

# Dataset & Preprocessing defaults (optimized for 16 GB RAM)
RANDOM_STATE = 42
TRAIN_RATIO = 0.70
VAL_RATIO = 0.15
TEST_RATIO = 0.15
TOP_K_FEATURES = 30
SEQUENCE_LENGTH = 5  # Temporal window of consecutive flows per endpoint-pair / time bucket
SMOTE_MAX_SAMPLES_PER_CLASS = 50000  # Cap majority/minority resampling to stay memory-safe on 16GB RAM

# Core CICIDS2017 flow features prioritized if present & ranked high
PRIORITY_TRAFFIC_FEATURES = [
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Packet Length Mean",
    "Packet Length Std",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Fwd Packet Length Mean",
    "Bwd Packet Length Mean",
    "SYN Flag Count",
    "ACK Flag Count",
]

# SDN Controller & Mitigation REST API settings
RYU_HOST = os.getenv("RYU_HOST", "127.0.0.1")
RYU_REST_PORT = int(os.getenv("RYU_REST_PORT", "8080"))
RYU_OF_PORT = int(os.getenv("RYU_OF_PORT", "6653"))
MITIGATION_BASE_URL = f"http://{RYU_HOST}:{RYU_REST_PORT}"

# Mitigation safety parameters
DEFAULT_DROP_IDLE_TIMEOUT = 60
DEFAULT_DROP_HARD_TIMEOUT = 120
DEFAULT_DROP_PRIORITY = 100
CONFIDENCE_THRESHOLD = 0.65
# Lower held-out F1 on CICIDS2017 Web Attack sub-classes warrants a stricter auto-block gate
# to prevent false-positive blocking of legitimate HTTP traffic due to OS TCP-window shift.
WEB_ATTACK_MITIGATION_THRESHOLD = 0.96
PROTECTED_IPS = {"10.0.0.100"}  # e.g., legitimate target server or controller-side gateway never globally blocked
