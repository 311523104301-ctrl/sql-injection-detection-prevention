import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
ML_DIR = BASE_DIR / "ml"
REPORT_DIR = BASE_DIR / "reports"

DATA_DIR.mkdir(exist_ok=True)
ML_DIR.mkdir(exist_ok=True)
REPORT_DIR.mkdir(exist_ok=True)

DB_PATH = DATA_DIR / "security.db"
MODEL_PATH = ML_DIR / "sqli_model.joblib"
MODEL_METADATA_PATH = ML_DIR / "model_metadata.json"

SECRET_KEY = os.environ.get("FLASK_SECRET_KEY", "dev-only-change-this-secret-key")

# Demo configuration. Production deployments should use a real WAF/reverse proxy,
# HTTPS, secure cookies, a production database, and a production WSGI server.
RATE_LIMIT_MAX_REQUESTS = 60
RATE_LIMIT_WINDOW_SECONDS = 60

ML_HIGH_THRESHOLD = 0.75
ML_MEDIUM_THRESHOLD = 0.50
ANOMALY_THRESHOLD = -0.10
