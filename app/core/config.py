"""Settings come from environment variables, with safe local defaults."""
import os

DATABASE_URL = os.environ.get("SOC_DATABASE_URL", "sqlite:///./soc.db")
API_URL = os.environ.get("SOC_API_URL", "http://127.0.0.1:8000")
MAX_UPLOAD_BYTES = int(os.environ.get("SOC_MAX_UPLOAD_BYTES", str(1024 * 1024)))
