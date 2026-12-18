import importlib

from fastapi.testclient import TestClient

from app.core import config
from app.main import app


def test_health_endpoint():
    r = TestClient(app).get("/health")
    assert r.status_code == 200 and r.json() == {"status": "ok"}


def test_all_dependencies_import():
    for name in ["fastapi", "sqlalchemy", "pydantic", "streamlit", "pandas",
                 "yaml", "python_multipart", "reportlab", "requests"]:
        importlib.import_module(name)


def test_config_defaults():
    assert config.DATABASE_URL.startswith("sqlite:///")
    assert config.MAX_UPLOAD_BYTES == 1024 * 1024
