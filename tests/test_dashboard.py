"""Regression tests: every dashboard page must render without an exception."""
from pathlib import Path

import pytest
import streamlit as st
from streamlit.testing.v1 import AppTest

from app.core import config

DASHBOARD = str(Path(__file__).resolve().parents[1] / "dashboard.py")
PAGES = [
    "Overview",
    "Alerts",
    "Incidents",
    "Threat Intelligence",
    "Detection Engineering",
    "Incident Response Playbooks",
    "SOC Alert Correlation",
    "IOC Reputation Engine",
    "External Threat Intelligence",
    "Audit log",
    "About",
]


@pytest.fixture()
def app(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DATABASE_URL", f"sqlite:///{tmp_path / 'dash.db'}")
    st.cache_resource.clear()
    return AppTest.from_file(DASHBOARD, default_timeout=90).run()


def test_dashboard_starts_without_errors(app):
    assert not app.exception and not app.error


@pytest.mark.parametrize("page", PAGES)
def test_every_page_renders(app, page):
    app.sidebar.radio[0].set_value(page).run()
    assert not app.exception, [e.value for e in app.exception]


def test_overview_shows_the_loaded_alerts(app):
    assert app.metric[0].label == "Total alerts" and int(app.metric[0].value) > 0


def test_threat_page_handles_every_alert(app):
    app.sidebar.radio[0].set_value("Threat Intelligence").run()
    for option in app.selectbox[0].options:
        app.selectbox[0].set_value(option).run()
        assert not app.exception, option


def test_alert_filters_work_for_every_source(app):
    app.sidebar.radio[0].set_value("Alerts").run()
    for source in app.selectbox[0].options:
        app.selectbox[0].set_value(source).run()
        assert not app.exception, source
