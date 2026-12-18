# SOC Incident Response Automation

[🚀 Live Demo](https://soc-incident-response-automation-n7jemuehb8o3kolasnlud8.streamlit.app)

A beginner-friendly SOC portfolio project for collecting and reviewing **synthetic security alerts**.

> **Current verified source status:** The uploaded repository contains the Phase 2 alert-ingestion foundation plus a Phase 5 read-only Streamlit dashboard. The Phase 3 incident-management API/workflow was not present in the uploaded ZIP. The dashboard therefore shows incident records only if they already exist in the configured database; it does not invent incidents.

## Features currently present

- Six alert adapters: Linux Authentication, Windows Security, Phishing, AWS CloudTrail, Network and Manual.
- Alert normalization and validation.
- Deterministic alert fingerprints for duplicate detection.
- Synthetic sample data and malformed-input examples.
- Audit events for alert ingestion.
- SQLite persistence.
- **Phase 5 dashboard:** alert overview, source charts, incident queue (when incident rows exist), audit log and raw payload inspection.

## Technology

Python, FastAPI, SQLAlchemy, SQLite, Streamlit and Pandas.

## macOS setup

From the repository root:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements-dev.txt
```

## Load synthetic data

```bash
python -m scripts.load_synthetic
```

The loader is designed to be idempotent. It uses synthetic training records only.

## Start the API

```bash
uvicorn app.main:app --reload
```

- Health check: http://127.0.0.1:8000/health
- Interactive API docs: http://127.0.0.1:8000/docs

The API in the uploaded source currently exposes only the health endpoint. Alert ingestion is implemented as a service, but a corresponding HTTP route was not present in the uploaded `app/main.py`.

## Start the Streamlit dashboard

Open a **second Terminal tab/window**, go to the repository root, activate the virtual environment, and run:

```bash
streamlit run dashboard.py
```

Streamlit will print a local URL, usually http://localhost:8501.

The dashboard reads the same SQLite database configured by `SOC_DATABASE_URL` (default `sqlite:///./soc.db`). Start it from the repository root so the relative default database path resolves consistently.

### Dashboard pages

- **Overview:** alert/incident metrics, alerts by source and latest alerts.
- **Alerts:** filter alerts by source and inspect the raw payload.
- **Incidents:** filter existing incident records by severity and status.
- **Audit log:** review recorded audit events.
- **About:** scope and safety limitations.

The dashboard is read-only. It does not create or modify incidents, evidence, notes or escalations.

## Run tests

```bash
pytest -v
```

Do not report the test suite as passing until this command has completed successfully in your environment.

## Project safety and limitations

- Synthetic data only. Do not upload real company logs or personal information.
- Response actions are simulated; the project does not block IPs, disable accounts or isolate devices.
- Missing source fields remain empty; the project must not guess missing facts.
- The SQLite audit triggers block ordinary UPDATE and DELETE operations on the audit table, but direct access to the database file is not tamper-proof.
- The uploaded source defines Incident, Evidence, Note and Escalation models, but the Phase 3 workflow/API implementation was not included in this ZIP.
- The current FastAPI app has only `/health`; the dashboard reads the database directly.
- Authentication and role-based access control are not implemented. Do not expose this local training app publicly with sensitive data.

## Suggested next work

1. Complete and test Phase 3 incident lifecycle APIs.
2. Connect dashboard incident actions to authenticated API endpoints.
3. Add role-based access control and stronger audit integrity.
4. Add MITRE ATT&CK reference data with source/version tracking.
5. Add CI with automated tests and linting.
6. Deploy only after security controls and configuration are reviewed.


## Phase 6 – Threat Intelligence

See [PHASE6_SETUP.md](PHASE6_SETUP.md) for setup and limitations. This phase adds offline IOC extraction, explainable heuristic triage, and low-confidence keyword-based ATT&CK hypotheses. No external reputation API is called.
