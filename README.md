# SOC Incident Response Automation

[🚀 Live Demo](https://soc-incident-response-automation-3wsk6ryahazp7mq37zraro.streamlit.app)

A practical Security Operations Center (SOC) portfolio project built to demonstrate alert monitoring, threat intelligence analysis, detection engineering, and simulated incident response workflows.

**Project status:** Phases 1–11 completed. Built with Python, FastAPI, Streamlit, SQLite, SQLAlchemy, and Pandas.

## Features

### Phase 1–2: Alert Ingestion and Normalization
- Multiple synthetic alert sources: Linux Authentication, Windows Security, Phishing, AWS CloudTrail, Network, and Manual.
- Alert normalization and input validation.
- Deterministic fingerprints for duplicate detection.
- SQLite persistence and ingestion audit events.

### Phase 3–4: Incident Management Foundation
- Incident-related data models and supporting project foundations.
- Incident records can be displayed when available in the configured database.

### Phase 5: SOC Operations Dashboard
- Operations overview and alert metrics.
- Alert filtering and raw payload inspection.
- Incident queue and severity/status views.
- Audit log visibility.

### Phase 6: Threat Intelligence
- Offline IOC extraction for IP addresses, domains, URLs, and file hashes.
- Explainable heuristic risk scoring.
- Tentative keyword-based MITRE ATT&CK hypotheses.
- No external reputation API is required.

### Phase 7: Detection Engineering
- JSON-based detection rules.
- Synthetic security telemetry.
- Threshold-based detection logic.
- Detection results and filtering in the dashboard.
- Broad MITRE tactic/category hypotheses.

### Phase 8: Incident Response Playbooks
- Sample incident classification for brute-force, phishing, malware, and suspicious-login scenarios.
- Recommended response actions.
- Severity and risk scoring.
- Analyst approval or rejection workflow.
- Decision history and playbook audit trail.
- Simulation-only response actions; no real containment is performed.

### Phase 9: SOC Alert Correlation and Threat Hunting

- Correlates authentication events using source IP addresses.
- Detects repeated failed login attempts within a configurable time window.
- Detects failed logins followed by successful authentication.
- Generates explainable heuristic risk scores and severity labels.
- Displays correlated evidence and chronological investigation timelines.
- Integrates with the existing Streamlit SOC dashboard.
- Uses stored synthetic alerts; no live threat containment is performed.


### Phase 10: IOC Reputation Engine

- Validates and normalizes IP addresses, domains, URLs, and file hashes.
- Enriches indicators using a local JSON training feed.
- Supports manual IOC investigation and alert-based enrichment.
- Provides SIMULATED_MATCH, NOT_IN_LOCAL_FEED, and INVALID_INDICATOR statuses.
- Displays confidence, source, description, and indicator fingerprints.
- Unknown indicators are not automatically classified as benign.
- No external reputation APIs or API keys are used in this phase.

## Technology Stack

- Python
- FastAPI
- Streamlit
- SQLite
- SQLAlchemy
- Pandas
- Pytest
- JSON-based detection rules and playbooks

## Project Structure

```text
SOC-Incident-Response-Automation/
├── app/
├── data/
├── detections/
├── docs/
├── playbooks/
├── scripts/
├── tests/
├── ui/
├── dashboard.py
├── dashboard_phase7.py
├── dashboard_phase8.py
├── requirements.txt
├── requirements-dev.txt
└── README.md
```

## macOS Setup

Open Terminal and move into the project directory:

```bash
cd SOC-Incident-Response-Automation
```

Create and activate a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install dependencies:

```bash
python -m pip install --upgrade pip
python -m pip install -r requirements-dev.txt
```

## Load Synthetic Data

```bash
python -m scripts.load_synthetic
```

The project uses synthetic training data. Do not upload real company logs or personal information.

## Run the FastAPI Service

```bash
python -m uvicorn app.main:app --reload
```

- Health endpoint: http://127.0.0.1:8000/health
- API documentation: http://127.0.0.1:8000/docs

Check the implemented API routes in `app/main.py` before assuming that a workflow is available through HTTP. Some project workflows are implemented as Python services or dashboard features.

## Run the Streamlit Dashboard

Open another Terminal tab, move to the project directory, activate the virtual environment, and run:

```bash
cd ~/Downloads/SOC-Incident-Response-Automation
source .venv/bin/activate
python -m streamlit run dashboard.py
```

Open the local URL printed by Streamlit, usually:

http://localhost:8501

### Dashboard Pages

1. **Overview** — alert and incident metrics.
2. **Alerts** — filter and inspect security alerts.
3. **Incidents** — view available incident records.
4. **Threat Intelligence** — offline IOC extraction and heuristic triage.
5. **Detection Engineering** — evaluate synthetic telemetry against detection rules.
6. **Incident Response Playbooks** — review playbooks and record simulated analyst decisions.
7. **SOC Alert Correlation** — identify repeated failed logins, suspicious authentication sequences, risk scores, and investigation timelines.
8. **IOC Reputation Engine** — investigate IPs, domains, URLs, and file hashes using a local simulated threat-intelligence feed.

9. **Audit log** — inspect the main application's audit events.
10. **About** — project capabilities and limitations.

## Run Tests

Activate the virtual environment, then run:

```bash
python -m pytest -v
```

The test suite includes unit tests and dashboard regression tests. Report the test result only after running the command successfully in your environment.

## Safety and Limitations

- Synthetic data and controlled training scenarios only.
- Phase 6 risk scores are heuristic indicators, not proof of malicious activity.
- Phase 7 detection uses configured rules and synthetic telemetry; it is not a live SIEM integration.
- MITRE ATT&CK labels are broad tactic/category hypotheses, not confirmed technique identifications.
- Phase 8 playbooks are simulations. They do not block IP addresses, disable accounts, isolate endpoints, or perform real containment.
- Authentication and role-based access control are not implemented.
- Audit records stored in a local SQLite database are not tamper-proof against someone with direct database-file access.
- Do not expose this training application with real sensitive data.
- Phase 9 correlation is based on available parsed fields and configured time windows. It is a training aid, not proof of compromise or a replacement for analyst investigation.


- Phase 10 uses a simulated local IOC feed. SIMULATED_MATCH is not confirmation of real-world malicious activity.
- NOT_IN_LOCAL_FEED means no local match was found; it does not establish that an indicator is safe.
- Phase 11 integrates live VirusTotal and URLhaus provider APIs for analyst-initiated investigations.

## Future Improvements

- Connect detection rules to a unified alert and telemetry pipeline.
- Improve incident lifecycle workflows and API integration.
- Add stronger authentication and role-based access control.
- Add versioned MITRE ATT&CK technique references.
- Add continuous integration and automated security checks.
- Integrate approved threat-intelligence sources in a controlled environment.

## Author

**Shivling Jangam**

B.Tech AI & ML Student | Aspiring SOC Analyst

- GitHub: https://github.com/shivling-jangam
- LinkedIn: https://www.linkedin.com/in/shivling-jangam-55a37a415

### Phase 11: External Threat Intelligence Integration

- VirusTotal API v3 integration for IP, domain, URL, and file-hash investigations.
- URLhaus Community API integration for malware URL investigations.
- Secure API-key configuration through local environment variables.
- External lookups happen only when an analyst clicks an investigation button.
- Provider results are separate from the local simulated IOC feed.
- Handles authentication errors, rate limits, timeouts, and connection failures.
- Does not visit or download submitted URLs.
- No matching report does not mean an indicator is safe.

## External Threat Intelligence Setup

Copy .env.example to .env and configure your own API keys. Never commit .env to GitHub or share your API keys.
