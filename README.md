# 🛡️ SOC Incident Response Automation

A beginner-friendly SOC operations platform for security alert monitoring, detection engineering, threat hunting, IOC investigation, and simulated incident response.

**Live Dashboard:** https://soc-incident-response-automation-3wsk6ryahazp7mq37zraro.streamlit.app

**Project Status:** Phases 1–11 completed.

Built with Python, FastAPI, Streamlit, SQLite, SQLAlchemy, and Pandas.

## 🚀 Features

### Phase 1–2: Alert Ingestion and Normalization
- Multiple synthetic alert sources: Linux Authentication, Windows Security, Phishing, AWS CloudTrail, Network, and Manual.
- Alert normalization and input validation.
- Deterministic fingerprints for duplicate detection.
- SQLite persistence and audit events.

### Phase 3–4: SOC Monitoring and Investigation
- Centralized security alert management.
- Alert investigation workflow.
- Structured alert data and investigation records.

### Phase 5: SOC Monitoring Dashboard
- Interactive Streamlit dashboard.
- Security alert overview and monitoring.
- Alert filtering and investigation views.

### Phase 6: IOC Extraction and Risk Scoring
- Extract indicators of compromise from alert data.
- Explainable heuristic risk scoring.
- Preliminary MITRE ATT&CK technique hypotheses.

### Phase 7: SOC Detection Engineering
- JSON-based detection rules.
- Synthetic security telemetry.
- Threshold-based detection logic.
- MITRE ATT&CK mapping hypotheses.

### Phase 8: Incident Response Playbooks
- Simulated response playbooks for brute-force attacks, phishing, malware, and suspicious logins.
- Severity and risk assessment.
- Analyst approval and rejection workflow.
- Decision history and audit trail.
- No real-world containment actions.

### Phase 9: SOC Alert Correlation and Threat Hunting
- Correlate related authentication events using source IP and time windows.
- Detect repeated failed login attempts.
- Identify failed-login-to-success patterns for the same user and source IP.
- Generate candidate incidents.
- Investigation timelines and heuristic risk scoring.

### Phase 10: IOC Reputation Engine
- Local simulated IOC reputation feed.
- Investigate IP addresses, domains, URLs, and file hashes.
- Manual IOC lookup and alert enrichment.
- Explainable reputation statuses.
- Clear distinction between simulated results and external intelligence.

### Phase 11: External Threat Intelligence
- VirusTotal API v3 integration for IP addresses, domains, URLs, and file hashes.
- URLhaus Community API integration for malware URL investigation.
- Analyst-initiated external IOC lookups.
- API credentials loaded from local environment variables.
- External results kept separate from the local simulated IOC feed.
- Handles authentication errors, rate limits, timeouts, and network failures.
- URLhaus investigations do not visit or download submitted URLs.
- A no-match result does not mean an indicator is safe.

## 🧰 Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core application logic |
| FastAPI | Backend API |
| Streamlit | SOC dashboard |
| SQLite | Local database |
| SQLAlchemy | Database ORM |
| Pandas | Data processing |
| Requests | External API communication |
| python-dotenv | Environment variable management |
| Pytest | Automated testing |
| JSON | Detection rules and playbooks |
| Git & GitHub | Version control |

## 📂 Project Structure

```text
SOC-Incident-Response-Automation/
│
├── app/
│   └── services/
│       ├── virustotal.py
│       └── urlhaus.py
│
├── data/
├── detections/
├── docs/
├── playbooks/
├── tests/
│
├── dashboard.py
├── dashboard_phase11.py
├── requirements.txt
├── requirements-dev.txt
├── .env.example
├── .gitignore
└── README.md
```

## ⚙️ Installation and Setup (macOS)

### 1. Clone the repository

```bash
git clone https://github.com/shivling-jangam/SOC-Incident-Response-Automation.git
```

```bash
cd SOC-Incident-Response-Automation
```

### 2. Create a virtual environment

```bash
python3 -m venv .venv
```

```bash
source .venv/bin/activate
```

### 3. Install dependencies

```bash
pip install -r requirements-dev.txt
```

### 4. Configure environment variables

Create your local environment file:

```bash
cp .env.example .env
```

Add your own API credentials locally in `.env`:


```text
VIRUSTOTAL_API_KEY=your_virustotal_api_key
URLHAUS_AUTH_KEY=your_urlhaus_auth_key
```

**Security note:** Never commit `.env`, share API keys, or upload credentials to GitHub. The `.env` file is ignored by Git. Core project features can be explored without external API credentials; live external lookups require valid provider credentials.

Add your own API credentials locally in `.env`:

```text
VIRUSTOTAL_API_KEY=your_virustotal_api_key
URLHAUS_AUTH_KEY=your_urlhaus_auth_key
```

**Security note:** Never commit `.env`, share API keys, or upload credentials to GitHub. The `.env` file is ignored by Git. Core project features can be explored without external API credentials; live external lookups require valid provider credentials.

**Streamlit Cloud deployment:** For deployed applications, configure `VIRUSTOTAL_API_KEY` and `URLHAUS_AUTH_KEY` in your app's **Settings → Secrets**. The application supports both environment variables and Streamlit Cloud Secrets. Never publish actual credentials in your repository.

### 5. Run the FastAPI backend

```bash
uvicorn app.main:app --reload
```

### 6. Run the Streamlit dashboard

Open another Terminal window, activate the virtual environment, enter the project folder, and run:

```bash
streamlit run dashboard.py
```

## 📊 Dashboard Modules

1. SOC Overview
2. Security Alerts
3. Incident Management
4. Threat Intelligence
5. Detection Engineering
6. Incident Response Playbooks
7. SOC Alert Correlation
8. IOC Reputation Engine
9. External Threat Intelligence
10. Audit Log
11. About

## 🧪 Run Automated Tests

Activate the virtual environment and run:

```bash
pytest -v
```

The project has passed **110 automated tests** in the development environment at the time of this documentation update.

## 🔐 Security and Limitations

- Uses synthetic security events for demonstrations and testing.
- Does not connect to real organizational security infrastructure.
- Incident response actions are simulated and require analyst decisions.
- Risk scores and detection results are heuristic, not definitive security verdicts.
- MITRE ATT&CK mappings are hypotheses requiring analyst validation.
- The local IOC reputation feed contains simulated data.
- VirusTotal and URLhaus results depend on third-party services, API availability, credentials, and rate limits.
- External intelligence results provide investigation context and should not be treated as guaranteed proof that an indicator is malicious or safe.
- Never submit confidential, private, or sensitive indicators to external services without authorization.

## 🔮 Future Improvements

- Continuous integration and automated quality checks.
- Improved incident lifecycle management.
- Role-based access control.
- More detailed and versioned MITRE ATT&CK mappings.
- Expanded detection rules and synthetic telemetry.
- Unified alert enrichment and investigation workflows.

## 👨‍💻 Author

**Shivling Jangam**

B.Tech Artificial Intelligence and Machine Learning Student | Aspiring SOC Analyst

- GitHub: https://github.com/shivling-jangam
- LinkedIn: https://www.linkedin.com/in/shivling-jangam-55a37a415

---

*Built as a hands-on cybersecurity portfolio project to demonstrate SOC monitoring, detection engineering, threat intelligence, threat hunting, and incident response fundamentals.*
---

## 📸 Project Screenshots

### SOC Operations Dashboard

![Dashboard Overview](screenshots/overview.png)

### Alert Monitoring and Investigation

![Alert Monitoring](screenshots/alert-monitoring.png)

![Investigation](screenshots/investigation.png)

### Detection Engineering and Incident Response

![Detection Engineering](screenshots/detection-engineering.png)

![Incident Response Playbooks](screenshots/incident%20-response-%20playbook.png)

### SOC Alert Correlation and Threat Hunting

![Alert Correlation](screenshots/SOC-alert-correlation%26%20threat%20hunting.png)

### IOC Reputation and Threat Intelligence

![IOC Reputation Engine](screenshots/IOC-reputation-engine.png)

![Threat Intelligence](screenshots/threat-intelligence.png)

![VirusTotal Integration](screenshots/virustotal.png)

![URLhaus Integration](screenshots/urlhaus.png)

### Testing and Deployment Evidence

![110 Automated Tests Passed](screenshots/passed-110-test-result-vscode.png)

![GitHub Deployment](screenshots/Github-push-deployment.png)
