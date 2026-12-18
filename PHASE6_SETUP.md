# Phase 6 – Offline Threat Intelligence

## What this phase adds
- Extracts IP addresses, domains, URLs and MD5/SHA1/SHA256-shaped file hashes from alert payloads.
- Produces an explainable heuristic risk score. Indicator presence alone does not imply maliciousness.
- Adds conservative, low-confidence MITRE ATT&CK keyword hypotheses for a few synthetic alert patterns.
- Clearly marks enrichment as offline; no external reputation provider is queried.

## Run
From the repository root:

```bash
source .venv/bin/activate
pip install -r requirements-dev.txt
pytest -v
streamlit run dashboard.py
```

The dashboard includes a Threat Intelligence page. Select a synthetic alert to inspect extracted indicators, risk reasons and tentative ATT&CK mappings.

## Safety and limitations
- Synthetic training data only. Do not submit real company logs or personal information.
- IP/domain extraction is syntactic, not a reputation verdict.
- Reserved documentation IP ranges and `.example` domains in samples are not malicious reputation evidence.
- ATT&CK matches are keyword-based hypotheses with low confidence, not confirmed attribution.
- No VirusTotal, AbuseIPDB or other external API is called. No API keys are needed.
- Risk scores are educational triage heuristics, not a calibrated detection model.
