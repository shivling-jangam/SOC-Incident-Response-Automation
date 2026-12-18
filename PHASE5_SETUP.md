# Phase 5 dashboard setup

1. Extract the supplied Phase 5 ZIP into your project folder, preserving the existing `app/`, `tests/`, `scripts/` and `data/` directories. This package adds `dashboard.py` and updates `README.md`.
2. Open Terminal in the repository root.
3. Activate your virtual environment:
   ```bash
   source .venv/bin/activate
   ```
4. Install project requirements if needed:
   ```bash
   pip install -r requirements-dev.txt
   ```
5. Load the synthetic records:
   ```bash
   python -m scripts.load_synthetic
   ```
6. Start the dashboard:
   ```bash
   streamlit run dashboard.py
   ```
7. Open the local URL Streamlit prints (normally http://localhost:8501).

If `streamlit: command not found`, run `python -m streamlit run dashboard.py`.

Important: this upload did not contain the Phase 3 API workflow. The Incidents page can display existing incident rows, but the dashboard cannot create incidents. The dashboard is read-only and must not be treated as a production SOC system.
