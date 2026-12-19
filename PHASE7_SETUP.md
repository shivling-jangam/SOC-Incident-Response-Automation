# Phase 7: SOC Detection Engineering Setup

1. Install `streamlit` and `pytest`.
2. Import `render_phase7_section` in your existing Streamlit entry file:
   ```python
   from dashboard_phase7 import render_phase7_section
   render_phase7_section()
   ```
3. Run unit tests:
   ```bash
   python -m pytest -v
   ```

Uses offline synthetic telemetry only; no live attacks or automated response actions.
