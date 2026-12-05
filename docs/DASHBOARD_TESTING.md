# Dashboard Verification & Browser Testing (TASK 008)

## Automated Verification Layers

1. **Backend & Preflight Hardening (`REV-070` – `REV-076`):**
   - [tests/test_detection.py](../tests/test_detection.py): Tests output directory hierarchy validation, repo root file protection, bool threshold rejection, and cross-checked descriptor consistency.
   - [tests/test_triage.py](../tests/test_triage.py): Tests authoritative persisted state comparison, sequential chain validation, single-use `submission_token` deduplication, duplicate DataFrame index handling, and symlink/root rejection.
   - [tests/test_alerts.py](../tests/test_alerts.py) & [tests/test_model_registry.py](../tests/test_model_registry.py): Tests strict finite numeric probability dtype guards (rejecting string, bool, and temporal arrays) and strict TASK 006 historical report authentication (`VERIFIED` / `MALFORMED` / `STALE` / `UNVERIFIED` / `MISSING`).
   - [tests/test_evaluation.py](../tests/test_evaluation.py): Tests canonical TASK 006 artifact integrity checks before permitting re-evaluation.

2. **Dashboard Helpers & Streamlit `AppTest` ([tests/test_dashboard.py](../tests/test_dashboard.py)):**
   - Verifies bundled sample loading (`200` flows -> `152` benign, `48` suspicious, `21` high, `27` medium), malformed upload rejection, stale context invalidation, 7-dimension alert filtering & detail payload assembly, isolated `tmp_path` save/reopen + triage persistence + checksum tamper detection, malformed historical JSON handling (`{"metrics": null}`), illustrative burden arithmetic, and Streamlit `AppTest` flows across all 6 sections.

3. **Real Headless Chrome CDP End-to-End Test ([tests/test_dashboard_browser.py](../tests/test_dashboard_browser.py)) (`REV-006`):**
   - Launches local `streamlit run app.py` on `127.0.0.1` alongside headless Google Chrome controlled via Chrome DevTools Protocol (`websockets` + `requests`).
   - Exercises genuine browser interactions: explicit **Analyze Traffic** trigger on Bundled Sample, verified KPIs on **Security Overview**, saving batch to disk, filtering `Priority = high` in **Alert Queue** (`21 of 48`), downloading `filtered_alerts.csv` and `alerts.json` to disk via `Browser.setDownloadBehavior`, submitting `new -> under_review` triage transition, executing real browser reload (`Page.reload`), reopening saved batch, confirming persisted `under_review` state, testing real file upload (`DOM.setFileInputFiles`) of 4 invalid CSVs plus a valid CSV carrying formula string `=1+1` (verifying `'=1+1` escaping in Chrome-downloaded `predictions.csv`), testing stale invalidation on domain switch, verifying **Model Evaluation**, **Legacy Unavailable**, and **System Information** zero host-path exposure, asserting zero uncaught JS runtime exceptions, and capturing all 7 PNG screenshots.

## Running Dashboard Tests

```powershell
# Unit + Streamlit AppTest suite
.venv\Scripts\python.exe -m pytest -v tests/test_dashboard.py

# Live headless Chrome + Streamlit E2E browser test
.venv\Scripts\python.exe -m pytest -v tests/test_dashboard_browser.py
```

*(Note: `tests/test_dashboard_browser.py` skips cleanly only if no Chromium/Chrome/Edge browser executable is available in minimal headless review containers, while executing in full on workstation environments with Chrome installed.)*
