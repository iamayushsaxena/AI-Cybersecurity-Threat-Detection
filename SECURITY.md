# Security Policy

## 1. Educational & Defensive Scope

This repository is an **educational and defensive machine learning project** focused on offline network-flow intrusion detection research and visualization. It is designed solely to help learners and engineers understand supervised threat classification, alert prioritization, and model evaluation workflows.

---

## 2. Prohibition on Unauthorized Cybersecurity Testing

- Do **not** use this project, its models, or its utilities to perform unauthorized network scanning, packet capture on networks you do not own or lack written permission to monitor, penetration testing, or exploit execution.
- Do **not** add offensive security tools, exploit payloads, or active network probing code to this repository.

---

## 3. Offline Synthetic Record Generation

- Demonstration and development workflows rely on **offline synthetic network-flow generation** (`threat_detection/simulate.py`) rather than live network interception.
- Synthetic records represent abstract statistical flow attributes (`dur`, `spkts`, `dpkts`, `sbytes`, `dbytes`, `proto`, `service`, `state`) and do not capture real user traffic or payloads. Synthetic `label = 1` records are artificial ground truth, not proof of actual malicious network activity.

---

## 4. Sensitive Telemetry Restrictions

- **Never commit real organizational network telemetry, IP logs, packet captures (`.pcap`, `.pcapng`), or private security incident logs** to this repository.
- Keep raw benchmark datasets in `data/raw/` (excluded by `.gitignore`) and avoid placing confidential data inside `data/sample/` or `reports/`.

---

## 5. Untrusted Model Artifact Risks (`joblib` / `pickle`)

- Loading an untrusted Joblib or pickle artifact can execute arbitrary code. Only trusted local artifacts should be loaded.
- **Never load `.joblib`, `.pkl`, or `.pickle` files from untrusted or unverified sources.**
- Compatibility and semantic validation checks in `detect.load_model()` (schema v1: single-buffer `BytesIO` load, optional `expected_sha256`, binary/threshold checks), `model_registry.load_operational_model()` (`REV-069`: zero silent fallback, pinned V2 identities), `model_pipeline.load_experiment_artifact()` (schema v2: single-buffer `expected_size_bytes` and `expected_sha256` checks before `joblib.load(io.BytesIO(raw_artifact))` per `REV-061`, deep pipeline step/scaler/OHE/hyperparameter checks per `REV-052`/`REV-060`), and `load_frozen_selection(..., strict_task006=True)` (`REV-059`) confirm integrity of **locally generated trusted** files and **never** make untrusted `.joblib`/pickle artifacts safe to deserialize (`joblib.load` runs Python pickle deserialization).

---

## 6. Local-Only Streamlit Deployment

- `.streamlit/config.toml` binds the dashboard (`app.py`) to `127.0.0.1` (`localhost`), caps uploads at `10 MB`, and sets `gatherUsageStats = false`.
- `app.py` also caps uploaded CSV batches at `50,000` rows.
- Do **not** expose the development dashboard to the public internet; authentication, TLS termination, role-based access control, and hardened container isolation are **not implemented**.

---

## 7. Input Validation & Bounded CSV Ingestion

- `threat_detection/ingestion.py` enforces bounded single-buffer reads (`max_bytes = 10 MB`, `max_rows = 50,000` in `app.py` and `threat_detection/dashboard.py`), rejects invalid UTF-8 and embedded NUL bytes, validates headers and row widths with `csv.reader(..., strict=True)` before Pandas parsing, preserves raw CSV tokens via `dtype=str` and `keep_default_na=False` (`REV-033`), and verifies parsed column names and row counts match pre-Pandas validation (`REV-035`). Automated Streamlit `AppTest` (`tests/test_dashboard.py`) and live headless Chrome CDP E2E tests (`tests/test_dashboard_browser.py`, `REV-006` / `REV-037`) verify bundled-sample scoring, malformed upload rejection, stale invalidation, persistence across reload, and formula-escaped Chrome file downloads.
- `threat_detection/schema.py` normalizes column headers and validates that all 8 required predictive features are present, non-empty, real finite non-negative numbers (explicitly rejecting booleans, complex numbers, datetime/`Timestamp`, timedelta types, and floating-point representations wider than IEEE-754 binary64 per `REV-034`/`REV-042`), exact whole-number counts `<= MAX_EXACT_COUNT` (`2**53 - 1`, project binary64 safeguard) and exact `0`/`1` binary labels validated via `Decimal` before `float64` conversion (`REV-030`), nonzero positive/negative binary64 underflows (`1e-400`, `-1e-400`) rejected (`REV-043`), categorical strings within 64 characters, and non-empty `episode` identifiers in `train.partition()` (`REV-031`).
- `threat_detection/feature_engineering.py` enforces deterministic row-local derivation (`engineered_v2`) strictly over validated `baseline_v1` features with masked division and `logaddexp` rate stability, preserving exclusion of labels and metadata; raw UNSW paths in `verify_unsw_acquisition()` handle embedded NUL characters, path traversal, and OS errors without exposing internal host paths (`REV-044`).
- Malformed files, precision-lost count/label tokens, extended-precision floats (`np.longdouble` where wider than binary64), overflow literals (`1e309`), underflow durations/counts (`1e-400`, `-1e-400`), missing required columns, or duplicate original/normalized headers are rejected explicitly with `ValueError`.

---

## 8. Safe CSV Export & Path Handling

- **Enforced Controls:** `threat_detection/detect.py::safe_csv()` guards exported CSV string cells against common spreadsheet formula injection prefixes (`=`, `+`, `-`, `@` after leading whitespace, or leading `\t`, `\r`, `\n`) by prefixing `'` (while `safe_json_records()` preserves legitimate `service = '-'` in strict UTF-8 `alerts.json`). `detect.py` (`--output-dir`, `--out`) and `triage.py` (`allowed_root`) reject path traversal (`..`), NUL bytes, Windows reparse points/symlinks (`REV-070`), existing batch overwrites, root project file overwrites (`REV-071`), and writes outside `outputs/detection/`. In `app.py`, user-facing exceptions sanitize workstation paths before rendering.
- **Unimplemented Control (Limitation):** Legacy training CLI flags (`train.py` `--model-dir`, `--report-dir`) still accept user-supplied paths and are **not** sandboxed to a restricted directory. Run CLI commands only with trusted local paths.

---

## 9. Secrets Management

- Never hard-code API keys, tokens, passwords, or cloud credentials in Python source files, notebooks, or documentation.
- Local `.env`, `.env.*`, and `.streamlit/secrets.toml` files are ignored by `.gitignore`. Do not force-add them to Git.

---

## 10. Known Production Limitations

This project is **not production-ready** for live enterprise SOC deployment. Key limitations include:

- Relies on an 8-feature flow summary rather than deep packet inspection, host telemetry, or temporal multi-flow correlation.
- Trained on synthetic or historical benchmark distributions (UNSW-NB15), which do not reflect modern enterprise traffic drift or zero-day threats.
- Lacks authentication, training CLI path sandboxing, cryptographic model signing, role-based access control, multi-user tamper-proof SIEM audit logging (`triage_events.jsonl` is single-user local only), SIEM integration, and adversarial robustness hardening.

---

## 11. Responsible Vulnerability Reporting

- Because this project is currently in its foundational educational stage and no public release or dedicated security contact has been established by the project owner, **do not publish exploit details publicly** if you discover a security weakness in local code or dependencies.
- Report potential security issues privately to the repository/project owner through the private communication channel used for this project so they can be reviewed and patched safely.
