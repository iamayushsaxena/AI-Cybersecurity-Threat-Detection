# System Architecture — AI-Powered Cybersecurity Threat Detection

> **Source Audit Status:** Audited against `threat_detection/schema.py`, `threat_detection/ingestion.py`, `threat_detection/data_quality.py`, `threat_detection/feature_engineering.py`, `threat_detection/simulate.py`, `threat_detection/train.py`, `threat_detection/detect.py`, `app.py`, `tests/test_pipeline.py`, `tests/test_ingestion.py`, `tests/test_schema.py`, `tests/test_data_quality.py`, `tests/test_feature_engineering.py`, `.streamlit/config.toml`, and `.github/workflows/ci.yml`. Planned or unimplemented capabilities are explicitly labeled **Planned / Not Implemented**.

---

## 1. System Overview

The **AI-Powered Cybersecurity Threat Detection System** is a modular, offline-first educational network intrusion detection prototype built with Python, Pandas, NumPy, Scikit-learn, Matplotlib, Joblib, Pytest, and Streamlit. It strictly separates **offline model training and evaluation** (`threat_detection/train.py`) from **operational batch inference and alert generation** (`threat_detection/detect.py`) and **local-only interactive visualization** (`app.py`).

---

## 2. Architectural Objectives

- **Separation of Concerns:** Keep schema validation (`schema.py`), synthetic telemetry generation (`simulate.py`), training (`train.py`), and scoring (`detect.py`) inside a flat `threat_detection/` package while keeping `app.py` strictly as a thin Streamlit UI layer.
- **Leakage Prevention:** Enforce an explicit eight-feature contract via `schema.features()`, prevent cross-episode leakage in synthetic splits, group identical feature hashes in UNSW development splits, and never tune models or thresholds on held-out test data.
- **Reproducibility & Offline Safety:** Seeded synthetic simulation, deterministic run fingerprints (`run_id`), and zero live network capture, scanning, or automated blocking.
- **Honest Evaluation:** Distinguish synthetic results from public UNSW-NB15 benchmark runs, report overlap counts, and avoid claiming calibrated incident probabilities.

---

## 3. Input Data Sources

| Source | Type | Current Status | Purpose |
| :--- | :--- | :--- | :--- |
| Offline Synthetic Simulator (`threat_detection/simulate.py`) | Generated CSV (`data/synthetic.csv`) | **Implemented** | Reproducible artificial network flows (`generate()`) across 7 overlapping profiles |
| Bundled Sample Dataset (`data/sample/demo_flows.csv`) | Tracked CSV (200 unlabeled rows) | **Implemented** | Independent unlabeled demo input for CLI and Streamlit inference |
| UNSW-NB15 Public Benchmark (`data/raw/`) | External CSV Partitions | **Completed & Gitignored (`175,341` train / `82,332` test via pinned `Mireu-Lab/UNSW-NB15` mirror)** | Official training (`175,341` rows) and testing (`82,332` rows) evaluation (`--mode unsw`) |
| User-Uploaded Flow CSV (Streamlit or `--input`) | Local CSV | **Implemented** | Batch scoring up to 50,000 rows / 10 MB in `app.py` |

---

## 4. Offline Model Training Pipeline (Implemented)

Implemented in `threat_detection/train.py`:

```mermaid
flowchart TD
    A["Labeled CSV (Synthetic or UNSW-NB15)"] --> B["schema.normalize() & partition()"]
    B --> C1["Synthetic: GroupShuffleSplit by episode (60% Train / 20% Val / 20% Test)"]
    B --> C2["UNSW: Official Test Retained; Train/Val 80/20 GroupShuffleSplit by Feature Hash"]
    C1 --> D["schema.features() & schema.labels()"]
    C2 --> D
    D --> E["ColumnTransformer Fit on Train Only (log1p + StandardScaler, OneHotEncoder)"]
    E --> F1["Candidate 1: LogisticRegression (balanced)"]
    E --> F2["Candidate 2: RandomForestClassifier (balanced_subsample)"]
    F1 --> G["Validation Scoring & choose_threshold() (Max F2, Precision >= 0.60 target)"]
    F2 --> G
    G --> H["Select Candidate with Highest Validation Average Precision"]
    H --> I["Single Held-Out Test Evaluation (metrics, overlap, novel subset, plots, error CSV)"]
    I --> J["Save Model Bundle (models/<mode>.joblib) & Reports (reports/<mode>_*)"]
```

---

## 5. Operational Inference Pipeline (Implemented)

Implemented in `threat_detection/detect.py` and `app.py`:

```mermaid
flowchart TD
    A["Input CSV (demo_flows.csv or User Upload)"] --> B["schema.normalize() & schema.features()"]
    C["Trusted Local Bundle (models/<mode>.joblib)"] --> D["detect.load_model() Check mode, features, sklearn_version"]
    B --> E["detect.score_records() Extract 8 Features (Strip Labels/IDs)"]
    D --> E
    E --> F["model.predict_proba()[:, 1] -> Uncalibrated Score"]
    F --> G["Compare Against Saved threshold -> benign / suspicious"]
    G --> H["Assign Priority (none / medium / high), alert_id, triage_status"]
    H --> I1["safe_csv() Formula-Safe CSV Export (outputs/)"]
    H --> I2["Local Streamlit Dashboard (app.py at 127.0.0.1)"]
```

---

## 6. Data Preprocessing (Implemented)

Input validation and preprocessing are split across two explicit stages:

1. **Strict CSV Ingestion (`threat_detection/ingestion.py`):**
   - `read_raw_bytes()` performs bounded single-buffer reads (enforcing `max_bytes` during stream reading without assuming seekability or closing caller streams).
   - Rejects empty/whitespace-only inputs, invalid UTF-8, and embedded NUL characters while supporting UTF-8 BOM (`utf-8-sig`).
   - `_validate_csv_text_details()` (wrapped by `validate_csv_text()`) runs `csv.reader(..., strict=True)` before Pandas parsing to reject duplicate original/normalized headers (`REV-003`), empty headers, header-only CSVs, malformed quoting, wrong row lengths, blank lines, and `max_rows` violations, returning normalized headers alongside expected column/row counts (`_CsvValidationResult`).
   - `load_csv()` parses the **same captured buffer** via `pd.read_csv(..., dtype=str, keep_default_na=False, skip_blank_lines=False)` so leading zeros (`'001'`, `'0007'`), literal strings (`'-'`, `'na'`, `'none'`, `'null'`, `'true'`, `'false'`), and precision-sensitive numeric/label tokens survive untouched (`REV-033`), then enforces parsed-column and parsed-row-count consistency (`REV-035`).
2. **Strict Input & Episode Validation (`threat_detection/schema.py`, `train.py`):**
   - `normalize(frame)`: Strips whitespace and lowercases column names; raises `ValueError` if normalized column names contain duplicates.
   - `features(frame)`: Verifies all 8 required `FEATURES` are present and `frame` is non-empty.
   - Numeric validation (`NUMERIC`): Rejects unsupported Python/NumPy/Pandas types (`bool`, `complex`, `datetime`/`Timestamp`, `timedelta`/`NaT`, `REV-034`), overflow/non-finite/negative values (including negative underflow `"-1e-400"`, `REV-036`), and enforces exact nonnegative integers `<= MAX_EXACT_COUNT` (`2**53 - 1`, binary64 representation safeguard) via `Decimal` exact inspection for `COUNT_COLUMNS` before converting to `float64` (`REV-030`).
   - Categorical validation (`CATEGORICAL`): Preserves raw tokens, strips/lowercases, rejects empty/whitespace-only or strings `> MAX_CATEGORY_LENGTH` (`64`).
   - Label validation (`labels(frame)`): Enforces exact `0` or `1` binary integer tokens via `Decimal`/type validation (rejecting `"1.00000000000000001"`, `"0.00000000000000001"`, booleans, complex, datetimes).
   - Episode validation (`train.partition()`): Rejects missing `episode` columns, `None`, `NaN`, empty strings, and whitespace-only strings (`REV-031`).
   - **No Imputation:** Missing or malformed feature values are **rejected** rather than silently imputed with medians or defaults.
3. **Fitted Preprocessing Pipeline (`threat_detection/train.py::pipeline()`):**
   - Numerical branch (`NUMERIC`): `Pipeline([('log', FunctionTransformer(np.log1p)), ('scale', StandardScaler())])`
   - Categorical branch (`CATEGORICAL`): `OneHotEncoder(handle_unknown='ignore')`
   - Combined via `ColumnTransformer`, fitted strictly on training data inside the Scikit-learn `Pipeline`.

---

## 7. Feature Selection and Transformation

Models consume **strictly eight features** defined by `schema.FEATURES`:

- **Numeric (`NUMERIC`):** `dur`, `spkts`, `dpkts`, `sbytes`, `dbytes` (log-transformed via `np.log1p` and standardized via `StandardScaler`).
- **Categorical (`CATEGORICAL`):** `proto`, `service`, `state` (one-hot encoded with `handle_unknown='ignore'`).

### Excluded Columns (Leakage & Metadata Guard)
`schema.features(frame)` returns `frame[FEATURES].copy()`, explicitly excluding:
- `label` (binary ground truth)
- `attack_cat` (UNSW-NB15 attack family)
- `scenario` (synthetic profile name)
- `episode` (synthetic grouping key)
- `flow_id` (optional analyst reference)
- `timestamp` (optional synthetic timestamp)
- Any other extra identifiers or metadata columns.

Operational inference (`detect.py` / `app.py`) uses `evaluated_v2` (`engineered_v2`, 17 total features: 8 validated raw + 9 row-local derived flow ratios/rates in `threat_detection/feature_engineering.py`), alongside preserved `legacy_v1` (`baseline_v1`, 8 raw features) compatibility in `model_registry.py`.

```mermaid
flowchart LR
    UI["Streamlit SOC Dashboard (127.0.0.1)"] --> DSH["dashboard.py Helpers"]
    DSH --> REG["model_registry.py (Zero Silent Fallback)"]
    REG --> DET["detect.py + feature_engineering.py"]
    DET --> ALT["alerts.py (OBS2 / ALT2 IDs)"]
    ALT --> TRI["triage.py (JSONL + Replay Guard)"]
    DSH --> EVAL["REV-078 / REV-080 Canonical Evaluator"]
```

---

## 8. Logistic Regression and Random Forest (Implemented)

Defined in `train.py::train()`:
- `'logistic_regression'`: `LogisticRegression(max_iter=1000, class_weight='balanced', random_state=seed)`
- `'random_forest'`: `RandomForestClassifier(n_estimators=trees, min_samples_leaf=3, class_weight='balanced_subsample', random_state=seed, n_jobs=-1)` (default `trees=120`)

---

## 9. Validation-Based Model Selection & Dataset Splitting (Implemented)

- **Synthetic Splitting (`partition(..., mode='synthetic')`):** Explicit mode guard (`mode in ('synthetic', 'unsw')`, `REV-004`) followed by `GroupShuffleSplit` grouped by `episode`. Note that `GroupShuffleSplit` applies split proportions (`0.20` test, then `0.25` of the remaining development groups = `20%` of groups overall) to **groups**, not necessarily individual rows. Synthetic default splits produce exactly **5,400 train / 1,800 validation / 1,800 test** rows (`60/20/20`) because the default simulation episodes (`180` episodes) all have equal sizes (`50` rows per episode).
- **UNSW-NB15 Splitting (`partition(..., mode='unsw')`):** Retains the supplied official test partition intact (`official_test`); splits the official training data using `GroupShuffleSplit` (`test_size=0.20`) grouped by feature-hash groups (`hashes(frame)` via `pd.util.hash_pandas_object(features(frame), index=False)`). Because group sizes vary with duplicate feature combinations, actual training and validation row proportions may differ from `80/20`. Reports `test_rows_matching_development_features` and `train_validation_shared_feature_hashes`, and computes `novel_feature_test_subset` metrics when both classes exist in unseen-feature test rows. Does **not** guarantee zero feature overlap across official train/test partitions.
- **Validation Criterion:** Selects `max(validation, key=lambda n: validation[n]['average_precision'])` using `average_precision_score` (weighted mean of precisions achieved at each threshold — distinct from trapezoidal precision-recall AUC).
- **Held-Out Evaluation:** Selected model and its validation-chosen threshold are evaluated once on held-out test data via `metrics(yte, score, threshold)`. Neither model parameters nor thresholds are tuned on test data.

---

## 10. Threshold Selection (Implemented)

Implemented in `train.py::choose_threshold(y, score, min_precision=.60)`:
1. Computes precision-recall pairs `(p, r, t)` via `precision_recall_curve(y, score)` and drops the final sentinel point (`p[:-1], r[:-1]`).
2. Computes `F2 = 5 * p * r / np.maximum(4 * p + r, 1e-12)` (weights recall higher than precision).
3. Filters thresholds where `p >= 0.60`. If at least one threshold meets the target (`precision_target_met = True`), selects the eligible threshold maximizing `F2`; otherwise falls back to maximizing `F2` across all thresholds (`precision_target_met = False`).

---

## 11. Model Artifact Storage (Implemented)

`train.py::train()` writes `<model_dir>/<mode>.joblib` via `joblib.dump` containing a dictionary with exact keys:

```text
model, mode, threshold, run_id, name, features, sklearn_version
```

`run_id` is a 16-character SHA-256 hex prefix computed over the concatenated split records plus `f'{mode}:{seed}:{trees}:{sklearn.__version__}'` (a reproducibility fingerprint, not a cryptographic signature). Loading an untrusted Joblib or pickle artifact can execute arbitrary code; only trusted local artifacts should be loaded. `detect.load_model()` runs compatibility checks (`bundle['mode'] == mode`, `bundle['features'] == FEATURES`, and `bundle['sklearn_version'] == sklearn.__version__`) **after** deserialization (`joblib.load(path)`), so these checks do **not** establish artifact trust.

---

## 12. Prediction Logic (Implemented)

Implemented in `detect.py::score_records(frame, bundle)`:
1. Normalizes input columns (`normalize(frame).reset_index(drop=True)`) and validates/extracts the 8 features (`x = features(frame)`).
2. Computes `scores = bundle['model'].predict_proba(x)[:, 1]`. These are **uncalibrated suspicious-class model scores** (not calibrated probabilities and not verified proof of a real incident).
3. Compares `scores >= bundle['threshold']` to assign `prediction` values `'suspicious'` or `'benign'`.

---

## 13. Security Alert Generation (Implemented)

Implemented in `detect.py::score_records(frame, bundle)`:
- **Prediction values:** `'benign'`, `'suspicious'`
- **Priority values:** `'none'`, `'medium'`, `'high'` (Note: `Low` and `Critical` are **not** implemented.)
- **High-priority threshold:** `high = threshold + 0.5 * (1 - threshold)`
- **Triage status values:** `'new'` (for `'suspicious'`), `'not_applicable'` (for `'benign'`)
- **Alert ID:** `'ALT-' + sha256(f'{bundle["run_id"]}:{h}:{i}')[:16]` for flagged rows, `''` otherwise (where `h` is the per-row `pd.util.hash_pandas_object` fingerprint of `result`).
- **Lineage metadata:** `model_run` (`bundle['run_id']`) and `model_mode` (`bundle['mode']`), plus optional `flow_id` and `timestamp` (truncated to 128 chars if present).
- Alert priority reflects relative model score bands above the threshold, **not** confirmed attack severity or business impact.

---

## 14. Streamlit Visualization (`app.py`, `threat_detection/dashboard.py` & `.streamlit/config.toml`)

- **Network & Upload Configuration (`.streamlit/config.toml`):** Binds to `127.0.0.1` (`localhost`), `maxUploadSize = 10` MB, `gatherUsageStats = false`.
- **6-Section Console & Model Registry Selection:** `app.py` delegates helper logic to `threat_detection/dashboard.py` across `Security Overview`, `Analyze Traffic`, `Alert Queue`, `Analyst Triage`, `Model Evaluation`, and `System Information`. Defaults to `synthetic` + `evaluated_v2`, resolves profiles live via `resolve_model_profile()` before cached loading, and rejects unavailable `legacy_v1` artifacts (`models/synthetic.joblib`) with zero silent fallback (`REV-076`).
- **Explicit Trigger & Stale-Result Invalidation:** Scoring occurs only when the analyst clicks **Analyze Traffic** (or explicitly reopens a checksum-verified saved batch). Switching domain, profile, input CSV, or namespace invalidates stale metrics/queues cleanly (`compute_analysis_context_key`).
- **Filtering, Triage Persistence & Read-Only Benchmarks:** Provides 7-axis filtering + Alert Detail Inspector (descriptive `ctx_*` context, never XAI attribution), single-user triage (`new` / `under_review` / `closed_benign` / `closed_suspicious`) persisted sequentially to batch-local `triage_events.jsonl`, read-only verified TASK 006 charts/metrics (`REV-073`), hypothetical burden calculator, and formula-escaped CSV / strict UTF-8 JSON downloads.
- **Not Implemented:** Live packet capture, streaming ingestion, XAI feature attribution, probability calibration, authentication, or multi-user enterprise SIEM database storage.

---

## 15. Module Responsibilities

| File | Status | Implemented Responsibility |
| :--- | :--- | :--- |
| `threat_detection/__init__.py` | Implemented | Package marker (0 bytes) |
| `threat_detection/ingestion.py` | Implemented | Single-buffer UTF-8/BOM CSV loader, `dtype=str` token preservation, pre/post-Pandas header & row-count verification (`REV-033`, `REV-035`) |
| `threat_detection/data_quality.py` | Implemented | Non-mutating numeric, categorical, duplicate, conflict, versioned deterministic error bounds, portable `.venv` check, and graceful manifest/report verification (`REV-032`, `REV-038`, `REV-044`–`REV-046`) |
| `threat_detection/feature_engineering.py` | Implemented (Experimental `v2`) | Deterministic versioned feature builder (`baseline_v1` 8 features; experimental `engineered_v2` 17 features, untrained pending TASK 005) |
| `threat_detection/schema.py` | Implemented | Exact integer/label validation (`MAX_EXACT_COUNT = 2**53 - 1`), binary64 precision/underflow/type rejection, `normalize()`, `features()`, `labels()` (`REV-030`, `REV-034`, `REV-036`, `REV-042`, `REV-043`) |
| `threat_detection/simulate.py` | Implemented | `PROFILES`, `generate()`, CLI `main()` for offline synthetic CSVs |
| `threat_detection/train.py` | Implemented | `hashes()`, `split_group()`, `partition()` (`REV-004` mode & `REV-031` episode guards), `pipeline()`, `choose_threshold()`, `metrics()`, `train()`, CLI `main()` via `load_csv()` |
| `threat_detection/detect.py` | Implemented | Hardened batch exports, symlink/root guards (`REV-070`, `REV-071`), `score_records()`, `safe_csv()` |
| `threat_detection/dashboard.py` | Implemented (TASK 008) | UI-independent validation, stale-key context, chart frames, saved-batch reopen, triage wrappers, and burden projection |
| `app.py` | Implemented (TASK 008) | Local 6-section Streamlit SOC Analyst Console (`127.0.0.1`, static dark CSS, zero XAI/calibration overclaims) |
| `tests/test_*.py` | Implemented | `test_pipeline.py` (12 baseline), `test_dashboard.py` (AppTest + helpers), `test_dashboard_browser.py` (Chrome CDP E2E), plus module suites |

---

## 16. Input and Output Data Contracts (Implemented)

- **Input Contract (`schema.py`):** CSV / DataFrame containing normalized `dur`, `spkts`, `dpkts`, `sbytes`, `dbytes`, `proto`, `service`, `state` (plus `label` for training, `episode` for synthetic split).
- **Training Outputs (`train.py`):** `<model_dir>/<mode>.joblib`, `<report_dir>/<mode>_metrics.json`, `<report_dir>/<mode>_confusion.png`, `<report_dir>/<mode>_pr.png`, and (for `synthetic`) `<report_dir>/synthetic_error_examples.csv`.
- **Inference Outputs (`detect.py`):** DataFrame / CSV containing the 8 validated features, optional `flow_id`/`timestamp`, `score`, `threshold`, `prediction`, `priority`, `model_run`, `model_mode`, `alert_id`, `triage_status`.

---

## 17. Error Handling (Implemented)

- Explicit `ValueError` on missing features, empty frames, duplicate normalized columns, negative/non-finite numbers, fractional counts, empty/overlong categories, invalid labels, missing episode IDs, single-class splits, invalid mode, or bundle/schema/version mismatch.
- Explicit `FileNotFoundError` when `<model_dir>/<mode>.joblib` is missing.
- `app.py` catches `(FileNotFoundError, ValueError)` on model loading and `(ValueError, OSError, UnicodeError)` on input processing, displaying user-facing `st.warning` / `st.error` messages and halting with `st.stop()`.

---

## 18. Security Boundaries (Enforced Controls vs. Policies)

| Control / Topic | Status | Actual Behaviour |
| :--- | :--- | :--- |
| Joblib Deserialization | **Policy Only** | Loading an untrusted Joblib or pickle artifact can execute arbitrary code; only trusted local artifacts should be loaded. Compatibility checks in `detect.load_model()` occur **after** deserialization (`joblib.load(path)`) and do **not** establish artifact trust. |
| Localhost Binding | **Enforced Config** | `.streamlit/config.toml` sets `address = "127.0.0.1"`, `maxUploadSize = 10`, `gatherUsageStats = false`. |
| CSV Formula Injection | **Enforced Code** | `detect.safe_csv()` prepends `'` to string cells starting with `=`, `+`, `-`, `@` (after `lstrip()`), or `\t`, `\r`, `\n`. |
| Batch Byte & Row Caps | **Enforced Code** | `app.py` passes `max_bytes=10*1024*1024` and `max_rows=50_000` to `ingestion.load_csv()`, halting oversized stream reads early; CLI tools remain uncapped for full UNSW partitions. |
| CLI Path Confinement | **Partial (Detection Enforced)** | `detect.py` (`--output-dir` / `--out`) and `triage.py` (`allowed_root`) reject traversal (`..`), symlinks, NUL bytes, and writes into protected repo paths (`data/`, `models/`, `reports/`, `outputs/review/`, `outputs/experiments/`, `outputs/evaluations/`). `train.py` `--model-dir`/`--report-dir` remain unsandboxed local CLI flags. |
| Auth / TLS / Audit DB | **Not Implemented** | No authentication, TLS, role-based access, persistent tamper-proof SIEM audit DB, or external integration exists; `triage.py` provides a single-user local JSONL lab log. |

---

## 19. Current Limitations

- Model scores are uncalibrated class probability estimates; TASK 006 final held-out evaluation showed `13.08%` Synthetic FPR (`48.96%` on `normal_failed`) and `46.23%` UNSW FPR (`49.98%` on novel benign 8-feature tuples).
- Eight-feature (+ 9 derived) per-flow scope lacks payload inspection, multi-flow correlation, host telemetry, and feature-level explainability (`ctx_*` fields in `alerts.py` provide descriptive context only, not SHAP/LIME attribution).
- Operational `detect.py` and `app.py` (via `threat_detection/dashboard.py`) integrate `evaluated_v2` via `model_registry.py` (`REV-069`), deterministic `ALT2-` alert IDs (`REV-039`), persisted batch-local `triage_events.jsonl` (`REV-072`), and real Chrome CDP E2E upload/download verification (`REV-006` / `REV-037`).
- Multi-user authentication, TLS, and persistent SIEM storage remain unimplemented.

---

## 20. Future Extensions (Planned / Not Implemented)

- **SOC Dashboard Integration (TASK 008 — Completed):** Interactive 6-section Streamlit console in [app.py](../app.py) and [threat_detection/dashboard.py](../threat_detection/dashboard.py), verified via `AppTest` and headless Chrome CDP E2E tests (`REV-006`/`REV-037`).
- **Held-Out Champion Final Evaluation (TASK 006 — Completed):** Single-shot evaluation of the frozen TASK 005-R1 primary champions (`exp_05_random_forest__engineered_v2`) completed on fresh synthetic (`9,000` rows, `eval_20261204T092442Z_84d4a87d`) and UNSW-NB15 testing (`82,332` rows, `eval_20261204T092453Z_14ef4373`) data via [threat_detection/evaluation.py](../threat_detection/evaluation.py) with canonical re-evaluation protection (`REV-066`) and verified completion ordering (`REV-067`).
- **Remaining Notebooks & SOC Case Studies:** Populate `07_anomaly_detection.ipynb` (`IsolationForest`) and `docs/incidents/`.
- **Hardening & Calibration (TASK 009+):** Probability calibration, operating-point research under new valid protocols, chronological/external validation, and CI/Mermaid checks (`REV-008`, `REV-021`).
