# AI-Powered Cybersecurity Threat Detection System

[![Streamlit App](https://static.streamlit.io/badges/streamlit_badge_black_white.svg)](https://ayush-saxena-ai-cybersecurity-threat-detection.streamlit.app/)

**Live Demo:** [Launch Interactive SOC Dashboard](https://ayush-saxena-ai-cybersecurity-threat-detection.streamlit.app/)

Explore the interactive cybersecurity threat detection dashboard, analyze synthetic network traffic, inspect security alerts and experience the analyst triage workflow directly in your browser.

The public demonstration uses a locally generated synthetic baseline model. The full local application supports the evaluated V2 models and UNSW-NB15 research workflow.

---

## 1. Project Overview

The **AI-Powered Cybersecurity Threat Detection System** is an offline, reproducible network-flow intrusion detection prototype and local Security Operations Center (SOC) analyst dashboard built with Python, Scikit-learn, Altair, and Streamlit. It demonstrates an end-to-end defensive machine learning workflow, connecting schema-validated CSV ingestion, versioned feature engineering, controlled model selection, single-shot held-out evaluation, deterministic alert generation, persistent single-user analyst triage, and interactive visualization.

The project is built strictly for education, portfolio demonstration, and defensive security research. It does not perform live packet capture, active network scanning, automated firewall blocking, or production intrusion monitoring.

---

## 2. Problem Statement

Machine learning intrusion detection prototypes frequently suffer from three reliability gaps:

1. **Train and Test Leakage:** Splitting network traffic without grouping related flows or identical feature combinations inflates validation metrics artificially.
2. **Threshold Overfitting and Uncalibrated Confidence:** Tuning decision thresholds on held-out test data or presenting raw classifier scores as confirmed incident probabilities misleads reviewers about operational false-alarm volume.
3. **Weak Operational Boundaries:** Prototypes often skip input schema hardening, lack path confinement on exports, or lack reproducible workflows when deployed outside the author's machine.

This project addresses each gap with transparent data contracts, leakage-resistant splits, single-shot evaluation evidence, strict validation boundaries, and honest reporting of high false-positive rates under domain shift.

---

## 3. Project Objectives

- Separate **offline model development and evaluation**, **batch threat detection**, and **local interactive visualization** into clear, testable modules under `threat_detection/` and `app.py`.
- Validate all tabular flow inputs deterministically (`threat_detection/ingestion.py`, `threat_detection/schema.py`) before model inference.
- Compare feature representations (`baseline_v1` vs `engineered_v2`) and candidate models cleanly without leaking held-out test records into model or threshold selection.
- Quantify held-out performance and observed-vs-novel generalization transparently across both artificial synthetic flows and the UNSW-NB15 benchmark.
- Deliver an intuitive local SOC analyst dashboard where technical reviewers and non-technical stakeholders can inspect metrics, alerts, priority bands, and triage history safely.

---

## 4. Key Features

- **Strict CSV Ingestion and Schema Enforcement:** Validates UTF-8 encoding, header uniqueness, exact non-negative integer counts, IEEE-754 floating-point bounds, exact binary labels (`0` / `1`), and size/row limits (`10 MB` and `50,000` rows in the web UI).
- **Versioned Feature Representations:** Supports both raw `baseline_v1` (8 flow features) and `engineered_v2` (17 features combining 8 raw measurements with 9 row-local ratios, directional shares, and log-rate features).
- **Zero-Fallback Model Profile Registry:** Enforces manifest and artifact SHA-256 verification before loading frozen `evaluated_v2` models and refuses silent fallback when a model profile artifact (such as historical `legacy_v1`) is unavailable.
- **Interactive 6-Section SOC Dashboard:** Includes `Security Overview` (2x3 KPI grid and 7 interactive Altair charts), `Analyze Traffic`, `Alert Queue` (7-axis filtering and structured `Alert Detail Inspector`), `Analyst Triage`, `Model Evaluation`, and `System Information`.
- **Deterministic Alerting and Persisted Triage:** Generates reproducible `OBS2-` observation IDs and `ALT2-` alert IDs, enforces sequential state transitions (`new`, `under_review`, `closed_benign`, `closed_suspicious`), prevents replay duplication, and applies spreadsheet formula-injection escaping on CSV downloads.
- **Canonical Evaluation Integrity Protection (`REV-080`):** Verifies read-only historical metrics, category breakdowns, UNSW overlap subsets, and confusion-count derived rates directly against canonical evaluation manifests.

---

## 5. Dashboard Preview

The screenshots below are actual headless Chrome captures of the finalized dark cybersecurity UI running on bundled synthetic demonstration telemetry (`data/sample/demo_flows.csv`, 200 flows).

### Security Overview (2x3 KPI Cards and Top Charts)

![Security Overview](images/dashboard_overview.png)

| Analyze Traffic and Batch Persistence | Alert Queue and Multi-Axis Filtering |
| :---: | :---: |
| ![Analyze Traffic](images/analyze_traffic.png) | ![Alert Queue](images/alert_queue.png) |

| Alert Detail Inspector and Score Band Gauge | Persistent Analyst Triage Workflow |
| :---: | :---: |
| ![Alert Detail Inspector](images/alert_detail_inspector.png) | ![Analyst Triage](images/analyst_triage.png) |

| Read-Only Held-Out Model Evaluation | System Information and Registry Status |
| :---: | :---: |
| ![Model Evaluation](images/model_evaluation.png) | ![System Information](images/system_information.png) |

Unavailable model profile handling without silent fallback is verified in [`images/legacy_unavailable.png`](images/legacy_unavailable.png). Additional screenshot documentation is available in [`images/README.md`](images/README.md) and [`docs/DASHBOARD_GUIDE.md`](docs/DASHBOARD_GUIDE.md).

---

## 6. Technology Stack

| Layer | Technologies Used |
| :--- | :--- |
| **Language and Runtime** | Python 3.11 (GitHub Actions CI target); verified locally on Python 3.13.3 |
| **Core Data Stack** | `numpy==2.3.5`, `pandas==2.2.3`, `joblib==1.5.3` |
| **Machine Learning** | `scikit-learn==1.8.0` (`ColumnTransformer`, `Pipeline`, `LogisticRegression`, `RandomForestClassifier`, `ExtraTreesClassifier`, `HistGradientBoostingClassifier`) |
| **Visualization and UI** | `streamlit>=1.45,<2` (tested on 1.68.0), bundled `altair` (`6.3.0`), `matplotlib==3.10.8` |
| **Testing and Notebooks** | `pytest>=8,<10`, Streamlit `AppTest`, headless Chrome CDP E2E tests, `nbformat`, `nbclient`, `ipykernel` |

---

## 7. System Architecture

```mermaid
flowchart TD
    A["Synthetic Simulator or External UNSW-NB15 CSV"] --> B["Bounded CSV Ingestion and Schema Validation"]
    B --> C["Group-Based Split (Episode / Feature Hash)"]
    C --> D["Versioned Features (baseline_v1 vs engineered_v2)"]
    D --> E["Validation Model Selection and F2 Threshold Freeze"]
    E --> F["Single-Shot Held-Out Evaluation (Canonical Manifest)"]
    G["Unlabeled Traffic CSV (Bundled Demo or Upload)"] --> H["Model Profile Registry (Zero Silent Fallback)"]
    F --> H
    H --> I["Batch Scoring and Deterministic OBS2 / ALT2 Alerts"]
    I --> J["Local Streamlit SOC Dashboard (127.0.0.1)"]
    J --> K["Single-User JSONL Triage and Formula-Safe Exports"]
```

- All validation, ML pipeline, evaluation, alerting, triage, and dashboard helper logic resides in modular files inside `threat_detection/`.
- `app.py` acts strictly as a presentation layer, validating model readiness live before cached loading and clearing displayed results whenever domain, profile, input source, or namespace changes.
- Complete module inventories and security boundaries are documented in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) and [`docs/DASHBOARD_ARCHITECTURE.md`](docs/DASHBOARD_ARCHITECTURE.md).

---

## 8. Dataset Information

All predictive models consume strictly **8 flow-level summary features** (`dur`, `spkts`, `dpkts`, `sbytes`, `dbytes`, `proto`, `service`, `state`). Identifiers, timestamps, attack family labels, scenario names, and ground-truth labels (`label`, `attack_cat`, `scenario`, `episode`, `flow_id`, `timestamp`) are stripped by `schema.features()` prior to scoring.

### A. Offline Synthetic Telemetry (`threat_detection/simulate.py`)

- Generates seeded network-flow telemetry across 7 overlapping benign and attack-like scenarios (`normal_web`, `normal_bulk`, `normal_dns`, `normal_failed`, `scan_like`, `flood_like`, `unusual_transfer`) grouped by `episode`.
- **Development set:** `9,000` flows (`seed=42`, 180 episodes x 50 rows/episode). Synthetic `label = 1` records represent artificial simulator rules, not real-world malicious activity.
- **Held-out TASK 006 evaluation set:** `9,000` independent flows (`seed=314159`, 0 feature-tuple overlap with development).
- **Bundled unlabeled sample:** [`data/sample/demo_flows.csv`](data/sample/demo_flows.csv) (`200` unlabeled synthetic flows, tracked in Git for demonstration).

### B. UNSW-NB15 Benchmark Dataset (External, Not Tracked in Git)

- **Original Creators:** Nour Moustafa and Jill Slay (UNSW Canberra Cyber Range Lab, 2015). Direct UNSW SharePoint access required interactive sign-in and was not bypassed.
- **Pinned Third-Party Mirror Used Locally:** `Mireu-Lab/UNSW-NB15` on Hugging Face (commit `3eb02c4a0a29866b7abcb5ef77c45cf4fcc8f6b0`), mapped to official partition sizes (`175,341` training / `82,332` testing records):
  - `data/raw/UNSW_NB15_training-set.csv`: `175,341` rows, `32,293,018` bytes, SHA-256 `BEC7DD5EC88DC2A0CCC7A07879D338395ED7421750F675FD0339E07DFE0648FA`
  - `data/raw/UNSW_NB15_testing-set.csv`: `82,332` rows, `15,380,800` bytes, SHA-256 `734FE6642EDF758F7C94D7D9149426B49D202FE8E7BF0BEF47392489C3C0A559`
- **Direct Original-File Limitation:** Direct byte-level equality against the original UNSW SharePoint CSVs remains unverified without interactive SharePoint authentication; local integrity and official partition counts are verified in [`docs/DATASET_PROVENANCE.md`](docs/DATASET_PROVENANCE.md).

---

## 9. Data Preprocessing

1. **Pre-Pandas CSV Validation (`threat_detection/ingestion.py`):** Performs bounded single-buffer reads, rejects NUL bytes and invalid UTF-8, validates quoting and consistent row widths via `csv.reader(..., strict=True)`, rejects duplicate original or normalized headers, and reads raw cells with `dtype=str` and `keep_default_na=False` so literal strings such as `'-'` or leading zeros remain intact.
2. **Strict Schema Enforcement (`threat_detection/schema.py`):** Rejects booleans, complex numbers, datetime values, negative numbers, IEEE-754 underflows (`1e-400`), overflows (`1e309`), fractional packet/byte counts, and invalid labels (`0` / `1` verified via `Decimal`). No silent median/mode imputation is performed.
3. **In-Pipeline Scaling and Encoding (`threat_detection/model_pipeline.py`):** Numeric columns undergo `np.log1p` + `StandardScaler`, and categorical columns (`proto`, `service`, `state`) undergo `OneHotEncoder(handle_unknown='ignore')`, fitted strictly inside the training split.

---

## 10. Feature Engineering

The `engineered_v2` representation in `threat_detection/feature_engineering.py` deterministically derives 9 row-local features strictly from the 8 validated input measurements (bringing total pipeline features to 17):

- **Traffic Volume Totals:** `total_packets`, `total_bytes`
- **Directional Asymmetry:** `source_packet_share`, `source_byte_share`
- **Per-Packet Size Ratios:** `source_bytes_per_packet`, `destination_bytes_per_packet`
- **Zero-Duration Flag and Rate Indicators:** `zero_duration`, `log_packet_rate`, `log_byte_rate`

Descriptive `ctx_*` values surfaced in the UI Alert Detail Inspector use these same local calculations for analyst context and never represent SHAP, LIME, or causal feature attribution.

---

## 11. Machine Learning Methodology

1. **Leakage-Resistant Splits:** Synthetic development splits group by `episode`; UNSW-NB15 development splits (`80/20` inside the `175,341`-row training file) group by normalized 8-feature hashes while quarantining `UNSW_NB15_testing-set.csv` (`82,332` rows) strictly for final single-shot evaluation.
2. **Validation Model Selection:** Candidate models are ranked by validation **Average Precision** (`average_precision_score`).
3. **Validation F2 Threshold Selection:** Decision thresholds maximize `F2` subject to validation `precision >= 0.60` when achievable, giving higher weight to threat recall while freezing the operating point before touching test data.

---

## 12. Model Comparison and Selection

Controlled development runs (`threat_detection/model_development.py`) compared Primary eligible models (`LogisticRegression`, `RandomForestClassifier`) across `baseline_v1` and `engineered_v2`, alongside separated Exploratory comparisons (`ExtraTreesClassifier`, `HistGradientBoostingClassifier`):

- **Primary Champion Selected for Both Domains:** `exp_05_random_forest__engineered_v2` (`120` trees, `min_samples_leaf=3`, `class_weight='balanced_subsample'`), achieving **0.7647** Synthetic validation AP (`0.4081` frozen threshold) and **0.9948** UNSW validation AP (`0.1321` frozen threshold).
- Exploratory candidates (`hist_gradient_boosting` validation AP `0.9949` on UNSW) were logged in development reports without altering the frozen primary selection policy.

---

## 13. Model Evaluation Results

### Held-Out Final Evaluation Results (`TASK 006`, Single-Shot, Zero Refitting)

| Domain | Selected Model and Run ID | Threshold | Test Rows | Pos. Prevalence | AP | ROC-AUC | Precision | Recall | F1 / F2 | FPR |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Synthetic** | `random_forest` (`engineered_v2`, `01a9f5f2987d2f9b`) | `0.4081` | `9,000` | `17.74%` | `0.7693` | `0.9235` | `0.5612` | `0.7752` | `0.6511 / 0.7203` | `13.08%` |
| **UNSW-NB15** | `random_forest` (`engineered_v2`, `1535ef7b8eb58fec`) | `0.1321` | `82,332` | `55.06%` | `0.9849` | `0.9792` | `0.7260` | `0.9997` | `0.8412 / 0.9296` | `46.23%` |

- **Historical Reference Baseline (`reports/REFERENCE_RUN.md`):** Starter synthetic run (`run_id: 4b9a48d088d80667`, `1,800` held-out rows) measured Accuracy `85.22%`, Precision `53.98%`, Recall `74.92%`, F1 `62.75%`, AP `75.48%`, ROC-AUC `0.9113`, and FPR `12.72%`.
- **Bundled Sample (`data/sample/demo_flows.csv`, 200 flows):** With frozen synthetic `evaluated_v2`, produces **200 Total Flows**, **152 Benign Flows**, **48 Suspicious Alerts** (`24.00%` Alert Rate), **21 High Priority**, and **27 Medium Priority**.

---

## 14. Generalization Analysis

Evaluating the quarantined UNSW-NB15 testing split (`82,332` rows) across 8-feature development overlap (`REV-017`) revealed substantial generalization sensitivity:

- **Previously Observed in Development (`35,243` rows, 42.81% of test):** `AP = 0.9988`, `Recall = 1.0000`, `Accuracy = 91.84%`, `Precision = 90.28%`, `FPR = 33.71%`.
- **Novel 8-Feature Tuples (`47,089` rows, 57.19% of test):** `AP = 0.9411`, `Recall = 0.9994` (`12` missed detections, all `Fuzzers`), `Accuracy = 69.76%`, `Precision = 56.67%`, **`FPR = 49.98%`**.
- **Category Breakdown Highlights:** On synthetic held-out scenarios, `flood_like` achieved `95.06%` recall (`500/526`), `unusual_transfer` `80.69%`, and `scan_like` `57.66%`, while benign `normal_failed` flows produced a `48.96%` false-positive rate (`611/1,248`).

---

## 15. Threat Detection and Alert Generation

- **Suspicious Prediction vs Confirmed Incident:** A `'suspicious'` classification (`score >= threshold`) is an **uncalibrated classifier ranking signal** indicating statistical similarity to training positives. It is **not** proof of a confirmed cyberattack or malicious compromise.
- **Deterministic Alert Identity (`threat_detection/alerts.py`):** Flagged flows receive deterministic `OBS2-` observation hashes and `ALT2-` alert IDs scoped by `source_namespace`, model identity, and record occurrence index.
- **Priority Bands:** Review priority (`high` when `score >= threshold + 0.5 * (1 - threshold)`, otherwise `medium`) controls analyst review order only, not business risk or incident severity.

---

## 16. Analyst Triage Workflow

- Analysts transition flagged alerts across defined states (`new` -> `under_review`, `closed_benign`, `closed_suspicious`; `under_review` <-> terminal closures) in the **Analyst Triage** section or via `threat_detection/triage.py`.
- **Session vs Persistent Persistence:** Triaging an unsaved session stores decisions in memory until **Save Detection Batch to Disk** writes an isolated batch directory under `outputs/detection/<domain>/<batch_id>/`. Decisions on saved batches append atomically to `triage_events.jsonl` with single-use `submission_token` replay protection while keeping `predictions.csv` immutable.

---

## 17. Security and Privacy Safeguards

- **Localhost Loopback Binding:** `.streamlit/config.toml` sets `address = "127.0.0.1"`, `gatherUsageStats = false`, and `maxUploadSize = 10` MB. No public network listener or authentication database is included.
- **Path Confinement and Symlink Checks (`REV-070`, `REV-071`):** Batch exports and reopens enforce path traversal blocking, NUL-byte rejection, symlink/Windows-reparse rejection, and SHA-256 inventory validation strictly within `outputs/detection/`.
- **Formula-Safe Exports:** `detect.safe_csv()` neutralizes common spreadsheet formula triggers (`=`, `+`, `-`, `@`, `\t`, `\r`, `\n`) with a leading `'` on CSV downloads, and JSON exports forbid non-finite values (`allow_nan=False`).
- **Joblib / Pickle Deserialization Risk:** `joblib.load()` executes Python deserialization; never load untrusted `.joblib` or `.pkl` files. SHA-256 checks in `model_registry.py` verify integrity of locally generated trusted artifacts only.
- **Publication Privacy Hygiene (`REV-021`):** All six notebooks in `notebooks/` have code-cell outputs, execution counts, and embedded images stripped before version control. Raw UNSW data, `.joblib` binaries, uploaded files, and triage logs are excluded via `.gitignore`.

---

## 18. Installation and Setup

**Supported Python Versions:** Python `3.11` is the CI target (`.github/workflows/ci.yml`), and the project is also verified locally on Python `3.13.3`.

### 1. Clone the Repository

```bash
git clone https://github.com/iamayushsaxena/AI-Cybersecurity-Threat-Detection.git
cd AI-Cybersecurity-Threat-Detection
```

### 2. Create and Activate a Virtual Environment

**Windows (PowerShell):**

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
```

*(If Python 3.11 is not installed and you are using a compatible local Python 3 installation, run `python -m venv .venv`. If PowerShell blocks activation scripts, run commands directly with `.\.venv\Scripts\python.exe`.)*

**Linux / macOS:**

```bash
python3.11 -m venv .venv
source .venv/bin/activate
```

### 3. Install Dependencies

```bash
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Optional notebook execution dependencies (`nbformat`, `nbclient`, `ipykernel`):

```bash
python -m pip install -r requirements-dev.txt
```

---

## 19. How to Run the Project

> **Important Fresh-Install Note:** Original frozen `evaluated_v2` model binaries (`outputs/experiments/**/*.joblib`) and canonical evaluation runs (`outputs/evaluations/`) are intentionally excluded from the public GitHub repository. A fresh clone therefore starts with **no `.joblib` files on disk**, so `evaluated_v2` appears unavailable until reproduced locally. The supported fresh-clone demonstration uses `threat_detection.simulate` + `threat_detection.train` to build a trusted local baseline model (`legacy_v1`), without silently substituting a newly trained model for the historical frozen champions.

### Step 1: Generate Offline Synthetic Telemetry

```bash
python -m threat_detection.simulate
```

Generates `9,000` labeled offline synthetic flows at `data/synthetic.csv`.

### Step 2: Train a Local Synthetic Demonstration Model

```bash
python -m threat_detection.train
```

Trains Logistic Regression and Random Forest candidates on `data/synthetic.csv`, selects the best candidate by validation Average Precision, freezes its F2 threshold, and writes `models/synthetic.joblib` plus local metrics under `outputs/experiments/legacy/`.

### Step 3: Run Command-Line Batch Threat Detection (Optional)

```bash
python -m threat_detection.detect --mode synthetic --model-profile legacy_v1 --input data/sample/demo_flows.csv
```

Scores the 200 bundled demonstration flows and writes an isolated detection batch under `outputs/detection/synthetic/`.

*(Optional: To also reproduce the `engineered_v2` candidate experiments locally via `model_development.py`, run `python -m threat_detection.model_development --mode synthetic --include-exploratory`. Note that newly generated experimental artifacts are distinct from the owner's pinned TASK 005/006 historical files and are never silently substituted into `evaluated_v2`.)*

### Step 4: Start the Streamlit Dashboard

```bash
python -m streamlit run app.py
```

Open the URL printed in your terminal (by default `http://127.0.0.1:8501`). Press `Ctrl+C` in the terminal to stop the server.

---

## 20. How to Use the Dashboard

When launching from a fresh repository clone after completing Steps 1 and 2 above:

1. In the left sidebar (**SOC Console Controls**):
   - Keep **Traffic Domain** on `synthetic`.
   - Change **Model Profile** from `Evaluated V2 - Unavailable` to **`Legacy V1 - Available`** (the compatible demonstration model you just trained locally). Notice the sidebar displays **Model Ready** once `Legacy V1` is selected.
   - Keep **Input Data Source** on `Bundled Sample` (or choose `Upload CSV` to test your own flow CSV matching the 8-feature schema).
2. Click **Analyze Traffic** in the navigation menu, review **Staged Input Summary** and **Verified Model & Threshold Configuration**, and click the **Analyze Traffic** button.
3. Open **Security Overview** to examine KPI cards and Altair flow visualizations.
4. Open **Alert Queue** to filter suspicious alerts, inspect raw features and score bands in **Alert Detail Inspector**, and download CSV/JSON reports.
5. Open **Analyst Triage** to transition alert statuses, or save a detection batch from **Analyze Traffic** for reload-safe `triage_events.jsonl` persistence.

---

## 21. Repository Structure

```text
AI-Cybersecurity-Threat-Detection/
├── .github/workflows/ci.yml       # Python CI checks + fresh-clone synthetic smoke pipeline
├── .streamlit/config.toml         # Localhost 127.0.0.1 binding, telemetry off, 10 MB upload cap
├── app.py                         # 6-section dark SOC Streamlit application
├── pytest.ini                     # Pytest test discovery and local_artifacts marker config
├── requirements.txt               # Core runtime and test dependencies
├── requirements-dev.txt           # Optional notebook tooling (nbformat, nbclient, ipykernel)
├── CONTRIBUTING.md                # Development, testing, and documentation standards
├── LICENSE                        # MIT License for original project source code
├── README.md                      # Main project guide and documentation entry point
├── SECURITY.md                    # Defensive scope, joblib deserialization warnings, and controls
├── data/
│   ├── README.md                  # 8-feature schema contract and data policy
│   ├── raw/.gitkeep               # Local placeholder for external UNSW-NB15 CSVs (gitignored)
│   └── sample/
│       ├── demo_flows.csv         # Tracked 200-flow unlabeled demonstration input
│       └── uat/                   # Valid and malformed UAT CSV test fixtures
├── docs/                          # Detailed architecture, evaluation, provenance, and playbook docs
├── images/                        # Verified dashboard screenshots and README guide
├── models/.gitkeep                # Local placeholder for serialized .joblib models (gitignored)
├── notebooks/                     # Output-sanitized Jupyter notebooks (01-06 implemented; 07 planned)
├── outputs/.gitkeep               # Local placeholder for inference batches and reviews (gitignored)
├── reports/                       # Curated synthetic baseline and evaluation reports (UNSW gitignored)
├── tests/                         # Automated unit, integration, AppTest, and Chrome CDP tests
└── threat_detection/              # Core modular Python package
```

---

## 22. Automated Testing

### Fresh-Clone / CI Verification (No Local Binary Artifacts Required)

```bash
python -m compileall -q threat_detection app.py tests
python -m pip check
python -m pytest -m "not local_artifacts" -q
```

In an isolated clean checkout containing only Git-tracked files, all **267** core unit, schema, pipeline, security, and AppTest checks pass (`16` tests requiring local gitignored V2 binaries, TASK 006 evaluation artifacts, or raw UNSW CSVs are deselected via `-m "not local_artifacts"`).

### Full Local Workstation Verification

```bash
python -m pytest -v
```

When local frozen V2 models, TASK 006 canonical evaluation artifacts, raw UNSW benchmark CSVs, and Chrome/Edge are present, all **283** tests pass, including real headless Chrome CDP E2E browser testing and `REV-080` canonical metric verification.

---

## 23. Known Limitations

- **Not Production-Certified:** Intended solely for offline educational exploration and defensive prototype evaluation. It must not be used for live network intrusion prevention or unassisted incident response.
- **High False-Positive Burden Under Domain Shift:** Uncalibrated thresholds frozen on development data yield `46.23%` FPR on official UNSW-NB15 testing (`49.98%` on novel tuples) and `48.96%` FPR on synthetic `normal_failed` flows. At low real-world anomaly prevalence, false alert volume would be operationally unsustainable without recalibration and richer telemetry.
- **Limited Per-Flow Context and No XAI:** Uses 8 flow summary fields (plus 9 row-local ratios) without packet payload inspection, host telemetry, multi-flow correlation, or SHAP/LIME causal explanations.
- **Single-User Lab Interface:** Lacks multi-user authentication, TLS, enterprise SIEM integration, and sandboxing on legacy CLI `--model-dir` / `--report-dir` training flags.

---

## 24. Future Enhancements

- Complete unsupervised anomaly exploration in `notebooks/07_anomaly_detection.ipynb` (`IsolationForest`).
- Populate structured offline investigation walkthroughs in `docs/incidents/`.
- Explore probability calibration (`CalibratedClassifierCV`) and prevalence-aware thresholding under separate validation protocols.
- Add explainable AI (XAI) feature attribution alongside current descriptive context.
- Implement chronological / external-site telemetry validation and multi-user authentication for deployment readiness.

---

## 25. Dataset Attribution and References

Software ownership and third-party rights are strictly separated across components:

- **Original Project Source Code (`threat_detection/`, `app.py`, `tests/`, `docs/`):** Authored for this project; licensed under the [MIT License](LICENSE) (`Copyright (c) 2026 Ayush Saxena`).
- **Synthetic Flow Data (`threat_detection/simulate.py`, `data/sample/demo_flows.csv`):** Artificially generated project data; does not contain real network captures or UNSW records.
- **Third-Party Libraries (`requirements.txt`, `requirements-dev.txt`):** Governed by their respective open-source licenses (`BSD-3-Clause`, `Apache-2.0`, `MIT`, `PSF`, `Matplotlib`).
- **Trained Model Artifacts (`.joblib`, local only):** Excluded from public distribution; subject to underlying training dataset conditions when trained on UNSW-NB15.
- **UNSW-NB15 Dataset Terms:** Copyright asserted by Nour Moustafa and Jill Slay ([https://research.unsw.edu.au/projects/unsw-nb15-dataset](https://research.unsw.edu.au/projects/unsw-nb15-dataset), DOI `10.26190/5D7AC5B1E8485`). Free use is granted in perpetuity for **academic research purposes**; **commercial use is prohibited without explicit agreement with the authors**. The MIT License for this repository covers original project source code and documentation only and does not apply to or grant rights over UNSW-NB15.

### Required UNSW-NB15 Academic Citations

1. Moustafa, Nour, and Jill Slay. *"UNSW-NB15: a comprehensive data set for network intrusion detection systems (UNSW-NB15 network data set)."* Military Communications and Information Systems Conference (MilCIS), IEEE, 2015.
2. Moustafa, Nour, and Jill Slay. *"The evaluation of Network Anomaly Detection Systems: Statistical analysis of the UNSW-NB15 dataset and the comparison with the KDD99 dataset."* Information Security Journal: A Global Perspective, 2016, pp. 1-14.
3. Moustafa, Nour, et al. *"Novel geometric area analysis technique for anomaly detection using trapezoidal area estimation on large-scale networks."* IEEE Transactions on Big Data, 2017.
4. Moustafa, Nour, et al. *"Big data analytics for intrusion detection system: statistical decision-making using finite dirichlet mixture models."* Data Analytics and Decision Support for Cybersecurity, Springer, Cham, 2017, pp. 127-156.
5. Sarhan, Mohanad, Siamak Layeghy, Nour Moustafa, and Marius Portmann. *"NetFlow Datasets for Machine Learning-Based Network Intrusion Detection Systems."* BDTA/WiCON 2020 Proceedings, p. 117, Springer Nature, 2020.

---

## 26. License

Original project source code and documentation in this repository are licensed under the **MIT License** (`Copyright (c) 2026 Ayush Saxena`). See the root [LICENSE](LICENSE) file for the full license text.

The MIT License applies strictly to original project source code, configuration, and documentation authored for this repository. It does not grant any rights over the third-party UNSW-NB15 benchmark dataset or third-party open-source dependencies, which remain governed by their own terms and licenses.

---

## 27. Contact & Connect

**Author:** Ayush Saxena  
**LinkedIn:** [linkedin.com/in/iamayushsaxena](https://www.linkedin.com/in/iamayushsaxena/)  
**GitHub:** [github.com/iamayushsaxena](https://github.com/iamayushsaxena)  
**Email:** [aysaxena8880@gmail.com](mailto:aysaxena8880@gmail.com)
