# Beginner's Implementation Guide

## Stage 1 — Understand the Problem

A network flow summarizes an exchange: duration, packet and byte volume, protocol, service, and state. An intrusion detection system flags patterns that may warrant human review—it does not prove compromise or automatically block traffic. A SOC analyst investigates alerts and corroborates independent evidence. Learn TCP/UDP, DNS, HTTP, packet vs. flow telemetry, confusion matrices, and Python modules before modifying the models.

---

## Stage 2 — Prepare Your Environment

Follow the [README.md](../README.md) quick start.
- **CI Target / Recommended Python:** `3.11` (`.github/workflows/ci.yml`).
- **Local Workstation Python:** Local verification in this workspace runs on `Python 3.13.3` via `.\.venv\Scripts\python.exe`.
- Verify tools from the project root: `python --version`, `git --version`, and `python -m pip --version`. Do not commit virtual environments, credentials, downloaded UNSW datasets, or `.joblib` model files.

---

## Stage 3 — Generate and Explore Data

Run the offline simulator:

```bash
python -m threat_detection.simulate
```

Inspect the generated CSV in Python:

```python
import pandas as pd
x = pd.read_csv('data/synthetic.csv')
print(x.head())
print(x.info())
print(x['label'].value_counts(normalize=True))
print(x.groupby('scenario')[['dur', 'spkts', 'dpkts', 'sbytes', 'dbytes']].median())
print(x.isna().sum())
```

`simulate.generate()` samples seven overlapping profiles (`normal_web`, `normal_dns`, `normal_bulk`, `normal_failed`, `scan_like`, `flood_like`, `unusual_transfer`) with episode-level variation and artificial ground truth (`label = 1` is synthetic ground truth, not real-world attack evidence). It creates CSV rows only—no network connections.

---

## Stage 4 — Read the Code in Order

1. `threat_detection/schema.py`: `NUMERIC`, `CATEGORICAL`, and `FEATURES` define the exact 8-feature contract. `normalize()` standardizes column names; `features()` validates values and strips all extra/metadata columns; `labels()` validates binary `0`/`1` labels separately to prevent leakage.
2. `threat_detection/simulate.py`: `generate()` uses NumPy's seeded `default_rng` and returns a DataFrame. `main()` parses CLI args (`--out`, `--seed`, `--episodes`, `--rows`, `--prefix`, `--unlabeled`) and writes CSV. `--unlabeled` removes `label` and `scenario` so the output resembles real inference input.
3. `threat_detection/train.py`: `partition()` splits synthetic rows by `episode` (60/20/20 via `GroupShuffleSplit`) or UNSW official training rows by feature `hashes()` (80/20 train/val) while keeping the official UNSW test split intact. `pipeline()` chains `FunctionTransformer(np.log1p)` + `StandardScaler` on numeric columns and `OneHotEncoder(handle_unknown='ignore')` on categorical columns, fit strictly on training data. `choose_threshold()` maximizes validation F2 while targeting precision `>= 0.60` if feasible. `train()` compares `LogisticRegression` and `RandomForestClassifier` by validation `average_precision_score`, evaluates once on held-out test, and saves `models/<mode>.joblib` plus `reports/<mode>_*`.
4. `threat_detection/detect.py`: `load_model()` loads a locally trusted `.joblib` bundle and checks `mode`, `features`, and `sklearn_version`. `score_records()` validates input features, computes uncalibrated scores (`predict_proba`), applies the saved `threshold`, assigns `priority` (`none`, `medium`, `high`), `alert_id`, and `triage_status`. `safe_csv()` neutralizes formula prefixes. `main()` exports predictions without touching any network device.
5. `app.py`: Local Streamlit UI (`127.0.0.1`, max `10 MB` / `50,000` rows) calling `load_model()`, `score_records()`, and `safe_csv()`. Batch-only; no streaming, XAI attribution, or persistent case database.
6. `tests/test_pipeline.py`: 12 automated tests covering simulator reproducibility, schema leakage exclusion, invalid numeric checks, missing column rejection, group split isolation, threshold selection, CSV formula safety, end-to-end synthetic training/scoring, and the UNSW adapter on synthetic fixtures.

---

## Stage 5 — Train and Evaluate

Run `python -m threat_detection.train`, then inspect `reports/synthetic_metrics.json` and the PNG plots.
- Precision $= \text{TP} / (\text{TP} + \text{FP})$; Recall $= \text{TP} / (\text{TP} + \text{FN})$; $F_1 = 2PR/(P+R)$; $F_2$ weights recall higher than precision.
- Average precision summarizes the ranked precision-recall curve (distinct from trapezoidal PR-AUC); ROC-AUC measures positive-over-negative ranking.
- Remember: historical metrics in `reports/` belong to the reference run; compare your own local runs cleanly without overwriting tracked reference evidence unless updating the baseline intentionally.

---

## Stage 6 — Score and Triage

Run `python -m threat_detection.detect` and inspect `outputs/predictions.csv`, or start `python -m streamlit run app.py`. Remember that an unlabeled demonstration batch measures only alert counts, not true detection accuracy. Follow [SOC_PLAYBOOK.md](./SOC_PLAYBOOK.md) and [incidents/README.md](./incidents/README.md) when planning future case studies.

---

## Stage 7 — Future Improvements & Validation

Once the UNSW-NB15 CSVs are downloaded under `data/raw/`, evaluate `--mode unsw` separately (outputs are ignored under `reports/unsw_*`). Future extensions planned in [notebooks/README.md](../notebooks/README.md) and [ARCHITECTURE.md](./ARCHITECTURE.md) include exploratory notebooks, `IsolationForest` anomaly detection, probability calibration, and XAI attribution.

---

## Troubleshooting

- `ModuleNotFoundError`: Ensure the `.venv` interpreter is active and `python -m pip install -r requirements.txt` succeeded.
- Missing model warning in Streamlit: Run `python -m threat_detection.simulate` and `python -m threat_detection.train` first.
- Invalid input error: Compare headers and numeric types against [DATA_DICTIONARY.md](./DATA_DICTIONARY.md). Missing/negative/non-finite inputs are intentionally rejected.
- Version mismatch error: Retrain locally with the current `scikit-learn` version (`1.8.0`).
- Port busy: `python -m streamlit run app.py --server.port 8502`.
- Tests: Run `python -m pytest -q` from the repository root. Never add a passing CI badge unless GitHub Actions has actually passed.
