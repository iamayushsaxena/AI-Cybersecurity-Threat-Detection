# Notebooks Roadmap

---

## 1. Purpose of Exploratory Notebooks

Notebooks in this directory support interactive data science and cybersecurity investigation workflows, including:

- Exploratory Data Analysis (EDA) on synthetic and public network-flow datasets.
- Inspecting data quality, missing values, category cardinalities, and class imbalance.
- Prototyping and validating feature engineering ideas before promoting them into core modules.
- Comparing candidate models, decision thresholds, and error patterns visually.

---

## 2. Notebook Sequence & Status

| Order | Notebook Filename | Scope | Status |
| :--- | :--- | :--- | :--- |
| 1 | [01_dataset_exploration.ipynb](./01_dataset_exploration.ipynb) | Synthetic & UNSW-NB15 schema inspection, graceful `verify_unsw_acquisition()` provenance checks (`REV-038`/`REV-044`), `REV-032` scope-restricted error bounds, shared-bin EDA charts, portable `.venv` kernel check (`REV-045`), and separated JSON exports (`REV-021`: outputs sanitized before GitHub publication) | **Implemented & Output-Sanitized (`REV-021`)** |
| 2 | [02_data_cleaning.ipynb](./02_data_cleaning.ipynb) | Reads Notebook 01 reports (`REV-041` explicit execution dependency); verifies report currency via `inspect_unsw_quality_report()` (`REV-046`), exact integer/label precision (`REV-030`/`REV-042`), `dur` underflow rejection (`REV-043`), blank episode rejection (`REV-031`), token preservation (`REV-033`), unsupported types (`REV-034`), overflow/underflow diagnostics (`REV-036`), opt-in error bounds (`REV-032`), and graceful provenance failures (`REV-038`/`REV-044`) | **Implemented & Output-Sanitized (`REV-021`)** |
| 3 | [03_feature_engineering.ipynb](./03_feature_engineering.ipynb) | Versioned `baseline_v1` (8-feat) and experimental `engineered_v2` (17-feat) builder (`feature_engineering.py`), extreme-value/zero-denominator verification, development-only synthetic & verified UNSW distributions/correlations, deterministic error-bound invariance, and candidate UNSW attribute research (`REV-021`: outputs sanitized before GitHub publication) | **Implemented & Output-Sanitized (`REV-021`)** |
| 4 | [04_model_comparison.ipynb](./04_model_comparison.ipynb) | Primary (`LR`/`RF`) vs. expanded exploratory (`Extra Trees`/`HistGBM`) development comparisons on `baseline_v1` vs. `engineered_v2`, frozen primary manifest & confusion-matrix inspection, double-`log1p` verification, and TASK 006 protocol readiness (`REV-021`: outputs and embedded images sanitized before GitHub publication) | **Implemented & Output-Sanitized (`REV-021`)** |
| 5 | [05_model_evaluation.ipynb](./05_model_evaluation.ipynb) | Single-shot TASK 006 frozen champion evaluation (`evaluation.py`), validation-vs-test comparison, `REV-017` observed-vs-novel generalization, category-level error analysis, hypothetical alert burden, latency/memory benchmarks, and numerical reproducibility (`REV-021`: outputs sanitized before GitHub publication) | **Implemented & Output-Sanitized (`REV-021`)** |
| 6 | [06_threat_detection_and_alerts.ipynb](./06_threat_detection_and_alerts.ipynb) | Versioned model registry (`legacy_v1` vs. `evaluated_v2`), verified frozen loading, single-pass `engineered_v2` scoring, deterministic `ALT2-` alert identity (`REV-039`), review priorities, `demo_flows.csv` V2 demonstration, safe CSV/JSON exports, local JSONL triage lifecycle, and artificial UNSW fixture checks (`REV-021`: outputs sanitized before GitHub publication) | **Implemented & Output-Sanitized (`REV-021`)** |
| 7 | `07_anomaly_detection.ipynb` | Future unsupervised anomaly detection exploration using Isolation Forest | Planned |

---

## 3. Code Reuse & Publication Hygiene Policy

- **Reuse Core Modules:** Notebooks import and reuse `threat_detection.schema`, `threat_detection.ingestion`, `threat_detection.data_quality`, `threat_detection.feature_engineering`, `threat_detection.model_pipeline`, `threat_detection.model_development`, `threat_detection.evaluation`, `threat_detection.model_registry`, `threat_detection.alerts`, `threat_detection.triage`, `threat_detection.detect`, and `threat_detection.train` directly instead of duplicating validation, feature derivation, evaluation, detection, identity, or splitting logic.
- **Reproducible Execution:** Install notebook tooling via `pip install -r requirements-dev.txt` (`nbformat`, `nbclient`, `ipykernel`) using the project `.venv` and execute notebooks locally from the repository root.
- **Sanitized Public Outputs (`REV-021`):** Public `.ipynb` files in Git have executed cell outputs and volatile execution metadata stripped (`execution_count = null`, `outputs = []`) to prevent accidental leakage of local benchmark tables, host environment metadata, or large embedded binary plots. Original executed local notebook evidence is preserved separately outside version control (`outputs/local_notebook_evidence/`, excluded by `.gitignore`).
