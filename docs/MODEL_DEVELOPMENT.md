# Model Development & Controlled Experimentation (`TASK 005` / `TASK 005-R1`)

> **Scope:** Development-only controlled experiments across `baseline_v1` (8 raw features) and experimental `engineered_v2` (17 features) using `threat_detection/model_pipeline.py` and `threat_detection/model_development.py`.  
> **Held-Out Test Policy (During TASK 005 / 005-R1):** Final evaluation remained **`NOT PERFORMED`** during model selection (`task005_primary.json`, `task006_protocol.json`), keeping both `UNSW_NB15_testing-set.csv` and the fresh synthetic evaluation set quarantined under [FINAL_EVALUATION_PROTOCOL.md](./FINAL_EVALUATION_PROTOCOL.md). Subsequent single-shot TASK 006 evaluation of those frozen primary champions is documented in [MODEL_EVALUATION.md](./MODEL_EVALUATION.md).

---

## 1. Protocol Roles & Model Families (`REV-048`)

Future default development runs use **only the approved primary protocol** (`PRIMARY_CANDIDATE` + `REFERENCE_BASELINE`). Exploratory models (`EXPLORATORY_CANDIDATE`) are preserved from the expanded TASK 005 historical comparison and can be enabled explicitly (`--include-exploratory`), without altering primary selection:

1. **Reference Baseline (`REFERENCE_BASELINE`, unconditionally excluded from selection):**
   - `dummy_prior` (`DummyClassifier(strategy='prior')`)
2. **Approved Primary Candidates (`PRIMARY_CANDIDATE`, eligible for frozen TASK 006 final evaluation):**
   - `logistic_regression` (`LogisticRegression(max_iter=1000, class_weight='balanced', random_state=42)`)
   - `random_forest` (`RandomForestClassifier(n_estimators=120, min_samples_leaf=3, class_weight='balanced_subsample', random_state=42, n_jobs=-1)`)
3. **Expanded Exploratory Candidates (`EXPLORATORY_CANDIDATE`, preserved locally; not promoted to final evaluation):**
   - `extra_trees` (`ExtraTreesClassifier(n_estimators=120, min_samples_leaf=3, class_weight='balanced_subsample', random_state=42, n_jobs=-1)`)
   - `hist_gradient_boosting` (`HistGradientBoostingClassifier(max_iter=150, learning_rate=0.08, max_leaf_nodes=31, min_samples_leaf=20, class_weight='balanced', random_state=42)`) — *note: uses default `early_stopping='auto'`, which holds out an internal `10%` validation subset during fitting when `train_rows > 10,000` (UNSW `141,597` rows), whereas on Synthetic (`5,400` rows) it fits on all training rows.*

---

## 2. Pipeline Architecture (`threat_detection/model_pipeline.py`)

Each pipeline comprises three fitted stages:
1. `features`: `FeatureVersionTransformer(version=...)` wrapping `feature_engineering.build_features(X, version=...)`.
2. `preprocess`: Double-`log1p`-safe `ColumnTransformer`:
   - `num_log1p` (`np.log1p` -> `StandardScaler`): `dur`, `spkts`, `dpkts`, `sbytes`, `dbytes`, `total_packets`, `total_bytes`, `source_bytes_per_packet`, `destination_bytes_per_packet`.
   - `num_scale_only` (`StandardScaler` only, **no second `log1p`**): `log_packet_rate`, `log_byte_rate`, `source_packet_share`, `source_byte_share`.
   - `num_binary` (`'passthrough'`): `zero_duration`.
   - `cat` (`OneHotEncoder(handle_unknown='ignore')`): `proto`, `service`, `state`.
3. `classifier`: Exact estimator matching declared `model_family`, verified post-deserialization by `load_experiment_artifact()`.

---

## 3. Synthetic Development Validation Results (`data/synthetic.csv`)

Source: `180` episodes (`9,000` rows, `50` rows/episode). Complete source CSV loaded, `36` historical held-out episodes (`1,800` rows) excluded before modeling, leaving `144` development episodes (`7,200` rows): **`108` training episodes (`5,400` rows)** and **`36` validation episodes (`1,800` rows)**. Held-out rows were never used for fitting, threshold selection, candidate selection, or scoring.

| Experiment ID | Role | Features | Selected | Val AP | Val ROC-AUC | Val F2 | Precision | Recall | Threshold |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `exp_05_random_forest__engineered_v2` | `PRIMARY` | `engineered_v2` | **Primary** | **0.7797** | 0.9259 | **0.7092** | 0.6020 | **0.7422** | `0.4080757234422016` |
| `exp_07_extra_trees__engineered_v2` | `EXPLORATORY` | `engineered_v2` | No | 0.7736 | 0.9262 | 0.6973 | 0.6000 | 0.7267 | `0.5413715166704278` |
| `exp_09_hist_gradient_boosting__engineered_v2` | `EXPLORATORY` | `engineered_v2` | No | 0.7705 | 0.9211 | 0.6765 | 0.6000 | 0.6988 | `0.5284658499366894` |
| `exp_08_hist_gradient_boosting__baseline_v1` | `EXPLORATORY` | `baseline_v1` | No | 0.7621 | 0.9187 | 0.6791 | 0.6011 | 0.7019 | `0.584763391472474` |
| `exp_04_random_forest__baseline_v1` | `PRIMARY` | `baseline_v1` | No | 0.7442 | 0.9146 | 0.6955 | 0.6021 | 0.7236 | `0.44373980576873184` |
| `exp_03_logistic_regression__engineered_v2` | `PRIMARY` | `engineered_v2` | No | 0.7074 | 0.9054 | 0.6636 | 0.6050 | 0.6801 | `0.6601573541258186` |
| `exp_06_extra_trees__baseline_v1` | `EXPLORATORY` | `baseline_v1` | No | 0.6895 | 0.8895 | 0.6539 | 0.6039 | 0.6677 | `0.5769992893677749` |
| `exp_02_logistic_regression__baseline_v1` | `PRIMARY` | `baseline_v1` | No | 0.5996 | 0.8800 | 0.5256 | 0.6029 | 0.5093 | `0.7448496116872596` |
| `exp_01_dummy_prior__baseline_v1` | `REFERENCE` | `baseline_v1` | Control | 0.1789 | 0.5000 | 0.5214 | 0.1789 | 1.0000 | `0.19240740740740742` |

- **Approved Primary Frozen Manifest:** `outputs/experiments/synthetic/frozen_selections/task005_primary.json` (`exp_05_random_forest__engineered_v2`, `run_id = 01a9f5f2987d2f9b`).
- **Average Precision (AP) Note:** Values represent step-function `sklearn.metrics.average_precision_score` on the 1,800-row validation split.

---

## 4. UNSW-NB15 Development Validation Results (`UNSW_NB15_training-set.csv` Only)

Source: `UNSW_NB15_training-set.csv` (`175,341` rows, SHA-256 `BEC7DD5EC88DC2A0CCC7A07879D338395ED7421750F675FD0339E07DFE0648FA`), partitioned by 8-feature signature hash into `141,597` training rows and `33,744` validation rows (`0` shared hashes). Official `UNSW_NB15_testing-set.csv` was **never parsed or scored**.

| Experiment ID | Role | Features | Selected | Val AP | Val ROC-AUC | Val F2 | Precision | Recall | Threshold |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `exp_09_hist_gradient_boosting__engineered_v2` | `EXPLORATORY` | `engineered_v2` | Expanded Only | 0.9949 | 0.9892 | 0.9811 | 0.9127 | 0.9998 | `0.17785040597449686` |
| `exp_05_random_forest__engineered_v2` | `PRIMARY` | `engineered_v2` | **Primary** | **0.9948** | **0.9889** | **0.9808** | 0.9120 | **0.9997** | `0.13213972748955305` |
| `exp_08_hist_gradient_boosting__baseline_v1` | `EXPLORATORY` | `baseline_v1` | No | 0.9946 | 0.9885 | 0.9808 | 0.9141 | 0.9990 | `0.23251359319678136` |
| `exp_04_random_forest__baseline_v1` | `PRIMARY` | `baseline_v1` | No | 0.9944 | 0.9883 | 0.9808 | 0.9118 | 0.9997 | `0.17684955386705267` |
| `exp_07_extra_trees__engineered_v2` | `EXPLORATORY` | `engineered_v2` | No | 0.9940 | 0.9873 | 0.9809 | 0.9128 | 0.9996 | `0.3103867925408204` |
| `exp_06_extra_trees__baseline_v1` | `EXPLORATORY` | `baseline_v1` | No | 0.9928 | 0.9849 | 0.9808 | 0.9124 | 0.9995 | `0.2919169951172117` |
| `exp_03_logistic_regression__engineered_v2` | `PRIMARY` | `engineered_v2` | No | 0.9784 | 0.9543 | 0.9656 | 0.8679 | 0.9935 | `0.14865564187086147` |
| `exp_02_logistic_regression__baseline_v1` | `PRIMARY` | `baseline_v1` | No | 0.9745 | 0.9449 | 0.9531 | 0.8557 | 0.9810 | `0.1713779977930128` |
| `exp_01_dummy_prior__baseline_v1` | `REFERENCE` | `baseline_v1` | Control | 0.6847 | 0.5000 | 0.9157 | 0.6847 | 1.0000 | `0.6796401053694641` |

- **Approved Primary Frozen Manifest:** `outputs/experiments/unsw/frozen_selections/task005_primary.json` (`exp_05_random_forest__engineered_v2`, `run_id = 1535ef7b8eb58fec`, Validation AP = `0.9947742629768751`).
- **Expanded Exploratory Distinction (`REV-048`):** `exp_09_hist_gradient_boosting__engineered_v2` (`0.9949085294599557`) is preserved as the winner of the expanded exploratory comparison only and is **not** promoted to final evaluation.

---

## 5. Generated Comparison Reports & Related Documents

- Feature-version deltas & transformed feature counts: `reports/model_development/{synthetic,unsw}_feature_version_comparison.json`
- Primary & exploratory separation reports: `reports/model_development/{synthetic,unsw}_{primary_selection,exploratory_comparison}.json`
- Validation confusion matrices: `reports/model_development/{synthetic,unsw}_validation_confusion_matrices.png`
- [Experiment Protocol](./EXPERIMENT_PROTOCOL.md) | [Final Evaluation Protocol](./FINAL_EVALUATION_PROTOCOL.md) | [Model Artifact Contract](./MODEL_ARTIFACT_CONTRACT.md) | [Notebook 04](../notebooks/04_model_comparison.ipynb)
