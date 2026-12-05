# Model Card — Reference Synthetic Experiment & Local Verification Status

> **Evidence Provenance Notice:**  
> Sections 3 and 4 preserve historical baseline reference evidence from the original starter archive ([reports/REFERENCE_RUN.md](../reports/REFERENCE_RUN.md), `run_id: 4b9a48d088d80667`). Section 7 documents the **completed TASK 006 frozen held-out evaluations** (`synthetic`: `9,000` flows; `UNSW-NB15`: `82,332` testing flows).  
> **Future Enhancement:** Unsupervised `IsolationForest` anomaly detection (`notebooks/07_anomaly_detection.ipynb`) and score calibration remain planned future work and are not implemented.

---

## 1. Intended Use

Educational decision support for binary classification (`'benign'` vs. `'suspicious'`) of network-flow records using eight tabular features. Human review is required. **Not** intended for production network monitoring, malware attribution, automated firewall enforcement, or assessing a real organization. The optional UNSW-NB15 workflow (`--mode unsw`) must be trained and reported separately.

---

## 2. Methodology (Implemented in `threat_detection/train.py`)

- **Synthetic Data & Splitting:** `9,000` simulated labeled records from `180` episodes (50 rows/episode, shared episode random effect). `GroupShuffleSplit` by `episode` produces `5,400` train / `1,800` validation / `1,800` test records (`60/20/20`); no episode crosses a split. This is randomized group holdout, not chronological validation.
- **Preprocessing (`pipeline()`):** Numeric features (`dur`, `spkts`, `dpkts`, `sbytes`, `dbytes`) undergo `np.log1p` followed by `StandardScaler`; categorical features (`proto`, `service`, `state`) undergo `OneHotEncoder(handle_unknown='ignore')`. No missing-value imputation is performed (`schema.py` rejects invalid inputs). Preprocessing fits strictly on training rows.
- **Candidate Comparison:** Compares class-weighted `LogisticRegression` and class-weighted `RandomForestClassifier`, selecting the candidate with the highest validation **average precision** (`average_precision_score`, distinct from trapezoidal PR-AUC; constant-score baseline equals positive prevalence).
- **Threshold Selection (`choose_threshold()`):** Selects threshold on validation data maximizing $F_2$ subject to minimum precision `0.60` when feasible; otherwise maximizes $F_2$ without that constraint and sets `precision_target_met = False`. Test data is never used for tuning.
- **Artifact Persistence:** Saves fitted pipeline, `mode`, `threshold`, `run_id` (a 16-char SHA-256 reproducibility fingerprint, not a cryptographic signature), `name`, `features`, and `sklearn_version` to `models/<mode>.joblib`.

---

## 3. Historical Reference Experiment — Validation Comparison (`run_id: 4b9a48d088d80667`)

| Model | Validation AP | Validation Precision | Validation Recall | Validation F1 | Validation F2 | Threshold | Precision >= 0.60 Met |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| Logistic Regression | 0.5996 | 0.6029 | 0.5093 | 0.5522 | 0.5256 | 0.7448 | True |
| Random Forest *(Selected)* | 0.7442 | 0.6021 | 0.7236 | 0.6573 | 0.6955 | 0.4437 | True |

---

## 4. Historical Reference Experiment — Held-Out Synthetic Test Results

*(Source: `reports/synthetic_metrics.json`, 1,800 held-out test records, positive prevalence `16.61%`)*

- **Metrics:** Accuracy `85.22%`, Precision `53.98%`, Recall `74.92%`, F1 `62.75%`, F2 `69.52%`, Average Precision `75.48%`, ROC-AUC `0.9113`, False Positive Rate `12.72%`.
- **Confusion Matrix:** `TN = 1310`, `FP = 191`, `FN = 75`, `TP = 224` (`1,800` total; `0` test rows matched development feature hashes). An all-benign classifier would achieve `83.39%` accuracy with `0%` recall.
- **Category Alert Rates:**
  - `normal_failed` (`label = 0`, `n = 250`): flagged `46.00%` (`115/250`)
  - `normal_bulk` (`label = 0`, `n = 249`): flagged `14.46%`
  - `normal_dns` (`label = 0`, `n = 362`): flagged `4.42%`
  - `normal_web` (`label = 0`, `n = 640`): flagged `3.75%`
  - `scan_like` (`label = 1`, `n = 89`): recall `52.81%` (`47/89`)
  - `unusual_transfer` (`label = 1`, `n = 93`): recall `72.04%` (`67/93`)
  - `flood_like` (`label = 1`, `n = 117`): recall `94.02%` (`110/117`)

---

## 5. Local Verification Runs

Local isolated smoke tests are executed outside the tracked `reports/` directory so the historical reference evidence above remains intact. See [docs/06_execution_log_and_validation.md](./06_execution_log_and_validation.md) for local execution results.

---

## 6. Limitations, Safeguards & Unsupported Uses

- **Decision-Support Only (Unsupported Use Cases):** Intended strictly for educational security research and offline analyst triage support. **Do not** use this system for autonomous firewall/IPS blocking, automated host quarantine, calibrated probabilistic risk scoring, legal attribution, or production SOC certification without local labeled telemetry and operational hardening.
- **Synthetic Ground Truth:** Synthetic `label = 1` represents artificial simulator assumptions (`simulate.py`), **not** proof of real-world malicious traffic.
- **Uncalibrated Scores:** `class_weight='balanced_subsample'` and training-vs-test prevalence differences mean `score` is a relative ranking score, **not** a calibrated incident probability (`Brier` `0.0843` synthetic / `0.0674` UNSW).
- **Prevalence-Driven False Positive Inflation (`REV-017`):** Validation thresholds frozen on development data (`0.4080757234422016` synthetic; `0.13213972748955305` UNSW) do not automatically hold when real-world attack prevalence drops (`UNSW` test `FPR = 46.23%`, rising to `49.98%` on novel benign 8-feature tuples; `normal_failed` synthetic `FPR = 48.96%`). At `0.1%`–`1.0%` anomaly prevalence, an uncalibrated `46.23%` FPR projects to `~4,600` false alerts per `10,000` flows (`0.22%`–`2.14%` hypothetical precision).
- **Generalization Scope Limits:** In UNSW-NB15, "novel" means previously unseen normalized 8-feature combinations (`47,089` rows = `57.19%` of test), **not** verified zero-day exploits. All `12` UNSW false negatives occurred on novel `Fuzzers` tuples (`99.80%` recall); `scan_like` synthetic recall dropped to `57.66%`; `Worms` (`44` rows) carries low statistical precision (`small_sample_flag = True`).
- **8+9 Row-Local Telemetry Limit:** Both `baseline_v1` and `engineered_v2` observe per-flow summary counters only — omitting packet payloads, DNS/HTTP headers, host telemetry, and multi-flow temporal sequences.
- **UNSW-NB15 Historical Mirror Provenance:** Public evaluation uses the verified `2015` UNSW-NB15 testing split obtained via the pinned `Mireu-Lab/UNSW-NB15` mirror; direct byte-level checksum verification against UNSW-hosted originals remains unverified.
- **Single-Seed & Operational Scope:** Single-seed training (`42`) and fresh synthetic evaluation (`314159`) without confidence intervals or XAI feature attribution. Under TASK 007, operational [detect.py](../threat_detection/detect.py) integrates both `legacy_v1` (`baseline_v1` schema v1, default for backward compatibility) and the recommended `evaluated_v2` profile (`engineered_v2` schema v2 verified via [model_registry.py](../threat_detection/model_registry.py) with unchanged thresholds), while `app.py` upgrade remains deferred to TASK 008 and `18` TASK 005/005-R1 `.joblib` candidates stay preserved untouched.

---

## 7. TASK 006 Frozen Final Evaluation Results (No Refit, No Retuning)

Both approved TASK 005-R1 primary champions (`exp_05_random_forest__engineered_v2`, `120` trees) were evaluated once on their held-out domains via `threat_detection.evaluation` using pre-registered thresholds (`final_evaluation_status` preserved untouched inside frozen pre-evaluation manifests):

| Domain | Execution ID | Run ID | Artifact SHA-256 | Threshold | Eval Rows | Prevalence | AP | ROC-AUC | Precision | Recall | F1 / F2 | FPR |
| :--- | :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Synthetic** | `eval_20261204T092442Z_84d4a87d` | `01a9f5f2987d2f9b` | `E682DECFA6DA63610129572241230A781FB96F218AAD4BA5D8EF790E6D06B7E8` | `0.4081` | `9,000` (`seed=314159`, `0` dev overlap) | `17.74%` | `0.7693` | `0.9235` | `0.5612` | `0.7752` | `0.6511 / 0.7203` | `13.08%` |
| **UNSW-NB15** | `eval_20261204T092453Z_14ef4373` | `1535ef7b8eb58fec` | `7A0B7BCB7A6B9E01D5F4D600BE57A92E3FCBA33BF74E54A829B1EA8D6ECAD668` | `0.1321` | `82,332` (`UNSW_NB15_testing-set.csv`) | `55.06%` | `0.9849` | `0.9792` | `0.7260` | `0.9997` | `0.8412 / 0.9296` | `46.23%` |

- **UNSW Observed vs. Novel (`REV-017`):** Previously observed 8-feature tuples (`35,243` rows = `42.81%`, `75.78%` prevalence) achieved `AP = 0.9988`, `Recall = 1.0000`, `Accuracy = 0.9184`, `FPR = 33.71%`; novel tuples (`47,089` rows = `57.19%`, `39.55%` prevalence) achieved `AP = 0.9411`, `Recall = 0.9994`, `Accuracy = 0.6976`, `Precision = 0.5667`, `FPR = 49.98%`.
- **TASK 007 Operational Inference Note:** Measured inference using synthetic `evaluated_v2` on bundled `data/sample/demo_flows.csv` (`200` unlabeled flows) generated `48` alerts (`24.00%`: `21` high `>= 0.7040`, `27` medium). See [MODEL_EVALUATION.md](./MODEL_EVALUATION.md), [THREAT_DETECTION.md](./THREAT_DETECTION.md), [MODEL_REGISTRY.md](./MODEL_REGISTRY.md), [ALERT_CONTRACT.md](./ALERT_CONTRACT.md), and [TRIAGE_WORKFLOW.md](./TRIAGE_WORKFLOW.md).

References: [scikit-learn threshold tuning](https://scikit-learn.org/stable/modules/classification_threshold.html), [precision-recall](https://scikit-learn.org/stable/auto_examples/model_selection/plot_precision_recall.html), [UNSW-NB15 source](https://research.unsw.edu.au/projects/unsw-nb15-dataset).
