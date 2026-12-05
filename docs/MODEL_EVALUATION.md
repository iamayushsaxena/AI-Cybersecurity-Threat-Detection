# Final Model Evaluation Report (`TASK 006`)

> **Evaluation Scope:** Single-shot final evaluation of the two frozen `TASK 005-R1` primary champions (`exp_05_random_forest__engineered_v2`, `120` trees) with **zero refitting**, **zero threshold recalculation**, **zero test-based calibration**, and **no exploratory classifier scoring**.  
> **Pre-Registration Reference:** [FINAL_EVALUATION_PROTOCOL.md](./FINAL_EVALUATION_PROTOCOL.md) (preserved untouched with `NOT PERFORMED` pre-evaluation commitment).

---

## 1. Evaluated Frozen Champions & Executions

| Domain | Canonical Execution ID | Model Family & Features | Run ID | Artifact SHA-256 | Frozen Threshold | Dataset SHA-256 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Synthetic** | `eval_20261204T092442Z_84d4a87d` | `random_forest` (`engineered_v2`) | `01a9f5f2987d2f9b` | `E682DECFA6DA63610129572241230A781FB96F218AAD4BA5D8EF790E6D06B7E8` | `0.4080757234422016` | `E5D02C5A53C8A054BE5FD7C028E738118283A134096EE12E6186039F2C2497D3` |
| **UNSW-NB15** | `eval_20261204T092453Z_14ef4373` | `random_forest` (`engineered_v2`) | `1535ef7b8eb58fec` | `7A0B7BCB7A6B9E01D5F4D600BE57A92E3FCBA33BF74E54A829B1EA8D6ECAD668` | `0.13213972748955305` | `734FE6642EDF758F7C94D7D9149426B49D202FE8E7BF0BEF47392489C3C0A559` |

Summary JSONs & charts are mirrored in `reports/evaluation/` referencing the canonical immutable runs under `outputs/evaluations/task006/`.

---

## 2. Fresh Synthetic Final Evaluation (`seed=314159`, `9,000` records, `180` episodes)

- **Independence:** Distinct seed (`314159` vs `42`), `0` shared episodes or `flow_id`s with `data/synthetic.csv`, and `0` exact 8-feature overlaps (`9,000` unique normalized 8-feature tuples).
- **Label Balance:** `7,403` benign (`0`) + `1,597` suspicious (`1`), prevalence **`17.74%`** (`2,206` alerts / `24.51%` alert rate).
- **Confusion Counts:** `TN = 6,435`, `FP = 968`, `FN = 359`, `TP = 1,238`.
- **Headline Metrics:**
  - Accuracy: `0.8526` | Balanced Accuracy: `0.8222`
  - Precision: `0.5612` | Recall (TPR): `0.7752` | Specificity (TNR): `0.8692`
  - F1: `0.6511` | F2: `0.7203`
  - Average Precision (AP): `0.7693` | ROC-AUC: `0.9235`
  - FPR: `0.1308` (`13.08%`) | FNR: `0.2248` (`22.48%`) | Brier (uncalibrated): `0.0843`

---

## 3. Official UNSW-NB15 Final Evaluation (`UNSW_NB15_testing-set.csv`, `82,332` records)

- **Provenance:** Verified copy of pinned Hugging Face mirror (`15,380,800` B, SHA-256 `734FE6642EDF758F7C94D7D9149426B49D202FE8E7BF0BEF47392489C3C0A559`); direct byte-level authentication against UNSW-hosted originals remains unverified.
- **Label Balance:** `37,000` normal (`0`) + `45,332` attack (`1`), prevalence **`55.06%`** (`62,425` alerts / `75.82%` alert rate).
- **Confusion Counts:** `TN = 19,895`, `FP = 17,105`, `FN = 12`, `TP = 45,320`.
- **Headline Metrics:**
  - Accuracy: `0.7921` | Balanced Accuracy: `0.7687`
  - Precision: `0.7260` | Recall (TPR): `0.9997` | Specificity (TNR): `0.5377`
  - F1: `0.8412` | F2: `0.9296`
  - Average Precision (AP): `0.9849` | ROC-AUC: `0.9792`
  - FPR: `0.4623` (`46.23%`) | FNR: `0.0003` (`0.03%`) | Brier (uncalibrated): `0.0674`

---

## 4. Computational Performance & Numerical Reproducibility

| Domain | Load (s) | Model Load (s) | Predict (s) | Throughput (rec/s) | DataFrame Mem (MB) | `tracemalloc` Peak (MB) | Repro Max Diff | Agreement |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: | :---: |
| **Synthetic** (`9,000`) | `3.7177` | `0.0626` | `0.3986` | `22,580.82` | `6.51` | `7.80` | `2.22e-16` | `100%` |
| **UNSW** (`82,332`) | `0.7844` | `0.1864` | `2.2517` | `36,563.94` | `47.45` | `87.05` | `2.22e-16` | `100%` |

*(Note: `tracemalloc` reflects Python heap allocations during transform/prediction across `16` CPUs (`n_jobs = -1`), not OS resident process memory.)*

---

## 5. Related Evaluation Documents

- [Generalization Analysis (`REV-017` Observed vs Novel)](./GENERALIZATION_ANALYSIS.md)
- [Category & Error Analysis](./ERROR_ANALYSIS.md)
- [Operational Alert Burden & Limitations](./OPERATIONAL_LIMITATIONS.md)
- [Notebook 05: Final Evaluation](../notebooks/05_model_evaluation.ipynb)
