# Final Evaluation Protocol (`TASK 006` — Frozen Pre-Registration)

> **Execution Status:** **`NOT PERFORMED`**  
> **Protocol JSON:** `outputs/experiments/evaluation_protocol/task006_protocol.json` *(local-only evidence; excluded from the public repository)*  
> **Policy Scope (`REV-057`):** Registered and frozen **before** generating fresh synthetic evaluation telemetry or scoring `UNSW_NB15_testing-set.csv`. Exploratory models (`Extra Trees`, `HistGradientBoosting`) are **excluded** from primary final evaluation without separate explicit authorization.

---

## 1. Frozen Primary Evaluation Artifacts & Thresholds

| Domain | Frozen Manifest | Selected Candidate | Feature Version | Run ID | Full-Precision Threshold | Artifact SHA-256 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Synthetic** | `outputs/experiments/synthetic/frozen_selections/task005_primary.json` | `exp_05_random_forest__engineered_v2` | `engineered_v2` | `01a9f5f2987d2f9b` | `0.4080757234422016` | `E682DECFA6DA63610129572241230A781FB96F218AAD4BA5D8EF790E6D06B7E8` |
| **UNSW-NB15** | `outputs/experiments/unsw/frozen_selections/task005_primary.json` | `exp_05_random_forest__engineered_v2` | `engineered_v2` | `1535ef7b8eb58fec` | `0.13213972748955305` | `7A0B7BCB7A6B9E01D5F4D600BE57A92E3FCBA33BF74E54A829B1EA8D6ECAD668` |

---

## 2. Synthetic Final Evaluation Collection (To Be Generated in TASK 006 Only)

- **Generator:** Existing unchanged `threat_detection.simulate`
- **Parameters:** `seed = 314159`, `episodes = 180`, `rows = 50`, `total_records = 9000`, `prefix = eval`, `labels = included`, `out = data/evaluation/synthetic_final.csv`
- **Verified TASK 006 Command (Not Executed Yet):**
  ```powershell
  & $python -m threat_detection.simulate --out data/evaluation/synthetic_final.csv --seed 314159 --episodes 180 --rows 50 --prefix eval
  ```
- **Methodological Clarification:** `data/evaluation/synthetic_final.csv` provides fresh observations sampled from the same simulator distribution under an unseen seed (`314159`) and independent episode/flow identifiers (`eval-XXXX`), rather than a new real-world attack distribution. The original synthetic test partition (`36` episodes / `1,800` rows from `seed=42`) remains documented historical regression evidence only.

---

## 3. Official UNSW-NB15 Final Evaluation Target

- **Source File:** `data/raw/UNSW_NB15_testing-set.csv`
- **Expected Records:** `82,332` (Historical test prevalence reference: `45,332` positives / `82,332` total `≈ 55.06%`)
- **Expected SHA-256:** `734FE6642EDF758F7C94D7D9149426B49D202FE8E7BF0BEF47392489C3C0A559`
- **Planned Subsets (Determined via Normalized 8-Feature Contract `schema.FEATURES`):**
  1. Full official test partition (`82,332` rows)
  2. Previously observed 8-feature combinations relative to the complete original UNSW development partition (training + validation = `175,341` rows)
  3. Novel 8-feature combinations absent from the complete original development partition
- **Historical Overlap Baseline Reference (`must be recomputed independently in TASK 006`):** `35,243` previously observed / `47,089` novel records.

---

## 4. Strict Evaluation Restrictions (`TASK 006`)

1. Evaluate ONLY the frozen primary artifacts (`exp_05_random_forest__engineered_v2` per domain) using `load_frozen_selection()`.
2. Preserve frozen thresholds verbatim; **zero refitting**, **zero threshold recalculation**, **zero test-based calibration**, and **zero test-based feature selection**.
3. No post-hoc model swaps after viewing test results and no deletion/filtering of test records.
4. Report unavailable metrics cleanly (e.g., undefined ROC-AUC / Average Precision) if any subset or category has only one class.
5. Report all full-partition and subset metrics plus per-category (`scenario` / `attack_cat`) alert rates, keeping Synthetic and UNSW domains strictly separated.
6. Exploratory models (`Extra Trees`, `HistGradientBoosting`) remain barred from official held-out scoring without separate explicit authorization.
