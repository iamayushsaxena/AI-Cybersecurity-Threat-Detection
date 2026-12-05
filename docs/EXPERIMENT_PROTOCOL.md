# Controlled Experimentation & Leakage Prevention Protocol

---

## 1. Domain-Specific Holdout & Quarantine Policy (`REV-050`)

1. **UNSW-NB15 Official Benchmark Source & Quarantine:**
   - `load_development_source_frame('unsw')` validates `data/raw/unsw_acquisition_manifest.json` without path traversal or silent hash replacement, rejects any file matching the held-out testing checksum `734FE6642EDF758F7C94D7D9149426B49D202FE8E7BF0BEF47392489C3C0A559` regardless of filename, verifies the training checksum `BEC7DD5EC88DC2A0CCC7A07879D338395ED7421750F675FD0339E07DFE0648FA`, byte size (`32,293,018` B), and exact row count (`175,341`) directly against the in-memory bytes passed to `load_csv()`.
   - UNSW development splitting (`GroupShuffleSplit(0.20, seed=42)` on 8-feature hashes) produces `141,597` training rows and `33,744` validation rows (`0` shared hashes). Official `UNSW_NB15_testing-set.csv` is **never parsed or scored**.
2. **Synthetic Source & Historical Held-Out Accounting:**
   - `load_development_source_frame('synthetic')` reads the complete `data/synthetic.csv` source (`180` episodes, `9,000` rows), after which `prepare_development_partitions()` immediately excludes the `36` historical held-out episodes (`1,800` rows) prior to splitting the remaining `144` development episodes (`7,200` rows) into **`108` training episodes (`5,400` rows)** and **`36` validation episodes (`1,800` rows)**.
   - Experiment reports distinguish: `complete_source_file_loaded`, `historical_held_out_rows_in_source`, `historical_held_out_rows_excluded_before_fitting`, `held_out_rows_used_for_fitting: false`, `held_out_rows_used_for_threshold_selection: false`, `held_out_rows_used_for_candidate_selection: false`, and `held_out_rows_scored: false`.
   - *(Correction Note on Historical TASK 005 Reports: Initial TASK 005 manifests recorded `"held_out_test_loaded": false` globally for both domains; for synthetic runs, the full source CSV was read prior to immediately discarding the 1,800 held-out test rows before fitting, whereas UNSW genuinely never opened or parsed the test CSV.)*
3. **Final Evaluation Quarantine:**
   - Both frozen primary selection manifests (`outputs/experiments/{synthetic,unsw}/frozen_selections/task005_primary.json`) enforce `"final_evaluation_status": "NOT PERFORMED"`.

---

## 2. Immutable Execution Directories & Configuration Fingerprints (`REV-049` / `REV-051`)

- Every future experiment run allocates a unique execution folder `outputs/experiments/<mode>/executions/<execution_id>/<experiment_id>/` using `mkdir(exist_ok=False)` and atomic staged writes (`RUNNING` -> `model.joblib` -> JSONs -> `COMPLETED`), preventing overwrites of prior runs or frozen selections.
- `compute_configuration_fingerprint()` computes canonical SHA-256 over dataset domain, source SHA-256, train/val partition fingerprints, feature version, feature contract, preprocessing spec, **all effective classifier hyperparameters**, seed, threshold policy + min precision, dependency versions, core source implementation hashes, and candidate role. This is distinct from `execution_id`, `run_id`, `artifact_sha256`, and `frozen_selection_id`.
- `threat_detection/train.py` enforces symlink-safe path protection on both `--model-dir` and `--report-dir` (`DEFAULT_LEGACY_REPORT_DIR = 'outputs/experiments/legacy'`).

---

## 3. Threshold Validation & Selection Policies (`REV-053` / `REV-054`)

1. **Threshold Validation (`choose_validation_threshold_details`):**
   - Enforces strictly 1D inputs, rejects boolean or fractional labels via `schema.analyze_numeric_series(..., check_integer=True)`, enforces exact `{0, 1}` binary classes, rejects `bool` / out-of-range `min_precision`, requires finite scores in `[0, 1]`, and enforces exact index equality when both inputs are `pd.Series`.
   - Evaluates full-precision `F2` across thresholds targeting `precision >= 0.60` (falling back to all thresholds if unmet), breaking ties by `(F2, Precision, Recall, Threshold)` without decimal rounding. Existing frozen TASK 005 thresholds remain untouched.
2. **Approved Primary Champion Rule (`select_primary_candidate`):**
   - `dummy_prior` / `REFERENCE_BASELINE` is unconditionally excluded regardless of `eligible_for_selection`. Incomplete/failed runs are rejected.
   - Among `PRIMARY_CANDIDATE` (`logistic_regression`, `random_forest`) only:
     1. Highest full-precision Average Precision (`average_precision`)
     2. Highest full-precision `F2` score (`f2`)
     3. Prefer `baseline_v1` over `engineered_v2` on exact ties
     4. Prefer `logistic_regression` over `random_forest` on exact ties
     5. Ascending lexicographical `experiment_id`
3. **Historical Expanded Exploratory Rule (`select_exploratory_champion`):**
   - Preserved separately to rank `PRIMARY_CANDIDATE` + `EXPLORATORY_CANDIDATE` runs (also unconditionally excluding `dummy_prior`) without affecting primary frozen selections.
