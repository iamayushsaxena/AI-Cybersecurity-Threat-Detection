# Model Artifact Contract (`Schema v1`, `Schema v2` & Frozen Selections)

---

## 1. Schema Versions & Backward Compatibility

| Contract | Location | Validator | Feature Support |
| :--- | :--- | :--- | :--- |
| **Schema v1 (Legacy Baseline)** | `models/<mode>.joblib` | `detect.load_model()` / `model_registry.py` (`legacy_v1`) | Strictly `baseline_v1` (`8` raw `FEATURES`) |
| **Schema v2 (Versioned Experiments)** | `outputs/experiments/<mode>/.../model.joblib` | `model_pipeline.load_experiment_artifact()` | `baseline_v1` (`8`) or `engineered_v2` (`17`) |
| **Frozen Primary Manifest (`v2`)** | `outputs/experiments/<mode>/frozen_selections/task005_primary.json` | `model_pipeline.load_frozen_selection()` / `model_registry.py` (`evaluated_v2`) | Approved `PRIMARY_CANDIDATE` only (`final_evaluation_status = "NOT PERFORMED"`) |

`detect.load_model()` preserves `schema v1` compatibility while hardening loads via single-buffer `BytesIO` deserialization (`expected_sha256` support, binary class and threshold checks). Operational V2 inference uses [model_registry.py](../threat_detection/model_registry.py) (`profile="evaluated_v2"`) pinned to approved frozen primary SHA-256 identities (`01a9f5f2987d2f9b` synthetic; `1535ef7b8eb58fec` UNSW) with **zero silent fallback**. Historical TASK 005 `.joblib` artifacts are preserved byte-for-byte without rewrite; `load_experiment_artifact()` supports both original TASK 005 bundles (where `execution_id`/`candidate_role`/`config_fingerprint` are absent inside the binary and recorded in sidecar `frozen_selections/task005_primary.json`) and new TASK 005-R1+ bundles, verifying `expected_size_bytes` and `expected_sha256` on a single read buffer before `joblib.load(io.BytesIO(...))` (`REV-061`).

---

## 2. Strict Semantic Artifact Validation (`REV-052` & `REV-059`/`REV-060`)

Before returning a deserialized bundle, `load_experiment_artifact()` enforces:
1. Optional pre-load byte-size (`expected_size_bytes`) and SHA-256 (`expected_sha256`) verification against a single raw byte buffer before `joblib.load(io.BytesIO(raw_artifact))`.
2. Bundle mapping type, `artifact_schema_version == 2`, valid `mode`, valid `feature_version`, valid `model_family`, `name == model_family`, consistent `candidate_role` (when present), exact ordered `features` and `raw_features`, and non-empty `preprocessing_spec` matching `get_feature_preprocessing_spec(feature_version)`.
3. Strict non-boolean finite `threshold` in `[0.0, 1.0]` (`isinstance(threshold, bool)` explicitly rejected) and boolean `precision_target_met`.
4. Safe non-empty `experiment_id`, non-empty `run_id`, and exact `sklearn_version` match.
5. **Deep Pipeline Consistency (`_validate_fitted_pipeline_semantics` — `REV-060`):**
   - `Pipeline` steps exactly `['features', 'preprocess', 'classifier']`.
   - `features` step is a fitted `FeatureVersionTransformer` whose `.version == feature_version` and expected raw/output feature contract matches.
   - `preprocess` step is a fitted `ColumnTransformer(remainder='drop')` whose exact column order, `np.log1p` `FunctionTransformer`, fitted `StandardScaler`, unmodified `'passthrough'` (`zero_duration`), and fitted `OneHotEncoder(handle_unknown='ignore')` match `get_feature_preprocessing_spec(feature_version)` with zero double `log1p`.
   - `classifier` step is an instance of `MODEL_FAMILY_ESTIMATOR_CLASSES[model_family]`, is fitted, exposes exact integer binary `classes_ == {0, 1}` (rejecting booleans or extra labels), and matches recorded hyperparameters (`REV-059`).

`load_frozen_selection(..., strict_task006=True)` (`REV-059`) additionally enforces pre-evaluation manifest/protocol schema v2 checks, relative path confinement inside `project_root`, artifact byte size and SHA-256 **before** `joblib.load(io.BytesIO(...))`, referenced `validation_metrics.json` completeness, config cross-checks, and post-load equality of `mode`, `model_family`, `feature_version`, `run_id`, `selected_experiment_id`, and `threshold`. For held-out final evaluation rules, see [FINAL_EVALUATION_PROTOCOL.md](./FINAL_EVALUATION_PROTOCOL.md) and `threat_detection/evaluation.py`.

> **CRITICAL SECURITY NOTICE:** SHA-256 checksum validation confirms file integrity against corruption or accidental mismatch of **locally generated, trusted artifacts only**. Pickle/Joblib deserialization (`joblib.load`) can execute arbitrary code when opening untrusted files, so checksum checks **do not** make untrusted external `.joblib` files safe to load.
