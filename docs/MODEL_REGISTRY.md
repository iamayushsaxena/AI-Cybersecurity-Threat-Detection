# Operational Model Registry (`REV-069`, `TASK 007`)

> **Source Module:** [threat_detection/model_registry.py](../threat_detection/model_registry.py)  
> **Contract Rule:** Explicitly resolve and verify trusted local models by `(mode, profile)` with **zero silent fallback**, **zero domain mixing**, and **zero exploratory promotion**.

---

## 1. Supported Operational Profiles

| Profile ID | Domain (`--mode`) | Features | Schema | Default Operational Status |
| :--- | :--- | :--- | :---: | :--- |
| `legacy_v1` | `synthetic`, `unsw` | `baseline_v1` (`8`) | `1` | Legacy CLI/App compatibility default |
| `evaluated_v2` | `synthetic`, `unsw` | `engineered_v2` (`17`) | `2` | **Recommended educational V2 profile (`TASK 005-R1` / `TASK 006` frozen champion)** |

- **No Silent Fallback:** Missing `legacy_v1` (`models/<mode>.joblib`) never falls back to `evaluated_v2`, and missing or mismatched `evaluated_v2` manifests/artifacts never fall back to `legacy_v1` or `EXPLORATORY_CANDIDATE` (`extra_trees`, `hist_gradient_boosting`) bundles.
- **No Untrusted Deserialization:** Arbitrary uploaded `.joblib`/`.pkl` paths are refused. Even locally verified SHA-256 checks validate integrity of locally trusted artifacts only and never make untrusted pickle/joblib files safe.

---

## 2. Pinned Approved `evaluated_v2` Identities

| Field | Synthetic `evaluated_v2` | UNSW-NB15 `evaluated_v2` |
| :--- | :--- | :--- |
| **Frozen Manifest** | `outputs/experiments/synthetic/frozen_selections/task005_primary.json` | `outputs/experiments/unsw/frozen_selections/task005_primary.json` |
| **Manifest SHA-256** | `6F8941764780EE3D3AE590D29B5B70C2C8E2F5563D2C59CA92C194521BA98DC2` | `FC72A88828F0C63DF41DAB6D3DF999C5EE3E17CA686FD36EB5D94F07BC3CC984` |
| **Experiment / Run ID** | `exp_05_random_forest__engineered_v2` / `01a9f5f2987d2f9b` | `exp_05_random_forest__engineered_v2` / `1535ef7b8eb58fec` |
| **Artifact Path** | `outputs/experiments/synthetic/exp_05_random_forest__engineered_v2/model.joblib` | `outputs/experiments/unsw/exp_05_random_forest__engineered_v2/model.joblib` |
| **Artifact Size (B)** | `6,457,994` | `39,584,668` |
| **Artifact SHA-256** | `E682DECFA6DA63610129572241230A781FB96F218AAD4BA5D8EF790E6D06B7E8` | `7A0B7BCB7A6B9E01D5F4D600BE57A92E3FCBA33BF74E54A829B1EA8D6ECAD668` |
| **Frozen Threshold (`T`)** | `0.4080757234422016` *(unchanged)* | `0.13213972748955305` *(unchanged)* |
| **Derived High Priority** | `0.7040378617211007` | `0.5660698637447765` |

---

## 3. Descriptor Contract & Historical Limitations (`load_operational_model`)

`resolve_model_profile()` and `load_operational_model()` enforce symlink/root confinement, pinned manifest SHA-256 checks, `load_frozen_selection(..., strict_task006=True)`, pre-load byte-size + SHA-256 `BytesIO` deserialization (`REV-061`), and deep pipeline semantic checks (`REV-060`). Every returned descriptor exposes:
- `domain`, `model_profile`, `model_family`, `feature_version`, `artifact_schema_version`, `run_id`, `artifact_path`, `artifact_sha256`, `artifact_size_bytes`, `threshold`, `high_priority_threshold`, `required_raw_features`, `evaluation_status`, and `historical_evaluation_context`.
- `historical_evaluation_context` reads `reports/evaluation/{mode}_final_metrics.json` (and `unsw_subset_metrics.json`) directly from disk so downstream alert summaries and dashboards surface historical FPR caveats (especially UNSW `46.23%` test FPR and `49.98%` novel-tuple FPR) distinctly from unlabeled batch statistics.
