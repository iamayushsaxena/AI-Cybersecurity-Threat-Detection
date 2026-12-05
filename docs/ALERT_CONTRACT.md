# Stable Alert & Observation Identity Contract (`REV-039`, `TASK 007`)

> **Version Identifiers:** `OBSERVATION_IDENTITY_VERSION = "obs2_v1"` (`OBS2-<24-hex>`) | `ALERT_IDENTITY_VERSION = "alt2_v1"` (`ALT2-<32-hex>`).  
> **Source Module:** [threat_detection/alerts.py](../threat_detection/alerts.py)

---

## 1. Motivation (`REV-039` Resolution)

The legacy schema-v1 alert generator included `score`, `threshold`, `priority`, `triage_status`, and row indices via Pandas hashing. Negligible floating-point differences (`~2.22e-16`) changed all `49` legacy demonstration alert identifiers across environments. `alt2_v1` replaces that unstable mechanism with a deterministic SHA-256 contract independent of model score jitter and mutable triage state.

---

## 2. Canonical Feature & Identity Specification

### Excluded from Identity
- Floating-point prediction `score`
- Frozen `threshold` & `high_priority_threshold`
- Mutable `priority` & `triage_status`
- Execution `batch_id` or Python process-randomized `hash()`

### Canonical 8-Feature Serialization (`canonicalize_feature_record`)
Validated raw features (`schema.features()`) are serialized deterministically in fixed key order:
- **`spkts`, `dpkts`, `sbytes`, `dbytes`:** Exact base-10 integers (`"100"` == `"100.0"` == `100`).
- **`dur`:** Normalized finite non-negative binary64 float (`-0.0` -> `"0"`, `format(val, '.17g')`, so `"0.50"` == `0.5`).
- **`proto`, `service`, `state`:** Stripped, lowercased validated strings preserving leading zeros (`"001"` != `"1"`).

### Identity Payloads
1. **Observation ID (`OBS2-<sha256[:24]>`):**
   - Payload: `{"evt": source_event_id, "feat": canonical_features, "ns": source_namespace, "occ": occurrence_index, "v": "obs2_v1"}`
   - Independent of model domain or artifact identity (`OBS2-...` remains identical across models for the same source observation).
2. **Alert ID (`ALT2-<sha256[:32]>`):**
   - Assigned when `prediction == 'suspicious'` (`''` for benign rows).
   - Payload: `{"art": model_artifact_identity, "domain": domain, "evt": source_event_id, "feat": canonical_features, "ns": source_namespace, "occ": occurrence_index, "v": "alt2_v1"}`
   - Uses `artifact_sha256` (`run_id` fallback only for synthetic test bundles lacking `artifact_sha256`).

---

## 3. Semantics, Duplicate Handling & Known Limitations

- **Score Jitter & Repeatability:** Reprocessing the same input rows with the same model and `source_namespace` produces bit-identical `OBS2-...` and `ALT2-...` identifiers across fresh Python processes (`PYTHONHASHSEED`-independent) and tiny score variations that do not flip classification.
- **Stable Source Event Identifiers (`flow_id` / `id`):** When distinct `flow_id` values exist, row reordering preserves every row's exact `ALT2-...` ID (`occurrence_index = 1`).
- **Duplicate Observations Never Silently Merged:** Repeated identical `(source_event_id, canonical_features)` records inside a batch receive monotonic `occurrence_index = 1, 2, ...`, ensuring zero silent alert deduplication or suppression.
- **Unlabeled / Missing Event ID Limitation:** When `flow_id` / `id` is absent, `source_event_id` defaults to `""`, so `occurrence_index` for exact 8-feature duplicates is **batch-local** (reordering two identical un-ID'd duplicates within a batch swaps their occurrence suffixes `1` and `2`). Neither `OBS2-` nor `ALT2-` claims globally unique cross-network correlation when source telemetry omits event IDs.
- **Digest Collision Scope:** `ALT2-` uses 128-bit truncated SHA-256 (`32` lowercase hex characters), which is collision-resistant for offline lab batches but is not a cryptographic tamper-proof guarantee across hostile inputs.
