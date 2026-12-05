# Dashboard Architecture (TASK 008)

## Separation of Concerns

The TASK 008 Local SOC Analyst Console separates UI presentation from verified backend logic and reusable helper utilities:

- **[app.py](../app.py):** Thin Streamlit presentation layer managing session state, safe static dark-navy styling (`_SOC_DARK_CSS`), live model readiness verification, explicit user-triggered inference, stale-context invalidation, and rendering across all 6 `DASHBOARD_SECTIONS`.
- **[threat_detection/dashboard.py](../threat_detection/dashboard.py):** Pure UI-independent Python helpers shared across `app.py` and `tests/test_dashboard.py`, delegating core work cleanly to:
  - [threat_detection/ingestion.py](../threat_detection/ingestion.py) (`load_csv` strict size/row/header/numeric validation)
  - [threat_detection/schema.py](../threat_detection/schema.py) (`normalize`, `features`, `FEATURES`)
  - [threat_detection/model_registry.py](../threat_detection/model_registry.py) (`resolve_model_profile`, `load_operational_model`, `_read_historical_evaluation_context`)
  - [threat_detection/detect.py](../threat_detection/detect.py) (`score_records`, `export_detection_results`, `safe_csv`, `safe_json_records`)
  - [threat_detection/alerts.py](../threat_detection/alerts.py) (`generate_alerts`, `summarize_detection_batch`, `validate_source_namespace`, `validate_probability_scores`)
  - [threat_detection/triage.py](../threat_detection/triage.py) (`apply_triage_decision`, `load_triage_history`, `synchronize_dataframe_triage_states`, atomic JSONL chain validation)

## Security & Integrity Architecture

1. **Live Verification Before Cached Loading (`REV-073`):** `app.py` executes `resolve_model_profile(domain, profile)` live on every run before looking up `_load_verified_model_cached(domain, profile, manifest_sha256, artifact_sha256, project_root)`. Modified artifacts or damaged manifests immediately miss cache and fail closed with sanitized error messages stripping host workstation paths.
2. **Stale-Result Context Key (`compute_analysis_context_key`):** Active analysis results bind `(input_sha256, domain, profile, artifact_sha256, source_namespace)`. Switching domain, profile, input source, or namespace invalidates previous in-memory KPIs/queues until the analyst clicks **Analyze Traffic** or explicitly reopens a saved batch.
3. **Filesystem & Symlink Hardening (`REV-070`, `REV-071`):** Batch exports and reopens enforce symlink/Windows-reparse rejection (`_is_reparse_or_symlink`) at every directory segment under `outputs/detection/<domain>/<batch_id>/` and verify all four output SHA-256 inventory hashes (`predictions.csv`, `alerts.csv`, `alerts.json`, `batch_summary.json`) before reopening.
4. **Authoritative Persisted Triage (`REV-072`):** When triaging a saved batch, `apply_triage_decision` validates transitions sequentially against the batch-local `triage_events.jsonl` log, enforces `expected_previous_state` and single-use `submission_token`, and atomically rewrites the log.
5. **Safe Output & Injection Defense:** `_SOC_DARK_CSS` contains zero user/CSV interpolation; all CSV downloads apply spreadsheet formula-prefix escaping (`safe_csv`), and JSON downloads forbid `NaN`/`Infinity` (`allow_nan=False`).
