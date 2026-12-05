# Local Analyst Triage Workflow (`TASK 007`)

> **Source Module:** [threat_detection/triage.py](../threat_detection/triage.py) & [threat_detection/dashboard.py](../threat_detection/dashboard.py)  
> **Scope Notice:** Lightweight, single-user local JSONL lab workflow (`triage_events.jsonl`), also surfaced interactively in the **Analyst Triage** section of [app.py](../app.py) (`REV-072` persisted batch-local transitions with replay-token deduplication). It is **not** a multi-user database or a tamper-proof enterprise SIEM audit log.

---

## 1. Supported States & Transitions

| Observation Type | Initial State | Valid States |
| :--- | :--- | :--- |
| **Non-Alert (`prediction == 'benign'`)** | `not_applicable` | Strictly locked (`not_applicable` only; transitions rejected) |
| **Suspicious Alert (`prediction == 'suspicious'`)** | `new` | `new`, `under_review`, `closed_benign`, `closed_suspicious` |

### Allowed State Machine Transitions (`validate_triage_transition`)
- `new` -> `under_review`, `closed_benign`, `closed_suspicious`
- `under_review` -> `new`, `closed_benign`, `closed_suspicious`
- `closed_benign` -> `under_review` *(reopen only via review)*
- `closed_suspicious` -> `under_review` *(reopen only via review)*
- Rejected transitions: direct `closed_benign` -> `closed_suspicious`, self-transitions (`state -> state`), unknown `alert_id`, empty `alert_id`, or any transition on `not_applicable` benign rows.

---

## 2. Immutability & Timestamp Distinction

- **Classifier Output Immutability:** Calling `apply_triage_decision()` updates only `triage_status` and `last_review_timestamp_utc` on a returned copy. It **never** modifies `score`, `threshold`, `prediction`, `priority`, `alert_id`, `observation_id`, `observed_timestamp`, or trained `.joblib` artifacts, and never triggers model retraining.
- **Analyst Closure vs. Ground Truth:** `closed_benign` and `closed_suspicious` represent local analyst triage disposition notes, **not** ground-truth attack proof or verified organizational security incidents.
- **Timestamp Separation:** Analyst action time is recorded in `review_timestamp_utc` (UTC ISO-8601), strictly separated from network telemetry `observed_timestamp`.

---

## 3. Event Storage & Input Bounds (`triage_events.jsonl`)

Each recorded transition appends one strict JSON object (`allow_nan=False`) containing:
- `triage_event_id` (`TRI-<16-hex>`)
- `batch_id`, `alert_id`, `previous_state`, `new_state`
- `review_timestamp_utc`, `analyst_note`, `scope_note`

Safety controls:
- `analyst_note` rejects NUL bytes, normalizes embedded newlines/carriage returns so each JSONL entry stays single-line, and enforces `MAX_ANALYST_NOTE_LENGTH = 500` characters.
- `triage_log_path` rejects NUL bytes, symlinked path components, and escapes outside `allowed_root`.
- `load_triage_history()`, `validate_triage_history_events()`, and `get_latest_triage_states()` reconstruct alert state cleanly from validated prior events.

---

## 4. Session-Only vs. Persisted Review Decisions (`REV-077`)

- **Session-Only Mode (Unsaved Batches):** Triage transitions submitted before saving a batch live purely inside the active browser `st.session_state` (`triage_history`). They do not modify any files on disk.
- **Atomic Batch Saving (`save_dashboard_batch`):** Saving a batch keeps `predictions.csv`, `alerts.csv`, and `alerts.json` strictly immutable at their baseline states (`'new'` / `'not_applicable'`), validates the complete session `triage_history` chain against known alert IDs and `batch_id`, and writes `triage_events.jsonl` cleanly inside the batch directory before marking `COMPLETED`.
- **Reopened Saved Batches & Single-User Concurrency:** Reopening a saved batch reconstructs triage states 100% from validated `triage_events.jsonl`. Persistent transitions acquire an exclusive lock (`_triage_file_lock`) and verify `expected_previous_state` and unique `submission_token`, preventing parallel browser sessions from silently overwriting each other's triage history.
