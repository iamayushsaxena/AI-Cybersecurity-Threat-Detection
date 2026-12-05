# Local SOC Analyst Console — User Guide (TASK 008)

> **Operational Notice:** This dashboard is an offline local research and demonstration SOC prototype. It is **not production-certified**, does not provide calibrated incident probabilities, and must not be deployed to live enterprise networks without formal recalibration and independent telemetry validation.

## Launching the Console

Run the offline Streamlit dashboard locally on loopback (`127.0.0.1`, configured via [.streamlit/config.toml](../.streamlit/config.toml)):

```powershell
.venv\Scripts\python.exe -m streamlit run app.py
```

By default, `.streamlit/config.toml` restricts binding to `127.0.0.1`, disables usage telemetry (`gatherUsageStats = false`), and sets `maxUploadSize = 10`.

## Sidebar Controls

1. **Navigation (`6` Sections):** `Security Overview`, `Analyze Traffic`, `Alert Queue`, `Analyst Triage`, `Model Evaluation`, and `System Information`.
2. **Traffic Domain:** `synthetic` (default) or `unsw`.
3. **Model Profile:** `evaluated_v2` (default, verified TASK 005/006 Random Forest champion) or `legacy_v1` (strictly requires legacy schema-v1 `.joblib`; displays unavailable error cleanly if absent with **no silent fallback**).
4. **Input Data Source:**
   - **Bundled Sample:** Reads [demo_flows.csv](../data/sample/demo_flows.csv) (`200` flows). On `synthetic` + `evaluated_v2`, produces `152` benign predictions, `48` suspicious alerts (`21` high priority, `27` medium priority, `24.00%` alert rate).
   - **Upload CSV:** Accepts in-memory CSV files up to `10 MB` and `50,000` rows, validating headers, numeric bounds, and 8 required flow features before enabling inference. Uploaded files remain in memory unless you explicitly save a detection batch.
5. **Source Namespace:** Alphanumeric identifier scoping deterministic `OBS2-*` observation IDs and `ALT2-*` alert IDs.

## Workflow Overview

1. **Analyze Traffic:** Review the staged input summary and live-verified model descriptor, then click **Analyze Traffic** to execute explicit single-pass scoring. Inference never runs automatically on page load or widget changes. Changing domain, profile, input source, or namespace immediately marks prior results stale so old metrics cannot be misattributed.
2. **Security Overview:** Displays top KPIs in a **2 rows × 3 columns** grid (`Total Flows`, `Suspicious Alerts`, `Alert Rate`, `Benign Flows`, `High Priority`, `Medium Priority`) and **7 dark-themed Altair charts** arranged across 4 rows (Benign/Suspicious Donut, High/Medium Priority Donut, descending Protocol & Service horizontal bars, Connection State lollipop, Predicted Score histogram with frozen threshold/high-cut regions & rules, and full-width UTC time-series area/marker plot when valid timestamps exist).

![Security Overview Dashboard](../images/dashboard_overview.png)

3. **Analyze Traffic — Persistence & Reopen:** Optionally click **Save Detection Batch to Disk** to export an isolated completed batch (`outputs/detection/<domain>/<batch_id>/`) with SHA-256 inventory verification, or click **Reopen Saved Batch** to restore a saved batch and its verified triage history.

![Analyze Traffic & Batch Export](../images/analyze_traffic.png)

4. **Alert Queue:** Filter suspicious alerts across Priority, Protocol, Service, Connection State, Triage Status, Score Range, and `alert_id` / `source_event_id` search; download formula-safe CSVs or strict finite JSON; and inspect individual alerts in **Alert Detail Inspector** with identity tiles, labeled 8-feature metric cards, a 3-zone visual **Classifier Score Position** gauge, packet/byte asymmetry bars, row-local factual `ctx_*` table (strictly **not** XAI attribution), a static triage checklist, and a collapsed `View Raw JSON / Developer Details` expander.

![Alert Queue](../images/alert_queue.png)

![Alert Detail Inspector](../images/alert_detail_inspector.png)

5. **Analyst Triage:** Record validated single-user state transitions (`new` -> `under_review` / `closed_benign` / `closed_suspicious`, `under_review` <-> terminal closures) with replay-token protection. When operating on a saved batch, decisions append atomically to `triage_events.jsonl` and survive browser reloads.

![Analyst Triage Workflow](../images/analyst_triage.png)

6. **Model Evaluation & Legacy Handling:** Inspect read-only verified TASK 006 held-out metrics, per-category breakdowns, confusion/PR/ROC PNG charts, UNSW novel-entity false-positive warnings (`49.98%` FPR on novel entities in TASK 006), and an illustrative hypothetical alert-burden calculator. Legacy `synthetic` + `legacy_v1` reports unavailable cleanly without falling back to V2 metrics.

![Verified Model Evaluation](../images/model_evaluation.png)

![Legacy Profile Unavailable Without Silent Fallback](../images/legacy_unavailable.png)

7. **System Information:** Verify model registry readiness indicators (`READY` / `UNAVAILABLE`), SHA-256 checksum prefixes, grouped runtime & ML dependency tables (`Python`, `Streamlit`, `NumPy`, `Pandas`, `Scikit-learn`, `Joblib`), missing legacy artifact notes (`REV-076`), collapsed raw JSON/diagnostic expanders, and security guardrails.

![System Information & Safeguards](../images/system_information.png)
