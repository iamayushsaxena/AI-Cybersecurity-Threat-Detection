# Personal User Acceptance Testing (UAT) Guide — Local SOC Analyst Console

> **Scope Reminder:** This dashboard is an **offline local research and demonstration prototype** (`127.0.0.1` loopback only). It does **not** connect to real network interfaces, does **not** perform automatic firewall blocking, and must **not** be deployed to live production enterprise networks.

---

## 1. Starting and Stopping the Application (Windows PowerShell)

Open Windows PowerShell and run the exact commands below:

```powershell
cd "<PROJECT_ROOT>"
.\.venv\Scripts\python.exe -m streamlit run app.py
```

When Streamlit starts, open your web browser to:

`http://localhost:8501`

*(Configured in [.streamlit/config.toml](../.streamlit/config.toml) to bind locally to `127.0.0.1`, disable usage stats, and cap CSV uploads at `10 MB` / `50,000` rows.)*

To stop the local server at any time, return to the PowerShell terminal window and press **`Ctrl+C`**.

---

## 2. Step-by-Step Acceptance Walkthrough

### A. Selecting `synthetic` + `evaluated_v2` (Default Verified Profile)
1. In the left sidebar under **SOC Console Controls**:
   - Keep **Traffic Domain** set to `synthetic`.
   - Keep **Model Profile** set to `evaluated_v2`.
2. Confirm the sidebar green status card displays **`Model Ready: synthetic / evaluated_v2`** (Run ID `01a9f5f2987d2f9b`, Frozen Decision Threshold `0.4081`).
3. Confirm the startup **Security Overview** page displays **`Analysis Status: Not Run Yet`** — traffic scoring is explicit and never triggers unexpectedly just from opening the app.

### B. Analyzing the Bundled Sample (`data/sample/demo_flows.csv`)
1. Under **Input Data Source**, leave **Bundled Sample** selected.
2. In sidebar **Navigation**, click **Analyze Traffic**.
3. Verify **1. Staged Input Summary** shows `Validated data/sample/demo_flows.csv` (`200` rows).
4. Click the red primary button **`Analyze Traffic`**.
5. Once scoring completes, confirm Section **3. Save & Export Active Batch** shows `Total: 200 | Benign: 152 | Suspicious: 48`.

### C. Inspecting the Security Overview
1. Click **Security Overview** in sidebar **Navigation**.
2. Inspect the 5 KPI cards:
   - **Total Flows:** `200`
   - **Benign Flows:** `152`
   - **Suspicious Alerts:** `48`
   - **High Priority:** `21`
   - **Medium Priority:** `27`
   - *(Alert Rate below KPIs: `24.00%`)*
3. Review the distribution charts (Prediction Breakdown, Priority Distribution, Alerts by Protocol/Service/State, Predicted Score Distribution, and Recorded Flow Timestamp trend).

### D. Uploading a Valid CSV & Testing Bad Inputs (`data/sample/uat/`)
Four small artificial UAT fixtures are provided under [data/sample/uat/](../data/sample/uat/README.md):
1. In the sidebar under **Input Data Source**, switch from **Bundled Sample** to **Upload CSV**.
2. First notice the **Stale Analysis Invalidated** warning if you switch inputs without re-running scoring — previous KPIs are hidden so old results cannot be misattributed to your new upload.
3. Click **Browse files** and upload [uat_valid_mixed_flows.csv](../data/sample/uat/uat_valid_mixed_flows.csv) (`10` rows).
4. Go to **Analyze Traffic** and click **`Analyze Traffic`** to score your uploaded CSV. Uploaded CSV files stay strictly in memory unless you explicitly save a batch.
5. *(Optional Negative Checks)* Try uploading [uat_missing_feature.csv](../data/sample/uat/uat_missing_feature.csv), [uat_invalid_numeric.csv](../data/sample/uat/uat_invalid_numeric.csv), or [uat_duplicate_header.csv](../data/sample/uat/uat_duplicate_header.csv) — confirm the sidebar and **Analyze Traffic** reject each one clearly before inference.

### E. Switching Domains (`synthetic` ↔ `unsw`)
1. Change **Traffic Domain** from `synthetic` to `unsw` (with `evaluated_v2` selected).
2. Confirm the green status card switches to Run ID `1535ef7b8eb58fec` (Threshold `0.1321`), and any prior synthetic batch immediately displays a **Stale Analysis Invalidated** notice until you explicitly re-run or reopen a batch for that domain.

### F. Inspecting Individual Alerts (**Alert Queue**)
1. Switch **Traffic Domain** back to `synthetic` and **Input Data Source** to **Bundled Sample**, click **Analyze Traffic**, then open **Alert Queue**.
2. Test filters across **Priority**, **Protocol**, **Service**, **Connection State**, **Triage Status**, **Score Range**, and **Search alert_id / source_event_id**.
3. Scroll down to **Alert Detail Inspector** and pick any `ALT2-...` alert ID:
   - Inspect identifiers (`alert_id`, `observation_id`, `source_event_id`, `observed_timestamp`).
   - Review score vs. frozen threshold and priority band explanation (note: priority sets **review order only**, not calibrated incident probability).
   - Examine raw 8-feature measurements, row-local **Descriptive Engineered Flow Context** (strictly factual measurements, **not** XAI feature attribution), and the static **Analyst Triage Checklist**.

### G. Saving, Reopening Batches & Performing Analyst Triage (`REV-077`)
- **Session-Only vs. Persisted Decisions:** Triage transitions performed on an unsaved batch live in browser session memory until you save the batch. When you click **`Save Detection Batch to Disk`** (in **Analyze Traffic**), all validated session triage events are atomically persisted to `triage_events.jsonl`, separate from the immutable `predictions.csv` / `alerts.csv` outputs.
1. Try performing a triage transition (`new` → `under_review`) in **Analyst Triage** either before or after saving.
2. In **Analyze Traffic**, click **`Save Detection Batch to Disk`**.
3. Saved batches are stored locally under:
   `outputs/detection/<domain>/<batch_id>/`
   *(containing `predictions.csv`, `alerts.csv`, `alerts.json`, `batch_summary.json`, `batch_manifest.json`, `execution_status.json`, and `triage_events.jsonl`).*
4. Reload your browser tab (`F5`), open **Analyze Traffic** -> Section **4. Reopen Verified Saved Detection Batch**, pick your `<batch_id>`, and click **`Reopen Saved Batch`**.
5. Return to **Analyst Triage** — confirm your `under_review` state and audit history event survived the browser reload, and submit a follow-up transition (e.g. `under_review` → `closed_benign` or `closed_suspicious`).

### H. Downloading CSV and JSON Files
1. From **Analyze Traffic** or **Alert Queue** / **Analyst Triage**, test:
   - **Download Predictions CSV** (`predictions.csv`)
   - **Download Filtered Alerts CSV** / **Download Full Alerts CSV** (`filtered_alerts.csv` / `alerts.csv`)
   - **Download Alerts JSON** (`alerts.json`)
   - **Download Batch Summary JSON** (`batch_summary.json`)
   - **Download Triage History JSON** (`triage_history.json`)
2. Open the downloaded files safely in a text viewer — formula-like tokens are apostrophe-prefixed in CSVs for spreadsheet safety, while strict finite JSON preserves original values cleanly.

### I. Viewing Historical Model Evaluation Results (**Model Evaluation**)
1. Click **Model Evaluation** in sidebar **Navigation** for both `synthetic` (`evaluated_v2`) and `unsw` (`evaluated_v2`).
2. Confirm metrics, verified TASK 006 charts, per-category tables, and (for `unsw`) the **Generalization Warning (UNSW Novel Entities)** (`49.98%` FPR on novel entities) render cleanly alongside the illustrative **Hypothetical Alert-Burden Projection** calculator.

### J. What to Do If a Model Artifact Is Unavailable (Including `legacy_v1`)
- The historical legacy starter artifact (`models/synthetic.joblib`, run ID `e1900ef4b29dc5ca`) is **intentionally absent** from this repository and has **not** been regenerated.
- If you switch **Model Profile** to `legacy_v1`, the dashboard will display:
  **`Model Unavailable (No Silent Fallback): Legacy synthetic model not found at models/synthetic.joblib; no silent fallback to evaluated_v2 is permitted.`**
- **This is expected and intentional.** Do **not** regenerate `models/synthetic.joblib` during UAT; simply switch **Model Profile** back to `evaluated_v2`. If an expected `evaluated_v2` file ever reports unavailable, check **System Information** -> **1. Model Registry & Profile Status** to see which domain/profile reported `UNAVAILABLE` and record it in your feedback form.

---

## 3. Recording Problems or Feature Requests

After completing your personal testing, open [docs/USER_ACCEPTANCE_FEEDBACK.md](./USER_ACCEPTANCE_FEEDBACK.md), fill in your observations, list any bugs, UI/visual tweaks, or desired additional features, and update the final owner approval status before authorizing any GitHub publishing or follow-up work.
