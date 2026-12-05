# Streamlit Community Cloud Deployment Guide (`streamlit-demo`)

This guide explains the cloud architecture, differences from the local `main` workstation application, privacy and multi-visitor session isolation safeguards, resource measurements, and step-by-step instructions to deploy a live public demonstration at `https://share.streamlit.io/`.

---

## 1. Deployment Configuration Summary

| Setting | Value |
| :--- | :--- |
| **Repository** | `iamayushsaxena/AI-Cybersecurity-Threat-Detection` |
| **Branch** | `streamlit-demo` |
| **Main File Path** | `app.py` |
| **Python Version** | `3.13` *(all pinned dependencies have prebuilt Linux `manylinux` `cp313` wheels on PyPI)* |
| **Live Application URL** | `https://ayush-saxena-ai-cybersecurity-threat-detection.streamlit.app/` |
| **App URL / Subdomain** | `ayush-saxena-ai-cybersecurity-threat-detection` |
| **Secrets Required** | None *(do not configure secrets or environment keys for cloud demonstration)* |

---

## 2. Cloud Architecture Overview

The `streamlit-demo` branch adapts the dashboard in [app.py](../app.py) and [.streamlit/config.toml](../.streamlit/config.toml) for stateless/ephemeral multi-visitor Linux containers while keeping the `main` branch (`local_console` mode) completely untouched:

1. **Container Networking Configuration (`.streamlit/config.toml`):** Removes local loopback binding (`address = "127.0.0.1"`), sets `headless = true`, retains `maxUploadSize = 10` MB and `gatherUsageStats = false`, and sets `[theme] base = "dark"`.
2. **Thread-Safe Once-Per-Container Bootstrap (`threat_detection/cloud_demo.py`):** Because the public GitHub repository excludes all `.joblib` model binaries (`evaluated_v2` and `models/synthetic.joblib`) and UNSW-NB15 CSVs, `ensure_cloud_demo_model()` runs once inside `@st.cache_resource` (guarded by `threading.Lock`) on cold startup:
   - Generates `9,000` artificial flows in memory using `threat_detection.simulate.generate(seed=42, episodes=180, rows_per_episode=50, prefix='train')`.
   - Trains candidate pipelines (`LogisticRegression` and 120-tree `RandomForestClassifier`) using `threat_detection.train.train(..., mode='synthetic')` into an isolated gitignored directory (`outputs/cloud_demo/`, falling back automatically to the OS temporary directory if the repository mount is read-only).
   - Verifies the saved `synthetic.joblib`, `synthetic_metrics.json`, and `demo_bootstrap_manifest.json` (`legacy_v1` profile, `baseline_v1` 8-feature representation).
   - Never retrains on subsequent Streamlit reruns or across additional visitor sessions, and never claims to be the frozen TASK 006 `evaluated_v2` model.
3. **Clear Distinction From Historical Research Benchmarks:**
   - Default startup profile in cloud mode is `synthetic` / `Legacy V1 - Cloud Demo Baseline` (`run_id` verified against the locally bootstrapped artifact).
   - `Evaluated V2` (`synthetic` and `unsw`) and `unsw` `Legacy V1` remain explicitly unavailable in Public Demonstration Mode (`status=EXCLUDED_IN_CLOUD_DEMO`), preventing silent fallback or metric fabrication.

---

## 3. Local Workstation (`main`) vs. Public Cloud (`streamlit-demo`)

| Capability / Control | Local Branch (`main`) | Cloud Demo Branch (`streamlit-demo`) |
| :--- | :--- | :--- |
| **Binding Address** | `127.0.0.1` loopback | Headless container routing (`0.0.0.0` via cloud proxy) |
| **Default Model Profile** | `evaluated_v2` (frozen TASK 005/006 artifact on local disk) | `legacy_v1` (bootstrapped synthetic `baseline_v1` demo model) |
| **Restricted `evaluated_v2` & UNSW** | Available locally when artifacts exist | Intentionally unavailable & excluded cleanly |
| **Input Sources** | `Bundled Sample` + external `Upload CSV` | `Bundled Sample` + `Artificial Mixed Sample` (`Upload CSV` disabled) |
| **Batch Disk Persistence** | `Save Detection Batch to Disk` & `Reopen Saved Batch` enabled (`outputs/detection/`) | Disabled; all analysis and triage run strictly inside `st.session_state` |
| **Analyst Triage Scope** | Session or file-locked persistent `triage_events.jsonl` | Strictly in-memory browser session per visitor |
| **CSV / JSON Exports** | Formula-safe CSV + strict finite JSON downloads | Identical formula-safe CSV + strict finite JSON downloads |

---

## 4. Multi-Visitor Privacy and Safety Safeguards

Public Demonstration Mode (`is_public_demo_mode()`, overrideable locally via `SOC_PUBLIC_DEMO_MODE=0`) enforces strict boundaries so visitors cannot inspect or interfere with each other's sessions:

- **Per-Visitor Session Isolation:** Scored DataFrames, alert queues, filters, replay-protection `triage_tokens`, and triage event histories are stored exclusively in `st.session_state`, which Streamlit scopes per individual WebSocket session.
- **Zero Shared Disk State Across Visitors:** Saving detection batches to `outputs/detection/` and browsing/reopening historical saved batches from disk are disabled in Public Demonstration Mode.
- **No External Telemetry Ingestion:** Arbitrary `Upload CSV` is disabled on the public server; visitors switch between offline bundled artificial datasets (`data/sample/demo_flows.csv` and `data/sample/uat/uat_valid_mixed_flows.csv`) while CSV schema validation, row/size caps (`10 MB` / `50,000` rows), formula escaping (`detect.safe_csv`), and strict JSON serialization (`allow_nan=False`) remain intact in code.
- **Sanitized Errors & Zero Sensitive Telemetry Warnings:** Displayed diagnostics strip host directory prefixes and never expose tracebacks, secrets, or local file paths. No packet capture, active network scanning, or traffic blocking capabilities exist.

---

## 5. Observed Resource & Performance Profile (Local Verification)

Measured locally in an isolated clean source copy with zero pre-existing `.joblib` files:

- **HTTP Server Readiness (`streamlit run app.py`):** `2.34 s` (`/_stcore/health` HTTP `200`)
- **Cold Demonstration Model Bootstrap (first container visit):** `15.35 s` (`9,000` synthetic flows generated in memory + candidate training + verification manifest)
- **Warm Artifact Check (subsequent container restart with persisted cache):** `0.11 s` (in-session reruns reuse `@st.cache_resource` in memory immediately)
- **Bundled Sample Analysis (`200` flows):** `0.24 s` (`49` alerts at `24.50%` alert rate for `legacy_v1` `baseline_v1` `run_id` `4b9a48d088d80667`, threshold `0.443740`)
- **Peak Traced Python Heap During Bootstrap (`tracemalloc`):** `22.77 MiB`
- **Generated Cloud Demo Artifacts Footprint:** `7,784,730` bytes (`7.42 MiB`) in isolated gitignored cache storage

> **Streamlit Community Cloud Free Tier Expectations:** Free Community Cloud containers hibernate after inactivity (`sleep`). The first visitor waking a hibernated or freshly rebuilt container triggers the ~15-second one-time synthetic initialization; subsequent interactions and additional concurrent visitors reuse the cached model immediately within standard `1 GB` RAM limits.

---

## 6. Supported Streamlit Community Cloud Deployment Process (`share.streamlit.io`)

According to official Streamlit Community Cloud documentation, changing the deployed Git branch of an existing application requires creating a new deployment targeting the new branch rather than switching branches in place inside **Settings -> General**.

**Important Preservation Rule:** Do **not** delete your existing deployment at `https://ayush-saxena-ai-cybersecurity-threat-detection.streamlit.app/` until a new deployment from `streamlit-demo` has been verified functional and you explicitly choose to transition the permanent URL.

### Step 1: Deploy and Verify a New `streamlit-demo` Preview App First

1. **Sign in to Streamlit Community Cloud:**
   Open [https://share.streamlit.io/](https://share.streamlit.io/) in your browser and click **Continue with GitHub** using your `iamayushsaxena` GitHub account. Authorize Streamlit read access to your public repositories if prompted.
2. **Create a New App:**
   Click **Create app** (top-right button) and select **Deploy a public app from GitHub** (**Yup, I have an app**).
3. **Enter Exact Deployment Settings:**
   - **Repository:** `iamayushsaxena/AI-Cybersecurity-Threat-Detection`
   - **Branch:** `streamlit-demo`
   - **Main file path:** `app.py`
   - **Temporary Subdomain for Initial Verification:** Choose an available staging URL (for example, `ayush-saxena-ai-cybersecurity-threat-detection-demo`) so your existing URL remains untouched during verification.
4. **Select Python Version in Advanced Settings:**
   Click **Advanced settings...**, set **Python version** to **`3.13`**, and leave the **Secrets** box completely empty. Click **Save**.
5. **Deploy and Verify End-to-End:**
   Click **Deploy!** and wait `1-2 minutes` for `requirements.txt` installation plus the one-time ~15-second synthetic baseline initialization. Once open:
   - Confirm the **Public Demonstration Mode** notice appears at the top and sidebar shows `Model Ready: synthetic / Legacy V1 - Cloud Demo Baseline`.
   - Click **Analyze Traffic** -> click **Analyze Traffic** -> verify `200` flows score cleanly (`49` alerts, `24.50%` alert rate), and confirm **Security Overview** (2x3 KPI cards and 7 charts), **Alert Queue**, **Alert Detail Inspector**, **Analyst Triage** (session-only transitions + CSV/JSON downloads), **Model Evaluation**, and **System Information** all work properly.
   - Switch **Traffic Domain** or **Model Profile** to `Evaluated V2` to verify it explains exclusion clearly without silent fallback or leaked paths, then switch back to `synthetic` / `Legacy V1`.

### Step 2: Transition to Your Permanent URL (`ayush-saxena-ai-cybersecurity-threat-detection.streamlit.app`)

After your new `streamlit-demo` deployment is verified working end-to-end:

1. **If you want `streamlit-demo` served at `https://ayush-saxena-ai-cybersecurity-threat-detection.streamlit.app/`:** Once you explicitly decide to retire the old `main`-based deployment, delete only the old app from your workspace at `https://share.streamlit.io/` (freeing the subdomain `ayush-saxena-ai-cybersecurity-threat-detection`), then immediately deploy `streamlit-demo` with **App URL / Subdomain** set to `ayush-saxena-ai-cybersecurity-threat-detection` (or rename the verified app's subdomain under **Settings -> General -> App URL** if supported in your Streamlit Cloud workspace).
2. **After confirming the permanent URL loads cleanly:** We can authorize publishing the prepared **Live Demo** section to `main` and setting it as your GitHub repository **About -> Website** URL.

---

## 7. Troubleshooting

- **First load takes ~15-20 seconds after "Your app is in the oven":** Normal cold-start behavior while generating synthetic flows and training the isolated `legacy_v1` demonstration baseline once for the container.
- **Container wakes from sleep (`Zzz` screen):** After waking, Streamlit reruns bootstrap automatically if the ephemeral container filesystem reset (`~15 s` one-time rebuild).
- **"Evaluated V2 - Excluded in Cloud Demo" message in sidebar:** Expected behavior. Frozen TASK 005/006 models and UNSW-NB15 benchmark artifacts are omitted from public cloud hosting; switch back to `synthetic` + `Legacy V1 - Cloud Demo Baseline`.
- **Running `streamlit-demo` locally while testing full features:** Set `SOC_PUBLIC_DEMO_MODE=0` in your terminal before launching `streamlit run app.py` (or switch to the `main` branch for standard localhost mode).
