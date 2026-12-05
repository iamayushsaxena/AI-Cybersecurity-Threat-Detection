# SOC Incident Investigation Case Studies

> **Current Status:** All SOC case studies are **Planned**. No completed incident reports exist yet.

---

## 1. Scope & Telemetry Disclaimer

The planned case studies in `docs/incidents/` document structured Security Operations Center (SOC) style investigations performed on **offline synthetic security telemetry** (such as rows from `reports/synthetic_error_examples.csv` or local inference outputs) and, once evaluated, public benchmark test examples.

- Synthetic `label = 1` records represent **artificial simulator ground truth**, **not** proof of actual malicious network activity.
- These case studies do **not** represent real corporate security incidents, live traffic, or actual attacker/victim infrastructure.
- **No Explainable AI (XAI) / Feature Attribution Implemented:** Model scores (`predict_proba`) provide no per-record causal or SHAP/LIME feature attribution. Investigation notes must clearly separate **observed input evidence** and **plausible analyst explanations** from verified model feature attribution.

---

## 2. Planned Case Studies

| Case File | Focus Area | Status |
| :--- | :--- | :--- |
| `CASE-001_false_positive.md` | Analysis of a benign flow incorrectly flagged as suspicious (false positive) | Planned |
| `CASE-002_missed_detection.md` | Analysis of a labeled suspicious flow missed by the detector (false negative) | Planned |
| `CASE-003_successful_detection.md` | Walkthrough of a correctly flagged and prioritized alert (true positive) | Planned |

---

## 3. Incident Case Report Template

Use the following standardized template when creating each investigation report from `reports/synthetic_error_examples.csv` or local inference results:

```markdown
# CASE-XXX: <Short Incident Title>

- **Case identifier:** CASE-XXX
- **Investigation objective:** <What question or detector behavior is being investigated>
- **Evidence source:** <Exact file path, model run_id, and row/alert_id>
- **Network-flow characteristics (Observed Input Evidence):**
  - `dur`: <value>
  - `spkts`: <value>
  - `dpkts`: <value>
  - `sbytes`: <value>
  - `dbytes`: <value>
  - `proto`: <value>
  - `service`: <value>
  - `state`: <value>
- **Model prediction:** <`benign` or `suspicious`, uncalibrated score, and decision threshold>
- **Ground truth, if available (Retrospective Only):** <Artificial synthetic label / scenario or UNSW label if retrospective; otherwise "Unavailable">
- **Alert score and priority:** <Relative score band (`none` / `medium` / `high`), `triage_status`, and disclaimer that priority is not business impact>
- **Investigation findings:**
  - *Observed evidence:* <Facts directly visible in flow features, score, and retrospective label>
  - *Plausible explanation (unverified by XAI):* <Domain reasoning for why similar flows overlap; note that per-row feature attribution is not implemented>
- **Limitations:** <Gaps in the 8-feature per-flow view, synthetic realism, lack of XAI, or uncalibrated scores>
- **Recommended improvement:** <Actionable data, contextual telemetry, threshold, or triage workflow improvement>
```
