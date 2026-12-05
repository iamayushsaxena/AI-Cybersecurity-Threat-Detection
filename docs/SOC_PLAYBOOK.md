# SOC Analyst Triage Playbook (Educational)

> **Important Scope Notice:**  
> - Synthetic `label = 1` records represent **artificial simulator ground truth**, **not** proof of actual malicious network activity.  
> - **No Explainable AI (XAI) Implemented:** The model outputs an uncalibrated score and provides **no** per-record feature attribution or causal explanation. Analysts must clearly distinguish **observed input evidence** and **plausible domain explanations** from verified model feature attribution.  
> - High (`high`) and medium (`medium`) queue priorities reflect relative model score bands above the threshold (`high = threshold + 0.5 * (1 - threshold)`), **not** confirmed attack severity or business impact.

---

## 1. Triage Workflow

1. **Review Queue in Descending Score:** Record `model_run`, `model_profile` (`evaluated_v2` vs. `legacy_v1`), `alert_id` (`ALT2-...`), `observation_id` (`OBS2-...`), `model_mode` (`synthetic` vs. `unsw`), `observed_timestamp` (if present), `score`, `threshold`, and `priority`. *(See [ALERT_CONTRACT.md](./ALERT_CONTRACT.md) and [TRIAGE_WORKFLOW.md](./TRIAGE_WORKFLOW.md).)*
2. **Inspect Observed Flow & Factual Derived Context:** Examine `dur`, `spkts`, `dpkts`, `sbytes`, `dbytes`, `proto`, `service`, and `state`, plus optional factual `ctx_*` volume/rate context. Remember `ctx_*` values are descriptive context, **not** model feature attribution.
3. **Corroborate with Independent Evidence (If Authorized):** In a real SOC, correlate with asset inventory, firewall/IDS logs, change tickets, and endpoint telemetry. In this offline lab, follow the static defensive checklist (`alerts.STATIC_ANALYST_CHECKLIST`); retrospective ground truth may only be used for offline error analysis, never as operational evidence.
4. **Record Local Disposition (`triage.py` / `Analyst Triage` Dashboard Section):** Transition alerts sequentially across `new -> under_review -> closed_benign | closed_suspicious` (stored in batch-local `triage_events.jsonl` with bounded analyst notes `<= 500` chars and single-use replay protection). Note that triage status never alters model scores or confirms ground-truth incidents; escalate hypothetically and never auto-block. *(See [DASHBOARD_GUIDE.md](./DASHBOARD_GUIDE.md) for using **Alert Queue**, **Alert Detail Inspector**, and **Analyst Triage** interactively.)*
5. **Document Findings & Improvements:** Record planned case studies in [docs/incidents/README.md](./incidents/README.md) and develop improvements only on new development datasets without tuning on held-out test splits.

---

## 2. Aggregate Findings from Historical Reference Run (`reports/synthetic_error_examples.csv`)

Use `reports/synthetic_error_examples.csv` to inspect example rows (`outcome` is an evaluation-only annotation unavailable during live inference). Aggregate findings from the reference run (`run_id: 4b9a48d088d80667`):

- **False-Positive Pattern (`normal_failed`):** `115/250` (`46.0%`) synthetic `normal_failed` records were flagged. *Plausible explanation (unverified by XAI):* short failed exchanges resemble `scan_like` packet/reply ratios in the 8-feature space. A failed connection alone is not proof of reconnaissance.
- **False-Negative Pattern (`scan_like`):** `42/89` (`47.2%`) `scan_like` records were missed (`52.81%` recall). *Plausible explanation (unverified by XAI):* per-flow attributes overlap heavily with normal short/failed flows without multi-flow temporal aggregation.
- **True-Positive Pattern (`flood_like`):** `110/117` (`94.02%`) `flood_like` records were flagged. Even a high-volume flow can be legitimate in real environments without service/change context.

---

## 3. Triage Case Template

*(See also the expanded SOC case template in [docs/incidents/README.md](./incidents/README.md).)*

| Field | Your Evidence |
| :--- | :--- |
| Case ID / Alert ID | |
| Dataset & Model Run (`run_id`, `model_mode`) | |
| Observation Time (UTC) | |
| Uncalibrated Score, Decision Threshold & Priority Band | |
| Observed Flow Characteristics (8 input features) | |
| Supporting & Contradictory Evidence | |
| Plausible Analyst Explanation *(note: not verified XAI attribution)* | |
| Ground Truth *(retrospective evaluation only)* | |
| Disposition & Uncertainty | |
| Hypothetical Escalation / Next Step | |
| Improvement Proposal | |

No real response action, threat attribution, attacker IP, or business impact is claimed.
