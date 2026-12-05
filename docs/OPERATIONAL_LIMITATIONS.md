# Operational Alert Burden & Model Limitations (`TASK 006`)

---

## 1. Measured Evaluation Alert Burden

| Metric | Synthetic Final (`9,000`) | UNSW-NB15 Final (`82,332`) |
| :--- | :---: | :---: |
| **Predicted Alerts (`TP + FP`)** | `2,206` (`24.51%` alert rate) | `62,425` (`75.82%` alert rate) |
| **False Alerts per `1,000` Benign Flows** | **`130.76`** | **`462.30`** |
| **Missed Positives per `1,000` Positive Flows** | **`224.80`** | **`0.26`** |
| **Positive Fraction of Alerts (Precision)** | `56.12%` | `72.60%` |

---

## 2. Hypothetical Prevalence-Sensitivity Projection (`10,000` Flows)

> **Hypothetical Assumption Warning:** The projections below hold measured final evaluation `Recall` and `FPR` fixed (`Synthetic`: Recall `0.7752`, FPR `0.1308`; `UNSW`: Recall `0.9997`, FPR `0.4623`) as traffic prevalence varies. This constant-rate assumption is **not verified** for live networks and must not be interpreted as production SOC throughput or accuracy.

### Synthetic Model Projection (`10,000` flows)

| Prevalence | Expected Pos | Expected Neg | Expected True Alerts | Expected False Alerts | Total Alerts | Hypothetical Precision |
| :---: | ---: | ---: | ---: | ---: | ---: | :---: |
| `0.1%` | 10 | 9,990 | 7.8 | 1,306.3 | 1,314.0 | **`0.59%`** |
| `0.5%` | 50 | 9,950 | 38.8 | 1,301.0 | 1,339.8 | `2.89%` |
| `1.0%` | 100 | 9,900 | 77.5 | 1,294.5 | 1,372.0 | `5.65%` |
| `5.0%` | 500 | 9,500 | 387.6 | 1,242.2 | 1,629.8 | `23.78%` |
| `10.0%` | 1,000 | 9,000 | 775.2 | 1,176.8 | 1,952.0 | `39.71%` |

### UNSW-NB15 Model Projection (`10,000` flows)

| Prevalence | Expected Pos | Expected Neg | Expected True Alerts | Expected False Alerts | Total Alerts | Hypothetical Precision |
| :---: | ---: | ---: | ---: | ---: | ---: | :---: |
| `0.1%` | 10 | 9,990 | 10.0 | 4,618.4 | 4,628.3 | **`0.22%`** |
| `0.5%` | 50 | 9,950 | 50.0 | 4,599.9 | 4,649.8 | `1.08%` |
| `1.0%` | 100 | 9,900 | 100.0 | 4,576.7 | 4,676.7 | `2.14%` |
| `5.0%` | 500 | 9,500 | 499.9 | 4,391.8 | 4,891.7 | `10.22%` |
| `10.0%` | 1,000 | 9,000 | 999.7 | 4,160.7 | 5,160.4 | `19.37%` |

**SOC Implication:** Under realistic enterprise anomaly base rates (`0.1%`–`1.0%`), an uncalibrated high-recall threshold (`0.1321` for UNSW) would generate **`~4,600` false alerts per `10,000` flows** (`> 97%` false positives in the alert queue). Neither model is suitable for autonomous alerting or traffic blocking.

---

## 3. Operational Detection, Triage & Dashboard Constraints (`TASK 007` – `TASK 008`)

- **Binary Detection & Score-Band Priority:** Both `legacy_v1` and `evaluated_v2` remain binary (`benign` vs. `suspicious`) triage aids (`THREAT_DETECTION.md`). High (`score >= T + 0.5 * (1 - T)`) vs. medium bands guide human review order only and never measure attack severity.
- **CSV Formula Escaping vs. JSON `service = '-'`:** `detect.safe_csv()` neutralizes leading `=`, `+`, `-`, `@`, `\t`, `\r`, `\n` text prefixes in CSV exports (turning `service = '-'` into `"'-"` in spreadsheets), while internal DataFrames and strict JSON `alerts.json` preserve `service = '-'`.
- **Single-User Local Triage Limit (`triage.py`):** Append-only `triage_events.jsonl` logs batch-local lab dispositions (`new`, `under_review`, `closed_benign`, `closed_suspicious`) with authoritative persisted state checks and single-use `submission_token` protection without mutating model scores or acting as a tamper-proof SIEM audit log.
- **Offline Dashboard Scope (`app.py`):** The **Model Evaluation** hypothetical alert-burden calculator projects constant-Recall/FPR arithmetic and is not verified on live traffic. Real-time packet capture, XAI attribution, and authentication remain unimplemented (`DASHBOARD_GUIDE.md`).

---

## 4. Score Interpretation & Core Technical Limitations

- **Uncalibrated Probability Estimates:** Classifier outputs (`score`) are relative ranking scores trained with `class_weight='balanced_subsample'`, **not** calibrated incident probabilities (e.g., `0.90` does not mean a `90%` likelihood of an intrusion, and low scores do not prove safety). Descriptive Brier scores (`0.0843` synthetic, `0.0674` UNSW) reflect raw uncalibrated outputs.
- **Data & Feature Scope:** Restricted to `8` per-flow summary features (+ `9` algebraic transforms), omitting payloads, DNS queries, HTTP headers, host telemetry, and temporal session graphs.
- **Provenance & Domain Limits:** Synthetic telemetry reflects idealized parametric assumptions (`simulate.py`); UNSW-NB15 is a historical 2015 benchmark obtained via a verified pinned mirror (`Mireu-Lab/UNSW-NB15`) without direct byte-level checksum verification against original UNSW files.
