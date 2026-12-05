# Offline Threat Detection & Alert Generation (`TASK 007`)

> **Scope:** Educational, offline binary network-flow classification (`benign` vs. `suspicious`) and analyst-support alert generation via [threat_detection/detect.py](../threat_detection/detect.py), [threat_detection/model_registry.py](../threat_detection/model_registry.py), [threat_detection/alerts.py](../threat_detection/alerts.py), and [threat_detection/triage.py](../threat_detection/triage.py).  
> **Safety Boundary:** Does **not** capture packets, scan networks, classify specific attack categories (`DoS`/`Fuzzers`/etc.), calibrate posterior incident probabilities, or block traffic automatically.

---

## 1. End-to-End Detection Pipeline

1. **Strict CSV Ingestion (`ingestion.load_csv` / `read_raw_bytes`):** Captures raw CSV bytes once for SHA-256 hashing (`input_sha256`), validates UTF-8, rejects NUL bytes, preserves raw tokens, and checks header/row integrity.
2. **Eight-Feature Schema Validation (`schema.normalize`, `schema.features`):** Enforces canonical headers (`dur, spkts, dpkts, sbytes, dbytes, proto, service, state`), rejects labels/metadata (`label`, `attack_cat`, `scenario`, `episode`, `flow_id`) from model inputs without mutating caller DataFrames, and preserves leading-zero categories.
3. **Domain & Profile Verification (`model_registry`):** Explicitly loads either `legacy_v1` (`baseline_v1`, schema v1) or `evaluated_v2` (frozen `TASK 005-R1` / `TASK 006` `engineered_v2` Random Forest, schema v2) with **zero silent fallback** and **zero exploratory promotion**.
4. **Single-Pass Pipeline Inference (`detect.score_records`):** For `evaluated_v2`, the frozen scikit-learn `Pipeline` transforms raw 8-feature inputs into 17 `engineered_v2` features **once** internally; positive-class (`1`) probabilities in `[0.0, 1.0]` are extracted cleanly via `predict_positive_scores()`.
5. **Thresholding, Identity & Priority (`alerts.py`):** Applies `score >= T` using frozen validation thresholds (`0.4080757234422016` Synthetic; `0.13213972748955305` UNSW), computes deterministic `OBS2-...` / `ALT2-...` identifiers (`REV-039`), assigns score-band priorities (`none`, `medium`, `high`), and attaches descriptive `ctx_*` context and static defensive guidance.
6. **Batch Monitoring & Safe Export (`detect.export_detection_results`):** Writes isolated immutable directories `outputs/detection/<mode>/<batch_id>/` (`predictions.csv`, `alerts.csv`, `alerts.json`, `batch_summary.json`, `batch_manifest.json`, `execution_status.json`) with spreadsheet formula escaping (`safe_csv`) and strict finite UTF-8 JSON.

---

## 2. Review Priority Policy (`alerts.assign_review_priority`)

For frozen detection threshold `T`, the derived high-priority boundary is:

```text
Benign:                  score < T
Medium review priority:  T <= score < T + 0.5 * (1 - T)
High review priority:    score >= T + 0.5 * (1 - T)
```

| Domain | Frozen Threshold (`T`) | Derived High-Band Boundary | Historical Final FPR Caveat |
| :--- | :---: | :---: | :--- |
| **Synthetic (`evaluated_v2`)** | `0.4080757234422016` | `0.7040378617211007` | `13.08%` overall FPR (`48.96%` on `normal_failed` flows) |
| **UNSW-NB15 (`evaluated_v2`)** | `0.13213972748955305` | `0.5660698637447765` | `46.23%` overall test FPR (`49.98%` on novel 8-feature tuples) |

- Priority indicates **human review order under an uncalibrated score band**, **not** incident severity or compromise proof.
- High-priority alerts can be benign (`normal_failed` or novel normal sessions), and non-alerted flows (`score < T`) do not prove safety.

---

## 3. CLI & Programmatic Entry Points

```powershell
# Recommended V2 educational synthetic demonstration
.\.venv\Scripts\python.exe -m threat_detection.detect `
    --mode synthetic `
    --model-profile evaluated_v2 `
    --input data/sample/demo_flows.csv `
    --source-namespace bundled-demo
```

- Preserves legacy flags (`--mode`, `--input`, `--out`, `--model-dir`, `--model-profile legacy_v1`) alongside isolated V2 flags (`--model-profile`, `--source-namespace`, `--batch-id`, `--output-dir`, `--no-derived-context`).
- Measured V2 demonstration on `data/sample/demo_flows.csv` (`200` flows): `152` benign (`0`), `48` suspicious alerts (`24.00%` alert rate; `21` high, `27` medium), `100%` identical `OBS2-...` and `ALT2-...` identifiers across repeated isolated batch runs.
- Historical UNSW high-recall / high-false-alert behavior (`~99.97%` recall paired with `46.23%` test FPR and `~49.98%` novel-tuple FPR) is surfaced explicitly in `batch_summary.json` under `historical_evaluation_context`.

---

## 4. Export Safety & Protected Paths (`detect.py`)

- **Spreadsheet Formula Escaping (`safe_csv`):** Prefixes leading `=`, `+`, `-`, `@`, `\t`, `\r`, `\n` text values with `'` in CSV exports only; internal DataFrames and strict UTF-8 `alerts.json` retain legitimate `service = '-'` unchanged.
- **Path & Overwrite Safety:** Rejects NUL bytes, `..` traversal, symlinked components, writes to existing `batch_id` directories (`FileExistsError`), and writes into `data/`, `models/`, `reports/`, `outputs/review/`, `outputs/experiments/`, `outputs/evaluations/`, or source/test/doc folders.
- **TASK 008 Dashboard Integration (Completed):** [threat_detection/dashboard.py](../threat_detection/dashboard.py) and [app.py](../app.py) expose `resolve_model_profile`, `load_operational_model`, `score_records`, `safe_csv`, `safe_json_records`, `export_detection_results`, `generate_alerts`, `summarize_detection_batch`, `apply_triage_decision`, and `load_triage_history` inside an offline 6-section Streamlit console (`DASHBOARD_GUIDE.md`, `DASHBOARD_ARCHITECTURE.md`, `DASHBOARD_TESTING.md`).
