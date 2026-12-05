# Data Dictionary and Input Contract

> **Source Audit:** Verified against `threat_detection/schema.py`, `threat_detection/ingestion.py`, `threat_detection/data_quality.py`, and `threat_detection/detect.py`.  
> - **Synthetic labeled dataset (`data/synthetic.csv`, `9,000` rows):** Feature validation — **PASS**; Label validation — **PASS**.  
> - **Bundled unlabeled demonstration (`data/sample/demo_flows.csv`, `200` rows):** Feature validation — **PASS**; Label validation — **NOT APPLICABLE** (intentionally unlabeled).  
> - **Public UNSW-NB15 partitions (`175,341` train / `82,332` test rows, `45` raw columns):** Feature validation — **PASS**; Label validation — **PASS** (see [DATASET_EXPLORATION.md](./DATASET_EXPLORATION.md), [DATASET_PROVENANCE.md](./DATASET_PROVENANCE.md), and [DATA_CLEANING.md](./DATA_CLEANING.md)).

CSV headers are normalized to lowercase and trimmed (`schema.normalize()`). `threat_detection/ingestion.py` enforces UTF-8/BOM decoding, strict CSV quoting, duplicate/empty-header rejection, and validated column/row count matching (`_CsvValidationResult`) **before** and **after** Pandas parsing, using `dtype=str` and `keep_default_na=False` so leading-zero categories/identifiers (`'001'`, `'0007'`), literal strings (`'-'`, `'na'`, `'none'`, `'null'`, `'true'`, `'false'`), and precision-sensitive numeric/label tokens survive untouched until explicit validation (`REV-033`, `REV-035`). Empty or whitespace-only required values are rejected explicitly by `schema.features()` / `schema.labels()`. Dashboard uploads are capped at `10 MB` and `50,000` rows.

- **Numeric features (`NUMERIC`):** Must be finite and nonnegative (`>= 0`) using real numerical/string types only (complex, boolean, datetime/`Timestamp`, and timedelta types rejected per `REV-034`); `spkts`, `dpkts`, `sbytes`, and `dbytes` (`COUNT_COLUMNS`) must represent exact nonnegative integers `<= MAX_EXACT_COUNT` (`2**53 - 1`, `9,007,199,254,740,991` — a binary64 representation safeguard, not a universal networking limit) validated via `Decimal`/exact checks before `float64` conversion (`REV-030`).
- **Categorical features (`CATEGORICAL`):** Preserved as raw tokens on CSV load, then trimmed and lowercased; must be nonempty (`!= ''`), non-null, and up to `64` characters. Unseen categories at inference time are handled gracefully by `OneHotEncoder(handle_unknown='ignore')`.
- **Episode identifiers (`episode`):** Required and must be non-null and non-blank (`not is_missing_mask()`, rejecting `None`, `NaN`, `""`, `"   "`, per `REV-031`) during synthetic `partition()`.
- **No Silent Imputation:** Missing and malformed feature values are rejected with `ValueError` rather than silently imputed.
- **Dashboard Upload Limits:** `app.py` and `.streamlit/config.toml` cap uploaded CSVs at `10 MB` and `50,000` rows.

---

## 1. Input Columns

| Column | Type | Role | Meaning & Constraints |
| :--- | :--- | :--- | :--- |
| `dur` | float | **Predictive Feature** | Flow duration in seconds (finite, nonnegative; nonzero underflows like `'1e-400'` and extended-precision floats `> binary64` rejected per `REV-042`/`REV-043`) |
| `spkts` | integer | **Predictive Feature** | Source-to-destination packet count (exact nonnegative integer `<= 2**53 - 1`) |
| `dpkts` | integer | **Predictive Feature** | Destination-to-source packet count (exact nonnegative integer `<= 2**53 - 1`) |
| `sbytes` | integer | **Predictive Feature** | Source-to-destination byte count (exact nonnegative integer `<= 2**53 - 1`) |
| `dbytes` | integer | **Predictive Feature** | Destination-to-source byte count (exact nonnegative integer `<= 2**53 - 1`) |
| `proto` | string | **Predictive Feature** | Protocol, e.g., `tcp`, `udp`, `001` (nonempty trimmed lowercase, `<= 64` chars) |
| `service` | string | **Predictive Feature** | Application service, e.g., `http`, `dns`, `-` (nonempty trimmed lowercase, `<= 64` chars) |
| `state` | string | **Predictive Feature** | Recorded flow state (nonempty trimmed lowercase, `<= 64` chars) |
| `label` | integer | **Training Target Only** | Strict binary exact `0` or `1` ground truth (fractional tokens like `'1.00000000000000001'` rejected). In synthetic data, `1` is artificial simulator ground truth, **not** proof of real malicious activity. Required by `schema.labels()` for training/evaluation only; excluded from predictive inputs. |
| `scenario` | string | **Audit Only** | Synthetic generator profile name; excluded from model inputs |
| `attack_cat` | string | **Audit Only** | Public UNSW-NB15 dataset attack category; excluded from model inputs |
| `episode` | string | **Split Only** | Synthetic grouping identifier used by `GroupShuffleSplit`; excluded from model inputs |
| `flow_id` | string | **Optional Reference** | Optional analyst identifier (sliced to 128 chars in `detect.score_records()`); never a predictive feature |
| `timestamp` | string | **Optional Reference** | Optional synthetic event timestamp (sliced to 128 chars in `detect.score_records()`); never a predictive feature |

`id`, source IP, destination IP, attack category, label, scenario, episode, and timestamps must never be used as predictive shortcuts. The simulator (`threat_detection/simulate.py`) generates a deliberately simplified approximation of an eight-feature flow schema and does not model complete network sessions or packet payloads. Never mix synthetic and public UNSW-NB15 rows in the same training or evaluation run.

---

## 2. Inference Output Columns (`detect.score_records()`)

| Column | Type | Meaning |
| :--- | :--- | :--- |
| `dur`, `spkts`, `dpkts`, `sbytes`, `dbytes`, `proto`, `service`, `state` | float / string | The eight validated predictive input features |
| `flow_id`, `timestamp` *(optional)* | string | Preserved (up to 128 chars) only if present in the input frame |
| `score` | float `[0, 1]` | Uncalibrated suspicious-class model score (`predict_proba(x)[:, 1]`) |
| `threshold` | float | Decision threshold saved in the loaded model bundle |
| `prediction` | string | `'suspicious'` if `score >= threshold`, else `'benign'` |
| `priority` | string | `'none'` (`benign`), `'medium'` (`threshold <= score < high`), or `'high'` (`score >= threshold + 0.5 * (1 - threshold)`). Reflects relative score bands, not confirmed severity or business impact. |
| `model_run` | string | 16-char `run_id` fingerprint from the loaded model bundle |
| `model_mode` | string | `'synthetic'` or `'unsw'` |
| `alert_id` | string | `'ALT-' + sha256(run_id:row_hash:index)[:16]` for `'suspicious'` rows; `''` for `'benign'`. Because it hashes raw floating-point scores and thresholds alongside `run_id`, cross-run exact stability is not guaranteed (`REV-039`, redesign deferred to TASK 007). |
| `triage_status` | string | `'new'` for `'suspicious'` rows; `'not_applicable'` for `'benign'` rows |

Exported string fields are guarded against common spreadsheet formula prefixes by `detect.safe_csv()`; CSV export is not a persistent or secure case-management store.
