# Data Cleaning, Robust CSV Ingestion & Schema Hardening (`TASK 003` / `TASK 003-R1`)

> **Scope Note:** This project performs **strict validation, non-mutating auditing, and explicit rejection** of malformed CSVs or invalid feature/label records. It does **not** perform automatic data repair, silent imputation, deduplication, or production intrusion prevention.

---

## 1. Ingestion Architecture (`threat_detection/ingestion.py`)

All application CSV entry points (`threat_detection/train.py`, `threat_detection/detect.py`, `app.py`, and `notebooks/01_dataset_exploration.ipynb`) share `load_csv()`:

1. `read_raw_bytes(source, max_bytes=None)` reads raw UTF-8/CSV bytes **once** into a single controlled buffer.
2. `_decode_csv_bytes(raw_bytes)` rejects empty files, embedded NUL bytes (`\x00`), invalid UTF-8 sequences, and whitespace-only content while stripping UTF-8 BOM (`utf-8-sig`).
3. `_validate_csv_text_details(text, max_rows=None)` (wrapped by `validate_csv_text()`, returning `list[str]`) runs Python's `csv.reader(..., strict=True)` on the captured string **before** Pandas runs, returning normalized headers, validated column count, and validated data-record count (`_CsvValidationResult`, resolving `REV-035`).
4. `load_csv(...)` validates optional `required_columns` against normalized headers and passes an `io.StringIO` over the **exact same captured buffer** to `pd.read_csv(..., dtype=str, keep_default_na=False, skip_blank_lines=False)`. Passing `dtype=str` prevents Pandas from stripping leading zeros on identifiers/categories or lossy-rounding precision-sensitive numerical/label tokens prior to explicit validation (`REV-033`).
5. After `schema.normalize(frame)`, `load_csv()` explicitly verifies that both column count/order AND `len(frame) == validation.row_count` match pre-Pandas validation (`REV-035`), rejecting any disagreement.

### Performance & Memory Trade-Off of `dtype=str` & Exact Numerical Checks
Measured on the workspace dataset files (`Python 3.13.3`, `.venv`):
- **Validated Feature / Label Compatibility:** `features()` and `labels()` produce byte-identical feature matrices, feature hashes, and split memberships across `synthetic.csv` (`9,000` rows), `demo_flows.csv` (`200` rows), `UNSW_NB15_training-set.csv` (`175,341` rows), and `UNSW_NB15_testing-set.csv` (`82,332` rows).
- **Runtime Overhead (Fast Vectorized ASCII + `Decimal` Fallback):** Reading and validating UNSW training (`175,341` rows) changed validation time by `+0.8118s` (`0.5528s` -> `1.3646s`); UNSW testing (`82,332` rows) changed by `+0.4445s` (`0.2629s` -> `0.7074s`).
- **Raw DataFrame Memory Impact & `REV-047` Column Projection:** Keeping all 45 raw UNSW columns as `str` until validation uses `410.85 MB` on `UNSW_NB15_training-set.csv` (`377.79 MB` traced peak, `13.646s` load). In TASK 005 (`REV-047`), `load_csv(..., selected_columns=...)` validates all 45 columns/rows before reading strictly the selected modeling columns via `usecols`, cutting `UNSW_NB15_training-set.csv` DataFrame memory by **77.7%** (`410.85 MB` -> `91.67 MB`, `227.24 MB` traced peak, `10.424s` load) while keeping legacy `train.py` full-column loading untouched (`e1900ef4b29dc5ca` unchanged).

---

## 2. Supported Source Types & Stream-Position Contract

- **Supported Sources:** `str` paths, `pathlib.Path` objects, binary file-like objects (`io.BytesIO`, binary open files), text file-like objects (`io.StringIO`, text open files), and Streamlit `UploadedFile`-compatible objects.
- **Stream-Position Contract:**
  - Filesystem paths are opened and closed internally.
  - Caller-owned streams are read sequentially from their **current stream position** via bounded chunked reads (`read(size)`), **never require `seek()`**, and are **never closed** by `ingestion.py`.

---

## 3. CSV Validation Rules & Quoting

- Rejects empty/whitespace-only inputs, empty headers, blank header names, duplicate **original** headers, duplicate **normalized** headers (`REV-003`), header-only CSVs (`0` data rows), malformed quoting, mismatched column counts, and blank records.
- Preserves leading-zero categorical and identifier tokens (`'001'`, `'002'`, `'003'`, `'0007'`, `id`, `flow_id`, `episode`, `timestamp`) and literal strings (`'-'`, `'na'`, `'NA'`, `'none'`, `'null'`, `'true'`, `'false'`), subject to lowercase/strip normalization in `CATEGORICAL` (`REV-033`).
- `app.py` enforces `max_bytes = 10 * 1024 * 1024` (10 MB) and `max_rows = 50_000` on interactive uploads; CLI commands (`train.py`, `detect.py`) leave limits `None` so full UNSW-NB15 partitions (`175,341` / `82,332` rows) run cleanly.
- *(Dashboard coverage note, `REV-037`): Existing automated `AppTest` exercises bundled demo loading and malformed-sample rejection (`app.py`); browser-level upload UI testing is deferred to TASK 008.*

---

## 4. Exact Schema & Episode Validation (`threat_detection/schema.py`, `train.py`)

Shared constants and rules enforced without mutating caller DataFrames:
- `NUMERIC = ['dur', 'spkts', 'dpkts', 'sbytes', 'dbytes']`
- `CATEGORICAL = ['proto', 'service', 'state']`
- `FEATURES = NUMERIC + CATEGORICAL`
- `COUNT_COLUMNS = ['spkts', 'dpkts', 'sbytes', 'dbytes']`
- `MAX_CATEGORY_LENGTH = 64`
- `MAX_EXACT_COUNT = 2**53 - 1` (`9,007,199,254,740,991` — a project IEEE-754 binary64 exact-integer representation safeguard, **not** a universal networking limit).

Validation policy (`REV-030`, `REV-031`, `REV-034`, `REV-036`):
- **Unsupported Measurement Types (`REV-034`):** Explicitly rejects `bool`/`np.bool_`, `complex`/`np.complexfloating` (e.g., `2 + 3j`), `datetime`/`pd.Timestamp`/`np.datetime64`, `timedelta`/`pd.Timedelta`/`np.timedelta64`/`pd.NaT`, and arbitrary non-numeric Python objects before coercion.
- **Exact Integer & Binary-Label Parsing (`REV-030`):** Standard integer/float arrays and short clean ASCII digit CSV tokens (`r'[0-9]{1,15}'`) bypass Python loops via vectorized paths, while non-trivial textual tokens and mixed object columns undergo arbitrary-precision `decimal.Decimal` `as_tuple()` inspection **before** conversion to `float64`:
  - Rejects precision-sensitive fractions such as `"9007199254740992.5"`, `"10.00000000000000001"`, `"1e-400"`, `"-1e-400"`, `"1.00000000000000001"` (label), `"0.00000000000000001"` (label), and integer overflow `"9007199254740992"` (`> MAX_EXACT_COUNT`).
  - Accepts exact integer-formatted values (`0`, `10`, `10.0`, `"10"`, `"10.0"`, `"1e3"`, `9007199254740991`) and exact binary `{0, 1}` labels.
  - Note: For already-rounded native Python `float` values passed directly inside memory-resident DataFrames, original pre-rounding textual precision cannot be recovered; exact token preservation applies to the value received (and full original tokens when loaded via `ingestion.load_csv()`).
- **Duration (`dur`):** Finite, nonnegative continuous floats (allows `0.0` and fractional durations; rejects negative underflow tokens such as `"-1e-400"`).
- **Episode Validation (`REV-031`):** `train.partition(..., mode='synthetic')` uses `schema.is_missing_mask(frame['episode'])` to reject missing columns, `None`, `NaN`, empty strings (`""`), and whitespace-only strings (`"   "`) without altering valid IDs or `GroupShuffleSplit` (`5,400 / 1,800 / 1,800`).

---

## 5. Aggregate Data-Quality & Error-Bound Scoping (`threat_detection/data_quality.py`)

`audit_numeric_columns()` uses the **exact same `schema.py` rules** and separates (`REV-020`, `REV-034`, `REV-036`):
- `missing_values` (`None`, `NaN`, `pd.NA`)
- `whitespace_only_values` (`""`, `"   "`)
- `unsupported_type_values` (`bool`, `complex`, `datetime`/`Timestamp`, `timedelta`, `pd.NaT`)
- `numerical_parsing_failures` (ordinary non-numeric tokens such as `"abc"`)
- `non_finite_numeric` (literal `"inf"`, `"-inf"`, `"NaN"` and `±float('inf')`)
- `numeric_overflow` (syntactically valid finite decimals exceeding float64 finite range, e.g. `"1e309"`, `"-1e309"`)
- `numeric_underflow` (nonzero finite decimals underflowing to float64 `0.0`, e.g. `"1e-400"`, `"-1e-400"`)
- `negative_numeric` (`< 0`, including `"-1e-400"` and `"-1e309"`)
- `fractional_counts` and `out_of_range_counts` (`COUNT_COLUMNS` only; continuous `dur` excluded).

### Opt-In Deterministic Error Bound (`REV-018`, `REV-032`)
`audit_dataset(frame, *, require_labels=True, include_error_bound=False, id_columns=('id', 'flow_id'))` omits `deterministic_error_bound()` by default (`status = "NOT REQUESTED"`). Error bounds are computed exclusively on development splits:
- Synthetic development data (`train + validation` = `7,200` rows): `0` unavoidable errors.
- UNSW official training partition (`175,341` rows): `1,868` errors (`1.0654%`), empirical max deterministic accuracy `98.9346%`.
- **Scope Disclosure (`REV-032`):** Any held-out test deterministic error bound generated prior to TASK 003-R1 was an unintended analytical-scope violation and must **not** be used in feature or model design.

---

## 6. Provenance Verification, Stale Report Lifecycle & Preflight Fixes (`REV-038`–`REV-046`)

- **`REV-042` Extended-Precision Policy:** `schema.py` and `data_quality.py` reject floating-point dtypes or scalars whose precision/exponent exceeds IEEE-754 binary64 (`np.finfo(dtype).nmant > 52 or maxexp > 1024`), preventing 80/128-bit `np.longdouble` rounding ambiguities on platforms supporting extended precision while keeping standard `float32`/`float64` supported.
- **`REV-043` Duration Underflow:** `schema.features()`, `schema.labels()`, and `data_quality.audit_dataset()` reject nonzero values that underflow binary64 to zero (`"1e-400"`, `"-1e-400"`), while preserving exact zero literals (`0`, `"0"`, `"0.0"`).
- **`REV-044` Provenance Path/Filesystem Handling:** `verify_unsw_acquisition(project_root)` validates `data/raw/unsw_acquisition_manifest.json` without modifying it and catches embedded NUL characters, path traversal outside project root, missing files, invalid JSON/keys/types, size/SHA-256/row/column mismatches, schema errors, and `OSError` failures as structured `available=False` responses without leaking private host paths.
- **`REV-045` Portable Interpreter Verification:** `verify_project_interpreter(project_root)` verifies `sys.prefix` and relative `.venv/Scripts/python.exe` (Windows) or `.venv/bin/python` (Linux/macOS) accounting for interpreter symlinks.
- **`REV-046` Report Currency Check:** `inspect_unsw_quality_report(project_root)` validates `reports/data_quality/unsw_quality.json` against live verified CSV hashes (`MISSING`, `MALFORMED`, `INVALID_STRUCTURE`, `UNVERIFIED_PUBLIC_DATA`, `STALE`, or `CURRENT`) and `REV-041` explicit execution dependency (`01 -> 02`).
