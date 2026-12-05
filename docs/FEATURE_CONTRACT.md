# Versioned Feature Contract (`baseline_v1` & `engineered_v2`)

> **Status:** Both `baseline_v1` (`8` features) and `engineered_v2` (`17` features, experimental) are implemented in [threat_detection/feature_engineering.py](../threat_detection/feature_engineering.py). `engineered_v2` served as the feature representation for the frozen TASK 005-R1 primary champions evaluated in TASK 006 ([MODEL_EVALUATION.md](./MODEL_EVALUATION.md)), while operational CLI/UI paths (`train.py`, `detect.py`, `app.py`) remain on `baseline_v1` schema v1.

---

## 1. Version Registry

| Version ID | Feature Count | Role | Operational Status | Source API |
| :--- | :---: | :--- | :--- | :--- |
| `baseline_v1` | `8` | Canonical 8-feature representation (`schema.FEATURES`) | **Active** (`train.py`, `detect.py`, `app.py`) | `build_features(df, version='baseline_v1')` |
| `engineered_v2` | `17` | Experimental row-local derived representation (`baseline_v1` + `9` derived features) | **Frozen Primary Champion Features (TASK 005-R1 / Evaluated in TASK 006)**; operational `models/` remains `baseline_v1` | `build_features(df, version='engineered_v2')` |

Unsupported version strings raise `ValueError`. All versions preserve caller DataFrames without mutation, retain caller row order and index, and accept strictly the same raw CSV / DataFrame input contract (`schema.features()`).

---

## 2. `baseline_v1` Contract (`8` Ordered Features)

Required raw inputs: `dur`, `spkts`, `dpkts`, `sbytes`, `dbytes`, `proto`, `service`, `state`.

| # | Column | Output Dtype | Units / Values | Constraints & Range |
|---:|:---|:---|:---|:---|
| 1 | `dur` | `float64` | Seconds (`>= 0`) | Real, finite, non-negative continuous float (`0.0` allowed; positive/negative binary64 underflows such as `"1e-400"` rejected; overflow rejected) |
| 2 | `spkts` | `float64` | Packets (`int >= 0`) | Exact non-negative integer `<= MAX_EXACT_COUNT` (`2**53 - 1`), validated prior to `float64` conversion |
| 3 | `dpkts` | `float64` | Packets (`int >= 0`) | Exact non-negative integer `<= 2**53 - 1` |
| 4 | `sbytes` | `float64` | Bytes (`int >= 0`) | Exact non-negative integer `<= 2**53 - 1` |
| 5 | `dbytes` | `float64` | Bytes (`int >= 0`) | Exact non-negative integer `<= 2**53 - 1` |
| 6 | `proto` | `str` | Categorical string | Non-empty trimmed lowercase string, length `1..64`; unknown tokens allowed; leading zeros preserved (`"001"`) |
| 7 | `service` | `str` | Categorical string | Non-empty trimmed lowercase string, length `1..64` (`"-"` preserved) |
| 8 | `state` | `str` | Categorical string | Non-empty trimmed lowercase string, length `1..64` |

*(Platform note: floating-point inputs wider than binary64 — e.g., 80/128-bit `np.longdouble` on POSIX platforms — are explicitly rejected per `REV-042`.)*

---

## 3. `engineered_v2` Contract (`17` Ordered Features)

Features `1..8` equal `baseline_v1` in identical order. Features `9..17` (`DERIVED_FEATURES`) append:

| # | Column | Dtype | Units / Values | Formula | Zero-Denominator Policy | Range |
|---:|:---|:---|:---|:---|:---|:---|
| 9 | `total_packets` | `float64` | Packets | `spkts + dpkts` | `0.0` if both `0` | `[0, ~1.8e16]` |
| 10 | `total_bytes` | `float64` | Bytes | `sbytes + dbytes` | `0.0` if both `0` | `[0, ~1.8e16]` |
| 11 | `source_packet_share` | `float64` | Ratio | `spkts / total_packets` | `0.0` when `total_packets == 0` | `[0.0, 1.0]` |
| 12 | `source_byte_share` | `float64` | Ratio | `sbytes / total_bytes` | `0.0` when `total_bytes == 0` | `[0.0, 1.0]` |
| 13 | `source_bytes_per_packet` | `float64` | Bytes / pkt | `sbytes / spkts` | `0.0` when `spkts == 0` | `[0.0, inf)` finite |
| 14 | `destination_bytes_per_packet` | `float64` | Bytes / pkt | `dbytes / dpkts` | `0.0` when `dpkts == 0` | `[0.0, inf)` finite |
| 15 | `zero_duration` | `int64` | Binary indicator | `int(dur == 0)` | Direct comparison | `{0, 1}` |
| 16 | `log_packet_rate` | `float64` | `ln(1 + pkts/s)` | `logaddexp(0, ln(total_packets) - ln(dur))` | `0.0` when `dur == 0` or `total_packets == 0` | `[0.0, inf)` finite |
| 17 | `log_byte_rate` | `float64` | `ln(1 + B/s)` | `logaddexp(0, ln(total_bytes) - ln(dur))` | `0.0` when `dur == 0` or `total_bytes == 0` | `[0.0, inf)` finite |

### Arithmetic & Convention Disclosures
- **Derived totals above `MAX_EXACT_COUNT`:** Two valid `MAX_EXACT_COUNT` (`2**53 - 1`) inputs sum to `2 * (2**53 - 1) ≈ 1.8014e16`. `total_packets` and `total_bytes` use binary64 arithmetic and are NOT rejected above `2**53 - 1` (approximate unit precision applies above `2**53 - 1`).
- **Rate zero-duration convention:** Assigning `0.0` to `log_packet_rate` and `log_byte_rate` when `dur == 0` is a mathematical fallback convention paired with `zero_duration = 1`, **not** a physical measurement claiming zero transmission bandwidth.
- **Transformation stability:** Uses masked division and `np.logaddexp(0.0, np.log(num) - np.log(dur))` without arbitrary epsilon denominators (`dur + 1e-6`), remaining strictly finite down to `dur = np.nextafter(0.0, 1.0)` (`~5e-324`).

---

## 4. Forbidden Columns & Data Leakage Policy

Both versions strip and refuse to incorporate:
`label`, `attack_cat`, `scenario`, `episode`, `flow_id`, `id`, `timestamp`, and any non-feature metadata columns. Engineered features are purely row-local and independent of dataset partitions, labels, future rows, or test-set statistics. No extra UNSW-NB15 raw attributes (`sttl`, `sload`, `tcprtt`, `ct_*`, etc.) are included in `engineered_v2`.

---

## 5. Future Model Bundle Compatibility & Preprocessing Guidance (TASK 005)

- Future `train.py` / `detect.py` integration must store `feature_version` in saved model `.joblib` bundles alongside `features` list, verify exact feature version + column order on `load_model()`, fit scalers/encoders strictly on training splits, and **avoid applying `np.log1p` again** to `log_packet_rate`, `log_byte_rate`, or binary/share features (`zero_duration`, `source_packet_share`, `source_byte_share`) where logarithmic compression is already applied or inappropriate.
