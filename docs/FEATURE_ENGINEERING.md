# Feature Engineering Report (`TASK 004` & `TASK 004A` Preflight)

> **Status Update (`TASK 005`):** `engineered_v2` (`17` features) has now been compared against `baseline_v1` strictly on development validation partitions using `model_pipeline.py` and `model_development.py` (see [MODEL_DEVELOPMENT.md](./MODEL_DEVELOPMENT.md)). Held-out final evaluation remains `NOT PERFORMED` until TASK 006; operational `detect.py` and `app.py` remain on `baseline_v1`.

---

## 1. Objectives & Architectural Separation

- Retain `baseline_v1` (`schema.FEATURES`, `8` columns) untouched in `train.py`, `detect.py`, and `app.py` so current synthetic baselines (`Random Forest`, `run_id: e1900ef4b29dc5ca`, test accuracy `85.22%`, average precision `0.7548`) remain reproducible.
- Provide deterministic, row-local, non-mutating derivation of `9` interpretable flow ratios, totals, zero-duration indicator, and log rates (`engineered_v2`, `17` columns) without requiring new CSV inputs or leaking labels/metadata.

---

## 2. Numerical Stability Design

- **Zero Arbitrary Epsilon:** Avoids `dur + 1e-6` distortion of sub-millisecond flows.
- **Masked Ratio Calculation:** Computes shares and per-packet means strictly over rows where denominators exceed `0.0`, returning `0.0` otherwise (`source_packet_share`, `source_byte_share` clipped to `[0.0, 1.0]`).
- **Overflow-Safe Log Rates:** Computes `ln(1 + numerator / dur)` for `(numerator > 0) & (dur > 0)` via:
  $$\text{rate} = \text{logaddexp}(0.0, \ln(\text{numerator}) - \ln(\text{dur}))$$
  and `0.0` when `dur == 0` or `numerator == 0`. Tested down to binary64 subnormal minimum `dur = np.nextafter(0.0, 1.0)` (`~5e-324`) paired with `MAX_EXACT_COUNT` (`2**53 - 1`), guaranteeing finite outputs with zero `NaN` or `inf`.

---

## 3. Development-Only Empirical Analysis Summary

All distributions, correlations, and zero-denominator statistics were computed **exclusively on development training partitions** (held-out synthetic `1,800` rows and official UNSW test `82,332` rows excluded):

### Synthetic Development Train (`5,400` rows)
- **Zero-denominator counts:** `dur = 0`: `0`; `dpkts = 0`: `1,194` (`22.11%`); `zero_duration` is constant (`0`) in synthetic data.
- **Class-conditional derived means (`0` benign vs. `1` suspicious):** `source_packet_share` (`0.6470` vs. `0.8078`), `source_byte_share` (`0.5836` vs. `0.8684`), `destination_bytes_per_packet` (`531.01` vs. `158.61`).
- **Artifacts:** [synthetic_feature_profile.json](../reports/feature_engineering/synthetic_feature_profile.json), [synthetic_feature_distributions.png](../reports/feature_engineering/synthetic_feature_distributions.png), [synthetic_feature_correlation.png](../reports/feature_engineering/synthetic_feature_correlation.png), [synthetic_feature_ambiguity.json](../reports/feature_engineering/synthetic_feature_ambiguity.json).

### UNSW-NB15 Development Train (`141,597` rows from verified `175,341` official train)
- **Zero-denominator counts:** `dur = 0`: `2,656` (`1.88%` -> `zero_duration` is active and non-constant on public captures); `dpkts = 0`: `68,803` (`48.59%`).
- **Class-conditional derived means (`0` normal vs. `1` attack):** `source_packet_share` (`0.5760` vs. `0.8472`), `source_byte_share` (`0.5012` vs. `0.8552`), `log_packet_rate` (`6.1550` vs. `9.1644`), `log_byte_rate` (`10.9061` vs. `13.6688`), `destination_bytes_per_packet` (`250.57` vs. `63.19`). *(Observed association only, not proof of malicious intent.)*
- **Local Artifacts (git-ignored under `reports/feature_engineering/unsw_*`):** `unsw_feature_profile.json`, `unsw_feature_distributions.png`, `unsw_feature_correlation.png`, `unsw_feature_ambiguity.json`.

---

## 4. Empirical Deterministic Error-Bound Invariance

Measured via `data_quality.deterministic_error_bound_for_features()` strictly on development data:

| Domain (Dev Partition) | Version | Features | Unique Groups | Conflicting Groups | Affected Rows | Min Errors | Accuracy Ceiling |
| :--- | :--- | :---: | ---: | ---: | ---: | ---: | ---: |
| Synthetic (`7,200` dev rows) | `baseline_v1` | `8` | 7,200 | 0 | 0 | 0 | `1.0000` |
| Synthetic (`7,200` dev rows) | `engineered_v2` | `17` | 7,200 | 0 | 0 | 0 | `1.0000` |
| UNSW Official Train (`175,341` rows) | `baseline_v1` | `8` | 82,646 | 281 | 6,927 | 1,868 | `0.989346` |
| UNSW Official Train (`175,341` rows) | `engineered_v2` | `17` | 82,646 | 281 | 6,927 | 1,868 | `0.989346` |

Because `engineered_v2` computes deterministic functions of the 8 baseline inputs, rows sharing identical baseline tuples remain identical across all 17 features—confirming that deterministic feature engineering cannot eliminate identical-input label ambiguity, only help linear/tree classifiers separate nonlinear boundary ratios (`REV-018` / TASK 005).

---

## 5. Performance, Memory Overhead & Future Optimization (`REV-047`)

- **Synthetic Dev Train (`5,400` rows):** `baseline_v1` `0.0542s` (`1,057,491` B); `engineered_v2` `0.1890s` (`1,446,291` B; `tracemalloc` peak `3,199,446` B).
- **UNSW Dev Train (`141,597` rows):** `baseline_v1` `1.0437s` (`27,672,768` B); `engineered_v2` `3.2032s` (`37,867,752` B; `tracemalloc` peak `103,493,159` B).
- **Deferred Memory Work (`REV-047` -> TASK 005):** Full-width 45-column `dtype=str` raw loading retains ~`410.85 MB` on UNSW train prior to 8-feature extraction (`34.26 MB`). Selective column projection (`usecols` for needed feature/split columns when auditing/training) can cut raw peak memory while preserving exact CSV token precision and is deferred cleanly to TASK 005.

---

## 6. Candidate UNSW-Specific Attributes & TASK 005 Readiness

Additional UNSW-NB15 attributes (`sttl`, `dttl`, `sload`, `dload`, `sloss`, `dloss`, `sinpkt`, `dinpkt`, `tcprtt`, `synack`, `ackdat`, `ct_srv_src`, `ct_state_ttl`) were cataloged in [notebooks/03_feature_engineering.ipynb](../notebooks/03_feature_engineering.ipynb) Section 20 as candidates for a separate UNSW-only representation, excluded from `engineered_v2` due to synthetic incompatibility and multi-flow statefulness/drift risks.
