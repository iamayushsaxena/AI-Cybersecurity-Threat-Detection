# Dataset Exploration & Verification Report (TASK 002 / TASK 002-R1)

> **Status Summary:**  
> - **Synthetic & Demo Verification:** Completed (`data/synthetic.csv`, `data/sample/demo_flows.csv`).  
> - **UNSW-NB15 Acquisition:** **Completed** via authorized Hugging Face mirror `Mireu-Lab/UNSW-NB15` (see [DATASET_PROVENANCE.md](./DATASET_PROVENANCE.md)).  
> - **UNSW-NB15 Data Audit & Development EDA:** **Completed** (raw CSV, schema/label compatibility, duplicates, cross-partition overlap, and development-only EDA).  
> - **UNSW-NB15 Model Training / Model Evaluation:** **Not Performed** (deferred to a later authorized task; profiling a dataset is not model evaluation).  
> - **Generated From:** [notebooks/01_dataset_exploration.ipynb](../notebooks/01_dataset_exploration.ipynb) and `reports/eda/*.json`.

---

## 1. Dataset Overview & Analysis Scopes (`REV-014`)

To protect evaluation integrity, all findings in this document distinguish three distinct scopes:
1. **Full-Dataset Structural Integrity:** Checking headers, schema compatibility, labels, missing/malformed values, duplicates, and cross-partition feature overlap across complete files without using full-dataset class or scenario proportions for model design.
2. **Development-Only EDA (`train + validation`):** Descriptive numerical summaries, category frequencies, imbalance ratios, and charts computed strictly on development splits from `threat_detection.train.partition()`.
3. **Historical Held-Out Reference Evaluation:** Preserved synthetic reference results in `reports/synthetic_metrics.json` (`run_id: 4b9a48d088d80667`). That synthetic test split is **not** a fresh unseen benchmark for iterative tuning.

---

## 2. Synthetic Simulation Methodology

`threat_detection/simulate.py` (`generate(seed=42, episodes=180, rows_per_episode=50, prefix='train')`) produces `9,000` correlated synthetic records across `180` episodes (`50` rows/episode) and 7 overlapping profiles (`normal_web`, `normal_dns`, `normal_bulk`, `normal_failed`, `scan_like`, `flood_like`, `unusual_transfer`) with zero sockets, packets, or real traffic.
- **Reproducibility:** Regenerating `data/synthetic.csv` produces identical DataFrames and SHA-256 (`6F9AAF19C3744D6E7A5F65D283B73A3B103705986B5DC7E25AF37F5B959CA67B`).
- **Demo Independence (`REV-013`):** `data/sample/demo_flows.csv` (`200` rows, `8` episodes, seed `2026`) shares `0` `flow_id` and `0` `episode` identifiers with `data/synthetic.csv`. Parsed DataFrames match regeneration (`pd.testing.assert_frame_equal` passed; byte hash difference due solely to LF vs. Windows CRLF line endings).
  - **Synthetic labeled dataset:** Feature validation — **PASS**; Label validation — **PASS**.
  - **Bundled unlabeled demonstration:** Feature validation — **PASS**; Label validation — **NOT APPLICABLE**.

---

## 3. Official Public Dataset Provenance & Academic Citations (`REV-009`, `REV-010`, `REV-011`)

- **Authoritative Source:** [https://research.unsw.edu.au/projects/unsw-nb15-dataset](https://research.unsw.edu.au/projects/unsw-nb15-dataset) (`DOI: 10.26190/5D7AC5B1E8485`).
- **Actual Mirror Used:** Hugging Face `Mireu-Lab/UNSW-NB15` (commit `3eb02c4a0a29866b7abcb5ef77c45cf4fcc8f6b0`) because official UNSW SharePoint required Microsoft Sign-In, ARDC returned HTTP `403`, DOI UNSWorks hosted metadata only, NYU Box lacked predefined train/test CSVs, and Kaggle returned HTTP `404`.
- **Partition Mapping Verified (`REV-010`, `REV-023`):** Mirror `test.csv` (`175,341` rows) maps to `data/raw/UNSW_NB15_training-set.csv`, and mirror `train.csv` (`82,332` rows) maps to `data/raw/UNSW_NB15_testing-set.csv`. The mirror partition assignments are corroborated by official partition sizes and published class distributions. Direct byte-level equality against the original UNSW-hosted files remains unverified. Acquisition metadata and expected hashes are protected in `data/raw/unsw_acquisition_manifest.json` (`REV-024`). Full provenance details and all **five required UNSW papers** are documented in [DATASET_PROVENANCE.md](./DATASET_PROVENANCE.md) and [data/README.md](../data/README.md).

---

## 4. Dataset Inventory

| Dataset | Relative Path | Rows | Cols | SHA-256 | Feature / Label Validation |
| :--- | :--- | ---: | ---: | :--- | :--- |
| Synthetic Labeled | `data/synthetic.csv` | `9,000` | `13` | `6F9AAF19C3744D6E7A5F65D283B73A3B103705986B5DC7E25AF37F5B959CA67B` | Feature: **PASS** / Label: **PASS** |
| Bundled Unlabeled Demo | `data/sample/demo_flows.csv` | `200` | `11` | `33EDB740E31EEF276B744A9D4CC7C8477FFC99BBA84FDECFC2E5E1B261FDE4C7` | Feature: **PASS** / Label: **NOT APPLICABLE** |
| UNSW-NB15 Train | `data/raw/UNSW_NB15_training-set.csv` | `175,341` | `45` | `BEC7DD5EC88DC2A0CCC7A07879D338395ED7421750F675FD0339E07DFE0648FA` | Feature: **PASS** / Label: **PASS** |
| UNSW-NB15 Test | `data/raw/UNSW_NB15_testing-set.csv` | `82,332` | `45` | `734FE6642EDF758F7C94D7D9149426B49D202FE8E7BF0BEF47392489C3C0A559` | Feature: **PASS** / Label: **PASS** |

---

## 5. Feature Descriptions & Development Summaries

All predictive models consume strictly eight features (`dur`, `spkts`, `dpkts`, `sbytes`, `dbytes`, `proto`, `service`, `state`).

### Synthetic Development Partition (`train` 5,400 + `validation` 1,800 = 7,200 rows)
- **Label balance:** `5,839` benign (`0`, `81.10%`) vs. `1,361` suspicious (`1`, `18.90%`), ratio `4.29 : 1`.
- **Scenarios:** `normal_web` (`2,376`), `normal_dns` (`1,523`), `normal_bulk` (`1,043`), `normal_failed` (`897`), `flood_like` (`470`), `unusual_transfer` (`448`), `scan_like` (`443`).
- **Categories:** `proto` (`2`: `tcp` `4,643`, `udp` `2,557`), `service` (`4`: `http`, `-`, `dns`, `ssh`), `state` (`4`: `fin`, `con`, `int`, `req`); `0` categories missing across train/val.

### UNSW-NB15 Development Partition (`partition(u_train, mode='unsw')`: 141,597 train + 33,744 val = 175,341 rows)
*(Official `82,332`-row test partition excluded from all development histograms and summaries; `GroupShuffleSplit` on feature hashes yielded `80.76%` / `19.24%` rows with `0` shared feature hashes between train and val.)*
- **Label balance:** `56,000` Normal (`0`, `31.94%`) vs. `119,341` Attack (`1`, `68.06%`), attack-to-normal ratio `2.1311 : 1`.
- **`attack_cat` frequencies (dev):** `Normal` (`56,000`), `Generic` (`40,000`), `Exploits` (`33,393`), `Fuzzers` (`18,184`), `DoS` (`12,264`), `Reconnaissance` (`10,491`), `Analysis` (`2,000`), `Backdoor` (`1,746`), `Shellcode` (`1,133`), `Worms` (`130`).
- **Numeric summary (dev):**
  - `dur`: min `0.0`, p25 `0.000008`, median `0.001582`, mean `1.3594`, p75 `0.6681`, max `60.0000`, std `6.4802`
  - `spkts`: min `1.0`, p25 `2.0`, median `2.0`, mean `20.2987`, p75 `12.0`, max `9616.0`, std `136.8876`
  - `dpkts`: min `0.0`, p25 `0.0`, median `2.0`, mean `18.9696`, p75 `10.0`, max `10974.0`, std `110.2583`
  - `sbytes`: min `28.0`, p25 `114.0`, median `430.0`, mean `8844.8438`, p75 `1418.0`, max `12965233.0`, std `174765.6443`
  - `dbytes`: min `0.0`, p25 `0.0`, median `164.0`, mean `14928.9186`, p75 `1102.0`, max `14655550.0`, std `143654.2177`
- **Categorical summary (dev):**
  - `proto` (`133` unique; top: `tcp` `79,946`, `udp` `63,283`, `unas` `12,084`, `arp` `2,859`, `ospf` `2,595`; `1` category absent in train/present in val, `49` absent in val/present in train)
  - `service` (`13` unique; top: `-` `94,168`, `dns` `47,294`, `http` `18,724`, `smtp` `5,058`; `0` absent across train/val)
  - `state` (`9` unique; top: `int` `82,275`, `fin` `77,825`, `con` `13,152`, `req` `1,991`; `1` absent in train/present in val, `2` absent in val/present in train)

---

## 6. Data Quality, Duplicate & Cross-Partition Leakage Findings (`REV-012`)

Raw CSV inspection (`csv.reader`) and `schema.py` validation across all datasets showed:
- Both UNSW CSVs use UTF-8 with BOM (`utf8_bom: true`), `45` columns, `0` malformed row lengths, `0` empty/duplicate/normalized-duplicate headers, and `0` missing, non-finite, negative, empty-categorical, or overlong values.
- **Fractional-count checks (`REV-012`):** Checked exclusively on integer count columns (`spkts`, `dpkts`, `sbytes`, `dbytes`; `dur` is continuous and omitted): `0` fractional counts across synthetic, demo, UNSW train, and UNSW test.
- **Repeated 8-Feature Combinations & Label Conflicts (`REV-018`, `REV-019`):**
  - **Synthetic (`9,000` rows):** `0` complete duplicates, `0` ID-excluded duplicates, `9,000` unique 8-feature combinations, `0` conflicting labels, empirical minimum deterministic error bound `0` (`7,200` dev rows).
  - **UNSW Train (`175,341` rows):** `0` complete-row duplicates (due to unique `id`), `67,601` repeated records excluding `id`, `82,646` unique 8-feature combinations (`92,695` excess repeated rows across `7,355` repeated groups), **`281` combinations with conflicting `0`/`1` labels affecting `6,927` rows** (development-only empirical minimum deterministic error bound: **`1,868` unavoidable errors (`1.0654%`)**, max deterministic accuracy `98.9346%`).
  - **UNSW Test (`82,332` rows):** `0` complete-row duplicates, `26,387` repeated records excluding `id`, `43,706` unique 8-feature combinations (`38,626` excess repeated rows across `3,996` repeated groups), **`110` combinations with conflicting `0`/`1` labels affecting `2,926` rows**.
- **Exact Cross-Partition 8-Feature Tuple Overlap (`REV-017`):**
  - Shared unique 8-feature combinations between UNSW train and test: **`2,174`**.
  - Test rows matching at least one training 8-feature combination: **`35,243 / 82,332` (`42.8060%`)** (`47,089` novel test rows).
  - Training rows matching at least one test 8-feature combination: **`74,702 / 175,341` (`42.6038%`)**.

---

## 7. Differences Between Synthetic and Public Datasets & Limitations

| Dimension | Synthetic (`data/synthetic.csv`) | UNSW-NB15 (`data/raw/UNSW_NB15_*.csv`) |
| :--- | :--- | :--- |
| Origin | 7-profile offline simulator | 2015 Cyber Range IXIA PerfectStorm testbed |
| Positive Prevalence | `18.90%` (dev) | `68.06%` (dev train) / `55.06%` (official test) |
| Cardinality (`proto`/`service`/`state`) | `2` / `4` / `4` | `133` / `13` / `9` (rare protocols unseen in val) |
| Duplicate 8-Feature Rows | `0` | `92,695` (train), `38,626` (test) |
| Conflicting Labels (Same 8 Features) | `0` | `281` combos / `6,927` rows (train); `110` / `2,926` (test) |
| Train/Test 8-Feature Overlap | `0%` | `42.81%` of test rows match train 8-feature tuples |

**Limitations:** UNSW-NB15 is a 2015 research testbed capture rather than live enterprise telemetry; synthetic `label = 1` is artificial ground truth; high-volume or long-duration statistical outliers are not proof of compromise; and because 8-feature summaries drop timing/TTL/packet-flag attributes, identical 8-feature tuples can exhibit conflicting labels.

---

## 8. TASK 003 Status & Preparation for TASK 004

- Shared CSV ingestion (`threat_detection/ingestion.py` with `dtype=str` token preservation & parsed row-count checks), schema/episode hardening (`threat_detection/schema.py`, `train.py`), non-mutating quality auditing (`threat_detection/data_quality.py` with `include_error_bound=False` default so held-out audits omit error bounds), graceful provenance validation (`verify_unsw_acquisition()`), and `notebooks/02_data_cleaning.ipynb` / [DATA_CLEANING.md](./DATA_CLEANING.md) are implemented and verified.
- *(Scope Correction Note, `REV-032`):* Any held-out UNSW test error-bound figure computed prior to TASK 003-R1 was an unintended analytical-scope violation and must not be used in feature or model design. Only development-only error bounds (`dev_df` synthetic `0`; `UNSW_NB15_training-set.csv` `1,868`) remain exported in `reports/data_quality/`.
- Official UNSW held-out test records remain preserved unchanged without deleting duplicates or conflicting-label rows.
- Future UNSW model evaluations (TASK 006) will report full test, novel-feature subset (`47,089` rows), and previously observed feature subset (`35,243` rows) results separately (`REV-017`).
