# Data Directory Guide

> **Current Status:**  
> - `data/synthetic.csv` (`9,000` rows): Generated and verified reproducible (`Feature validation: PASS`, `Label validation: PASS`).  
> - `data/sample/demo_flows.csv` (`200` rows): Verified independent (`Feature validation: PASS`, `Label validation: NOT APPLICABLE` — intentionally unlabeled).  
> - `data/raw/UNSW_NB15_training-set.csv` (`175,341` rows) & `data/raw/UNSW_NB15_testing-set.csv` (`82,332` rows): **UNSW acquisition — Completed** (via verified Hugging Face mirror `Mireu-Lab/UNSW-NB15`, commit `3eb02c4a0a29866b7abcb5ef77c45cf4fcc8f6b0`, reversed mirror filenames verified and mapped; see [docs/DATASET_PROVENANCE.md](../docs/DATASET_PROVENANCE.md)); **UNSW data audit & development EDA — Completed**; **UNSW model training & evaluation — Not performed**.

---

## 1. Purpose of the `data/` Directory

- `data/raw/` — Local storage for UNSW-NB15 benchmark files and staged downloads (`data/raw/_staging_hf/`), excluded from Git via `.gitignore` (except `.gitkeep`).
- `data/sample/` — Bundled `data/sample/demo_flows.csv` (`200` unlabeled synthetic rows, seed `2026`), tracked in Git.
- `data/synthetic.csv` — Default local path for `9,000`-row synthetic training CSV generated on demand (excluded from Git).

---

## 2. Raw Public Data vs. Synthetic Data

| Aspect | Public Benchmark Data (UNSW-NB15) | Synthetic Data (Offline Simulation) |
| :--- | :--- | :--- |
| **Origin** | 2015 UNSW Canberra Cyber Range IXIA PerfectStorm testbed captures | Generated locally offline by `threat_detection/simulate.py` across 7 profiles |
| **Use Case** | Realistic benchmark audit, EDA, and future `--mode unsw` evaluation | Safe offline development, unit testing, CI checks, and demos (`--mode synthetic`) |
| **Size** | `175,341` train / `82,332` test rows (`45` raw columns) | `9,000` rows (`13` columns) |
| **Git Tracking** | Ignored (`data/raw/*`) | `data/synthetic.csv` ignored; `data/sample/demo_flows.csv` tracked |

---

## 3. Official UNSW-NB15 Public Dataset & Mirror Mapping

- **Official Source:** [https://research.unsw.edu.au/projects/unsw-nb15-dataset](https://research.unsw.edu.au/projects/unsw-nb15-dataset) (`DOI: 10.26190/5D7AC5B1E8485`)
- **Official Partition Sizes:** `175,341` training / `82,332` testing (`257,673` total).
- **Mirror Mapping (`Mireu-Lab/UNSW-NB15`):** Because UNSW's SharePoint folder required Microsoft Sign-In, the predefined CSVs were acquired from Hugging Face `Mireu-Lab/UNSW-NB15` (`3eb02c4a0a29866b7abcb5ef77c45cf4fcc8f6b0`), where `test.csv` (`175,341` rows) corresponds to `data/raw/UNSW_NB15_training-set.csv` and `train.csv` (`82,332` rows) corresponds to `data/raw/UNSW_NB15_testing-set.csv`. The mirror partition assignments are corroborated by official partition sizes and published class distributions; direct byte-level equality against the original UNSW-hosted files remains unverified. Historical acquisition metadata and expected SHA-256 hashes are preserved in `data/raw/unsw_acquisition_manifest.json` (`REV-024`). See [docs/DATASET_PROVENANCE.md](../docs/DATASET_PROVENANCE.md).

---

## 4. Eight-Feature Input Schema & Binary Labels

Models consume **strictly eight predictive features** (`dur`, `spkts`, `dpkts`, `sbytes`, `dbytes`, `proto`, `service`, `state`). See [docs/DATA_DICTIONARY.md](../docs/DATA_DICTIONARY.md) and [docs/DATASET_EXPLORATION.md](../docs/DATASET_EXPLORATION.md).

---

## 5. Attribution, Academic Terms & Redistribution Policy

Free use of UNSW-NB15 for academic research purposes is granted in perpetuity; commercial use requires agreement with the authors. **Required five UNSW citations:**
1. Moustafa, Nour, and Jill Slay. *"UNSW-NB15: a comprehensive data set for network intrusion detection systems (UNSW-NB15 network data set)."* MilCIS 2015, IEEE, 2015.
2. Moustafa, Nour, and Jill Slay. *"The evaluation of Network Anomaly Detection Systems: Statistical analysis of the UNSW-NB15 dataset and the comparison with the KDD99 dataset."* Information Security Journal: A Global Perspective (2016): 1–14.
3. Moustafa, Nour, et al. *"Novel geometric area analysis technique for anomaly detection using trapezoidal area estimation on large-scale networks."* IEEE Transactions on Big Data (2017).
4. Moustafa, Nour, et al. *"Big data analytics for intrusion detection system: statistical decision-making using finite dirichlet mixture models."* Data Analytics and Decision Support for Cybersecurity, Springer, Cham, 2017, pp. 127–156.
5. Sarhan, Mohanad, Siamak Layeghy, Nour Moustafa, and Marius Portmann. *"NetFlow Datasets for Machine Learning-Based Network Intrusion Detection Systems."* BDTA/WiCON 2020 Proceedings, p. 117, Springer Nature, 2020.

Do **not** redistribute raw UNSW-NB15 CSV files in this repository. `.gitignore` excludes `data/raw/*`, `data/synthetic.csv`, `*.pcap`, `*.pcapng`, `reports/unsw_*`, and `reports/eda/unsw_*`.
