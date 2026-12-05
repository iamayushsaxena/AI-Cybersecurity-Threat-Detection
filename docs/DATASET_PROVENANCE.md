# Dataset Provenance & Academic Attribution (`UNSW-NB15` & Synthetic)

> **Machine-Readable Record:** `reports/eda/unsw_provenance.json` *(local-only evidence; excluded from the public repository via `.gitignore`)*

---

## 1. Original Dataset Creators & Authoritative Source

- **Original Creators:** Nour Moustafa and Jill Slay (UNSW Canberra / Australian Centre for Cyber Security — Cyber Range Lab)
- **Official Research Website:** [https://research.unsw.edu.au/projects/unsw-nb15-dataset](https://research.unsw.edu.au/projects/unsw-nb15-dataset)
- **Official Dataset DOI:** [https://doi.org/10.26190/5D7AC5B1E8485](https://doi.org/10.26190/5D7AC5B1E8485)

---

## 2. Acquisition Route Investigation (`REV-009`)

| Route | Landing / Endpoint | Result | Decision |
| :--- | :--- | :--- | :--- |
| **Source A:** Official UNSW Page | `https://research.unsw.edu.au/projects/unsw-nb15-dataset` | SharePoint link redirects to `login.microsoftonline.com` (`Sign in` required) | **Blocked** (auth not bypassed) |
| **Source B:** ARDC / DOI | `https://researchdata.edu.au/the-unsw-nb15-dataset/1957529` & `https://doi.org/10.26190/5D7AC5B1E8485` | ARDC returns HTTP `403` (Cloudflare); DOI resolves to UNSWorks DSpace metadata record (`0` downloadable bitstreams) | **Unavailable** |
| **Source C:** NYU Educational Mirror | `https://github.com/NYU-AI-IN-CYBER-SECURITY/Random-Forest-Assignment` & `https://nyu.box.com/s/ahob3ibcszm9i7n9a2jh84sag0dzuuar` | Box hosts raw 4-part files (`UNSW-NB15_1..4.csv`, `GT`, `LIST_EVENTS`, `features`); assignment uses balanced 30k subset | **Rejected** (predefined train/test CSVs absent) |
| **Source D:** Hugging Face Mirror | `https://huggingface.co/datasets/Mireu-Lab/UNSW-NB15/tree/main` (commit `3eb02c4a0a29866b7abcb5ef77c45cf4fcc8f6b0`) | HTTP `200`; `train.csv` and `test.csv` accessible with LFS SHA-256 verification | **Accepted (Third-Party Mirror)** |
| **Source E:** Kaggle Mirror | `https://www.kaggle.com/datasets/mrwellsdavid/unsw-nb15` | HTTP `404` | **Unavailable** |

---

## 3. Acquired Mirror Files & Verified Partition Mapping (`REV-010`)

- **Actual Acquisition Source:** Third-party Hugging Face mirror `Mireu-Lab/UNSW-NB15` (**not** directly downloaded from UNSW's SharePoint).
- **Source Revision / Commit:** `3eb02c4a0a29866b7abcb5ef77c45cf4fcc8f6b0` (`lastModified: 2024-07-18T13:43:08.000Z`)
- **Download Date (UTC):** `2026-12-03`

| Mirror Filename | Mirror URL | Size (bytes) | SHA-256 (Verified Post-Download & LFS OID Match) | Actual Rows / Cols | Mapped Local Path | Verified Role |
| :--- | :--- | ---: | :--- | :---: | :--- | :--- |
| `test.csv` | `.../resolve/3eb02c4a.../test.csv` | `32,293,018` | `BEC7DD5EC88DC2A0CCC7A07879D338395ED7421750F675FD0339E07DFE0648FA` | `175,341` / `45` | `data/raw/UNSW_NB15_training-set.csv` | **Official Training Partition** |
| `train.csv` | `.../resolve/3eb02c4a.../train.csv` | `15,380,800` | `734FE6642EDF758F7C94D7D9149426B49D202FE8E7BF0BEF47392489C3C0A559` | `82,332` / `45` | `data/raw/UNSW_NB15_testing-set.csv` | **Official Testing Partition** |

### Evidence Supporting Partition Assignment
1. Official UNSW documentation (`research.unsw.edu.au/projects/unsw-nb15-dataset`) defines `UNSW_NB15_training-set.csv` as **175,341** records and `UNSW_NB15_testing-set.csv` as **82,332** records (`257,673` total).
2. Mirror `test.csv` has `175,341` rows, `id` `1..175341`, `{0: 56000, 1: 119341}`, and exact 9-attack category counts (`Generic: 40000`, `Exploits: 33393`, `Fuzzers: 18184`, `DoS: 12264`, `Reconnaissance: 10491`, `Analysis: 2000`, `Backdoor: 1746`, `Shellcode: 1133`, `Worms: 130`), matching Moustafa & Slay (2016) for the official **training** set.
3. Mirror `train.csv` has `82,332` rows, `id` `1..82332`, `{0: 37000, 1: 45332}`, and exact category counts (`Generic: 18871`, `Exploits: 11132`, `Fuzzers: 6062`, `DoS: 4089`, `Reconnaissance: 3496`, `Analysis: 677`, `Backdoor: 583`, `Shellcode: 378`, `Worms: 44`), matching Moustafa & Slay (2016) for the official **testing** set.
4. Originals from Hugging Face were preserved in `data/raw/_staging_hf/` and copied byte-for-byte to the canonical local filenames above.

### Remaining Provenance Uncertainty
- The mirror partition assignments (`Mireu-Lab/UNSW-NB15`) are corroborated by official partition sizes (`175,341` train / `82,332` test) and published class distributions. Direct byte-level equality against the original UNSW-hosted files remains unverified (UNSW SharePoint requires interactive sign-in).
- Post-download SHA-256 checksums (`BEC7DD5EC88DC2A0CCC7A07879D338395ED7421750F675FD0339E07DFE0648FA` for `UNSW_NB15_training-set.csv` / `_staging_hf/test.csv`, `734FE6642EDF758F7C94D7D9149426B49D202FE8E7BF0BEF47392489C3C0A559` for `UNSW_NB15_testing-set.csv` / `_staging_hf/train.csv`) prove local file integrity, match Hugging Face LFS `oid` digests, and are recorded alongside official metadata in `data/raw/unsw_acquisition_manifest.json` *(local-only evidence; excluded from the public repository via `.gitignore`)*.
- The mirror's `GPL-3.0` repository tag does not automatically grant rights over the original UNSW-NB15 dataset; academic use and citation conditions from UNSW Research remain binding.

### Automated Manifest Integrity Verification (`REV-038`, `REV-044`)
- `threat_detection/data_quality.py::verify_unsw_acquisition()` verifies the preserved `data/raw/unsw_acquisition_manifest.json` without modifying or regenerating it, handling missing manifests, malformed JSON, missing keys, invalid metadata types, embedded NUL characters, path traversal outside the project root, filesystem `OSError` / permission errors, missing public CSVs, byte-size mismatches, SHA-256 mismatches, row/column count mismatches, and schema incompatibilities gracefully (`available=False`) without leaking private host paths, while keeping synthetic analysis runnable and flagging pre-existing `unsw_*` artifacts as historical/stale evidence.

---

## 4. Academic Usage Conditions, Redistribution & Five Required Citations (`REV-011`)

- **Usage Conditions (per official UNSW page & UNSWorks DOI metadata):** Free use of the UNSW-NB15 dataset for academic research purposes is granted in perpetuity. Commercial use requires agreement with the authors (Nour Moustafa and Jill Slay assert copyright). Any eventual source-code license for this repository does **not** override or grant rights to UNSW-NB15.
- **Redistribution Restrictions:** Raw benchmark CSVs must **not** be committed or redistributed via GitHub (`.gitignore` excludes `data/raw/*`).

### Five Papers Required to Be Cited by UNSW
1. Moustafa, Nour, and Jill Slay. *"UNSW-NB15: a comprehensive data set for network intrusion detection systems (UNSW-NB15 network data set)."* Military Communications and Information Systems Conference (MilCIS), 2015, IEEE, 2015.
2. Moustafa, Nour, and Jill Slay. *"The evaluation of Network Anomaly Detection Systems: Statistical analysis of the UNSW-NB15 dataset and the comparison with the KDD99 dataset."* Information Security Journal: A Global Perspective (2016): 1–14.
3. Moustafa, Nour, et al. *"Novel geometric area analysis technique for anomaly detection using trapezoidal area estimation on large-scale networks."* IEEE Transactions on Big Data (2017).
4. Moustafa, Nour, et al. *"Big data analytics for intrusion detection system: statistical decision-making using finite dirichlet mixture models."* Data Analytics and Decision Support for Cybersecurity, Springer, Cham, 2017, pp. 127–156.
5. Sarhan, Mohanad, Siamak Layeghy, Nour Moustafa, and Marius Portmann. *"NetFlow Datasets for Machine Learning-Based Network Intrusion Detection Systems."* Big Data Technologies and Applications: 10th EAI International Conference, BDTA 2020, and 13th EAI International Conference on Wireless Internet, WiCON 2020, Proceedings, p. 117, Springer Nature, 2020.
