# Technical Documentation Hub

> **Status:** TASK 009A Publication Readiness Complete (`APPROVED BY OWNER`; `REV-080`, `REV-021`, `REV-008` Resolved; Pending TASK 009A Review Before TASK 009B GitHub Publishing)  
> **Project:** AI-Powered Cybersecurity Threat Detection System  
> **Scope:** Technical documentation is maintained under `docs/` (alongside directory-specific guides in `data/README.md`, `notebooks/README.md`, [SECURITY.md](../SECURITY.md), and [CONTRIBUTING.md](../CONTRIBUTING.md)).

---

## Core Project Documentation

| File | Purpose |
| :--- | :--- |
| [ARCHITECTURE.md](./ARCHITECTURE.md) | Code-audited system architecture, Mermaid pipeline diagrams, security boundaries, and limitations |
| [THREAT_DETECTION.md](./THREAT_DETECTION.md) | TASK 007 offline detection pipeline, V2/legacy profiles, priorities, exports, and TASK 008 integration notes |
| [DASHBOARD_GUIDE.md](./DASHBOARD_GUIDE.md) | TASK 008 Local SOC Analyst Console user workflow across all 6 dashboard sections with captured screenshots |
| [DASHBOARD_ARCHITECTURE.md](./DASHBOARD_ARCHITECTURE.md) | TASK 008 UI/helper separation, stale invalidation, path confinement, and live checksum gating |
| [DASHBOARD_TESTING.md](./DASHBOARD_TESTING.md) | TASK 008 helper unit tests, Streamlit `AppTest` suite, and live Chrome CDP browser E2E verification (`REV-006`) |
| [USER_ACCEPTANCE_TESTING.md](./USER_ACCEPTANCE_TESTING.md) | TASK 008-UAT step-by-step Windows personal acceptance walkthrough (`http://localhost:8501`) and UAT fixtures guide |
| [USER_ACCEPTANCE_FEEDBACK.md](./USER_ACCEPTANCE_FEEDBACK.md) | Owner UAT feedback, requested UI customizations, and approval gate (`APPROVED BY OWNER`; TASK 009B pending review) |
| [PUBLICATION_READINESS.md](./PUBLICATION_READINESS.md) | TASK 009A publication inventory, privacy/secret audit, license recommendation, and reproducibility evidence |
| [MODEL_REGISTRY.md](./MODEL_REGISTRY.md) | TASK 007 (`REV-069`) operational profile registry, pinned V2 identities, and no-fallback trust checks |
| [ALERT_CONTRACT.md](./ALERT_CONTRACT.md) | TASK 007 (`REV-039`) deterministic `OBS2-` / `ALT2-` identity specification and duplicate limits |
| [TRIAGE_WORKFLOW.md](./TRIAGE_WORKFLOW.md) | TASK 007 single-user local JSONL triage state machine and prediction immutability contract |
| [DATA_CLEANING.md](./DATA_CLEANING.md) | TASK 003 / 003-R1 / 004A / 005 CSV ingestion (`REV-047`), schema/precision hardening, quality audit, and error bound |
| [FEATURE_CONTRACT.md](./FEATURE_CONTRACT.md) | TASK 004 versioned feature specifications (`baseline_v1` 8-feat vs. `engineered_v2` 17-feat) |
| [FEATURE_ENGINEERING.md](./FEATURE_ENGINEERING.md) | TASK 004 derived feature analysis, stability, ambiguity invariance, and TASK 005 readiness |
| [MODEL_DEVELOPMENT.md](./MODEL_DEVELOPMENT.md) | TASK 005 / 005-R1 controlled development model comparisons across Primary & Exploratory roles |
| [EXPERIMENT_PROTOCOL.md](./EXPERIMENT_PROTOCOL.md) | TASK 005 / 005-R1 immutable executions, test quarantine, full-precision selection order, and `REV-005` protection |
| [FINAL_EVALUATION_PROTOCOL.md](./FINAL_EVALUATION_PROTOCOL.md) | Preserved pre-evaluation frozen TASK 006 protocol commitment (`REV-057`, baseline status `NOT PERFORMED` at freeze time) |
| [MODEL_EVALUATION.md](./MODEL_EVALUATION.md) | TASK 006 single-shot final held-out evaluation results, timing benchmarks, and numerical reproducibility |
| [GENERALIZATION_ANALYSIS.md](./GENERALIZATION_ANALYSIS.md) | TASK 006 (`REV-017`) observed-vs-novel 8-feature generalization analysis and validation-to-test comparison |
| [ERROR_ANALYSIS.md](./ERROR_ANALYSIS.md) | TASK 006 aggregate scenario (`synthetic`) and `attack_cat` (`UNSW-NB15`) false-positive / false-negative findings |
| [OPERATIONAL_LIMITATIONS.md](./OPERATIONAL_LIMITATIONS.md) | TASK 006 measured alert burden, hypothetical prevalence sensitivity (`0.1%`–`10%`), and score limitations |
| [MODEL_ARTIFACT_CONTRACT.md](./MODEL_ARTIFACT_CONTRACT.md) | Schema v1 (baseline) vs. Schema v2 (versioned experimental) `.joblib` and `selection_manifest.json` contracts |
| [DATASET_PROVENANCE.md](./DATASET_PROVENANCE.md) | UNSW-NB15 acquisition route audit, mirror partition mapping, SHA-256 checksums, and 5 required citations |
| [DATASET_EXPLORATION.md](./DATASET_EXPLORATION.md) | TASK 002 / 002-R1 synthetic & UNSW-NB15 EDA findings, duplicate/overlap audit, and TASK 003 recommendations |
| [DATA_DICTIONARY.md](./DATA_DICTIONARY.md) | 8-feature input contract, validation rules, excluded metadata, and inference output columns |
| [LEARNING_GUIDE.md](./LEARNING_GUIDE.md) | Step-by-step student walkthrough across `schema.py`, `simulate.py`, `train.py`, `detect.py`, `app.py`, and tests |
| [MODEL_CARD.md](./MODEL_CARD.md) | Model card covering historical baseline, intended/unsupported use, TASK 006 held-out metrics, and limitations |
| [SOC_PLAYBOOK.md](./SOC_PLAYBOOK.md) | Educational SOC triage workflow and aggregate reference error findings |
| [PORTFOLIO.md](./PORTFOLIO.md) | Safe GitHub publishing steps, learning plan, and unimplemented backlog |
| [incidents/README.md](./incidents/README.md) | Planned SOC investigation case studies and incident report template |
| [Local Validation (TASK 001-R1)](../reports/local_validation/task001_r1/README.md) | Preserved local Windows reproduction JSON provenance (`REV-007`) |

---

## Incremental Process & Learning Logs

| File | Purpose |
| :--- | :--- |
| [01_architecture.md](./01_architecture.md) | Initial architectural log template |
| [02_data_flow.md](./02_data_flow.md) | Initial stage-by-stage data flow template |
| [03_dataset.md](./03_dataset.md) | Initial dataset specification template |
| [04_modules.md](./04_modules.md) | Initial per-module breakdown template |
| [05_model_learning.md](./05_model_learning.md) | Initial model learning mechanics template |
| [06_execution_log_and_validation.md](./06_execution_log_and_validation.md) | Chronological execution log, implemented changes, and validation checks/commands |
