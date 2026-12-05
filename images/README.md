# Project Screenshots and Visual Assets

This directory holds verified screenshots captured directly from the local Streamlit SOC Analyst Console using headless Chrome DevTools Protocol (`tests/test_dashboard_browser.py`) on bundled offline synthetic telemetry (`data/sample/demo_flows.csv`) and verified historical benchmark evidence.

## Current Verified Screenshots

| Filename | Dashboard Section / View |
| :--- | :--- |
| `dashboard_overview.png` | Security Overview (header, 2x3 KPI cards, and top Altair charts) |
| `analyze_traffic.png` | Analyze Traffic (input validation summary, model config, batch save and export controls) |
| `alert_queue.png` | Alert Queue (multi-axis alert filters, sorted alert table, and CSV/JSON export actions) |
| `alert_detail_inspector.png` | Alert Detail Inspector (identity tiles, labeled flow metrics, score band gauge, and engineered context) |
| `analyst_triage.png` | Analyst Triage (single-user validated triage transition workflow and persistent JSONL audit view) |
| `model_evaluation.png` | Model Evaluation (read-only verified TASK 006 held-out metrics and UNSW novel-entity warnings) |
| `legacy_unavailable.png` | Unavailable Model Profile handling (`legacy_v1` cleanly blocked with zero silent fallback) |
| `system_information.png` | System Information (model registry status badges, runtime ML dependency table, and security guardrails) |

## Optional Future Additions

- `system_architecture.png`: Optional static exported diagram image (architecture diagrams are currently maintained as version-controlled Mermaid flowcharts in [README.md](../README.md) and [docs/ARCHITECTURE.md](../docs/ARCHITECTURE.md)).

## Privacy and Hygiene Rules

- Every image in this directory must be captured exclusively from synthetic or anonymized public-benchmark aggregate views.
- Never place screenshots containing private host paths, user credentials, access tokens, or live corporate network telemetry in this folder.
