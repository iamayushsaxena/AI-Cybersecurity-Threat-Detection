# Artificial User Acceptance Testing (UAT) CSV Fixtures

These small, offline, artificial CSV fixtures use the standard eight-feature input schema (`dur`, `spkts`, `dpkts`, `sbytes`, `dbytes`, `proto`, `service`, `state`) alongside optional identifier/timestamp columns (`flow_id`, `timestamp`) for personal acceptance testing in the Streamlit **Upload CSV** workflow.

> **Important Note:** All records below are **offline artificial test rows**, not live network captures. Model classifications (`benign` vs. `suspicious`) depend on classifier decision thresholds; no artificial row is described as a guaranteed attack or guaranteed benign prediction.

| Fixture File | Purpose / Expected Behavior |
| :--- | :--- |
| [uat_valid_mixed_flows.csv](./uat_valid_mixed_flows.csv) | `10` artificial mixed TCP/UDP network-flow rows with valid non-negative numbers and timestamps. Demonstrates successful schema validation, **Analyze Traffic** scoring, and timestamped monitoring chart rendering. |
| [uat_missing_feature.csv](./uat_missing_feature.csv) | Intentionally omits required feature column `dbytes`. Demonstrates pre-inference schema rejection without running scoring. |
| [uat_invalid_numeric.csv](./uat_invalid_numeric.csv) | Contains non-numeric `dur` (`not_a_number`) and negative packet count (`spkts = -5`). Demonstrates strict numeric guardrail rejection before scoring. |
| [uat_duplicate_header.csv](./uat_duplicate_header.csv) | Contains duplicate header column `proto`. Demonstrates early CSV validation failure prior to Pandas parsing or model inference. |
