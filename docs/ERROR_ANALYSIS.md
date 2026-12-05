# Category-Level Detection & Error Analysis (`TASK 006`)

> **Classification Scope Note:** Both models remain **binary classifiers** (`benign` vs `suspicious`). Ground-truth `scenario` (synthetic) and `attack_cat` (UNSW-NB15) labels are used strictly to diagnose which traffic groups generate alerts or misses, never as multiclass model outputs. Zero raw UNSW test rows or identifiers are disclosed.

---

## 1. Synthetic Final Evaluation — Scenario Breakdown (`9,000` records)

| Scenario | Type | Records | Actual Ben / Pos | Predicted Suspicious | Recall | FPR | Missed (`FN`) |
| :--- | :--- | ---: | ---: | ---: | :---: | :---: | ---: |
| `normal_web` | Benign | 3,064 | 3,064 / 0 | 121 | — | `3.95%` | 0 |
| `normal_dns` | Benign | 1,880 | 1,880 / 0 | 62 | — | `3.30%` | 0 |
| `normal_bulk` | Benign | 1,211 | 1,211 / 0 | 174 | — | `14.37%` | 0 |
| `normal_failed` | Benign | 1,248 | 1,248 / 0 | 611 | — | **`48.96%`** | 0 |
| `flood_like` | Suspicious | 526 | 0 / 526 | 500 | **`95.06%`** | — | 26 |
| `unusual_transfer` | Suspicious | 523 | 0 / 523 | 422 | `80.69%` | — | 101 |
| `scan_like` | Suspicious | 548 | 0 / 548 | 316 | **`57.66%`** | — | **232** |

- **Synthetic False Positives (`968` total = `43.88%` of all `2,206` alerts):** `63.1%` of false alarms (`611 / 968`) came from `normal_failed`, whose short failed-connection signature deliberately overlaps with `scan_like` flows inside the simulator. Mean FP score: `0.5738` (median `0.5489`).
- **Synthetic False Negatives (`359` total, `FNR = 22.48%`):** `64.6%` of missed suspicious flows (`232 / 359`) were `scan_like` records; mean FN score: `0.2434` (median `0.2578`).

---

## 2. UNSW-NB15 Official Held-Out — `attack_cat` Breakdown (`82,332` records)

| Category | Type | Records | Predicted Suspicious | Recall | FPR | Missed (`FN`) | Small Sample (`n < 100`) |
| :--- | :--- | ---: | ---: | :---: | :---: | ---: | :---: |
| `Normal` | Benign | 37,000 | 17,105 | — | **`46.23%`** | 0 | No |
| `Generic` | Attack | 18,871 | 18,871 | `100.00%` | — | 0 | No |
| `Exploits` | Attack | 11,132 | 11,132 | `100.00%` | — | 0 | No |
| `Fuzzers` | Attack | 6,062 | 6,050 | `99.80%` | — | **12** | No |
| `DoS` | Attack | 4,089 | 4,089 | `100.00%` | — | 0 | No |
| `Reconnaissance` | Attack | 3,496 | 3,496 | `100.00%` | — | 0 | No |
| `Analysis` | Attack | 677 | 677 | `100.00%` | — | 0 | No |
| `Backdoor` | Attack | 583 | 583 | `100.00%` | — | 0 | No |
| `Shellcode` | Attack | 378 | 378 | `100.00%` | — | 0 | No |
| `Worms` | Attack | 44 | 44 | `100.00%` | — | 0 | **Yes** |

- **Public False Positives (`17,105` total = `27.40%` of all `62,425` alerts, `FPR = 46.23%`):** `14,228` (`83.2%`) occurred on **novel** 8-feature tuples (`2,877` on previously observed tuples). Mean FP score: `0.4552` (median `0.4361`). Plausible factors include low decision threshold (`0.1321`), overlapping flow volume/duration patterns across benign and attack sessions under 8 raw + 9 derived flow counts, and class prevalence shift (`68.47% -> 55.06%`).
- **Public False Negatives (`12` total, `FNR = 0.026%`):** Every missed record belonged to `Fuzzers` (`12 / 12`) and **all `12`** were novel 8-feature tuples (`0` FN on previously observed tuples), scoring narrowly below threshold (`0.1043`–`0.1260`, mean `0.1186`).
- **Terminology Caveat:** Missed records are missed **attack-labeled flow records**, not independently verified organizational security incidents. `Worms` (`44` rows) carries low statistical precision due to small sample size.
