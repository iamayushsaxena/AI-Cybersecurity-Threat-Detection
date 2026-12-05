# Generalization Analysis (`REV-017` Observed vs. Novel & Validation Comparison)

---

## 1. UNSW-NB15 Previously Observed vs. Novel Feature Subsets (`82,332` rows)

Subsets were recomputed via **exact normalized 8-feature tuple matching** (`dur, spkts, dpkts, sbytes, dbytes, proto, service, state`) against the full `175,341`-record UNSW development collection (`UNSW_NB15_training-set.csv`), strictly excluding labels and IDs:

| Metric | Full Official Test | Previously Observed (in Dev) | Novel (Not in Dev) |
| :--- | ---: | ---: | ---: |
| **Records** | `82,332` (`100%`) | `35,243` (`42.81%`) | `47,089` (`57.19%`) |
| **Actual Attack Prevalence** | `55.06%` | `75.78%` | `39.55%` |
| **TP / FP / TN / FN** | `45,320 / 17,105 / 19,895 / 12` | `26,708 / 2,877 / 5,658 / 0` | `18,612 / 14,228 / 14,237 / 12` |
| **Accuracy** | `0.7921` | `0.9184` | `0.6976` |
| **Balanced Accuracy** | `0.7687` | `0.8315` | `0.7498` |
| **Precision** | `0.7260` | `0.9028` | `0.5667` |
| **Recall** | `0.9997` | `1.0000` | `0.9994` |
| **Specificity** | `0.5377` | `0.6629` | `0.5002` |
| **F1 / F2** | `0.8412 / 0.9296` | `0.9489 / 0.9789` | `0.7233 / 0.8670` |
| **Average Precision (AP)** | `0.9849` | `0.9988` | `0.9411` |
| **ROC-AUC** | `0.9792` | `0.9962` | `0.9535` |
| **False Positive Rate (FPR)** | `0.4623` | `0.3371` | `0.4998` |

### Key Generalization Findings
- **Strong Ranking Retained, Threshold Calibration Broken by Prevalence & Novelty Shift:** On previously observed 8-feature tuples, `AP = 0.9988` and `Recall = 1.0000` (`0` FN), whereas on novel tuples, `AP` drops by `5.77` percentage points (`0.9411`), `Accuracy` drops by `22.08` points (`0.6976`), and nearly **half of novel normal flows trigger false alerts (`FPR = 49.98%`)**.
- **Precision Sensitivity to Lower Novel Attack Prevalence:** Novel test records have much lower attack prevalence (`39.55%` vs `75.78%` observed / `68.47%` dev validation), amplifying the precision drop (`0.9028 -> 0.5667`) at the fixed validation threshold (`0.1321`).
- **Supplementary Train-vs-Validation Breakdown:** Of the `35,243` previously observed rows, `29,582` appeared in training (`AP = 0.9991`, `Recall = 1.0000`, `FPR = 33.65%`) and `5,661` appeared in validation only (`AP = 0.9971`, `Recall = 1.0000`, `FPR = 34.01%`). *Caveat: "Novel" means unseen normalized 8-feature combinations, not verified zero-day attacks.*

---

## 2. Historical Validation vs. Final Evaluation Comparison

### Synthetic Domain (`1,800` Validation vs. `9,000` Fresh Evaluation, `seed=314159`)

| Metric | Val (`1,800`) | Final (`9,000`) | Absolute Diff (pp / units) | Relative Change (%) |
| :--- | :---: | :---: | :---: | :---: |
| **Average Precision** | `0.7797` | `0.7693` | `-1.04 pp` | `-1.33%` |
| **ROC-AUC** | `0.9259` | `0.9235` | `-0.24 pp` | `-0.26%` |
| **Precision** | `0.6020` | `0.5612` | `-4.08 pp` | `-6.78%` |
| **Recall** | `0.7422` | `0.7752` | `+3.30 pp` | `+4.44%` |
| **F2** | `0.7092` | `0.7203` | `+1.11 pp` | `+1.56%` |
| **FPR** | `0.1069` | `0.1308` | `+2.39 pp` | `+22.32%` |

Synthetic generalization held steadily (`AP` within `1.04 pp` at comparable ~17.8% prevalence), though precision fell `-4.08 pp` below the `0.60` target. *(These fresh `seed=314159` numbers cannot be directly compared to the original starter synthetic baseline run as a controlled feature-engineering delta because they evaluate distinct datasets.)*

### UNSW-NB15 Domain (`33,744` Validation vs. `82,332` Official Test)

| Metric | Val (`33,744`) | Final (`82,332`) | Absolute Diff (pp / units) | Relative Change (%) |
| :--- | :---: | :---: | :---: | :---: |
| **Prevalence** | `68.47%` | `55.06%` | `-13.41 pp` | `-19.59%` |
| **Average Precision** | `0.9948` | `0.9849` | `-0.99 pp` | `-0.99%` |
| **ROC-AUC** | `0.9889` | `0.9792` | `-0.97 pp` | `-0.98%` |
| **Precision** | `0.9120` | `0.7260` | `-18.60 pp` | `-20.39%` |
| **Recall** | `0.9997` | `0.9997` | `+0.004 pp` | `+0.00%` |
| **F2** | `0.9808` | `0.9296` | `-5.12 pp` | `-5.22%` |
| **FPR** | `0.2096` | `0.4623` | `+25.27 pp` | `+120.53%` |

Threshold selection on high-prevalence (`68.47%`) validation data produced a very permissive threshold (`0.1321`) that maintained `99.97%` recall on test but caused FPR to double (`20.96% -> 46.23%`) and accuracy to drop (`93.37% -> 79.21%`) under official test shift (`55.06%` prevalence, `57.19%` novel feature tuples).
