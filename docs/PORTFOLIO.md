# GitHub Proof-of-Work and Portfolio Strategy

## 1. Publish Safely (Only When Ready & Authorized)

Create a new empty **Public** repository named `AI-Cybersecurity-Threat-Detection` under GitHub owner `iamayushsaxena`. Do not pre-create `README`, `LICENSE`, or `.gitignore` on GitHub when pushing the already-prepared local directory (root `LICENSE` with the MIT License, `README.md`, and `.gitignore` are already authored locally, keeping third-party UNSW-NB15 terms separate). Authenticate using Git Credential Manager, GitHub CLI, or SSH—never put passwords or tokens in source code.

```bash
git init
git add .
git status
git diff --cached --stat
git commit -m "Initial publication release: AI-Powered Cybersecurity Threat Detection System"
git branch -M main
git remote add origin https://github.com/iamayushsaxena/AI-Cybersecurity-Threat-Detection.git
git push -u origin main
```

Configure `git config user.name` / `git config user.email` if needed. See [GitHub's import guide](https://docs.github.com/en/migrations/importing-source-code/using-the-command-line-to-import-source-code/adding-locally-hosted-code-to-github). `.github/workflows/ci.yml` targets Python `3.11` and runs automatically after pushing to GitHub.

---

## 2. Six-Week Learning and Ownership Plan

| Week | Deliverable | Evidence to Commit |
| :--- | :--- | :--- |
| 1 | Networking, environment, data schema, EDA | Notebook and personal notes |
| 2 | Simulator and leakage-resistant split | Data dictionary, tests, distribution analysis |
| 3 | Baselines, threshold, and evaluation | Reports and model card |
| 4 | Batch inference and Streamlit | Actual local dashboard screenshots (in `images/`) and demo video |
| 5 | Public benchmark and alert investigations | Separate UNSW metrics (local or approved), SOC case reports (`docs/incidents/`), limitations |
| 6 | Refactor, CI, README, presentation | PR review, verified CI status, v1.0 release |

Do not fabricate commit history, metrics, or screenshots. Add real screenshots to `images/` only after capturing them locally, and add a CI badge only after GitHub Actions actually passes.

---

## 3. Suggested Demo Video (2–3 Minutes)

- `0:00` Problem and student lab scope
- `0:20` Architecture (`docs/ARCHITECTURE.md`)
- `0:40` Run offline simulator and training
- `1:00` Held-out metrics and why accuracy is insufficient under imbalance
- `1:30` Local Streamlit dashboard, priority filtering, and formula-safe CSV export
- `2:00` One FP/FN investigation case and limitations
- `2:30` Automated Pytest checks and repository hygiene

Avoid showing credentials, private data, or fabricated incident footage.

---

## 4. Resume Bullets (Only After Reproducing & Verifying Locally)

- Built and evaluated a modular Python network-intrusion detection prototype on `9,000` synthetic flow records using group-based holdout (`GroupShuffleSplit`), validation F2 threshold selection, and Scikit-learn pipelines.
- Developed a local SOC-style Streamlit dashboard for batch scoring, relative priority triage, and formula-safe CSV export backed by unit-tested Python modules.
- Evaluated baseline Logistic Regression and Random Forest models (`74.9%` recall, `75.5%` average precision in the historical synthetic reference run; replace with your own verified local metrics if they differ, and mention UNSW-NB15 only after executing the benchmark).

Be transparent that an AI-assisted starter was integrated, explain your modifications, and be ready to reproduce every metric.

---

## 5. Interview Questions to Practice

- Why network-flow summaries instead of raw packet payloads? What visibility is lost?
- Why exclude `label`, `attack_cat`, `scenario`, `episode`, and `flow_id` from predictive features?
- Why split synthetic data by `episode` and UNSW development data by feature hash? What leakage can still remain?
- Why evaluate with average precision and recall rather than accuracy alone?
- How does `choose_threshold()` balance F2 and the `0.60` precision target, and why did test precision drop below `0.60`?
- How do class imbalance, base rates, and domain shift affect alert rates?
- What distinguishes an IDS, SIEM, SOC, and IPS?
- Why is a high model score not proof of high business impact?

---

## 6. Backlog (Planned / Not Implemented)

`IsolationForest` anomaly detection (`notebooks/07_anomaly_detection.ipynb`), SOC case studies (`docs/incidents/`), probability calibration, time-based/external validation, confidence intervals, explainable AI (XAI) feature attribution, asset context, multi-user enterprise SIEM integration, drift monitoring, authentication, training CLI path confinement, and deployment hardening. *(Completed milestones include UNSW-NB15 acquisition & held-out evaluation in TASK 006 and the interactive 6-section local SOC dashboard with real Chrome CDP screenshots in `images/` in TASK 008 / TASK 009.)*
