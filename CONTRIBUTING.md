# Contributing Guidelines

Thank you for contributing to the **AI-Powered Cybersecurity Threat Detection System**. These guidelines are designed to keep the codebase modular, beginner-friendly, reproducible, and scientifically honest.

---

## 1. Development Environment Setup

1. **Python Version:** Python `3.11` is the CI target (`.github/workflows/ci.yml`) and recommended interpreter. If `3.11` is unavailable locally (for example, local host verification here runs on Python `3.13.3`), document the exact local interpreter version alongside compatibility checks.
2. Create and activate a repository-local virtual environment:
   ```bash
   # Linux / macOS
   python3.11 -m venv .venv
   source .venv/bin/activate

   # Windows (PowerShell)
   py -3.11 -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```
   *(If using Python 3.13 locally where 3.11 is not installed, run `python -m venv .venv`.)*
3. Install project dependencies from `requirements.txt`:
   ```bash
   python -m pip install -r requirements.txt
   ```
4. Never commit your virtual environment (`.venv/`) or local `.env` files.

---

## 2. Python Coding Conventions

- Follow **PEP 8** naming and formatting conventions (`snake_case` for functions/variables, `PascalCase` for classes, `UPPER_CASE` for constants).
- Use clear docstrings for public functions and modules.
- Keep functions focused, readable, and easy for a student developer to trace.
- Avoid hidden global state and hard-coded machine-specific file paths.

---

## 3. Modular Programming Requirements

- Keep core logic inside the flat `threat_detection/` package (`schema.py`, `simulate.py`, `train.py`, `detect.py`).
- Do not introduce redundant `src/`, `backend/`, or `frontend/` wrappers.
- `app.py` (Streamlit UI) and notebooks in `notebooks/` must call functions from `threat_detection/` rather than duplicating preprocessing, schema validation, or inference logic.
- Keep offline training (`train.py`) clearly separated from operational inference (`detect.py`).

---

## 4. Documentation Standards

- Update relevant files in `docs/` (`ARCHITECTURE.md`, `DATA_DICTIONARY.md`, `MODEL_CARD.md`, etc.) whenever schemas, features, CLI flags, or pipelines change.
- Clearly label **Implemented** vs. **Planned** behavior, and distinguish historical reference runs from local runs.
- Never add broken relative links or references to uncreated files/screenshots.

---

## 5. Automated Testing Requirements

- Every new or modified module behavior must be accompanied by unit or integration tests in `tests/`.
- Run syntax and test checks locally before opening a pull request or sharing work:
  ```bash
  python -m compileall -q threat_detection app.py
  python -m pytest -q
  ```
- Tests must use offline synthetic or bundled sample data (`data/sample/`) and temporary directories (`tmp_path`) so they never overwrite tracked reference reports in `reports/`.

---

## 6. Genuine Git Commit Practices

- Keep commits small, logical, and focused on one task at a time.
- Write clear, descriptive commit messages explaining *what* changed and *why*.
- Never commit raw datasets (`data/raw/*`), locally generated models (`models/*`), temporary outputs (`outputs/*`), `.pcap`/`.pcapng` files, starter `.zip` archives, or secrets (`.env`, `.streamlit/secrets.toml`).
- Do not rewrite shared history (`git push --force`) or commit automatically generated garbage.

---

## 7. Dependency Management

- Add only necessary, well-maintained libraries to `requirements.txt`.
- Do not upgrade dependencies arbitrarily without checking compatibility with the rest of the stack.
- Verify environment consistency with `python -m pip check` after changing dependencies.

---

## 8. Responsible AI-Assisted Development

- If you use AI coding assistants, **read, understand, and verify** every line of generated code before accepting it.
- Verify that every documented function name, file path, CLI flag, and test output matches actual files on disk.

---

## 9. Safe Offline Cybersecurity Simulation

- All testing and demonstrations must rely strictly on **offline synthetic network-flow data** or authorized public benchmark datasets (such as UNSW-NB15).
- Never include live packet sniffers, active network scanners, exploit payloads, or unauthorized attack scripts.

---

## 10. Prohibition on Fabricated Model Metrics & Disclosing Incomplete Work

- **Never fabricate or copy-paste unverified metrics, confusion matrices, screenshots, or test results.**
- Every reported metric must come from an actual, reproducible run with documented inputs and commands.
- Explicitly disclose incomplete functionality, failing tests, unverified assumptions, and blockers rather than hiding them.

---

## 11. Pre-Publish Review Requirement

Before pushing changes or submitting work for review:
1. Run `git status` and `git diff` to inspect every modified and untracked file.
2. Confirm no secrets, raw datasets, model binaries, or temporary outputs are staged.
3. Confirm syntax checks and `pytest` pass on the final state of the code.
