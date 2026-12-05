# Reference run evidence

Executed in the assistant's local sandbox, Python 3.13.5, NumPy 2.3.5, pandas 2.2.3, scikit-learn 1.8.0. Commands completed successfully:

```text
python -m threat_detection.simulate
Wrote 9000 offline records to data/synthetic.csv
python -m threat_detection.simulate --out data/sample/demo_flows.csv --seed 2026 --episodes 8 --rows 25 --prefix demo --unlabeled
Wrote 200 offline records to data/sample/demo_flows.csv
python -m threat_detection.train
selected_model: random_forest
run_id: 4b9a48d088d80667
python -m threat_detection.detect
200 records; 49 alerts; saved outputs/predictions.csv
python -m pytest -q
12 passed in 2.38s
python -m compileall -q threat_detection app.py
```

The model and large generated training CSV are intentionally not bundled; rebuild them locally. This is a transcript summary, not a GitHub Actions run. Streamlit was unavailable in the reference environment. The official public dataset was not downloaded or evaluated. Reports here are synthetic only.
