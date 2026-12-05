"""Unit and regression tests for deterministic REV-039 alert identities, priorities, and batch summaries."""
from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys

import numpy as np
import pandas as pd
import pytest

from threat_detection.alerts import (
    assign_review_priority,
    compute_alert_and_observation_ids,
    compute_high_priority_boundary,
    summarize_detection_batch,
)
from threat_detection.schema import features, normalize


def _sample_validated_frame(rows: list[dict]) -> tuple[pd.DataFrame, pd.Series | None]:
    raw_df = pd.DataFrame(rows)
    norm_df = normalize(raw_df)
    evt = norm_df['flow_id'] if 'flow_id' in norm_df.columns else None
    return features(norm_df), evt


def test_rev039_alert_identity_determinism_canonicalization_and_duplicates():
    base_rows = [
        {'flow_id': 'f-100', 'dur': '0.50', 'spkts': '2', 'dpkts': 1, 'sbytes': 120, 'dbytes': 60, 'proto': ' TCP ', 'service': '001', 'state': 'fin'},
        {'flow_id': 'f-101', 'dur': '0.5', 'spkts': 2, 'dpkts': '1', 'sbytes': '120', 'dbytes': 60, 'proto': 'tcp', 'service': '1', 'state': 'FIN'},
        {'flow_id': 'f-dup', 'dur': 1.0, 'spkts': 5, 'dpkts': 0, 'sbytes': 300, 'dbytes': 0, 'proto': 'tcp', 'service': '-', 'state': 'int'},
        {'flow_id': 'f-dup', 'dur': 1.0, 'spkts': 5, 'dpkts': 0, 'sbytes': 300, 'dbytes': 0, 'proto': 'tcp', 'service': '-', 'state': 'int'},
    ]
    x, evt = _sample_validated_frame(base_rows)
    flagged = np.array([True, True, True, True])

    obs1, alt1, occ1 = compute_alert_and_observation_ids(
        x, source_namespace='ns-a', domain='synthetic', model_artifact_identity='ART_SHA_1', flagged=flagged, source_event_ids=evt
    )

    # 1. Reprocessing same inputs produces identical IDs; score variations never affect IDs (not even passed!)
    obs2, alt2, occ2 = compute_alert_and_observation_ids(
        x, source_namespace='ns-a', domain='synthetic', model_artifact_identity='ART_SHA_1', flagged=flagged, source_event_ids=evt
    )
    assert obs1 == obs2
    assert alt1 == alt2
    assert occ1 == [1, 1, 1, 2]
    assert all(a.startswith('ALT2-') and len(a) == 37 for a in alt1)
    assert all(o.startswith('OBS2-') and len(o) == 29 for o in obs1)

    # 2. Leading-zero categoricals ('001' vs '1') remain distinct
    assert alt1[0] != alt1[1]

    # 3. Exact duplicate occurrences remain distinct (never silently merged)
    assert alt1[2] != alt1[3]
    assert obs1[2] != obs1[3]

    # 4. Canonical numerical equivalence ('0.50' vs '0.5', '2' vs 2) preserves identical IDs
    eq_rows = [
        {'flow_id': 'f-100', 'dur': 0.5, 'spkts': 2, 'dpkts': '1', 'sbytes': '120', 'dbytes': 60, 'proto': 'tcp', 'service': '001', 'state': 'FIN'},
    ]
    x_eq, evt_eq = _sample_validated_frame(eq_rows)
    _, alt_eq, _ = compute_alert_and_observation_ids(
        x_eq, source_namespace='ns-a', domain='synthetic', model_artifact_identity='ART_SHA_1', flagged=np.array([True]), source_event_ids=evt_eq
    )
    assert alt_eq[0] == alt1[0]

    # 5. Reordering rows with distinct flow_ids preserves individual alert IDs
    reordered = base_rows[1::-1]
    x_re, evt_re = _sample_validated_frame(reordered)
    _, alt_re, _ = compute_alert_and_observation_ids(
        x_re, source_namespace='ns-a', domain='synthetic', model_artifact_identity='ART_SHA_1', flagged=np.array([True, True]), source_event_ids=evt_re
    )
    assert alt_re[0] == alt1[1]
    assert alt_re[1] == alt1[0]

    # 6. Changing model artifact identity changes ALT2 IDs while OBS2 IDs remain unchanged
    obs_m2, alt_m2, _ = compute_alert_and_observation_ids(
        x, source_namespace='ns-a', domain='synthetic', model_artifact_identity='ART_SHA_2', flagged=flagged, source_event_ids=evt
    )
    assert obs_m2 == obs1
    assert all(a != b for a, b in zip(alt1, alt_m2))

    # 7. Changing source_namespace keeps alert namespaces distinct
    _, alt_ns2, _ = compute_alert_and_observation_ids(
        x, source_namespace='ns-b', domain='synthetic', model_artifact_identity='ART_SHA_1', flagged=flagged, source_event_ids=evt
    )
    assert all(a != b for a, b in zip(alt1, alt_ns2))

    # 8. Missing source event identifiers fall back cleanly to deterministic batch-local duplicate occurrence counting
    x_no_id, _ = _sample_validated_frame([{k: v for k, v in r.items() if k != 'flow_id'} for r in base_rows[2:4]])
    _, alt_noid, occ_noid = compute_alert_and_observation_ids(
        x_no_id, source_namespace='ns-a', domain='synthetic', model_artifact_identity='ART_SHA_1', flagged=np.array([True, True]), source_event_ids=None
    )
    assert occ_noid == [1, 2]
    assert alt_noid[0] != alt_noid[1]


def test_rev039_alert_identity_reproducible_across_fresh_python_processes():
    repo_root = Path(__file__).resolve().parent.parent
    code = (
        "import numpy as np, pandas as pd;"
        "from threat_detection.alerts import compute_alert_and_observation_ids;"
        "from threat_detection.schema import features;"
        "df = pd.DataFrame([{'dur': 0.5, 'spkts': 2, 'dpkts': 1, 'sbytes': 100, 'dbytes': 50, 'proto': 'tcp', 'service': '-', 'state': 'fin'}]);"
        "obs, alt, _ = compute_alert_and_observation_ids(features(df), source_namespace='proc-test', domain='synthetic', model_artifact_identity='ART1', flagged=np.array([True]));"
        "print(obs[0] + '|' + alt[0])"
    )
    outs = []
    for hash_seed in ('111', '999'):
        env = dict(os.environ, PYTHONHASHSEED=hash_seed)
        proc = subprocess.run([sys.executable, '-c', code], cwd=str(repo_root), env=env, capture_output=True, text=True, check=True)
        outs.append(proc.stdout.strip())
    assert outs[0] == outs[1]
    assert outs[0].startswith('OBS2-')


def test_priority_boundaries_validation_and_batch_conservation():
    t = 0.4
    high = compute_high_priority_boundary(t)
    assert high == pytest.approx(0.7)

    eps = 1e-12
    scores = np.array([t - eps, t, high - eps, high])
    flagged, prio, high_ret = assign_review_priority(scores, t)
    assert high_ret == pytest.approx(high)
    assert flagged.tolist() == [False, True, True, True]
    assert prio.tolist() == ['none', 'medium', 'medium', 'high']

    for bad_thresh in (-0.1, 1.1, np.nan, np.inf, True):
        with pytest.raises(ValueError):
            assign_review_priority(np.array([0.5]), bad_thresh)

    for bad_scores in (np.array([np.nan]), np.array([1.2]), [False, 0.5], ['0.5']):
        with pytest.raises(ValueError):
            assign_review_priority(bad_scores, 0.5)

    scored_df = pd.DataFrame({
        'proto': ['tcp', 'tcp', 'udp', 'tcp'],
        'service': ['http', '-', 'dns', 'http'],
        'state': ['fin', 'int', 'con', 'fin'],
        'score': scores,
        'threshold': [t] * 4,
        'high_priority_threshold': [high] * 4,
        'prediction': np.where(flagged, 'suspicious', 'benign'),
        'priority': prio,
        'model_run': ['run1'] * 4,
        'model_mode': ['synthetic'] * 4,
    })
    summary = summarize_detection_batch(scored_df, batch_id='b1', source_namespace='ns1')
    assert summary['total_records'] == 4
    assert summary['benign_predictions'] + summary['suspicious_predictions'] == 4
    assert summary['medium_priority_alerts'] + summary['high_priority_alerts'] == summary['suspicious_predictions']
    assert summary['high_priority_alerts'] == 1
    assert summary['medium_priority_alerts'] == 2


def test_rev074_strict_score_and_threshold_validation():
    for bad_scores in (
        np.array(['0.9']),
        pd.Series(['0.1', '0.9']),
        pd.Series([False, 0.9]),
        [b'0.5'],
        np.array([0.2 + 0.1j]),
        pd.Series(pd.to_datetime(['2026-01-01'])),
        pd.Series(pd.to_timedelta(['1 days'])),
        np.array([[0.5, 0.5]]),
        pd.DataFrame({'a': [0.5]}),
    ):
        with pytest.raises(ValueError):
            assign_review_priority(bad_scores, 0.5)

    for bad_thresh in (True, False, '0.5', np.nan, np.inf, -0.01, 1.01):
        with pytest.raises(ValueError):
            assign_review_priority(np.array([0.5]), bad_thresh)
