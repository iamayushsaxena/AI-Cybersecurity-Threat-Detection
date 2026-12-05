"""Unit and regression tests for TASK 006 frozen model evaluation framework."""
from __future__ import annotations

import ast
import hashlib
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import pytest

from threat_detection import evaluation as ev
from threat_detection.feature_engineering import ENGINEERED_FEATURE_VERSION
from threat_detection.model_development import CandidateSpec, run_development_experiments
from threat_detection.model_pipeline import MODEL_FAMILY_RANDOM_FOREST, load_frozen_selection
from threat_detection.simulate import generate


def _sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest().upper()


def _build_fixture_workspace(tmp_path: Path) -> tuple[Path, dict[str, str]]:
    """Create a complete self-contained artificial workspace mimicking frozen TASK 006 commitments."""
    syn_dev = generate(seed=42, episodes=24, rows_per_episode=15)
    dev_csv = tmp_path / 'data' / 'synthetic.csv'
    dev_csv.parent.mkdir(parents=True, exist_ok=True)
    syn_dev.to_csv(dev_csv, index=False)

    out_dir = tmp_path / 'outputs' / 'experiments'
    rep_dir = tmp_path / 'reports' / 'model_development'
    specs = [
        CandidateSpec(
            'exp_05_random_forest__engineered_v2',
            MODEL_FAMILY_RANDOM_FOREST,
            ENGINEERED_FEATURE_VERSION,
        )
    ]
    summary = run_development_experiments(
        'synthetic',
        project_root=tmp_path,
        train_path=dev_csv,
        output_dir=out_dir,
        report_dir=rep_dir,
        seed=42,
        trees=120,
        n_jobs=1,
        experiments=specs,
        execution_id='exec_fixture_01',
    )
    champ = summary['selected_champion']
    art_rel = champ['artifact_path']
    art_path = tmp_path / art_rel
    cfg_rel = str(Path(art_rel).parent / 'experiment_config.json').replace('\\', '/')
    val_rel = str(Path(art_rel).parent / 'validation_metrics.json').replace('\\', '/')

    frozen_man_path = out_dir / 'synthetic' / 'frozen_selections' / 'task005_primary.json'
    frozen_man_path.parent.mkdir(parents=True, exist_ok=True)
    man_doc = {
        'manifest_schema_version': 2,
        'selection_policy_id': 'approved_primary_protocol_v1',
        'mode': 'synthetic',
        'candidate_role': 'PRIMARY_CANDIDATE',
        'selected_experiment_id': champ['experiment_id'],
        'model_family': champ['model_family'],
        'feature_version': champ['feature_version'],
        'run_id': champ['run_id'],
        'artifact_schema_version': 2,
        'artifact_path': art_rel,
        'artifact_sha256': champ['artifact_sha256'],
        'artifact_size_bytes': champ['artifact_size_bytes'],
        'threshold': champ['validation']['threshold'],
        'precision_target_met': champ['validation']['precision_target_met'],
        'validation_metrics': champ['validation'],
        'source_dataset_sha256': summary['source_metadata']['source_sha256'],
        'train_partition_fingerprint': summary['development_partition']['train_partition_fingerprint'],
        'validation_partition_fingerprint': summary['development_partition']['validation_partition_fingerprint'],
        'combined_development_partition_fingerprint': summary['development_partition']['dev_partition_fingerprint'],
        'original_experiment_config_path': cfg_rel,
        'validation_metrics_path': val_rel,
        'final_evaluation_status': 'NOT PERFORMED',
    }
    man_bytes = json.dumps(man_doc, indent=2).encode('utf-8')
    frozen_man_path.write_bytes(man_bytes)
    man_sha = _sha256_bytes(man_bytes)

    proto_path = out_dir / 'evaluation_protocol' / 'task006_protocol.json'
    proto_path.parent.mkdir(parents=True, exist_ok=True)
    proto_doc = {
        'protocol_schema_version': 1,
        'protocol_id': 'task006_final_evaluation_protocol_v1',
        'final_evaluation_status': 'NOT PERFORMED',
        'synthetic_final_evaluation': {
            'seed': 314159,
            'episodes': 16,
            'rows_per_episode': 20,
            'total_records': 320,
            'prefix': 'eval',
            'output_path': 'data/evaluation/synthetic_final.csv',
            'frozen_primary_manifest': 'outputs/experiments/synthetic/frozen_selections/task005_primary.json',
            'frozen_experiment_id': champ['experiment_id'],
            'frozen_run_id': champ['run_id'],
            'frozen_artifact_path': art_rel,
            'frozen_artifact_sha256': champ['artifact_sha256'],
            'frozen_threshold': champ['validation']['threshold'],
        },
        'unsw_final_evaluation': {
            'source_path': 'data/raw/UNSW_NB15_testing-set.csv',
            'expected_records': 82332,
            'expected_sha256': '734FE6642EDF758F7C94D7D9149426B49D202FE8E7BF0BEF47392489C3C0A559',
            'frozen_primary_manifest': 'outputs/experiments/unsw/frozen_selections/task005_primary.json',
            'frozen_threshold': 0.13,
        },
    }
    proto_bytes = json.dumps(proto_doc, indent=2).encode('utf-8')
    proto_path.write_bytes(proto_bytes)
    proto_sha = _sha256_bytes(proto_bytes)
    return tmp_path, {
        'protocol_sha': proto_sha,
        'manifest_sha': man_sha,
        'artifact_sha': champ['artifact_sha256'],
        'artifact_rel': art_rel,
    }


def test_protocol_and_readiness_integrity_guards(tmp_path):
    root, hashes = _build_fixture_workspace(tmp_path)
    proto_path = root / 'outputs' / 'experiments' / 'evaluation_protocol' / 'task006_protocol.json'

    # 1. Valid readiness passes when expected checksums match
    _, _, _, ready = ev.verify_evaluation_readiness(
        'synthetic',
        project_root=root,
        expected_protocol_sha256=hashes['protocol_sha'],
        expected_manifest_sha256=hashes['manifest_sha'],
        verify_simulator_hash=False,
    )
    assert ready['readiness_passed'] is True
    assert ready['dev_partition_fingerprints_verified'] is True

    # 2. Incorrect protocol checksum rejected
    with pytest.raises(ValueError, match='protocol SHA-256 mismatch'):
        ev.load_final_evaluation_protocol(root, expected_protocol_sha256='0' * 64)

    # 3. Incorrect manifest checksum rejected
    with pytest.raises(ValueError, match='manifest SHA-256 mismatch'):
        ev.verify_evaluation_readiness(
            'synthetic',
            project_root=root,
            expected_protocol_sha256=hashes['protocol_sha'],
            expected_manifest_sha256='F' * 64,
            verify_simulator_hash=False,
        )

    # 4. Unsafe path traversal in protocol rejected
    with pytest.raises((FileNotFoundError, ValueError)):
        ev.load_final_evaluation_protocol(root, protocol_relpath='../outside.json', expected_protocol_sha256=None)

    # 5. Malformed or missing protocol rejected
    orig_proto = proto_path.read_bytes()
    proto_path.write_text('{bad json', encoding='utf-8')
    with pytest.raises(ValueError, match='Malformed'):
        ev.load_final_evaluation_protocol(root, expected_protocol_sha256=None)
    proto_path.unlink()
    with pytest.raises(FileNotFoundError):
        ev.load_final_evaluation_protocol(root, expected_protocol_sha256=None)
    proto_path.write_bytes(orig_proto)

    # 6. Tampered artifact binary rejected before deserialization
    art_path = root / hashes['artifact_rel']
    art_path.write_bytes(b'corrupted-artifact-bytes')
    with pytest.raises(ValueError, match='mismatch'):
        ev.verify_evaluation_readiness(
            'synthetic',
            project_root=root,
            expected_protocol_sha256=hashes['protocol_sha'],
            expected_manifest_sha256=hashes['manifest_sha'],
            verify_simulator_hash=False,
        )


def test_evaluation_module_contains_zero_refitting_or_threshold_tuning_calls():
    """AST static check proving evaluation.py never calls fit, fit_transform, partial_fit, or choose_*threshold*."""
    src = Path(ev.__file__).read_text(encoding='utf-8')
    tree = ast.parse(src)
    forbidden = {
        'fit',
        'fit_transform',
        'partial_fit',
        'choose_threshold',
        'choose_validation_threshold',
        'choose_validation_threshold_details',
    }
    called = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                called.add(node.func.id)
            elif isinstance(node.func, ast.Attribute):
                called.add(node.func.attr)
    assert called.isdisjoint(forbidden), f'Forbidden training/tuning calls in evaluation.py: {called & forbidden}'


def test_evaluate_binary_predictions_hand_calculated_and_edge_cases():
    # Hand-calculated 6-row fixture at threshold = 0.5:
    # y=[0, 0, 0, 1, 1, 1], scores=[0.1, 0.4, 0.7, 0.2, 0.6, 0.9] -> pred=[0,0,1, 0,1,1]
    # TN=2, FP=1, FN=1, TP=2
    y = np.array([0, 0, 0, 1, 1, 1])
    scores = np.array([0.1, 0.4, 0.7, 0.2, 0.6, 0.9])
    m = ev.evaluate_binary_predictions(y, scores, threshold=0.5)
    assert (m['tn'], m['fp'], m['fn'], m['tp']) == (2, 1, 1, 2)
    assert m['accuracy'] == pytest.approx(4 / 6)
    assert m['precision'] == pytest.approx(2 / 3)
    assert m['recall'] == pytest.approx(2 / 3)
    assert m['specificity'] == pytest.approx(2 / 3)
    assert m['balanced_accuracy'] == pytest.approx(2 / 3)
    assert m['false_positive_rate'] == pytest.approx(1 / 3)
    assert m['false_negative_rate'] == pytest.approx(1 / 3)
    assert m['f1'] == pytest.approx(2 / 3)
    assert m['f2'] == pytest.approx(2 / 3)
    assert 0.0 <= m['average_precision'] <= 1.0
    assert 0.0 <= m['roc_auc'] <= 1.0

    # All-benign fixture -> recall/roc_auc/ap must be JSON None (not fabricated 0.0)
    m_ben = ev.evaluate_binary_predictions(np.array([0, 0, 0]), np.array([0.1, 0.6, 0.2]), threshold=0.5)
    assert m_ben['recall'] is None
    assert m_ben['average_precision'] is None
    assert m_ben['roc_auc'] is None
    assert m_ben['false_positive_rate'] == pytest.approx(1 / 3)
    json.dumps(m_ben, allow_nan=False)

    # All-positive zero predicted alerts -> precision=None, recall=0.0, specificity=None
    m_pos = ev.evaluate_binary_predictions(np.array([1, 1]), np.array([0.1, 0.2]), threshold=0.5)
    assert m_pos['precision'] is None
    assert m_pos['recall'] == 0.0
    assert m_pos['f1'] is None
    assert m_pos['average_precision'] is None
    json.dumps(m_pos, allow_nan=False)

    # Empty subset -> all rates None, rows=0
    m_emp = ev.evaluate_binary_predictions(np.array([]), np.array([]), threshold=0.5)
    assert m_emp['rows'] == 0 and m_emp['accuracy'] is None
    json.dumps(m_emp, allow_nan=False)

    # Non-finite, out-of-range, misaligned index, or boolean labels rejected
    with pytest.raises(ValueError, match='finite values'):
        ev.evaluate_binary_predictions(y, np.array([0.1, np.nan, 0.3, 0.4, 0.5, 0.6]), 0.5)
    with pytest.raises(ValueError, match='indices must match'):
        ev.evaluate_binary_predictions(pd.Series([0, 1], index=[0, 1]), pd.Series([0.1, 0.9], index=[1, 0]), 0.5)
    with pytest.raises(ValueError, match='exact binary'):
        ev.evaluate_binary_predictions(np.array([False, True]), np.array([0.1, 0.9]), 0.5)


def test_compute_feature_overlap_masks_ignores_metadata_and_conserves_subsets():
    dev = pd.DataFrame([
        {'dur': '0.5', 'spkts': '2', 'dpkts': '1', 'sbytes': '100', 'dbytes': '50', 'proto': 'TCP', 'service': 'http', 'state': 'FIN', 'label': '0', 'attack_cat': 'Normal'},
    ])
    test = pd.DataFrame([
        # Exact match despite different label/attack_cat/id
        {'id': '1', 'dur': '0.5', 'spkts': '2', 'dpkts': '1', 'sbytes': '100', 'dbytes': '50', 'proto': 'tcp', 'service': 'HTTP', 'state': 'fin', 'label': '1', 'attack_cat': 'Exploits'},
        # Repeated duplicate in test matching dev
        {'id': '2', 'dur': '0.50', 'spkts': '2', 'dpkts': '1', 'sbytes': '100', 'dbytes': '50', 'proto': 'tcp', 'service': 'http', 'state': 'fin', 'label': '0', 'attack_cat': 'Normal'},
        # Truly novel 8-feature signature
        {'id': '3', 'dur': '1.25', 'spkts': '5', 'dpkts': '3', 'sbytes': '500', 'dbytes': '250', 'proto': 'udp', 'service': 'dns', 'state': 'con', 'label': '1', 'attack_cat': 'Fuzzers'},
    ])
    masks = ev.compute_feature_overlap_masks(test, dev)
    assert masks['observed_in_dev'].tolist() == [True, True, False]
    assert masks['novel_to_dev'].tolist() == [False, False, True]


def test_category_performance_and_alert_burden_hand_calculated():
    df = pd.DataFrame([
        {'dur': 0.1, 'spkts': 1, 'dpkts': 0, 'sbytes': 60, 'dbytes': 0, 'proto': 'tcp', 'service': '-', 'state': 'int', 'scenario': 'normal_web'},
        {'dur': 0.2, 'spkts': 1, 'dpkts': 0, 'sbytes': 60, 'dbytes': 0, 'proto': 'tcp', 'service': '-', 'state': 'int', 'scenario': 'normal_web'},
        {'dur': 0.3, 'spkts': 2, 'dpkts': 1, 'sbytes': 120, 'dbytes': 80, 'proto': 'tcp', 'service': 'http', 'state': 'fin', 'scenario': 'flood_like'},
    ])
    y = np.array([0, 0, 1])
    scores = np.array([0.2, 0.8, 0.9])
    cat = ev.evaluate_category_performance(df, y, scores, threshold=0.5, category_col='scenario')
    assert cat['total_records'] == 3
    by_name = {c['category']: c for c in cat['categories']}
    assert by_name['normal_web']['false_positive_rate'] == pytest.approx(0.5)
    assert by_name['normal_web']['detection_recall'] is None
    assert by_name['flood_like']['detection_recall'] == pytest.approx(1.0)
    assert by_name['flood_like']['small_sample_flag'] is True

    m = ev.evaluate_binary_predictions(y, scores, threshold=0.5)
    burden = ev.analyze_alert_burden(m, hypothetical_volume=10000, prevalences=[0.01])
    # prev=0.01 -> 100 pos, 9900 neg; recall=1.0 -> 100 TP; fpr=0.5 -> 4950 FP; hyp precision = 100 / 5050
    row_1pct = burden['hypothetical_sensitivity'][0]
    assert row_1pct['expected_true_alerts'] == pytest.approx(100.0)
    assert row_1pct['expected_false_alerts'] == pytest.approx(4950.0)
    assert row_1pct['hypothetical_precision'] == pytest.approx(100.0 / 5050.0)

    with pytest.raises(ValueError, match='prevalence'):
        ev.analyze_alert_burden(m, prevalences=[0.0])


def test_end_to_end_frozen_synthetic_fixture_and_output_safety(tmp_path, monkeypatch):
    root, hashes = _build_fixture_workspace(tmp_path)
    # Bypass hardcoded repo commitment hashes cleanly for temp fixture only
    monkeypatch.setattr(ev, 'FROZEN_PROTOCOL_SHA256', hashes['protocol_sha'])
    monkeypatch.setattr(ev, 'FROZEN_SYNTHETIC_MANIFEST_SHA256', hashes['manifest_sha'])
    monkeypatch.setattr(ev, 'SIMULATE_PY_EXPECTED_SHA256', (Path(ev.__file__).parent / 'simulate.py').read_bytes() and _sha256_bytes((Path(ev.__file__).parent / 'simulate.py').read_bytes()))

    res = ev.evaluate_frozen_model('synthetic', project_root=root, execution_id='eval_test_01')
    assert res['result_manifest']['evaluation_completion_status'] == 'COMPLETED'
    assert res['result_manifest']['refitting_performed'] is False
    assert res['result_manifest']['threshold_recalculation_performed'] is False
    assert res['final_metrics']['rows'] == 320

    # Reusing same execution_id must fail cleanly without touching prior outputs
    with pytest.raises(FileExistsError, match='existing evaluation directory'):
        ev.evaluate_frozen_model('synthetic', project_root=root, execution_id='eval_test_01')

    # Invalid execution_id rejected
    with pytest.raises(ValueError, match='Unsafe execution_id'):
        ev.evaluate_frozen_model('synthetic', project_root=root, execution_id='../escape')

    # Historical pre-eval files untouched
    proto_after = (root / 'outputs/experiments/evaluation_protocol/task006_protocol.json').read_bytes()
    assert _sha256_bytes(proto_after) == hashes['protocol_sha']

    # REV-066: Attempting a second canonical evaluation under another execution_id must fail cleanly
    with pytest.raises(FileExistsError, match='Canonical TASK 006 evaluation already completed'):
        ev.evaluate_frozen_model('synthetic', project_root=root, execution_id='eval_test_02')

    # REV-066: Failed/incomplete directory does NOT block nor impersonate a completed canonical run;
    # explicit research reevaluation requires authorization and an isolated non-canonical directory
    with pytest.raises(ValueError, match='research_authorization'):
        ev.evaluate_frozen_model(
            'synthetic',
            project_root=root,
            execution_id='eval_res_01',
            allow_research_reevaluation=True,
        )


def test_rev065_evaluation_helper_input_validation():
    cat_df = pd.DataFrame({'scenario': ['x', 'x']})

    # Fractional labels rejected in evaluate_category_performance & analyze_error_characteristics
    with pytest.raises(ValueError, match='exact binary'):
        ev.evaluate_category_performance(cat_df, [0.5, 1.1], [0.1, 0.9], 0.5, 'scenario')
    with pytest.raises(ValueError, match='exact binary'):
        ev.analyze_error_characteristics(cat_df, [0.5, 1.1], [0.1, 0.9], 0.5, 'scenario')

    # Mixed boolean + numeric object scores and boolean labels rejected
    with pytest.raises(ValueError, match='booleans'):
        ev.evaluate_binary_predictions([0, 1], [False, 0.9], 0.5)
    with pytest.raises(ValueError, match='booleans'):
        ev.evaluate_category_performance(cat_df, [0, 1], [False, 0.9], 0.5, 'scenario')
    with pytest.raises(ValueError, match='booleans'):
        ev.analyze_error_characteristics(cat_df, [0, 1], [False, 0.9], 0.5, 'scenario')

    # Complex / string / out-of-range / wrong-dimension / misaligned indices rejected
    with pytest.raises(ValueError):
        ev.evaluate_binary_predictions([0, 1], [0.1 + 0j, 0.9], 0.5)
    with pytest.raises(ValueError):
        ev.evaluate_binary_predictions([0, 1], ['0.1', '0.9'], 0.5)
    with pytest.raises(ValueError, match='within \\[0.0, 1.0\\]'):
        ev.evaluate_binary_predictions([0, 1], [-0.01, 1.01], 0.5)
    with pytest.raises(ValueError, match='1D'):
        ev.evaluate_binary_predictions(np.array([[0, 1]]), np.array([[0.1, 0.9]]), 0.5)

    aligned_df = pd.DataFrame({'scenario': ['a', 'b']}, index=[10, 20])
    bad_y = pd.Series([0, 1], index=[0, 1])
    with pytest.raises(ValueError, match='indices must match'):
        ev.evaluate_category_performance(aligned_df, bad_y, pd.Series([0.1, 0.9], index=[10, 20]), 0.5, 'scenario')
    with pytest.raises(ValueError, match='indices must match'):
        ev.analyze_error_characteristics(aligned_df, bad_y, pd.Series([0.1, 0.9], index=[10, 20]), 0.5, 'scenario')


def test_rev068_metric_consistency_validation():
    base = ev.evaluate_binary_predictions([0, 0, 1, 1], [0.1, 0.6, 0.4, 0.9], threshold=0.5)
    ev.verify_metric_consistency(base)

    # Fractional count rejected (must NOT silently cast 1.5 -> 1)
    bad_frac = dict(base, tp=1.5)
    with pytest.raises(ValueError, match='exact non-negative integer'):
        ev.verify_metric_consistency(bad_frac)

    # Boolean count rejected
    bad_bool = dict(base, tp=True)
    with pytest.raises(ValueError, match='exact non-negative integer'):
        ev.verify_metric_consistency(bad_bool)

    # Inconsistent false_positive_rate rejected even when precision/recall/accuracy agree
    bad_fpr = dict(base, false_positive_rate=0.99)
    with pytest.raises(ValueError, match='false_positive_rate mismatch'):
        ev.verify_metric_consistency(bad_fpr)

    # Non-null precision on all-benign zero-alert subset rejected
    m_zero_alert = ev.evaluate_binary_predictions([0, 0], [0.1, 0.2], threshold=0.5)
    with pytest.raises(ValueError, match='must be None'):
        ev.verify_metric_consistency(dict(m_zero_alert, precision=0.0))


def test_rev067_failed_preservation_prevents_completed_manifest_or_publication(tmp_path, monkeypatch):
    root, hashes = _build_fixture_workspace(tmp_path)
    monkeypatch.setattr(ev, 'FROZEN_PROTOCOL_SHA256', hashes['protocol_sha'])
    monkeypatch.setattr(ev, 'FROZEN_SYNTHETIC_MANIFEST_SHA256', hashes['manifest_sha'])
    monkeypatch.setattr(ev, 'SIMULATE_PY_EXPECTED_SHA256', _sha256_bytes((Path(ev.__file__).parent / 'simulate.py').read_bytes()))

    orig_verify = ev.verify_metric_consistency

    def _tamper_during_eval(*args, **kwargs):
        # Simulate protocol tampering mid-run right after scoring verification
        orig_verify(*args, **kwargs)
        (root / 'outputs/experiments/evaluation_protocol/task006_protocol.json').write_text('{"tampered": true}', encoding='utf-8')

    monkeypatch.setattr(ev, 'verify_metric_consistency', _tamper_during_eval)
    with pytest.raises(RuntimeError, match='task006_protocol.json checksum changed'):
        ev.evaluate_frozen_model('synthetic', project_root=root, execution_id='eval_fail_01')

    exec_dir = root / 'outputs/evaluations/task006/synthetic/eval_fail_01'
    status = json.loads((exec_dir / 'execution_status.json').read_text(encoding='utf-8'))
    assert status['status'] == 'FAILED'
    assert not (exec_dir / 'final_evaluation_manifest.json').exists()
    assert not (root / 'reports/evaluation/synthetic_final_metrics.json').exists()


def test_rev075_canonical_evaluation_integrity_authentication(tmp_path, monkeypatch):
    root, hashes = _build_fixture_workspace(tmp_path)
    monkeypatch.setattr(ev, 'FROZEN_PROTOCOL_SHA256', hashes['protocol_sha'])
    monkeypatch.setattr(ev, 'FROZEN_SYNTHETIC_MANIFEST_SHA256', hashes['manifest_sha'])
    monkeypatch.setattr(ev, 'SIMULATE_PY_EXPECTED_SHA256', _sha256_bytes((Path(ev.__file__).parent / 'simulate.py').read_bytes()))

    res = ev.evaluate_frozen_model('synthetic', project_root=root, execution_id='eval_can_01')
    assert res['result_manifest']['evaluation_completion_status'] == 'COMPLETED'

    # Tampering with canonical final_metrics report triggers explicit REV-075 RuntimeError on re-check
    man_path = root / 'outputs/evaluations/task006/synthetic/eval_can_01/final_evaluation_manifest.json'
    man_obj = json.loads(man_path.read_text(encoding='utf-8'))
    man_obj['frozen_artifact_sha256'] = '0' * 64
    man_path.write_text(json.dumps(man_obj), encoding='utf-8')
    with pytest.raises(RuntimeError, match='REV-075'):
        ev.evaluate_frozen_model('synthetic', project_root=root, execution_id='eval_can_02')


@pytest.mark.local_artifacts
def test_rev079_canonical_completion_protection_blocks_failed_and_tampered_real_protocol(tmp_path):
    import shutil

    repo_root = Path(__file__).resolve().parent.parent
    iso_root = tmp_path / 'rev079_iso'
    exec_id = 'eval_20261204T092442Z_84d4a87d'

    shutil.copytree(
        repo_root / f'outputs/evaluations/task006/synthetic/{exec_id}',
        iso_root / f'outputs/evaluations/task006/synthetic/{exec_id}',
    )
    shutil.copytree(
        repo_root / 'reports/evaluation',
        iso_root / 'reports/evaluation',
    )
    for rel in (
        'outputs/experiments/evaluation_protocol/task006_protocol.json',
        'outputs/experiments/synthetic/frozen_selections/task005_primary.json',
        'outputs/experiments/synthetic/exp_05_random_forest__engineered_v2/model.joblib',
        'outputs/experiments/synthetic/exp_05_random_forest__engineered_v2/experiment_config.json',
        'outputs/experiments/synthetic/exp_05_random_forest__engineered_v2/validation_metrics.json',
    ):
        src = repo_root / rel
        dst = iso_root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)

    # Intact genuine canonical artifacts authenticate cleanly
    found = ev._find_completed_canonical_evaluation(iso_root, 'synthetic')
    assert len(found) == 1 and found[0][0] == exec_id

    # Reviewer reproducer: overwriting canonical execution_status.json with {"status":"FAILED"} MUST block, not return []
    status_p = iso_root / f'outputs/evaluations/task006/synthetic/{exec_id}/execution_status.json'
    orig_status = status_p.read_text(encoding='utf-8')
    status_p.write_text('{"status":"FAILED"}', encoding='utf-8')
    with pytest.raises(RuntimeError, match='REV-079'):
        ev._find_completed_canonical_evaluation(iso_root, 'synthetic')
    with pytest.raises(RuntimeError, match='REV-079'):
        ev.evaluate_frozen_model('synthetic', project_root=iso_root, execution_id='eval_bypass_attempt')

    # Wrong mode / deleted completion manifest / tampered summary report MUST also block explicitly
    status_p.write_text(json.dumps({'execution_id': exec_id, 'mode': 'unsw', 'status': 'COMPLETED'}), encoding='utf-8')
    with pytest.raises(RuntimeError, match='REV-079'):
        ev._find_completed_canonical_evaluation(iso_root, 'synthetic')

    status_p.write_text(orig_status, encoding='utf-8')
    pub_rep = iso_root / 'reports/evaluation/synthetic_final_metrics.json'
    pub_rep.write_text('{"corrupted": true}', encoding='utf-8')
    with pytest.raises(RuntimeError, match='REV-079'):
        ev._find_completed_canonical_evaluation(iso_root, 'synthetic')

    man_p = iso_root / f'outputs/evaluations/task006/synthetic/{exec_id}/final_evaluation_manifest.json'
    man_p.unlink()
    with pytest.raises(RuntimeError, match='REV-079'):
        ev._find_completed_canonical_evaluation(iso_root, 'synthetic')
