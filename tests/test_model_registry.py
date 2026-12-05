"""Unit tests for trusted model profile resolution and verification (REV-069)."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import joblib
import pandas as pd
import pytest

from threat_detection import model_registry as mr
from threat_detection.feature_engineering import BASELINE_FEATURE_VERSION, ENGINEERED_FEATURE_VERSION
from threat_detection.model_development import CandidateSpec, run_development_experiments
from threat_detection.model_pipeline import (
    EXPLORATORY_CANDIDATE,
    MODEL_FAMILY_EXTRA_TREES,
    MODEL_FAMILY_RANDOM_FOREST,
)
from threat_detection.simulate import generate
from threat_detection.train import train as legacy_train


def _sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest().upper()


def _build_registry_fixture(tmp_path: Path) -> tuple[Path, dict]:
    syn_df = generate(seed=42, episodes=20, rows_per_episode=15)
    dev_csv = tmp_path / 'data' / 'synthetic.csv'
    dev_csv.parent.mkdir(parents=True, exist_ok=True)
    syn_df.to_csv(dev_csv, index=False)

    # Legacy v1 model
    legacy_report = legacy_train(
        syn_df,
        'synthetic',
        model_dir=tmp_path / 'models',
        report_dir=tmp_path / 'reports_leg',
        trees=8,
    )

    # Evaluated v2 model fixture
    out_dir = tmp_path / 'outputs' / 'experiments'
    summary = run_development_experiments(
        'synthetic',
        project_root=tmp_path,
        train_path=dev_csv,
        output_dir=out_dir,
        report_dir=tmp_path / 'reports' / 'model_development',
        seed=42,
        trees=120,
        n_jobs=1,
        experiments=[
            CandidateSpec(
                'exp_05_random_forest__engineered_v2',
                MODEL_FAMILY_RANDOM_FOREST,
                ENGINEERED_FEATURE_VERSION,
            )
        ],
        execution_id='exec_reg_01',
    )
    champ = summary['selected_champion']
    art_rel = champ['artifact_path']
    cfg_rel = str(Path(art_rel).parent / 'experiment_config.json').replace('\\', '/')
    val_rel = str(Path(art_rel).parent / 'validation_metrics.json').replace('\\', '/')

    man_rel = 'outputs/experiments/synthetic/frozen_selections/task005_primary.json'
    man_path = tmp_path / man_rel
    man_path.parent.mkdir(parents=True, exist_ok=True)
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
    man_path.write_bytes(man_bytes)

    pinned = {
        'manifest_relpath': man_rel,
        'expected_manifest_sha256': _sha256_bytes(man_bytes),
        'expected_experiment_id': champ['experiment_id'],
        'expected_model_family': champ['model_family'],
        'expected_feature_version': ENGINEERED_FEATURE_VERSION,
        'expected_run_id': champ['run_id'],
        'expected_artifact_relpath': art_rel,
        'expected_artifact_sha256': champ['artifact_sha256'],
        'expected_artifact_size_bytes': champ['artifact_size_bytes'],
        'expected_threshold': float(champ['validation']['threshold']),
        'evaluation_report_relpath': 'reports/evaluation/synthetic_final_metrics.json',
        'subset_report_relpath': None,
    }
    return tmp_path, {'legacy': legacy_report, 'v2_spec': pinned, 'champ': champ}


def test_registry_legacy_and_v2_resolution_and_failure_modes(tmp_path, monkeypatch):
    root, info = _build_registry_fixture(tmp_path)
    specs = dict(mr.APPROVED_EVALUATED_V2_SPECS)
    specs['synthetic'] = info['v2_spec']
    monkeypatch.setattr(mr, 'APPROVED_EVALUATED_V2_SPECS', specs)

    # 1. Legacy v1 loads cleanly without falling back to v2
    leg_bun, leg_desc = mr.load_operational_model('synthetic', 'legacy_v1', project_root=root, model_dir='models')
    assert leg_desc['model_profile'] == 'legacy_v1'
    assert leg_desc['feature_version'] == BASELINE_FEATURE_VERSION
    assert leg_desc['run_id'] == info['legacy']['run_id']

    # 2. Evaluated v2 loads cleanly via verified frozen manifest
    v2_bun, v2_desc = mr.load_operational_model('synthetic', 'evaluated_v2', project_root=root)
    assert v2_desc['model_profile'] == 'evaluated_v2'
    assert v2_desc['feature_version'] == ENGINEERED_FEATURE_VERSION
    assert v2_desc['threshold'] == pytest.approx(info['v2_spec']['expected_threshold'])
    assert v2_bun['run_id'] == info['v2_spec']['expected_run_id']

    # 3. Unsupported domains / profiles rejected
    with pytest.raises(ValueError, match='Unsupported model domain'):
        mr.resolve_model_profile('cicids', 'evaluated_v2', project_root=root)
    with pytest.raises(ValueError, match='Unsupported model profile'):
        mr.resolve_model_profile('synthetic', 'exploratory_v3', project_root=root)

    # 4. No silent fallback when requested profile artifact is missing
    (root / 'models' / 'synthetic.joblib').unlink()
    with pytest.raises(FileNotFoundError, match='no silent fallback'):
        mr.load_operational_model('synthetic', 'legacy_v1', project_root=root, model_dir='models')

    # 5. Tampered frozen manifest rejected BEFORE trusting contents
    man_path = root / info['v2_spec']['manifest_relpath']
    orig_man = man_path.read_bytes()
    man_doc = json.loads(orig_man.decode('utf-8'))
    man_doc['threshold'] = 0.99
    man_path.write_text(json.dumps(man_doc), encoding='utf-8')
    with pytest.raises(ValueError, match='SHA-256 mismatch'):
        mr.load_operational_model('synthetic', 'evaluated_v2', project_root=root)
    man_path.write_bytes(orig_man)

    # 6. Exploratory model family rejected if pinned/swapped
    bad_spec = dict(info['v2_spec'], expected_model_family=MODEL_FAMILY_EXTRA_TREES)
    monkeypatch.setattr(mr, 'APPROVED_EVALUATED_V2_SPECS', dict(specs, synthetic=bad_spec))
    with pytest.raises(ValueError, match='model_family'):
        mr.resolve_model_profile('synthetic', 'evaluated_v2', project_root=root)
    monkeypatch.setattr(mr, 'APPROVED_EVALUATED_V2_SPECS', specs)

    # 7. Corrupted V2 artifact rejected before joblib.load
    art_path = root / info['v2_spec']['expected_artifact_relpath']
    orig_art = art_path.read_bytes()
    art_path.write_bytes(b'corrupted-v2-binary')
    with pytest.raises(ValueError, match='mismatch'):
        mr.load_operational_model('synthetic', 'evaluated_v2', project_root=root)
    art_path.write_bytes(orig_art)

    # 8. Missing V2 artifact raises cleanly without fallback
    art_path.unlink()
    with pytest.raises(FileNotFoundError, match='no silent fallback'):
        mr.resolve_model_profile('synthetic', 'evaluated_v2', project_root=root)


@pytest.mark.local_artifacts
def test_real_repo_frozen_profiles_resolve_without_fallback_or_mutating_thresholds():
    repo_root = Path(__file__).resolve().parent.parent
    syn_desc = mr.resolve_model_profile('synthetic', 'evaluated_v2', project_root=repo_root)
    unsw_desc = mr.resolve_model_profile('unsw', 'evaluated_v2', project_root=repo_root)

    assert syn_desc['run_id'] == '01a9f5f2987d2f9b'
    assert syn_desc['threshold'] == pytest.approx(0.4080757234422016)
    assert unsw_desc['run_id'] == '1535ef7b8eb58fec'
    assert unsw_desc['threshold'] == pytest.approx(0.13213972748955305)
    assert '46.23%' in unsw_desc['historical_evaluation_context']['operational_caveat']
    assert syn_desc['historical_evaluation_context']['status'] == 'VERIFIED'
    assert unsw_desc['historical_evaluation_context']['status'] == 'VERIFIED'


def test_rev073_historical_evaluation_context_handles_null_malformed_stale_and_missing(tmp_path):
    iso_root = tmp_path / 'hist_iso'
    rep_dir = iso_root / 'reports' / 'evaluation'
    rep_dir.mkdir(parents=True)

    # 1. Missing report -> status='MISSING' without crashing
    miss_ctx = mr._read_historical_evaluation_context(iso_root, 'synthetic')
    assert miss_ctx['status'] == 'MISSING'

    # 2. Reviewer reproducer {"metrics": null} -> status='MALFORMED' without AttributeError
    syn_rep = rep_dir / 'synthetic_final_metrics.json'
    syn_rep.write_text('{"metrics": null}', encoding='utf-8')
    null_ctx = mr._read_historical_evaluation_context(iso_root, 'synthetic')
    assert null_ctx['status'] == 'MALFORMED'

    # 3. Corrupted JSON -> status='MALFORMED'
    syn_rep.write_text('{invalid json', encoding='utf-8')
    bad_ctx = mr._read_historical_evaluation_context(iso_root, 'synthetic')
    assert bad_ctx['status'] == 'MALFORMED'

    # 4. Inconsistent confusion arithmetic inside metrics -> status='MALFORMED'
    bad_arith_doc = {
        'evaluation_domain': 'synthetic',
        'evaluation_execution_id': 'eval_20261204T092442Z_84d4a87d',
        'frozen_model_run_id': '01a9f5f2987d2f9b',
        'feature_version': 'engineered_v2',
        'frozen_artifact_sha256': 'E682DECFA6DA63610129572241230A781FB96F218AAD4BA5D8EF790E6D06B7E8',
        'frozen_threshold': 0.4080757234422016,
        'metrics': {
            'rows': 4, 'actual_benign': 2, 'actual_positive': 2, 'predicted_benign': 2, 'predicted_suspicious': 2,
            'prevalence': 0.5, 'predicted_alert_rate': 0.5, 'tn': 1, 'fp': 1, 'fn': 1, 'tp': 1,
            'accuracy': 0.5, 'balanced_accuracy': 0.5, 'precision': 0.5, 'recall': 0.5, 'specificity': 0.5,
            'f1': 0.5, 'f2': 0.5, 'average_precision': 0.5, 'roc_auc': 0.5,
            'false_positive_rate': 0.99, 'false_negative_rate': 0.5, 'brier_score': 0.2,
            'threshold': 0.5, 'undefined_metrics_notes': [],
        },
    }
    syn_rep.write_text(json.dumps(bad_arith_doc), encoding='utf-8')
    assert mr._read_historical_evaluation_context(iso_root, 'synthetic')['status'] == 'MALFORMED'

    # 5. Consistent metrics but wrong run_id -> status='STALE'
    bad_arith_doc['metrics']['false_positive_rate'] = 0.5
    bad_arith_doc['frozen_model_run_id'] = 'stale_run'
    syn_rep.write_text(json.dumps(bad_arith_doc), encoding='utf-8')
    assert mr._read_historical_evaluation_context(iso_root, 'synthetic')['status'] == 'STALE'


@pytest.mark.local_artifacts
def test_rev078_missing_canonical_manifest_cannot_verify_historical_summary(tmp_path):
    import shutil

    repo_root = Path(__file__).resolve().parent.parent
    iso_root = tmp_path / 'rev078_iso'
    exec_id = 'eval_20261204T092442Z_84d4a87d'

    for rel in (
        'reports/evaluation/synthetic_final_metrics.json',
        'outputs/experiments/evaluation_protocol/task006_protocol.json',
        f'outputs/evaluations/task006/synthetic/{exec_id}/execution_status.json',
        f'outputs/evaluations/task006/synthetic/{exec_id}/synthetic_final_metrics.json',
        f'outputs/evaluations/task006/synthetic/{exec_id}/final_evaluation_manifest.json',
    ):
        src = repo_root / rel
        dst = iso_root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)

    assert mr._read_historical_evaluation_context(iso_root, 'synthetic')['status'] == 'VERIFIED'

    # Reviewer A: removing canonical final_evaluation_manifest.json MUST NOT return VERIFIED
    (iso_root / f'outputs/evaluations/task006/synthetic/{exec_id}/final_evaluation_manifest.json').unlink()
    miss_man_ctx = mr._read_historical_evaluation_context(iso_root, 'synthetic')
    assert miss_man_ctx['status'] == 'MISSING'

    # Restore manifest, tamper execution_status.json to FAILED -> MUST NOT return VERIFIED
    shutil.copy2(
        repo_root / f'outputs/evaluations/task006/synthetic/{exec_id}/final_evaluation_manifest.json',
        iso_root / f'outputs/evaluations/task006/synthetic/{exec_id}/final_evaluation_manifest.json',
    )
    (iso_root / f'outputs/evaluations/task006/synthetic/{exec_id}/execution_status.json').write_text(
        '{"execution_id":"' + exec_id + '","mode":"synthetic","status":"FAILED"}',
        encoding='utf-8',
    )
    assert mr._read_historical_evaluation_context(iso_root, 'synthetic')['status'] == 'STALE'
