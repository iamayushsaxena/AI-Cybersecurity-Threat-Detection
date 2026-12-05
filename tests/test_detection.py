"""Unit and integration tests for operational threat detection, safety exports, and batch protection."""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys

import numpy as np
import pandas as pd
import pytest

from threat_detection import detect
from threat_detection.alerts import compute_high_priority_boundary, generate_alerts
from threat_detection.feature_engineering import BASELINE_FEATURE_VERSION, ENGINEERED_FEATURE_VERSION
from threat_detection.model_pipeline import MODEL_FAMILY_RANDOM_FOREST, build_model_pipeline
from threat_detection.simulate import generate
from threat_detection.train import train as legacy_train


def _make_v2_bundle(mode: str = 'synthetic', threshold: float = 0.4) -> tuple[dict, dict]:
    df = generate(seed=17, episodes=8, rows_per_episode=15)
    y = df['label'].to_numpy(dtype=np.int64)
    pipe = build_model_pipeline(
        feature_version=ENGINEERED_FEATURE_VERSION,
        model_family=MODEL_FAMILY_RANDOM_FOREST,
        seed=17,
        trees=8,
        n_jobs=1,
    ).fit(df, y)
    bundle = {
        'artifact_schema_version': 2,
        'mode': mode,
        'name': MODEL_FAMILY_RANDOM_FOREST,
        'model_family': MODEL_FAMILY_RANDOM_FOREST,
        'feature_version': ENGINEERED_FEATURE_VERSION,
        'model_profile': 'evaluated_v2',
        'model': pipe,
        'threshold': float(threshold),
        'run_id': 'run_v2_fixture_01',
        'artifact_sha256': 'A' * 64,
        'artifact_size_bytes': 1234,
    }
    descriptor = {
        'domain': mode,
        'model_profile': 'evaluated_v2',
        'model_family': MODEL_FAMILY_RANDOM_FOREST,
        'feature_version': ENGINEERED_FEATURE_VERSION,
        'run_id': 'run_v2_fixture_01',
        'artifact_sha256': 'A' * 64,
        'threshold': float(threshold),
        'high_priority_threshold': compute_high_priority_boundary(float(threshold)),
    }
    return bundle, descriptor


def test_score_records_v2_no_mutation_metadata_exclusion_and_score_invariance():
    bundle, _ = _make_v2_bundle()
    raw = generate(seed=91, episodes=3, rows_per_episode=10).drop(columns=['scenario'])
    raw.loc[0, 'proto'] = 'custom_proto_unknown'
    raw.loc[1, 'service'] = '-'
    raw.loc[2, 'label'] = 1 - int(raw.loc[2, 'label'])

    snap = raw.copy(deep=True)
    res1 = detect.score_records(raw, bundle, source_namespace='test-ns')
    pd.testing.assert_frame_equal(raw, snap)

    # Flipping label & attack_cat metadata must NOT change scores or alert IDs
    flipped = raw.copy()
    flipped['label'] = 1 - flipped['label'].astype(int)
    flipped['attack_cat'] = 'Fuzzers'
    res2 = detect.score_records(flipped, bundle, source_namespace='test-ns')

    np.testing.assert_allclose(res1['score'], res2['score'], atol=0.0, rtol=0.0)
    assert res1['alert_id'].tolist() == res2['alert_id'].tolist()
    assert 'label' not in res1.columns
    assert 'attack_cat' not in res1.columns
    assert res1['feature_version'].eq(ENGINEERED_FEATURE_VERSION).all()
    assert res1['alert_id'].ne('').equals(res1['prediction'].eq('suspicious'))


def test_score_records_positive_class_lookup_and_no_double_feature_engineering(monkeypatch):
    bundle, _ = _make_v2_bundle()
    pipe = bundle['model']
    orig_transform = pipe.named_steps['features'].transform
    calls = {'count': 0, 'in_cols': None}

    def _spy_transform(X):
        calls['count'] += 1
        calls['in_cols'] = list(X.columns)
        return orig_transform(X)

    monkeypatch.setattr(pipe.named_steps['features'], 'transform', _spy_transform)
    batch = generate(seed=5, episodes=2, rows_per_episode=5).drop(columns=['label', 'scenario'])
    scored = detect.score_records(batch, bundle, source_namespace='ns1')
    assert len(scored) == len(batch)
    assert calls['count'] == 1
    assert len(calls['in_cols']) == 8

    # Reversed binary classes ([1, 0]) lookup picks class 1 probability accurately
    class _ReversedMockModel:
        classes_ = np.array([1, 0])

        def predict_proba(self, X):
            return np.column_stack([np.full(len(X), 0.85), np.full(len(X), 0.15)])

    rev_bundle = {
        'mode': 'synthetic',
        'model': _ReversedMockModel(),
        'threshold': 0.5,
        'run_id': 'rev_run',
        'model_profile': 'legacy_v1',
        'feature_version': BASELINE_FEATURE_VERSION,
        'artifact_sha256': 'B' * 64,
    }
    res_rev = detect.score_records(batch, rev_bundle)
    assert np.allclose(res_rev['score'], 0.85)
    assert (res_rev['prediction'] == 'suspicious').all()


def test_all_benign_all_suspicious_and_export_safety_and_batch_protection(tmp_path):
    bundle, descriptor = _make_v2_bundle(threshold=0.5)
    batch = pd.DataFrame([
        {'flow_id': '=CMD()', 'dur': 0.1, 'spkts': 1, 'dpkts': 0, 'sbytes': 40, 'dbytes': 0, 'proto': 'tcp', 'service': '-', 'state': 'int', 'timestamp': '\t2026-01-01T00:00:00Z'},
        {'flow_id': '+SUM(A1:A2)', 'dur': 0.2, 'spkts': 2, 'dpkts': 1, 'sbytes': 120, 'dbytes': 80, 'proto': 'udp', 'service': '@dns', 'state': 'CON', 'timestamp': '2026-01-01T00:00:01Z'},
    ])

    # All-benign export produces empty alerts.csv & empty JSON list cleanly
    all_benign_bundle = dict(bundle, threshold=1.0)
    all_benign_desc = dict(descriptor, threshold=1.0, high_priority_threshold=1.0)
    scored_benign = detect.score_records(batch, all_benign_bundle, source_namespace='ns1')
    # Scores < 1.0 unless model outputs exact 1.0; test explicit score override path cleanly:
    scored_benign['score'] = 0.05
    scored_benign['prediction'] = 'benign'
    scored_benign['priority'] = 'none'
    scored_benign['alert_id'] = ''
    scored_benign['triage_status'] = 'not_applicable'

    out_root = tmp_path / 'det_out'
    res_emp = detect.export_detection_results(
        scored_benign,
        all_benign_desc,
        batch_id='batch_benign_01',
        source_namespace='ns1',
        input_source_identity='fixture.csv',
        input_sha256='C' * 64,
        output_dir=out_root,
        project_root=tmp_path,
    )
    assert len(res_emp['alerts']) == 0
    alerts_json = json.loads((Path(res_emp['batch_dir']) / 'alerts.json').read_text(encoding='utf-8'))
    assert alerts_json['alerts'] == []

    # Formula injection neutralization + legitimate '-' kept in internal/JSON representation
    scored_alerts = detect.score_records(batch, bundle, source_namespace='ns1')
    scored_alerts['score'] = [0.95, 0.65]
    scored_alerts['prediction'] = 'suspicious'
    scored_alerts['priority'] = ['high', 'medium']
    scored_alerts['alert_id'] = ['ALT2-' + '1' * 32, 'ALT2-' + '2' * 32]
    scored_alerts['triage_status'] = 'new'

    res_susp = detect.export_detection_results(
        scored_alerts,
        descriptor,
        batch_id='batch_susp_01',
        source_namespace='ns1',
        input_source_identity='fixture.csv',
        input_sha256='D' * 64,
        output_dir=out_root,
        project_root=tmp_path,
    )
    bdir = Path(res_susp['batch_dir'])
    pred_csv = (bdir / 'predictions.csv').read_text(encoding='utf-8')
    alerts_csv = (bdir / 'alerts.csv').read_text(encoding='utf-8')
    assert "'=CMD()" in pred_csv
    assert "'+SUM(A1:A2)" in pred_csv
    assert "'@dns" in pred_csv
    assert "'-" in pred_csv
    assert "'\t2026-01-01T00:00:00Z" in alerts_csv
    assert scored_alerts.loc[0, 'service'] == '-'

    alerts_doc = json.loads((bdir / 'alerts.json').read_text(encoding='utf-8'))
    assert alerts_doc['alert_count'] == 2
    assert any(a['service'] == '-' for a in alerts_doc['alerts'])

    # Overwriting existing batch directory rejected
    with pytest.raises(FileExistsError, match='Refusing to overwrite'):
        detect.export_detection_results(
            scored_alerts,
            descriptor,
            batch_id='batch_susp_01',
            source_namespace='ns1',
            input_source_identity='fixture.csv',
            input_sha256='D' * 64,
            output_dir=out_root,
            project_root=tmp_path,
        )

    # Unsafe batch_id, traversal, and protected repo paths rejected
    with pytest.raises(ValueError, match='Unsafe batch_id'):
        detect.export_detection_results(
            scored_alerts, descriptor, batch_id='../escape', source_namespace='ns1',
            input_source_identity='x', input_sha256='D' * 64, output_dir=out_root, project_root=tmp_path
        )
    repo_root = Path(__file__).resolve().parent.parent
    for prot in ('data/bad_det', 'models/bad_det', 'reports/bad_det', 'outputs/review/bad', 'outputs/experiments/bad'):
        with pytest.raises(ValueError, match='protected'):
            detect.export_detection_results(
                scored_alerts, descriptor, batch_id='batch_p1', source_namespace='ns1',
                input_source_identity='x', input_sha256='D' * 64, output_dir=repo_root / prot, project_root=repo_root
            )


def test_failed_batch_leaves_failed_status_without_manifest(tmp_path, monkeypatch):
    bundle, descriptor = _make_v2_bundle()
    batch = generate(seed=3, episodes=1, rows_per_episode=5).drop(columns=['label', 'scenario'])
    scored = detect.score_records(batch, bundle, source_namespace='ns1')

    def _boom(*args, **kwargs):
        raise RuntimeError('simulated export failure')

    monkeypatch.setattr(detect, 'summarize_detection_batch', _boom)
    with pytest.raises(RuntimeError, match='simulated export failure'):
        detect.export_detection_results(
            scored, descriptor, batch_id='batch_fail_01', source_namespace='ns1',
            input_source_identity='x', input_sha256='E' * 64, output_dir=tmp_path / 'det', project_root=tmp_path
        )
    fdir = tmp_path / 'det' / 'synthetic' / 'batch_fail_01'
    st = json.loads((fdir / 'execution_status.json').read_text(encoding='utf-8'))
    assert st['status'] == 'FAILED'
    assert not (fdir / 'batch_manifest.json').exists()


def test_detect_cli_help_and_legacy_out_compat(tmp_path):
    repo_root = Path(__file__).resolve().parent.parent
    help_proc = subprocess.run(
        [sys.executable, '-m', 'threat_detection.detect', '--help'],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=True,
    )
    assert '--model-profile' in help_proc.stdout
    assert '--source-namespace' in help_proc.stdout

    syn_df = generate(seed=10, episodes=20, rows_per_episode=15)
    legacy_train(syn_df, 'synthetic', model_dir=tmp_path / 'm', report_dir=tmp_path / 'r', trees=8)
    in_csv = tmp_path / 'in.csv'
    syn_df.drop(columns=['label', 'scenario']).head(10).to_csv(in_csv, index=False)
    out_csv = tmp_path / 'out.csv'
    proc = subprocess.run(
        [
            sys.executable, '-m', 'threat_detection.detect',
            '--mode', 'synthetic', '--model-profile', 'legacy_v1',
            '--model-dir', str(tmp_path / 'm'), '--input', str(in_csv), '--out', str(out_csv),
        ],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=True,
    )
    assert out_csv.is_file()
    assert '10 records' in proc.stdout


def test_rev070_rev071_rev074_output_subdir_redirection_root_files_and_descriptor_checks(tmp_path):
    bundle, descriptor = _make_v2_bundle(threshold=0.5)
    batch = generate(seed=4, episodes=1, rows_per_episode=5).drop(columns=['label', 'scenario'])
    scored = detect.score_records(batch, bundle, source_namespace='ns1')

    # REV-074: bool threshold inside bundle rejected before float conversion
    with pytest.raises(ValueError, match='threshold'):
        detect.score_records(batch, dict(bundle, threshold=True), source_namespace='ns1')

    # REV-074: descriptor / scored_records mismatch rejected on export
    with pytest.raises(ValueError, match='disagrees'):
        detect.export_detection_results(
            scored, dict(descriptor, run_id='wrong_run_id'),
            batch_id='batch_mismatch', source_namespace='ns1',
            input_source_identity='x', input_sha256='A' * 64,
            output_dir=tmp_path / 'det', project_root=tmp_path,
        )

    # REV-071: Root project files & protected directories rejected
    repo_root = Path(__file__).resolve().parent.parent
    for root_target in (
        repo_root / 'README.md',
        repo_root / 'SECURITY.md',
        repo_root / 'CONTRIBUTING.md',
        repo_root / 'app.py',
        repo_root / 'requirements.txt',
        repo_root / 'requirements-dev.txt',
        repo_root / '.gitignore',
        repo_root / '.github' / 'workflows' / 'ci.yml',
        repo_root / '.streamlit' / 'config.toml',
        repo_root / 'outputs' / 'bad_direct.csv',
    ):
        with pytest.raises(ValueError):
            detect._validate_output_target(root_target, label='out', root=repo_root)

    # REV-070: Subdirectory symlink or Windows NTFS junction redirection rejected before writing
    iso_root = tmp_path / 'iso_repo'
    det_base = iso_root / 'outputs' / 'detection'
    prot_dir = iso_root / 'protected'
    det_base.mkdir(parents=True)
    prot_dir.mkdir(parents=True)
    syn_link = det_base / 'synthetic'

    created_link = False
    try:
        syn_link.symlink_to(prot_dir, target_is_directory=True)
        created_link = True
    except OSError:
        if sys.platform == 'win32':
            res_mk = subprocess.run(
                ['cmd', '/c', 'mklink', '/J', str(syn_link), str(prot_dir)],
                capture_output=True, text=True,
            )
            created_link = (res_mk.returncode == 0)

    if created_link:
        with pytest.raises(ValueError, match='symlink/reparse'):
            detect.export_detection_results(
                scored, descriptor, batch_id='batch_redirect_01', source_namespace='ns1',
                input_source_identity='x', input_sha256='A' * 64,
                output_dir=det_base, project_root=iso_root,
            )
        assert not (prot_dir / 'batch_redirect_01').exists()
