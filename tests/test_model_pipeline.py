"""Unit tests for versioned scikit-learn model pipelines and schema-v2 artifacts."""
from __future__ import annotations

import joblib
import numpy as np
import pandas as pd
import pytest

from threat_detection.feature_engineering import (
    BASELINE_FEATURE_VERSION,
    ENGINEERED_FEATURE_VERSION,
    ENGINEERED_FEATURES,
    get_feature_names,
)
from threat_detection.model_pipeline import (
    ARTIFACT_SCHEMA_VERSION,
    FeatureVersionTransformer,
    MODEL_FAMILY_DUMMY,
    MODEL_FAMILY_EXTRA_TREES,
    MODEL_FAMILY_HIST_GBM,
    MODEL_FAMILY_LOGISTIC,
    MODEL_FAMILY_RANDOM_FOREST,
    SUPPORTED_MODEL_FAMILIES,
    build_model_pipeline,
    get_feature_preprocessing_spec,
    get_positive_class_index,
    load_experiment_artifact,
    load_frozen_selection,
    predict_positive_scores,
    save_experiment_artifact,
)
from threat_detection.schema import FEATURES


def _sample_flow_df(rows: int = 24) -> tuple[pd.DataFrame, np.ndarray]:
    rng = np.random.default_rng(7)
    data = {
        'dur': rng.uniform(0.0, 5.0, size=rows),
        'spkts': rng.integers(1, 200, size=rows),
        'dpkts': rng.integers(0, 150, size=rows),
        'sbytes': rng.integers(64, 50000, size=rows),
        'dbytes': rng.integers(0, 40000, size=rows),
        'proto': rng.choice(['tcp', 'udp', 'icmp'], size=rows),
        'service': rng.choice(['http', 'dns', '-'], size=rows),
        'state': rng.choice(['FIN', 'CON', 'INT'], size=rows),
    }
    y = np.array([i % 2 for i in range(rows)], dtype=int)
    # Give label=1 systematically larger sbytes/spkts so classifiers learn signal cleanly
    df = pd.DataFrame(data)
    df.loc[y == 1, 'sbytes'] = df.loc[y == 1, 'sbytes'] + 25000
    df.loc[y == 1, 'spkts'] = df.loc[y == 1, 'spkts'] + 50
    return df, y


def test_feature_version_transformer_baseline_and_engineered_without_mutation(tmp_path):
    df, _ = _sample_flow_df(12)
    snapshot = df.copy(deep=True)

    tr_v1 = FeatureVersionTransformer(BASELINE_FEATURE_VERSION).fit(df)
    out_v1 = tr_v1.transform(df)
    assert list(out_v1.columns) == FEATURES
    assert list(tr_v1.get_feature_names_out()) == FEATURES

    tr_v2 = FeatureVersionTransformer(ENGINEERED_FEATURE_VERSION).fit(df)
    out_v2 = tr_v2.transform(df)
    assert list(out_v2.columns) == ENGINEERED_FEATURES
    assert list(tr_v2.get_feature_names_out()) == ENGINEERED_FEATURES

    # Must survive joblib serialization and restore cleanly
    p = tmp_path / 'fv.joblib'
    joblib.dump(tr_v2, p)
    loaded = joblib.load(p)
    pd.testing.assert_frame_equal(loaded.transform(df), out_v2)
    pd.testing.assert_frame_equal(df, snapshot)


def test_feature_version_transformer_validation_errors():
    df, _ = _sample_flow_df(4)
    with pytest.raises(ValueError, match='Unsupported feature version'):
        FeatureVersionTransformer('bad_v99').fit(df)
    with pytest.raises(ValueError, match='non-empty pandas DataFrame'):
        FeatureVersionTransformer(BASELINE_FEATURE_VERSION).fit(df.iloc[0:0])


def test_engineered_preprocessing_prevents_double_log1p():
    spec = get_feature_preprocessing_spec(ENGINEERED_FEATURE_VERSION)
    assert spec['double_log1p_prevented'] is True
    assert 'log_packet_rate' in spec['scale_only_no_log1p']
    assert 'log_byte_rate' in spec['scale_only_no_log1p']
    assert 'source_packet_share' in spec['scale_only_no_log1p']
    assert 'source_byte_share' in spec['scale_only_no_log1p']
    assert 'log_packet_rate' not in spec['raw_log1p_scale'] + spec['derived_log1p_scale']
    assert 'log_byte_rate' not in spec['raw_log1p_scale'] + spec['derived_log1p_scale']
    assert spec['passthrough_binary'] == ['zero_duration']

    df, y = _sample_flow_df(16)
    pipe = build_model_pipeline(
        feature_version=ENGINEERED_FEATURE_VERSION,
        model_family=MODEL_FAMILY_LOGISTIC,
        seed=42,
    ).fit(df, y)
    ct = pipe.named_steps['preprocess']
    trans_names = {name: trans for name, trans, _ in ct.transformers_}
    orig_trans_names = {name: trans for name, trans, _ in ct.transformers}
    assert 'log1p' in trans_names['num_log1p'].named_steps
    assert 'log1p' not in trans_names['num_scale_only'].named_steps
    assert orig_trans_names['num_binary'] == 'passthrough'
    assert getattr(trans_names['num_binary'], 'func', 'unexpected') is None

    # Check single scaling (mean/std only, zero second log1p) on log_packet_rate column
    x_eng = pipe.named_steps['features'].transform(df)
    scale_only_scaler = ct.named_transformers_['num_scale_only'].named_steps['scale']
    col_idx = spec['scale_only_no_log1p'].index('log_packet_rate')
    raw_col = x_eng['log_packet_rate'].to_numpy(dtype=np.float64)
    expected_scaled = (raw_col - scale_only_scaler.mean_[col_idx]) / scale_only_scaler.scale_[col_idx]
    transformed_matrix = ct.transform(x_eng)
    # Transform matrix column offset: num_log1p (9 cols) + col_idx
    if hasattr(transformed_matrix, 'toarray'):
        transformed_matrix = transformed_matrix.toarray()
    np.testing.assert_allclose(transformed_matrix[:, 9 + col_idx], expected_scaled, atol=1e-12)


@pytest.mark.parametrize('feature_version', [BASELINE_FEATURE_VERSION, ENGINEERED_FEATURE_VERSION])
@pytest.mark.parametrize('model_family', SUPPORTED_MODEL_FAMILIES)
def test_all_model_families_fit_and_predict(feature_version, model_family):
    df, y = _sample_flow_df(32)
    pipe = build_model_pipeline(
        feature_version=feature_version,
        model_family=model_family,
        seed=42,
        trees=10,
        n_jobs=1,
    )
    pipe.fit(df, y)
    scores = predict_positive_scores(pipe, df)
    assert scores.shape == (len(df),)
    assert np.all(np.isfinite(scores))
    assert np.all((scores >= 0.0) & (scores <= 1.0))


def test_positive_class_index_handles_reversed_classes_and_rejects_invalid():
    class _ReversedMock:
        classes_ = np.array([1, 0])

        def predict_proba(self, x):
            return np.column_stack([np.full(len(x), 0.8), np.full(len(x), 0.2)])

    assert get_positive_class_index(_ReversedMock()) == 0
    scores = predict_positive_scores(_ReversedMock(), pd.DataFrame({'a': [1, 2]}))
    np.testing.assert_allclose(scores, [0.8, 0.8])

    class _MissingOne:
        classes_ = np.array([0, 2])

    with pytest.raises(ValueError, match='subset of'):
        get_positive_class_index(_MissingOne())


def test_schema_v2_artifact_roundtrip_and_strict_validation(tmp_path):
    df, y = _sample_flow_df(20)
    pipe = build_model_pipeline(
        feature_version=ENGINEERED_FEATURE_VERSION,
        model_family=MODEL_FAMILY_HIST_GBM,
        seed=42,
        hyperparameters={'max_iter': 10, 'min_samples_leaf': 2},
    ).fit(df, y)

    artifact_path = tmp_path / 'exp' / 'model.joblib'
    save_experiment_artifact(
        artifact_path,
        model=pipe,
        mode='synthetic',
        feature_version=ENGINEERED_FEATURE_VERSION,
        model_family=MODEL_FAMILY_HIST_GBM,
        experiment_id='exp_test_01',
        threshold=0.45,
        precision_target_met=True,
        run_id='abcd1234abcd1234',
        seed=42,
        hyperparameters={'max_iter': 10, 'min_samples_leaf': 2},
    )
    loaded = load_experiment_artifact(artifact_path, expected_mode='synthetic')
    assert loaded['artifact_schema_version'] == ARTIFACT_SCHEMA_VERSION
    assert loaded['feature_version'] == ENGINEERED_FEATURE_VERSION
    assert loaded['features'] == get_feature_names(ENGINEERED_FEATURE_VERSION)

    # Corrupted schema version rejected
    bad_ver_path = tmp_path / 'bad_ver.joblib'
    bad = dict(loaded, artifact_schema_version=1)
    joblib.dump(bad, bad_ver_path)
    with pytest.raises(ValueError, match='artifact_schema_version'):
        load_experiment_artifact(bad_ver_path)

    # Mismatched mode rejected
    with pytest.raises(ValueError, match='does not match expected'):
        load_experiment_artifact(artifact_path, expected_mode='unsw')

    # Corrupted sklearn version rejected
    bad_sk_path = tmp_path / 'bad_sk.joblib'
    joblib.dump(dict(loaded, sklearn_version='0.0.0-fake'), bad_sk_path)
    with pytest.raises(ValueError, match='sklearn_version'):
        load_experiment_artifact(bad_sk_path)


def test_rev052_strict_semantic_validation_rejects_mismatched_classifier_spec_bool_and_checksum(tmp_path):
    import hashlib
    import json
    from threat_detection.detect import load_model as load_legacy_v1_model
    from threat_detection.simulate import generate
    from threat_detection.train import train as legacy_train

    df, y = _sample_flow_df(20)
    rf_pipe = build_model_pipeline(
        feature_version=ENGINEERED_FEATURE_VERSION,
        model_family=MODEL_FAMILY_RANDOM_FOREST,
        seed=42,
        trees=8,
        n_jobs=1,
    ).fit(df, y)

    valid_path = tmp_path / 'valid_rf.joblib'
    save_experiment_artifact(
        valid_path,
        model=rf_pipe,
        mode='synthetic',
        feature_version=ENGINEERED_FEATURE_VERSION,
        model_family=MODEL_FAMILY_RANDOM_FOREST,
        experiment_id='exp_rf_v2',
        threshold=0.45,
        precision_target_met=True,
        run_id='1111222233334444',
        seed=42,
        hyperparameters={'n_estimators': 8},
    )
    valid_bundle = load_experiment_artifact(valid_path, expected_mode='synthetic')

    # 1. Existing artifact overwrite refused (bytes remain untouched)
    orig_bytes = valid_path.read_bytes()
    with pytest.raises(FileExistsError, match='overwrite'):
        save_experiment_artifact(
            valid_path,
            model=rf_pipe,
            mode='synthetic',
            feature_version=ENGINEERED_FEATURE_VERSION,
            model_family=MODEL_FAMILY_RANDOM_FOREST,
            experiment_id='exp_rf_v2',
            threshold=0.50,
            precision_target_met=True,
            run_id='1111222233334444',
            seed=42,
            hyperparameters={'n_estimators': 8},
        )
    assert valid_path.read_bytes() == orig_bytes

    # 2. Mismatched classifier metadata (model_family='logistic_regression' with RandomForest model) rejected
    tamper_cls = tmp_path / 'tamper_cls.joblib'
    joblib.dump(dict(valid_bundle, model_family='logistic_regression', name='logistic_regression'), tamper_cls)
    with pytest.raises(ValueError, match='requires LogisticRegression'):
        load_experiment_artifact(tamper_cls)

    # 3. Empty or wrong preprocessing_spec rejected
    tamper_spec = tmp_path / 'tamper_spec.joblib'
    joblib.dump(dict(valid_bundle, preprocessing_spec={}), tamper_spec)
    with pytest.raises(ValueError, match='preprocessing_spec'):
        load_experiment_artifact(tamper_spec)

    # 4. Boolean threshold rejected
    tamper_bool = tmp_path / 'tamper_bool.joblib'
    joblib.dump(dict(valid_bundle, threshold=True), tamper_bool)
    with pytest.raises(ValueError, match='boolean threshold'):
        load_experiment_artifact(tamper_bool)

    # 5. Out-of-range threshold rejected
    tamper_rng = tmp_path / 'tamper_rng.joblib'
    joblib.dump(dict(valid_bundle, threshold=1.25), tamper_rng)
    with pytest.raises(ValueError, match='Threshold'):
        load_experiment_artifact(tamper_rng)

    # 6. FeatureVersionTransformer mismatch inside pipeline rejected
    bad_fvt_pipe = build_model_pipeline(
        feature_version=BASELINE_FEATURE_VERSION,
        model_family=MODEL_FAMILY_RANDOM_FOREST,
        seed=42,
        trees=8,
        n_jobs=1,
    ).fit(df, y)
    tamper_fvt = tmp_path / 'tamper_fvt.joblib'
    joblib.dump(dict(valid_bundle, model=bad_fvt_pipe), tamper_fvt)
    with pytest.raises(ValueError, match='FeatureVersionTransformer version'):
        load_experiment_artifact(tamper_fvt)

    # 7. Unfitted pipeline rejected
    unfit_pipe = build_model_pipeline(feature_version=ENGINEERED_FEATURE_VERSION, model_family=MODEL_FAMILY_RANDOM_FOREST)
    tamper_unfit = tmp_path / 'tamper_unfit.joblib'
    joblib.dump(dict(valid_bundle, model=unfit_pipe), tamper_unfit)
    with pytest.raises(ValueError, match='not fitted'):
        load_experiment_artifact(tamper_unfit)

    # 8. Invalid classes_ ([0, 2]) rejected
    bad_cls_pipe = build_model_pipeline(feature_version=ENGINEERED_FEATURE_VERSION, model_family=MODEL_FAMILY_RANDOM_FOREST, seed=42, trees=8, n_jobs=1).fit(df, y)
    bad_cls_pipe.named_steps['classifier'].classes_ = np.array([0, 2])
    tamper_cls_lbl = tmp_path / 'tamper_cls_lbl.joblib'
    joblib.dump(dict(valid_bundle, model=bad_cls_pipe), tamper_cls_lbl)
    with pytest.raises(ValueError, match='subset of'):
        load_experiment_artifact(tamper_cls_lbl)

    # 9. Wrong pre-load SHA-256 rejected BEFORE loading
    with pytest.raises(ValueError, match='SHA-256 mismatch'):
        load_experiment_artifact(valid_path, expected_sha256='0' * 64)

    # 10. Frozen selection manifest loader catches threshold / run_id / checksum mismatch
    valid_sha = hashlib.sha256(orig_bytes).hexdigest().upper()
    art_sub = tmp_path / 'outputs' / 'experiments' / 'synthetic' / 'exp_rf_v2' / 'model.joblib'
    art_sub.parent.mkdir(parents=True)
    art_sub.write_bytes(orig_bytes)
    man_file = tmp_path / 'frozen.json'
    base_man = {
        'mode': 'synthetic',
        'selected_experiment_id': 'exp_rf_v2',
        'model_family': 'random_forest',
        'feature_version': ENGINEERED_FEATURE_VERSION,
        'run_id': '1111222233334444',
        'threshold': 0.45,
        'artifact_path': 'outputs/experiments/synthetic/exp_rf_v2/model.joblib',
        'artifact_sha256': valid_sha,
        'final_evaluation_status': 'NOT PERFORMED',
    }
    man_file.write_text(json.dumps(base_man), encoding='utf-8')
    _, ok_b = load_frozen_selection(
        man_file,
        project_root=tmp_path,
        expected_mode='synthetic',
        verify_metrics_report=False,
        strict_task006=False,
    )
    assert ok_b['run_id'] == '1111222233334444'

    man_file.write_text(json.dumps(dict(base_man, threshold=0.99)), encoding='utf-8')
    with pytest.raises(ValueError, match='threshold disagrees'):
        load_frozen_selection(man_file, project_root=tmp_path, verify_metrics_report=False, strict_task006=False)

    man_file.write_text(json.dumps(dict(base_man, run_id='wrongrunid123456')), encoding='utf-8')
    with pytest.raises(ValueError, match='run_id disagrees'):
        load_frozen_selection(man_file, project_root=tmp_path, verify_metrics_report=False, strict_task006=False)

    # 11. Legacy schema-v1 operational bundle compatibility preserved
    syn_df = generate(seed=42, episodes=20, rows_per_episode=15)
    legacy_train(syn_df, 'synthetic', model_dir=tmp_path / 'leg_m', report_dir=tmp_path / 'leg_r', trees=8)
    leg_b = load_legacy_v1_model('synthetic', model_dir=tmp_path / 'leg_m')
    assert leg_b['mode'] == 'synthetic'


def test_rev059_rev060_rev061_strict_preflight_frozen_validation_and_preprocessing_guards(tmp_path, monkeypatch):
    import hashlib
    import json
    from sklearn.preprocessing import FunctionTransformer

    df, y = _sample_flow_df(24)
    rf_pipe = build_model_pipeline(
        feature_version=ENGINEERED_FEATURE_VERSION,
        model_family=MODEL_FAMILY_RANDOM_FOREST,
        seed=42,
        trees=120,
        n_jobs=1,
    ).fit(df, y)

    exp_dir = tmp_path / 'outputs' / 'experiments' / 'synthetic' / 'exp_05_random_forest__engineered_v2'
    art_path = exp_dir / 'model.joblib'
    save_experiment_artifact(
        art_path,
        model=rf_pipe,
        mode='synthetic',
        feature_version=ENGINEERED_FEATURE_VERSION,
        model_family=MODEL_FAMILY_RANDOM_FOREST,
        experiment_id='exp_05_random_forest__engineered_v2',
        threshold=0.45,
        precision_target_met=True,
        run_id='run1234567890abcd',
        seed=42,
        hyperparameters=rf_pipe.named_steps['classifier'].get_params(),
    )
    raw_bytes = art_path.read_bytes()
    art_sha = hashlib.sha256(raw_bytes).hexdigest().upper()
    art_size = len(raw_bytes)

    cfg_path = exp_dir / 'experiment_config.json'
    cfg_path.write_text(
        json.dumps({
            'mode': 'synthetic',
            'experiment_id': 'exp_05_random_forest__engineered_v2',
            'model_family': 'random_forest',
            'feature_version': 'engineered_v2',
            'run_id': 'run1234567890abcd',
            'hyperparameters': rf_pipe.named_steps['classifier'].get_params(),
        }),
        encoding='utf-8',
    )
    val_metrics = {
        'average_precision': 0.80, 'roc_auc': 0.85, 'f2': 0.75, 'f1': 0.70,
        'precision': 0.72, 'recall': 0.78, 'tn': 10, 'fp': 2, 'fn': 2, 'tp': 10, 'rows': 24,
    }
    met_path = exp_dir / 'validation_metrics.json'
    met_path.write_text(json.dumps({'validation': val_metrics}), encoding='utf-8')

    strict_man = {
        'manifest_schema_version': 2,
        'selection_policy_id': 'approved_primary_protocol_v1',
        'mode': 'synthetic',
        'candidate_role': 'PRIMARY_CANDIDATE',
        'selected_experiment_id': 'exp_05_random_forest__engineered_v2',
        'model_family': 'random_forest',
        'feature_version': 'engineered_v2',
        'run_id': 'run1234567890abcd',
        'artifact_schema_version': 2,
        'artifact_path': 'outputs/experiments/synthetic/exp_05_random_forest__engineered_v2/model.joblib',
        'artifact_sha256': art_sha,
        'artifact_size_bytes': art_size,
        'threshold': 0.45,
        'precision_target_met': True,
        'validation_metrics': val_metrics,
        'source_dataset_sha256': 'S' * 64,
        'train_partition_fingerprint': 'T' * 64,
        'validation_partition_fingerprint': 'V' * 64,
        'combined_development_partition_fingerprint': 'C' * 16,
        'original_experiment_config_path': 'outputs/experiments/synthetic/exp_05_random_forest__engineered_v2/experiment_config.json',
        'validation_metrics_path': 'outputs/experiments/synthetic/exp_05_random_forest__engineered_v2/validation_metrics.json',
        'final_evaluation_status': 'NOT PERFORMED',
    }
    man_file = tmp_path / 'task005_primary.json'
    man_file.write_text(json.dumps(strict_man), encoding='utf-8')

    # Passes full strict validation
    m_ok, _ = load_frozen_selection(man_file, project_root=tmp_path, expected_mode='synthetic')
    assert m_ok['run_id'] == 'run1234567890abcd'

    # REV-059: reject invalid schema, policy, role, status, traversal, missing referenced metric keys
    bad_cases = [
        (dict(strict_man, manifest_schema_version=None), 'manifest_schema_version'),
        (dict(strict_man, manifest_schema_version=1), 'manifest_schema_version'),
        (dict(strict_man, selection_policy_id='bad_policy'), 'selection_policy_id'),
        (dict(strict_man, candidate_role='EXPLORATORY_CANDIDATE'), 'PRIMARY_CANDIDATE'),
        (dict(strict_man, final_evaluation_status='COMPLETED'), 'NOT PERFORMED'),
        (dict(strict_man, artifact_path='../outside/model.joblib'), 'Unsafe path'),
    ]
    for bad_m, match_pat in bad_cases:
        man_file.write_text(json.dumps(bad_m), encoding='utf-8')
        with pytest.raises(ValueError, match=match_pat):
            load_frozen_selection(man_file, project_root=tmp_path, expected_mode='synthetic')

    # Missing required referenced metric key must NOT be silently skipped
    man_file.write_text(json.dumps(strict_man), encoding='utf-8')
    bad_val = dict(val_metrics)
    bad_val.pop('roc_auc')
    met_path.write_text(json.dumps({'validation': bad_val}), encoding='utf-8')
    with pytest.raises(ValueError, match='missing required key'):
        load_frozen_selection(man_file, project_root=tmp_path, expected_mode='synthetic')
    met_path.write_text(json.dumps({'validation': val_metrics}), encoding='utf-8')

    # REV-061: mismatching content MUST reject BEFORE joblib.load() is ever invoked
    def _boom_load(*args, **kwargs):
        raise AssertionError('joblib.load() was invoked despite SHA-256 mismatch!')

    with monkeypatch.context() as mp:
        mp.setattr(joblib, 'load', _boom_load)
        with pytest.raises(ValueError, match='SHA-256 mismatch'):
            load_experiment_artifact(art_path, expected_sha256='0' * 64)

    # REV-060: detect bad numerical func, categorical encoder, binary passthrough, remainder='passthrough', hyperparameter mismatch
    loaded_b = load_experiment_artifact(art_path, expected_mode='synthetic')

    # Wrong log1p func (np.sqrt instead of np.log1p)
    bad_num_pipe = build_model_pipeline(feature_version=ENGINEERED_FEATURE_VERSION, model_family=MODEL_FAMILY_RANDOM_FOREST, seed=42, trees=120, n_jobs=1).fit(df, y)
    bad_num_pipe.named_steps['preprocess'].named_transformers_['num_log1p'].named_steps['log1p'].func = np.sqrt
    p1 = tmp_path / 'bad_num.joblib'
    joblib.dump(dict(loaded_b, model=bad_num_pipe), p1)
    with pytest.raises(ValueError, match='numpy.log1p'):
        load_experiment_artifact(p1)

    # Wrong categorical handle_unknown
    bad_cat_pipe = build_model_pipeline(feature_version=ENGINEERED_FEATURE_VERSION, model_family=MODEL_FAMILY_RANDOM_FOREST, seed=42, trees=120, n_jobs=1).fit(df, y)
    bad_cat_pipe.named_steps['preprocess'].named_transformers_['cat'].handle_unknown = 'error'
    p2 = tmp_path / 'bad_cat.joblib'
    joblib.dump(dict(loaded_b, model=bad_cat_pipe), p2)
    with pytest.raises(ValueError, match='OneHotEncoder'):
        load_experiment_artifact(p2)

    # Non-passthrough binary transformer
    bad_bin_pipe = build_model_pipeline(feature_version=ENGINEERED_FEATURE_VERSION, model_family=MODEL_FAMILY_RANDOM_FOREST, seed=42, trees=120, n_jobs=1).fit(df, y)
    bad_bin_pipe.named_steps['preprocess'].named_transformers_['num_binary'].func = np.log1p
    p3 = tmp_path / 'bad_bin.joblib'
    joblib.dump(dict(loaded_b, model=bad_bin_pipe), p3)
    with pytest.raises(ValueError, match='passthrough'):
        load_experiment_artifact(p3)

    # Unexpected remainder
    bad_rem_pipe = build_model_pipeline(feature_version=ENGINEERED_FEATURE_VERSION, model_family=MODEL_FAMILY_RANDOM_FOREST, seed=42, trees=120, n_jobs=1).fit(df, y)
    bad_rem_pipe.named_steps['preprocess'].remainder = 'passthrough'
    p4 = tmp_path / 'bad_rem.joblib'
    joblib.dump(dict(loaded_b, model=bad_rem_pipe), p4)
    with pytest.raises(ValueError, match='remainder'):
        load_experiment_artifact(p4)

    # Hyperparameter mismatch
    p5 = tmp_path / 'bad_hp.joblib'
    bad_hp = dict(loaded_b['hyperparameters'], n_estimators=999)
    joblib.dump(dict(loaded_b, hyperparameters=bad_hp), p5)
    with pytest.raises(ValueError, match='hyperparameter mismatch'):
        load_experiment_artifact(p5)

    # Section 11: manifest escaping project_root & manifest SHA-256 mismatch rejected BEFORE parsing
    outside_man = tmp_path.parent / f'outside_{tmp_path.name}.json'
    outside_man.write_text('{bad', encoding='utf-8')
    try:
        with pytest.raises(ValueError, match='escapes project root'):
            load_frozen_selection(outside_man, project_root=tmp_path, expected_mode='synthetic')
    finally:
        if outside_man.exists():
            outside_man.unlink()

    with pytest.raises(ValueError, match='manifest SHA-256 mismatch'):
        load_frozen_selection(
            man_file,
            project_root=tmp_path,
            expected_mode='synthetic',
            expected_manifest_sha256='0' * 64,
        )
