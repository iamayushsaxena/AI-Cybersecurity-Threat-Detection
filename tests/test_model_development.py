"""Unit and regression tests for immutable, leak-free development experiments and primary/exploratory selection."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import numpy as np
import pandas as pd
import pytest

from threat_detection.feature_engineering import (
    BASELINE_FEATURE_VERSION,
    ENGINEERED_FEATURE_VERSION,
)
from threat_detection.model_development import (
    CandidateSpec,
    OFFICIAL_UNSW_TESTING_SHA256,
    choose_validation_threshold,
    choose_validation_threshold_details,
    compute_configuration_fingerprint,
    freeze_primary_selection,
    get_default_experiment_grid,
    get_primary_experiment_grid,
    load_development_source_frame,
    prepare_development_partitions,
    run_development_experiments,
    select_best_candidate,
    select_exploratory_champion,
    select_primary_candidate,
)
from threat_detection.model_pipeline import (
    EXPLORATORY_CANDIDATE,
    MODEL_FAMILY_DUMMY,
    MODEL_FAMILY_EXTRA_TREES,
    MODEL_FAMILY_HIST_GBM,
    MODEL_FAMILY_LOGISTIC,
    MODEL_FAMILY_RANDOM_FOREST,
    PRIMARY_CANDIDATE,
    PRIMARY_MODEL_FAMILIES,
    REFERENCE_BASELINE,
    load_experiment_artifact,
    validate_safe_identifier,
)
from threat_detection.simulate import generate
from threat_detection.train import hashes


def _valid_candidate(
    exp_id: str,
    family: str,
    feat_ver: str,
    ap: float,
    f2: float = 0.70,
    roc_auc: float = 0.85,
    eligible: bool = True,
    role: str | None = None,
    status: str = 'COMPLETED',
) -> dict:
    return {
        'experiment_id': exp_id,
        'run_id': 'abcd1234abcd1234',
        'model_family': family,
        'feature_version': feat_ver,
        'eligible_for_selection': eligible,
        'candidate_role': role or (
            REFERENCE_BASELINE if family == MODEL_FAMILY_DUMMY
            else PRIMARY_CANDIDATE if family in PRIMARY_MODEL_FAMILIES
            else EXPLORATORY_CANDIDATE
        ),
        'status': status,
        'validation': {
            'average_precision': ap,
            'f2': f2,
            'f1': 0.77,
            'precision': 0.75,
            'recall': 0.80,
            'roc_auc': roc_auc,
            'accuracy': 0.80,
            'false_positive_rate': 0.15,
            'prevalence': 0.50,
            'threshold': 0.50,
            'precision_target_met': True,
            'tn': 42,
            'fp': 8,
            'fn': 12,
            'tp': 38,
            'rows': 100,
        },
    }


def test_rev048_primary_grid_excludes_exploratory_by_default():
    primary_grid = get_default_experiment_grid(include_exploratory=False)
    assert primary_grid == get_primary_experiment_grid()
    fams = {c.model_family for c in primary_grid}
    assert fams == {MODEL_FAMILY_DUMMY, MODEL_FAMILY_LOGISTIC, MODEL_FAMILY_RANDOM_FOREST}
    expanded_grid = get_default_experiment_grid(include_exploratory=True)
    assert {c.model_family for c in expanded_grid} == {
        MODEL_FAMILY_DUMMY,
        MODEL_FAMILY_LOGISTIC,
        MODEL_FAMILY_RANDOM_FOREST,
        MODEL_FAMILY_EXTRA_TREES,
        MODEL_FAMILY_HIST_GBM,
    }


@pytest.mark.local_artifacts
def test_refuses_held_out_testing_set_path(tmp_path):
    fake_test_csv = tmp_path / 'UNSW_NB15_testing-set.csv'
    fake_test_csv.write_text('dur,spkts,dpkts,sbytes,dbytes,proto,service,state,label\n0.1,1,1,60,60,tcp,http,FIN,0\n', encoding='utf-8')
    with pytest.raises(ValueError, match='held-out testing dataset'):
        load_development_source_frame('unsw', train_path=fake_test_csv)


def test_rev050_public_provenance_fixture_checks_and_renamed_held_out_rejection(tmp_path):
    # Construct complete UNSW-like fixture CSV
    rows_csv = (
        'id,dur,spkts,dpkts,sbytes,dbytes,proto,service,state,attack_cat,label\n'
        + ''.join(
            f'{i},0.{i+1},{2+i},1,{100+i*10},50,tcp,http,FIN,Normal,{i % 2}\n'
            for i in range(1, 21)
        )
    )
    train_bytes = rows_csv.encode('utf-8')
    train_sha = hashlib.sha256(train_bytes).hexdigest().upper()
    test_bytes = b'id,dur,spkts,dpkts,sbytes,dbytes,proto,service,state,attack_cat,label\n99,0.5,2,1,200,80,tcp,http,FIN,Generic,1\n'
    test_sha = hashlib.sha256(test_bytes).hexdigest().upper()

    raw_dir = tmp_path / 'data' / 'raw'
    raw_dir.mkdir(parents=True)
    tr_csv = raw_dir / 'UNSW_NB15_training-set.csv'
    tr_csv.write_bytes(train_bytes)
    renamed_test = raw_dir / 'renamed_safe_looking.csv'
    renamed_test.write_bytes(test_bytes)
    real_test_csv = raw_dir / 'UNSW_NB15_testing-set.csv'
    real_test_csv.write_bytes(test_bytes)

    man_path = raw_dir / 'unsw_acquisition_manifest.json'
    man_doc = {
        'files': {
            'training': {
                'local_mapped_filename': 'data/raw/UNSW_NB15_training-set.csv',
                'expected_sha256': train_sha,
                'recorded_size_bytes': len(train_bytes),
                'expected_rows': 20,
            },
            'testing': {
                'local_mapped_filename': 'data/raw/UNSW_NB15_testing-set.csv',
                'expected_sha256': test_sha,
                'recorded_size_bytes': len(test_bytes),
                'expected_rows': 1,
            },
        }
    }
    man_path.write_text(json.dumps(man_doc), encoding='utf-8')

    # 1. Silent manifest hash replacement rejected unless allow_artificial_fixture=True
    with pytest.raises(ValueError, match='refusing silent manifest hash replacement'):
        load_development_source_frame('unsw', project_root=tmp_path, allow_artificial_fixture=False)

    # 2. Artificial fixture succeeds with explicit is_verified_public_benchmark=False
    df_ok, meta_ok = load_development_source_frame('unsw', project_root=tmp_path, allow_artificial_fixture=True)
    assert len(df_ok) == 20
    assert meta_ok['is_verified_public_benchmark'] is False
    assert meta_ok['source_sha256'] == train_sha

    # 3. Renamed held-out test CSV rejected regardless of filename!
    with pytest.raises(ValueError, match='held-out testing dataset content'):
        load_development_source_frame(
            'unsw',
            project_root=tmp_path,
            train_path=renamed_test,
            allow_artificial_fixture=True,
        )

    # 4. Unverified arbitrary train_path override rejected
    other_csv = raw_dir / 'other.csv'
    other_csv.write_text(rows_csv.replace('Normal', 'Fuzzers'), encoding='utf-8')
    with pytest.raises(ValueError, match='SHA-256 verification failed'):
        load_development_source_frame(
            'unsw',
            project_root=tmp_path,
            train_path=other_csv,
            allow_artificial_fixture=True,
        )

    # 5. Size and row-count mismatches rejected
    bad_man_row = json.loads(json.dumps(man_doc))
    bad_man_row['files']['training']['expected_rows'] = 99
    man_path.write_text(json.dumps(bad_man_row), encoding='utf-8')
    with pytest.raises(ValueError, match='row-count verification failed'):
        load_development_source_frame('unsw', project_root=tmp_path, allow_artificial_fixture=True)

    bad_man_sz = json.loads(json.dumps(man_doc))
    bad_man_sz['files']['training']['recorded_size_bytes'] = 123
    man_path.write_text(json.dumps(bad_man_sz), encoding='utf-8')
    with pytest.raises(ValueError, match='byte-size verification failed'):
        load_development_source_frame('unsw', project_root=tmp_path, allow_artificial_fixture=True)

    # 6. Malformed or missing manifest rejected
    man_path.write_text('{"bad": 1}', encoding='utf-8')
    with pytest.raises(ValueError, match='Malformed UNSW acquisition manifest'):
        load_development_source_frame('unsw', project_root=tmp_path, allow_artificial_fixture=True)
    man_path.unlink()
    with pytest.raises(FileNotFoundError, match='manifest missing'):
        load_development_source_frame('unsw', project_root=tmp_path, allow_artificial_fixture=True)


def test_synthetic_and_unsw_development_partitions_accurate_holdout_reporting():
    synth_df = generate(seed=42, episodes=50, rows_per_episode=20)
    tr_s, va_s, info_s = prepare_development_partitions(synth_df, 'synthetic', seed=42)
    assert info_s['complete_source_file_loaded'] is True
    assert info_s['historical_held_out_rows_in_source'] == 200
    assert info_s['historical_held_out_rows_excluded_before_fitting'] == 200
    assert info_s['held_out_rows_used_for_fitting'] is False
    assert info_s['held_out_rows_used_for_threshold_selection'] is False
    assert info_s['held_out_rows_used_for_candidate_selection'] is False
    assert info_s['held_out_rows_scored'] is False
    assert set(tr_s['episode']).isdisjoint(set(va_s['episode']))

    # UNSW dev partition groups identical 8-feature signatures strictly apart
    unsw_dev_mock = synth_df.drop(columns=['episode', 'scenario']).copy()
    tr_u, va_u, info_u = prepare_development_partitions(unsw_dev_mock, 'unsw', seed=42)
    assert info_u['shared_feature_hashes_train_val'] == 0
    assert set(hashes(tr_u)).isdisjoint(set(hashes(va_u)))
    assert info_u['official_testing_partition_parsed'] is False
    assert info_u['held_out_rows_scored'] is False


def test_rev054_choose_validation_threshold_strict_input_validation_and_full_precision():
    y = np.array([0, 0, 0, 1, 1, 1])
    scores = np.array([0.1, 0.2, 0.4, 0.5, 0.8, 0.9])
    det = choose_validation_threshold_details(y, scores, min_precision=0.60)
    assert det['precision_target_met'] is True
    assert det['fallback_used'] is False
    assert det['total_candidate_thresholds'] > 0
    assert det['eligible_threshold_count'] > 0

    # Boolean / fractional / 2D / misaligned labels & bad scores/min_precision rejected
    with pytest.raises(ValueError, match='exact binary'):
        choose_validation_threshold(np.array([False, False, True, True]), np.array([0.1, 0.2, 0.8, 0.9]))
    with pytest.raises(ValueError, match='exact binary'):
        choose_validation_threshold(np.array([0.0, 0.5, 1.0, 1.0]), np.array([0.1, 0.2, 0.8, 0.9]))
    with pytest.raises(ValueError, match='indices must align'):
        choose_validation_threshold(
            pd.Series([0, 0, 1, 1], index=[0, 1, 2, 3]),
            pd.Series([0.1, 0.2, 0.8, 0.9], index=[3, 2, 1, 0]),
        )
    with pytest.raises(ValueError, match='within \\[0.0, 1.0\\]'):
        choose_validation_threshold(y, np.array([0.1, 0.2, 0.4, 0.5, 0.8, 1.2]))
    with pytest.raises(ValueError, match='finite values'):
        choose_validation_threshold(y, np.array([0.1, np.nan, 0.4, 0.5, 0.8, 0.9]))
    with pytest.raises(ValueError, match='min_precision'):
        choose_validation_threshold(y, scores, min_precision=True)
    with pytest.raises(ValueError, match='min_precision'):
        choose_validation_threshold(y, scores, min_precision=1.5)


def test_rev048_rev053_rev054_primary_exploratory_dummy_exclusion_and_full_precision_tiebreak():
    dummy_hijack = _valid_candidate(
        'exp_00_dummy_hijack',
        MODEL_FAMILY_DUMMY,
        BASELINE_FEATURE_VERSION,
        ap=0.9999,
        f2=0.9999,
        eligible=True,
    )
    hgb_exp = _valid_candidate('exp_09_hgb', MODEL_FAMILY_HIST_GBM, ENGINEERED_FEATURE_VERSION, ap=0.99, f2=0.95)
    lr_v1_low = _valid_candidate('exp_lr_v1', MODEL_FAMILY_LOGISTIC, BASELINE_FEATURE_VERSION, ap=0.80000000000000)
    rf_v2_high = _valid_candidate('exp_rf_v2', MODEL_FAMILY_RANDOM_FOREST, ENGINEERED_FEATURE_VERSION, ap=0.80000000000002)

    # Dummy unconditionally excluded even when marked eligible and highest AP; exploratory excluded from primary!
    primary = select_primary_candidate([dummy_hijack, hgb_exp, lr_v1_low, rf_v2_high])
    assert primary['experiment_id'] == 'exp_rf_v2'

    # Exploratory selector excludes dummy even with eligible=True and finds HGB
    expl = select_exploratory_champion([dummy_hijack, hgb_exp, lr_v1_low, rf_v2_high])
    assert expl['experiment_id'] == 'exp_09_hgb'

    # Passing ONLY dummy raises ValueError even when marked eligible
    with pytest.raises(ValueError, match='No eligible primary'):
        select_primary_candidate([dummy_hijack])

    # Incomplete / failed row rejected cleanly
    failed_row = _valid_candidate('exp_failed', MODEL_FAMILY_LOGISTIC, BASELINE_FEATURE_VERSION, ap=0.90, status='FAILED')
    with pytest.raises(ValueError, match='Incomplete or failed'):
        select_primary_candidate([failed_row, lr_v1_low])

    # Primary exact-tie ordering: AP -> F2 -> baseline_v1 over engineered_v2 -> logistic_regression over random_forest -> experiment_id
    lr_base = _valid_candidate('exp_b', MODEL_FAMILY_LOGISTIC, BASELINE_FEATURE_VERSION, ap=0.85, f2=0.80)
    lr_eng = _valid_candidate('exp_a', MODEL_FAMILY_LOGISTIC, ENGINEERED_FEATURE_VERSION, ap=0.85, f2=0.80)
    assert select_primary_candidate([lr_eng, lr_base])['experiment_id'] == 'exp_b'

    rf_base = _valid_candidate('exp_a_rf', MODEL_FAMILY_RANDOM_FOREST, BASELINE_FEATURE_VERSION, ap=0.85, f2=0.80)
    assert select_primary_candidate([rf_base, lr_base])['experiment_id'] == 'exp_b'

    rf_a = _valid_candidate('exp_a', MODEL_FAMILY_RANDOM_FOREST, BASELINE_FEATURE_VERSION, ap=0.85, f2=0.80)
    rf_a_2 = _valid_candidate('exp_a_2', MODEL_FAMILY_RANDOM_FOREST, BASELINE_FEATURE_VERSION, ap=0.85, f2=0.80)
    assert select_primary_candidate([rf_a_2, rf_a])['experiment_id'] == 'exp_a'


def test_rev062_strict_candidate_metric_and_contract_validation():
    base = _valid_candidate('exp_ok', MODEL_FAMILY_RANDOM_FOREST, ENGINEERED_FEATURE_VERSION, ap=0.88)

    bad_fv = dict(base, feature_version='engineered_v99')
    with pytest.raises(ValueError, match='unsupported feature_version'):
        select_primary_candidate([bad_fv])

    bad_role = dict(base, candidate_role=EXPLORATORY_CANDIDATE)
    with pytest.raises(ValueError, match='inconsistent with model_family'):
        select_primary_candidate([bad_role])

    bad_elig = dict(base, eligible_for_selection=1)
    with pytest.raises(ValueError, match='must be boolean'):
        select_primary_candidate([bad_elig])

    bad_bool_ap = {**base, 'validation': {**base['validation'], 'average_precision': True}}
    with pytest.raises(ValueError, match='must be real numeric'):
        select_primary_candidate([bad_bool_ap])

    bad_range = {**base, 'validation': {**base['validation'], 'roc_auc': 1.05}}
    with pytest.raises(ValueError, match='outside'):
        select_primary_candidate([bad_range])

    neg_cm = {**base, 'validation': {**base['validation'], 'fp': -1, 'tn': 51}}
    with pytest.raises(ValueError, match='cannot be negative'):
        select_primary_candidate([neg_cm])

    frac_cm = {**base, 'validation': {**base['validation'], 'tp': 38.5}}
    with pytest.raises(ValueError, match='exact non-boolean integer'):
        select_primary_candidate([frac_cm])

    bad_sum = {**base, 'validation': {**base['validation'], 'rows': 999}}
    with pytest.raises(ValueError, match='disagrees with rows'):
        select_primary_candidate([bad_sum])


def test_rev051_canonical_configuration_fingerprints():
    base_kwargs = dict(
        mode='synthetic',
        source_sha256='A' * 64,
        train_partition_fingerprint='T' * 64,
        validation_partition_fingerprint='V' * 64,
        feature_version=ENGINEERED_FEATURE_VERSION,
        model_family=MODEL_FAMILY_RANDOM_FOREST,
        effective_classifier_params={'n_estimators': 120, 'max_depth': 5, 'random_state': 42},
        seed=42,
        threshold_policy='maximize_full_precision_f2_subject_to_precision_ge_0.60',
        min_precision_target=0.60,
        candidate_role=PRIMARY_CANDIDATE,
        implementation_fingerprint='I' * 64,
    )
    fp1 = compute_configuration_fingerprint(**base_kwargs)
    # Dict key order invariance
    reordered = dict(base_kwargs, effective_classifier_params={'random_state': 42, 'max_depth': 5, 'n_estimators': 120})
    assert compute_configuration_fingerprint(**reordered) == fp1

    # Varying max_depth, min_precision, feature_version, or partition changes fingerprint
    assert compute_configuration_fingerprint(**dict(base_kwargs, effective_classifier_params={'n_estimators': 120, 'max_depth': 10, 'random_state': 42})) != fp1
    assert compute_configuration_fingerprint(**dict(base_kwargs, min_precision_target=0.70)) != fp1
    assert compute_configuration_fingerprint(**dict(base_kwargs, feature_version=BASELINE_FEATURE_VERSION)) != fp1
    assert compute_configuration_fingerprint(**dict(base_kwargs, train_partition_fingerprint='Z' * 64)) != fp1


def test_rev049_immutable_executions_overwrite_and_unsafe_paths(tmp_path):
    csv_path = tmp_path / 'mini_synth.csv'
    generate(seed=42, episodes=30, rows_per_episode=20).to_csv(csv_path, index=False)

    mini_grid = [
        CandidateSpec('exp_dummy', MODEL_FAMILY_DUMMY, BASELINE_FEATURE_VERSION, eligible_for_selection=False),
        CandidateSpec('exp_lr_v1', MODEL_FAMILY_LOGISTIC, BASELINE_FEATURE_VERSION),
        CandidateSpec('exp_hgb_v2', MODEL_FAMILY_HIST_GBM, ENGINEERED_FEATURE_VERSION, hyperparameters={'max_iter': 15}),
    ]
    out_dir = tmp_path / 'outputs' / 'experiments'
    rep_dir = tmp_path / 'reports' / 'model_development'

    s1 = run_development_experiments(
        'synthetic',
        project_root=tmp_path,
        train_path=csv_path,
        output_dir=out_dir,
        report_dir=rep_dir,
        seed=42,
        trees=10,
        n_jobs=1,
        experiments=mini_grid,
        execution_id='exec_fixed_01',
    )
    assert s1['final_evaluation_status'] == 'NOT PERFORMED'
    assert s1['development_partition']['complete_source_file_loaded'] is True
    assert s1['development_partition']['held_out_rows_scored'] is False

    # Champion must be LR (primary), NOT exploratory HGB!
    assert s1['selected_champion']['experiment_id'] == 'exp_lr_v1'
    assert s1['exploratory_champion']['experiment_id'] == 'exp_hgb_v2'

    art1 = tmp_path / s1['selected_champion']['artifact_path']
    bytes1 = art1.read_bytes()
    bundle = load_experiment_artifact(art1, expected_mode='synthetic', expected_sha256=s1['selected_champion']['artifact_sha256'])
    assert bundle['run_id'] == s1['selected_champion']['run_id']

    # Repeating identical execution_id refused cleanly; original bytes preserved
    with pytest.raises(FileExistsError, match='existing execution directory'):
        run_development_experiments(
            'synthetic',
            project_root=tmp_path,
            train_path=csv_path,
            output_dir=out_dir,
            report_dir=rep_dir,
            experiments=mini_grid,
            execution_id='exec_fixed_01',
        )
    assert art1.read_bytes() == bytes1

    # Repeating without fixed execution_id creates a distinct execution folder without touching exec_fixed_01
    s2 = run_development_experiments(
        'synthetic',
        project_root=tmp_path,
        train_path=csv_path,
        output_dir=out_dir,
        report_dir=rep_dir,
        trees=10,
        n_jobs=1,
        experiments=mini_grid,
    )
    assert s2['execution_id'] != s1['execution_id']
    assert art1.read_bytes() == bytes1

    # Frozen selection overwrite rejected cleanly
    frozen_file = out_dir / 'synthetic' / 'frozen_selections' / 'test_frozen.json'
    freeze_primary_selection(manifest_path=frozen_file, manifest_doc={'selected_experiment_id': 'exp_lr_v1'})
    frozen_bytes = frozen_file.read_bytes()
    with pytest.raises(FileExistsError, match='existing frozen selection'):
        freeze_primary_selection(manifest_path=frozen_file, manifest_doc={'selected_experiment_id': 'other'})
    assert frozen_file.read_bytes() == frozen_bytes

    # Invalid/traversal experiment & execution IDs rejected
    for bad_id in ('../escape', 'sub/dir', 'C:drive', 'bad\x00id', ''):
        with pytest.raises(ValueError):
            validate_safe_identifier(bad_id, 'experiment_id')

    # Protected repository report dirs rejected cleanly
    from threat_detection.model_development import _REPO_ROOT
    with pytest.raises(ValueError, match='protected'):
        run_development_experiments(
            'synthetic',
            project_root=tmp_path,
            train_path=csv_path,
            output_dir=out_dir,
            report_dir=_REPO_ROOT / 'reports' / 'local_validation',
            experiments=mini_grid,
        )

    assert (rep_dir / 'executions' / 'exec_fixed_01' / 'synthetic_experiment_comparison.csv').is_file()
    assert (rep_dir / 'executions' / 'exec_fixed_01' / 'synthetic_ap_comparison.png').is_file()
