"""Leak-free, immutable development-only experiment runner and primary/exploratory selectors."""
from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import gc
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import time
import tracemalloc
from typing import Any, Sequence
import uuid

import joblib
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import sklearn
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    fbeta_score,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_auc_score,
)

from .feature_engineering import (
    BASELINE_FEATURE_VERSION,
    ENGINEERED_FEATURE_VERSION,
    get_feature_names,
)
from .ingestion import load_csv, read_raw_bytes
from .model_pipeline import (
    ARTIFACT_SCHEMA_VERSION,
    EXPLORATORY_CANDIDATE,
    MODEL_COMPLEXITY_RANK,
    MODEL_FAMILY_DUMMY,
    MODEL_FAMILY_EXTRA_TREES,
    MODEL_FAMILY_HIST_GBM,
    MODEL_FAMILY_LOGISTIC,
    MODEL_FAMILY_RANDOM_FOREST,
    PRIMARY_CANDIDATE,
    PRIMARY_MODEL_FAMILIES,
    REFERENCE_BASELINE,
    SUPPORTED_CANDIDATE_ROLES,
    SUPPORTED_MODEL_FAMILIES,
    build_model_pipeline,
    get_candidate_role,
    get_default_hyperparameters,
    get_feature_preprocessing_spec,
    predict_positive_scores,
    save_experiment_artifact,
    validate_safe_identifier,
)
from .schema import FEATURES, analyze_numeric_series, is_missing_mask, labels, normalize
from .train import hashes, split_group

SYNTHETIC_DEV_COLUMNS = FEATURES + ['label', 'episode']
UNSW_DEV_COLUMNS = FEATURES + ['label', 'attack_cat']

OFFICIAL_UNSW_TRAINING_SHA256 = 'BEC7DD5EC88DC2A0CCC7A07879D338395ED7421750F675FD0339E07DFE0648FA'
OFFICIAL_UNSW_TESTING_SHA256 = '734FE6642EDF758F7C94D7D9149426B49D202FE8E7BF0BEF47392489C3C0A559'
OFFICIAL_UNSW_TRAINING_SIZE_BYTES = 32293018
OFFICIAL_UNSW_TRAINING_ROWS = 175341
OFFICIAL_UNSW_EXPECTED_COLUMNS = 45

_REPO_ROOT = Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class CandidateSpec:
    """Definition of one controlled development candidate experiment."""

    experiment_id: str
    model_family: str
    feature_version: str
    eligible_for_selection: bool = True
    hyperparameters: dict[str, Any] | None = None
    candidate_role: str | None = None

    @property
    def resolved_role(self) -> str:
        role = self.candidate_role if self.candidate_role is not None else get_candidate_role(self.model_family)
        if role not in SUPPORTED_CANDIDATE_ROLES:
            raise ValueError(f'Unsupported candidate_role {role!r}')
        return role


def get_primary_experiment_grid() -> list[CandidateSpec]:
    """Return ONLY the approved primary protocol matrix (REV-048): Dummy prior + LR/RF v1/v2."""
    return [
        CandidateSpec(
            experiment_id='exp_01_dummy_prior__baseline_v1',
            model_family=MODEL_FAMILY_DUMMY,
            feature_version=BASELINE_FEATURE_VERSION,
            eligible_for_selection=False,
            candidate_role=REFERENCE_BASELINE,
        ),
        CandidateSpec(
            experiment_id='exp_02_logistic_regression__baseline_v1',
            model_family=MODEL_FAMILY_LOGISTIC,
            feature_version=BASELINE_FEATURE_VERSION,
            candidate_role=PRIMARY_CANDIDATE,
        ),
        CandidateSpec(
            experiment_id='exp_03_logistic_regression__engineered_v2',
            model_family=MODEL_FAMILY_LOGISTIC,
            feature_version=ENGINEERED_FEATURE_VERSION,
            candidate_role=PRIMARY_CANDIDATE,
        ),
        CandidateSpec(
            experiment_id='exp_04_random_forest__baseline_v1',
            model_family=MODEL_FAMILY_RANDOM_FOREST,
            feature_version=BASELINE_FEATURE_VERSION,
            candidate_role=PRIMARY_CANDIDATE,
        ),
        CandidateSpec(
            experiment_id='exp_05_random_forest__engineered_v2',
            model_family=MODEL_FAMILY_RANDOM_FOREST,
            feature_version=ENGINEERED_FEATURE_VERSION,
            candidate_role=PRIMARY_CANDIDATE,
        ),
    ]


def get_exploratory_experiment_specs() -> list[CandidateSpec]:
    """Return optional exploratory Extra Trees & HistGradientBoosting specifications (REV-048)."""
    return [
        CandidateSpec(
            experiment_id='exp_06_extra_trees__baseline_v1',
            model_family=MODEL_FAMILY_EXTRA_TREES,
            feature_version=BASELINE_FEATURE_VERSION,
            candidate_role=EXPLORATORY_CANDIDATE,
        ),
        CandidateSpec(
            experiment_id='exp_07_extra_trees__engineered_v2',
            model_family=MODEL_FAMILY_EXTRA_TREES,
            feature_version=ENGINEERED_FEATURE_VERSION,
            candidate_role=EXPLORATORY_CANDIDATE,
        ),
        CandidateSpec(
            experiment_id='exp_08_hist_gradient_boosting__baseline_v1',
            model_family=MODEL_FAMILY_HIST_GBM,
            feature_version=BASELINE_FEATURE_VERSION,
            candidate_role=EXPLORATORY_CANDIDATE,
        ),
        CandidateSpec(
            experiment_id='exp_09_hist_gradient_boosting__engineered_v2',
            model_family=MODEL_FAMILY_HIST_GBM,
            feature_version=ENGINEERED_FEATURE_VERSION,
            candidate_role=EXPLORATORY_CANDIDATE,
        ),
    ]


def get_default_experiment_grid(*, include_exploratory: bool = False) -> list[CandidateSpec]:
    """Return the approved primary grid by default; add exploratory models only when explicitly enabled."""
    specs = get_primary_experiment_grid()
    if include_exploratory:
        specs.extend(get_exploratory_experiment_specs())
    return specs


def _sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest().upper()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as handle:
        while chunk := handle.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest().upper()


def compute_source_implementation_fingerprint() -> str:
    """Compute SHA-256 fingerprint over the core pipeline/modeling implementation source files."""
    pkg_dir = Path(__file__).resolve().parent
    tracked = ['schema.py', 'ingestion.py', 'feature_engineering.py', 'train.py', 'model_pipeline.py', 'model_development.py']
    payload = {}
    for fname in tracked:
        fpath = pkg_dir / fname
        payload[fname] = _sha256_file(fpath) if fpath.is_file() else None
    canonical = json.dumps(payload, sort_keys=True, separators=(',', ':'))
    return _sha256_bytes(canonical.encode('utf-8'))


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f'.tmp_{path.name}_{os.getpid()}')
    try:
        tmp_path.write_text(text, encoding='utf-8')
        os.replace(tmp_path, path)
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def _reject_symlinks_in_path(cand: Path) -> None:
    probe = cand if cand.is_absolute() else (Path.cwd() / cand)
    for ancestor in (probe, *probe.parents):
        try:
            if ancestor.is_symlink():
                raise ValueError(f'Refusing symlinked path component ({ancestor})')
        except OSError:
            pass


def _validate_safe_execution_roots(output_dir: str | Path, report_dir: str | Path) -> tuple[Path, Path]:
    """Validate execution and report roots against protected historical/frozen paths (REV-049)."""
    for label, raw in (('output_dir', output_dir), ('report_dir', report_dir)):
        if '\x00' in str(raw):
            raise ValueError(f'Invalid {label} containing NUL byte')
        _reject_symlinks_in_path(Path(raw))

    out_root = Path(os.path.realpath(Path(output_dir))).resolve()
    rep_root = Path(os.path.realpath(Path(report_dir))).resolve()

    repo_reports = Path(os.path.realpath(_REPO_ROOT / 'reports')).resolve()
    protected_rep_subtrees = [
        repo_reports,
        Path(os.path.realpath(_REPO_ROOT / 'reports' / 'local_validation')).resolve(),
        Path(os.path.realpath(_REPO_ROOT / 'reports' / 'data_quality')).resolve(),
        Path(os.path.realpath(_REPO_ROOT / 'reports' / 'feature_engineering')).resolve(),
        Path(os.path.realpath(_REPO_ROOT / 'outputs' / 'review')).resolve(),
    ]
    # Allow writes into reports/model_development/executions/ ONLY or isolated temp dirs, never repo_reports root
    model_dev_rep_root = Path(os.path.realpath(_REPO_ROOT / 'reports' / 'model_development')).resolve()
    if rep_root == repo_reports:
        raise ValueError(f'Refusing to write into protected historical reports root ({rep_root})')
    for p_dir in protected_rep_subtrees[1:]:
        if rep_root == p_dir or p_dir in rep_root.parents:
            raise ValueError(f'Refusing to write into protected directory ({rep_root})')

    # Never allow output_dir inside repo reports/, outputs/review/, or direct frozen_selections
    if out_root == repo_reports or repo_reports in out_root.parents:
        raise ValueError(f'Refusing to write experiment artifacts into reports tree ({out_root})')
    rev_root = Path(os.path.realpath(_REPO_ROOT / 'outputs' / 'review')).resolve()
    if out_root == rev_root or rev_root in out_root.parents:
        raise ValueError(f'Refusing to write experiment artifacts into review archive dir ({out_root})')

    return out_root, rep_root


def _assert_not_held_out_test_path(path: Path) -> None:
    resolved_name = path.name.lower()
    if 'testing-set' in resolved_name or resolved_name == 'unsw_nb15_testing-set.csv':
        raise ValueError(
            f'Refusing to load held-out testing dataset ({path}) during development experimentation'
        )


def _validate_acquisition_manifest(
    root: Path,
    manifest_relpath: str = 'data/raw/unsw_acquisition_manifest.json',
    *,
    allow_artificial_fixture: bool = False,
) -> tuple[dict[str, Any], Path]:
    """Strictly validate UNSW acquisition manifest without path traversal or silent hash substitution."""
    if '\x00' in str(manifest_relpath):
        raise ValueError('Manifest path contains NUL byte')
    _reject_symlinks_in_path(root / manifest_relpath)
    man_path = Path(os.path.realpath(root / manifest_relpath)).resolve()
    if root not in man_path.parents or not man_path.is_file():
        raise FileNotFoundError(f'UNSW acquisition manifest missing or outside project root: {man_path}')

    manifest = json.loads(man_path.read_text(encoding='utf-8'))
    if not isinstance(manifest, dict) or not isinstance(manifest.get('files'), dict):
        raise ValueError('Malformed UNSW acquisition manifest: missing top-level files section')

    files = manifest['files']
    tr_entry = files.get('training')
    te_entry = files.get('testing')
    if not isinstance(tr_entry, dict) or not isinstance(te_entry, dict):
        raise ValueError('Malformed UNSW acquisition manifest: missing training/testing entries')

    for name, entry in (('training', tr_entry), ('testing', te_entry)):
        sha = entry.get('expected_sha256')
        if not isinstance(sha, str) or len(sha) != 64:
            raise ValueError(f'Malformed UNSW manifest {name} SHA-256: {sha!r}')
        rel = entry.get('local_mapped_filename')
        if not isinstance(rel, str) or not rel or Path(rel).is_absolute():
            raise ValueError(f'Malformed UNSW manifest {name} local_mapped_filename: {rel!r}')
        if '..' in Path(rel).parts:
            raise ValueError(f'UNSW manifest {name} path contains traversal: {rel!r}')

    if not allow_artificial_fixture:
        if str(tr_entry['expected_sha256']).upper() != OFFICIAL_UNSW_TRAINING_SHA256:
            raise ValueError(
                'UNSW manifest training SHA-256 differs from official historical expected checksum; '
                'refusing silent manifest hash replacement'
            )
        if str(te_entry['expected_sha256']).upper() != OFFICIAL_UNSW_TESTING_SHA256:
            raise ValueError(
                'UNSW manifest testing SHA-256 differs from official historical expected checksum; '
                'refusing silent manifest hash replacement'
            )

    tr_mapped = Path(os.path.realpath(root / tr_entry['local_mapped_filename'])).resolve()
    if root not in tr_mapped.parents:
        raise ValueError(f'UNSW manifest training path escapes project root: {tr_mapped}')

    return manifest, tr_mapped


def load_development_source_frame(
    mode: str,
    *,
    project_root: str | Path = '.',
    train_path: str | Path | None = None,
    allow_artificial_fixture: bool = False,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Load strictly verified development CSV bytes using REV-047 column projection."""
    if mode not in ('synthetic', 'unsw'):
        raise ValueError(f"Unsupported mode {mode!r}; expected 'synthetic' or 'unsw'")

    root = Path(os.path.realpath(Path(project_root))).resolve()

    if mode == 'synthetic':
        src = Path(train_path) if train_path is not None else (root / 'data' / 'synthetic.csv')
        src_resolved = Path(os.path.realpath(src)).resolve()
        _assert_not_held_out_test_path(src_resolved)
        if not src_resolved.is_file():
            raise FileNotFoundError(f'Synthetic CSV missing: {src_resolved}')
        t0 = time.perf_counter()
        raw_bytes = read_raw_bytes(src_resolved)
        src_sha = _sha256_bytes(raw_bytes)
        frame = load_csv(io.BytesIO(raw_bytes), selected_columns=SYNTHETIC_DEV_COLUMNS)
        load_s = time.perf_counter() - t0
        source_meta = {
            'source_path': (
                src_resolved.relative_to(root).as_posix()
                if root in src_resolved.parents
                else src_resolved.name
            ),
            'source_sha256': src_sha,
            'source_size_bytes': len(raw_bytes),
            'is_verified_public_benchmark': False,
            'is_artificial_fixture': bool(train_path is not None),
            'selected_columns': list(SYNTHETIC_DEV_COLUMNS),
            'load_seconds': round(float(load_s), 4),
            'dataframe_memory_mb': round(float(frame.memory_usage(deep=True).sum() / 1e6), 2),
        }
        return frame, source_meta

    # Official / fixture UNSW mode (REV-050):
    manifest, manifest_tr_path = _validate_acquisition_manifest(
        root,
        allow_artificial_fixture=allow_artificial_fixture,
    )
    tr_entry = manifest['files']['training']
    expected_tr_sha = str(tr_entry['expected_sha256']).upper()
    expected_te_sha = str(manifest['files']['testing']['expected_sha256']).upper()
    expected_size = tr_entry.get('recorded_size_bytes')
    expected_rows = tr_entry.get('expected_rows')

    src_resolved = Path(os.path.realpath(Path(train_path))).resolve() if train_path is not None else manifest_tr_path
    _assert_not_held_out_test_path(src_resolved)
    if not src_resolved.is_file():
        raise FileNotFoundError(f'UNSW training CSV missing: {src_resolved}')

    t0 = time.perf_counter()
    raw_bytes = read_raw_bytes(src_resolved)
    actual_sha = _sha256_bytes(raw_bytes)
    actual_size = len(raw_bytes)

    # Reject official held-out testing CSV content regardless of filename
    if actual_sha in (OFFICIAL_UNSW_TESTING_SHA256, expected_te_sha):
        raise ValueError(
            f'Refusing held-out testing dataset content matched by SHA-256 ({actual_sha}) regardless of filename ({src_resolved.name})'
        )
    if actual_sha != expected_tr_sha:
        raise ValueError(
            f'UNSW training CSV SHA-256 verification failed: expected {expected_tr_sha}, got {actual_sha}'
        )
    if expected_size is not None and actual_size != int(expected_size):
        raise ValueError(
            f'UNSW training CSV byte-size verification failed: expected {expected_size}, got {actual_size}'
        )

    # Parse strictly from the verified in-memory bytes so verification and parsing read the identical payload
    frame = load_csv(io.BytesIO(raw_bytes), selected_columns=UNSW_DEV_COLUMNS)
    if expected_rows is not None and len(frame) != int(expected_rows):
        raise ValueError(
            f'UNSW training CSV row-count verification failed: expected {expected_rows}, got {len(frame)}'
        )
    load_s = time.perf_counter() - t0

    source_meta = {
        'source_path': (
            src_resolved.relative_to(root).as_posix()
            if root in src_resolved.parents
            else src_resolved.name
        ),
        'source_sha256': actual_sha,
        'source_size_bytes': actual_size,
        'verified_rows': int(len(frame)),
        'is_verified_public_benchmark': not allow_artificial_fixture,
        'is_artificial_fixture': bool(allow_artificial_fixture),
        'selected_columns': list(UNSW_DEV_COLUMNS),
        'load_seconds': round(float(load_s), 4),
        'dataframe_memory_mb': round(float(frame.memory_usage(deep=True).sum() / 1e6), 2),
    }
    return frame, source_meta


def _partition_fingerprint(frame: pd.DataFrame, *, mode: str, seed: int, role_label: str) -> str:
    y_arr = labels(frame).to_numpy(dtype=np.int64)
    return hashlib.sha256(
        pd.util.hash_pandas_object(frame[FEATURES], index=False).values.tobytes()
        + y_arr.tobytes()
        + f'{mode}:{seed}:{role_label}'.encode('utf-8')
    ).hexdigest()


def prepare_development_partitions(
    frame: pd.DataFrame,
    mode: str,
    *,
    seed: int = 42,
) -> tuple[pd.DataFrame, pd.DataFrame, dict[str, Any]]:
    """Construct strict train/validation partitions with explicit domain-specific holdout accounting."""
    if mode not in ('synthetic', 'unsw'):
        raise ValueError(f"Unsupported mode {mode!r}; expected 'synthetic' or 'unsw'")

    norm_frame = normalize(frame)
    if mode == 'synthetic':
        if 'episode' not in norm_frame or is_missing_mask(norm_frame['episode']).any():
            raise ValueError('Synthetic development records require non-empty episode IDs')
        total_source_rows = int(len(norm_frame))
        total_source_episodes = int(norm_frame['episode'].nunique())
        dev_frame, held_out_discarded = split_group(norm_frame, norm_frame['episode'], 0.20, seed)
        held_out_discarded_rows = int(len(held_out_discarded))
        held_out_discarded_episodes = int(held_out_discarded['episode'].nunique())
        del held_out_discarded
        train_df, val_df = split_group(dev_frame, dev_frame['episode'], 0.25, seed)
        split_strategy = 'episode_group_shuffle_80_dev_then_75_25_train_val'
        holdout_accounting = {
            'complete_source_file_loaded': True,
            'source_total_rows': total_source_rows,
            'source_total_episodes': total_source_episodes,
            'historical_held_out_rows_in_source': held_out_discarded_rows,
            'historical_held_out_episodes_in_source': held_out_discarded_episodes,
            'historical_held_out_rows_excluded_before_fitting': held_out_discarded_rows,
            'held_out_rows_used_for_fitting': False,
            'held_out_rows_used_for_threshold_selection': False,
            'held_out_rows_used_for_candidate_selection': False,
            'held_out_rows_scored': False,
            'train_episodes': int(train_df['episode'].nunique()),
            'validation_episodes': int(val_df['episode'].nunique()),
        }
    else:
        feature_groups = hashes(norm_frame)
        train_df, val_df = split_group(norm_frame, feature_groups, 0.20, seed)
        split_strategy = '8_feature_hash_group_shuffle_80_20_on_official_training_set'
        holdout_accounting = {
            'complete_source_file_loaded': False,
            'official_testing_partition_parsed': False,
            'historical_held_out_rows_in_source': 0,
            'historical_held_out_rows_excluded_before_fitting': 0,
            'held_out_rows_used_for_fitting': False,
            'held_out_rows_used_for_threshold_selection': False,
            'held_out_rows_used_for_candidate_selection': False,
            'held_out_rows_scored': False,
        }

    y_train = labels(train_df)
    y_val = labels(val_df)
    if y_train.nunique() != 2 or y_val.nunique() != 2:
        raise ValueError('Both train and validation splits must contain classes 0 and 1')

    train_hashes = set(hashes(train_df))
    val_hashes = set(hashes(val_df))
    shared_hashes = len(train_hashes & val_hashes)

    train_fp = _partition_fingerprint(train_df, mode=mode, seed=seed, role_label='train')
    val_fp = _partition_fingerprint(val_df, mode=mode, seed=seed, role_label='validation')
    dev_fingerprint = hashlib.sha256(f'{train_fp}:{val_fp}:{mode}:{seed}'.encode('utf-8')).hexdigest()[:16]

    info = {
        'mode': mode,
        'seed': int(seed),
        'split_strategy': split_strategy,
        'train_rows': int(len(train_df)),
        'validation_rows': int(len(val_df)),
        'train_positive': int(y_train.sum()),
        'validation_positive': int(y_val.sum()),
        'train_prevalence': float(y_train.mean()),
        'validation_prevalence': float(y_val.mean()),
        'shared_feature_hashes_train_val': int(shared_hashes),
        'train_partition_fingerprint': train_fp,
        'validation_partition_fingerprint': val_fp,
        'dev_partition_fingerprint': dev_fingerprint,
        **holdout_accounting,
    }
    return train_df, val_df, info


def choose_validation_threshold_details(
    y_true: np.ndarray | pd.Series,
    scores: np.ndarray | pd.Series,
    *,
    min_precision: float = 0.60,
) -> dict[str, Any]:
    """Strictly validate inputs and pick full-precision F2-optimal validation threshold (REV-054)."""
    if isinstance(min_precision, (bool, np.bool_)) or not isinstance(min_precision, (int, float, np.integer, np.floating)):
        raise ValueError('min_precision must be a finite numeric value in [0.0, 1.0]')
    min_prec = float(min_precision)
    if not np.isfinite(min_prec) or not (0.0 <= min_prec <= 1.0):
        raise ValueError(f'min_precision must be within [0.0, 1.0], got {min_prec!r}')

    if isinstance(y_true, pd.DataFrame) or isinstance(scores, pd.DataFrame):
        raise ValueError('y_true and scores must be 1D sequences/Series, not DataFrames')

    if isinstance(y_true, pd.Series) and isinstance(scores, pd.Series):
        if not y_true.index.equals(scores.index):
            raise ValueError('y_true and scores Series indices must align identically')

    y_series = y_true.reset_index(drop=True) if isinstance(y_true, pd.Series) else pd.Series(list(y_true) if not isinstance(y_true, np.ndarray) else y_true)
    if isinstance(y_true, np.ndarray) and y_true.ndim != 1:
        raise ValueError(f'y_true must be 1D, got shape {y_true.shape}')

    # Strictly reject booleans, fractional values, NaNs, or non-binary ints via schema analyzer
    diag_y = analyze_numeric_series(y_series, check_integer=True)
    y_valid = (
        diag_y['finite']
        & (~diag_y['unsupported_type'])
        & (~diag_y['fractional'])
        & (~diag_y['overflow'])
        & (~diag_y['underflow'])
        & diag_y['coerced'].isin([0.0, 1.0])
    )
    if len(y_series) == 0 or not bool(y_valid.all()):
        raise ValueError('y_true must be non-empty exact binary {0, 1} labels (booleans/fractional rejected)')
    y_arr = diag_y['coerced'].to_numpy(dtype=np.int64)
    if np.unique(y_arr).size != 2:
        raise ValueError('y_true must contain both binary classes 0 and 1')

    score_raw = scores.to_numpy() if isinstance(scores, pd.Series) else np.asarray(scores)
    if score_raw.ndim != 1:
        raise ValueError(f'scores must be 1D, got shape {score_raw.shape}')
    if len(score_raw) != len(y_arr):
        raise ValueError(f'y_true ({len(y_arr)}) and scores ({len(score_raw)}) length mismatch')
    if np.issubdtype(score_raw.dtype, np.bool_):
        raise ValueError('scores cannot be boolean')
    try:
        score_arr = np.asarray(score_raw, dtype=np.float64)
    except (TypeError, ValueError) as exc:
        raise ValueError('scores must contain numeric probabilities in [0.0, 1.0]') from exc
    if not np.all(np.isfinite(score_arr)) or np.any((score_arr < 0.0) | (score_arr > 1.0)):
        raise ValueError('scores must contain finite values strictly within [0.0, 1.0]')

    precision, recall, thresholds = precision_recall_curve(y_arr, score_arr)
    precision = precision[:-1]
    recall = recall[:-1]
    if len(thresholds) == 0:
        raise ValueError('precision_recall_curve produced zero candidate thresholds')

    f2 = (5.0 * precision * recall) / np.maximum(4.0 * precision + recall, 1e-12)
    eligible = np.where(precision >= min_prec)[0]
    precision_target_met = len(eligible) > 0
    if not precision_target_met:
        eligible = np.arange(len(thresholds))

    # Full-precision comparisons without rounding (REV-054)
    best_idx = max(
        eligible.tolist(),
        key=lambda i: (
            float(f2[i]),
            float(precision[i]),
            float(recall[i]),
            float(thresholds[i]),
        ),
    )
    return {
        'threshold': float(thresholds[best_idx]),
        'precision_target_met': bool(precision_target_met),
        'fallback_used': not bool(precision_target_met),
        'total_candidate_thresholds': int(len(thresholds)),
        'eligible_threshold_count': int(len(eligible) if precision_target_met else 0),
        'tie_break_policy': 'full_precision_(f2,precision,recall,threshold)_desc',
    }


def choose_validation_threshold(
    y_true: np.ndarray | pd.Series,
    scores: np.ndarray | pd.Series,
    *,
    min_precision: float = 0.60,
) -> tuple[float, bool]:
    """Select full-precision F2-optimal validation threshold with strict input validation."""
    details = choose_validation_threshold_details(y_true, scores, min_precision=min_precision)
    return details['threshold'], details['precision_target_met']


def evaluate_validation_predictions(
    y_true: np.ndarray | pd.Series,
    scores: np.ndarray,
    threshold: float,
    precision_target_met: bool,
) -> dict[str, Any]:
    """Compute validation metrics strictly at the selected threshold."""
    y_arr = np.asarray(y_true, dtype=np.int64)
    score_arr = np.asarray(scores, dtype=np.float64)
    pred = (score_arr >= threshold).astype(np.int64)
    tn, fp, fn, tp = map(int, confusion_matrix(y_arr, pred, labels=[0, 1]).ravel())
    return {
        'average_precision': float(average_precision_score(y_arr, score_arr)),
        'roc_auc': float(roc_auc_score(y_arr, score_arr)),
        'f2': float(fbeta_score(y_arr, pred, beta=2, zero_division=0)),
        'f1': float(f1_score(y_arr, pred, zero_division=0)),
        'precision': float(precision_score(y_arr, pred, zero_division=0)),
        'recall': float(recall_score(y_arr, pred, zero_division=0)),
        'accuracy': float(accuracy_score(y_arr, pred)),
        'false_positive_rate': float(fp / max(1, fp + tn)),
        'tn': tn,
        'fp': fp,
        'fn': fn,
        'tp': tp,
        'rows': int(len(y_arr)),
        'prevalence': float(np.mean(y_arr)),
        'threshold': float(threshold),
        'precision_target_met': bool(precision_target_met),
    }


def compute_configuration_fingerprint(
    *,
    mode: str,
    source_sha256: str,
    train_partition_fingerprint: str,
    validation_partition_fingerprint: str,
    feature_version: str,
    model_family: str,
    effective_classifier_params: dict[str, Any],
    seed: int,
    threshold_policy: str,
    min_precision_target: float,
    candidate_role: str,
    implementation_fingerprint: str | None = None,
) -> str:
    """Compute canonical SHA-256 configuration fingerprint covering every effective parameter (REV-051)."""
    if candidate_role not in SUPPORTED_CANDIDATE_ROLES:
        raise ValueError(f'Invalid candidate_role {candidate_role!r}')
    impl_fp = implementation_fingerprint or compute_source_implementation_fingerprint()

    def _normalize_param(v: Any) -> Any:
        if isinstance(v, (bool, str, int, type(None))):
            return v
        if isinstance(v, float):
            return repr(v) if not np.isfinite(v) else v
        if isinstance(v, (np.integer, np.floating, np.bool_)):
            return _normalize_param(v.item())
        if isinstance(v, dict):
            return {str(k): _normalize_param(val) for k, val in sorted(v.items(), key=lambda x: str(x[0]))}
        if isinstance(v, (list, tuple)):
            return [_normalize_param(x) for x in v]
        return str(v)

    canonical_doc = {
        'fingerprint_schema_version': 1,
        'mode': mode,
        'source_sha256': str(source_sha256).upper(),
        'train_partition_fingerprint': train_partition_fingerprint,
        'validation_partition_fingerprint': validation_partition_fingerprint,
        'feature_version': feature_version,
        'feature_contract': get_feature_names(feature_version),
        'preprocessing_spec': get_feature_preprocessing_spec(feature_version),
        'model_family': model_family,
        'candidate_role': candidate_role,
        'effective_classifier_params': _normalize_param(effective_classifier_params),
        'seed': int(seed),
        'threshold_policy': threshold_policy,
        'min_precision_target': float(min_precision_target),
        'dependency_versions': {
            'python': platform.python_version(),
            'numpy': np.__version__,
            'pandas': pd.__version__,
            'scikit_learn': sklearn.__version__,
            'joblib': joblib.__version__,
        },
        'implementation_fingerprint': impl_fp,
    }
    raw = json.dumps(canonical_doc, sort_keys=True, separators=(',', ':'))
    return _sha256_bytes(raw.encode('utf-8'))


def _compute_experiment_run_id(
    *,
    mode: str,
    spec: CandidateSpec,
    dev_fingerprint: str,
    seed: int,
    trees: int,
    config_fingerprint: str | None = None,
) -> str:
    if config_fingerprint is not None:
        payload = f'{ARTIFACT_SCHEMA_VERSION}:{mode}:{spec.experiment_id}:{config_fingerprint}'
        return hashlib.sha256(payload.encode('utf-8')).hexdigest()[:16]
    payload = (
        f'{ARTIFACT_SCHEMA_VERSION}:{mode}:{spec.experiment_id}:{spec.model_family}:'
        f'{spec.feature_version}:{dev_fingerprint}:{seed}:{trees}:{sklearn.__version__}'
    )
    return hashlib.sha256(payload.encode('utf-8')).hexdigest()[:16]


def _generate_execution_id() -> str:
    ts = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    return f'exec_{ts}_{uuid.uuid4().hex[:8]}'


def run_candidate_experiment(
    spec: CandidateSpec,
    train_df: pd.DataFrame,
    val_df: pd.DataFrame,
    *,
    mode: str,
    dev_info: dict[str, Any],
    source_meta: dict[str, Any],
    execution_dir: str | Path,
    execution_id: str,
    seed: int = 42,
    trees: int = 120,
    n_jobs: int = -1,
    min_precision: float = 0.60,
    project_root: str | Path = '.',
    implementation_fingerprint: str | None = None,
) -> dict[str, Any]:
    """Fit one candidate in an immutable execution folder with staged completion tracking."""
    validate_safe_identifier(spec.experiment_id, 'experiment_id')
    validate_safe_identifier(execution_id, 'execution_id')
    role = spec.resolved_role
    if role != get_candidate_role(spec.model_family):
        raise ValueError(f'candidate_role {role!r} disagrees with model_family {spec.model_family!r}')

    root = Path(os.path.realpath(Path(project_root))).resolve()
    exp_dir = Path(execution_dir).resolve() / spec.experiment_id
    if exp_dir.exists():
        raise FileExistsError(f'Refusing to reuse existing candidate execution folder: {exp_dir}')
    exp_dir.mkdir(parents=True, exist_ok=False)

    status_path = exp_dir / 'status.json'
    _atomic_write_text(
        status_path,
        json.dumps({'experiment_id': spec.experiment_id, 'execution_id': execution_id, 'status': 'RUNNING'}, indent=2),
    )

    try:
        y_train = labels(train_df).to_numpy(dtype=np.int64)
        y_val = labels(val_df).to_numpy(dtype=np.int64)

        model = build_model_pipeline(
            feature_version=spec.feature_version,
            model_family=spec.model_family,
            seed=seed,
            trees=trees,
            n_jobs=n_jobs,
            hyperparameters=spec.hyperparameters,
        )
        effective_params = model.named_steps['classifier'].get_params()
        threshold_policy = f'maximize_full_precision_f2_subject_to_precision_ge_{float(min_precision):.2f}'
        config_fp = compute_configuration_fingerprint(
            mode=mode,
            source_sha256=source_meta['source_sha256'],
            train_partition_fingerprint=dev_info['train_partition_fingerprint'],
            validation_partition_fingerprint=dev_info['validation_partition_fingerprint'],
            feature_version=spec.feature_version,
            model_family=spec.model_family,
            effective_classifier_params=effective_params,
            seed=seed,
            threshold_policy=threshold_policy,
            min_precision_target=min_precision,
            candidate_role=role,
            implementation_fingerprint=implementation_fingerprint,
        )

        tracemalloc.start()
        t0 = time.perf_counter()
        model.fit(train_df, y_train)
        fit_seconds = time.perf_counter() - t0
        t1 = time.perf_counter()
        val_scores = predict_positive_scores(model, val_df)
        predict_seconds = time.perf_counter() - t1
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        thresh_info = choose_validation_threshold_details(y_val, val_scores, min_precision=min_precision)
        threshold = thresh_info['threshold']
        target_met = thresh_info['precision_target_met']
        val_metrics = evaluate_validation_predictions(y_val, val_scores, threshold, target_met)
        val_metrics['fit_seconds'] = round(float(fit_seconds), 4)
        val_metrics['val_predict_seconds'] = round(float(predict_seconds), 4)
        val_metrics['peak_traced_memory_mb'] = round(float(peak_bytes / 1e6), 2)
        val_metrics['threshold_details'] = thresh_info

        run_id = _compute_experiment_run_id(
            mode=mode,
            spec=spec,
            dev_fingerprint=dev_info['dev_partition_fingerprint'],
            seed=seed,
            trees=trees,
            config_fingerprint=config_fp,
        )

        artifact_path = exp_dir / 'model.joblib'
        save_experiment_artifact(
            artifact_path,
            model=model,
            mode=mode,
            feature_version=spec.feature_version,
            model_family=spec.model_family,
            experiment_id=spec.experiment_id,
            threshold=threshold,
            precision_target_met=target_met,
            run_id=run_id,
            seed=seed,
            hyperparameters=effective_params,
            validation_metrics=val_metrics,
            config_fingerprint=config_fp,
            execution_id=execution_id,
            candidate_role=role,
        )
        artifact_sha256 = _sha256_file(artifact_path)

        config_doc = {
            'artifact_schema_version': ARTIFACT_SCHEMA_VERSION,
            'mode': mode,
            'execution_id': execution_id,
            'experiment_id': spec.experiment_id,
            'model_family': spec.model_family,
            'candidate_role': role,
            'feature_version': spec.feature_version,
            'eligible_for_selection': bool(spec.eligible_for_selection and spec.model_family != MODEL_FAMILY_DUMMY),
            'seed': int(seed),
            'threshold_policy': threshold_policy,
            'min_precision_target': float(min_precision),
            'configuration_fingerprint': config_fp,
            'implementation_fingerprint': implementation_fingerprint or compute_source_implementation_fingerprint(),
            'hyperparameters': effective_params,
            'preprocessing_spec': get_feature_preprocessing_spec(spec.feature_version),
            'sklearn_version': sklearn.__version__,
            'run_id': run_id,
            'source_metadata': source_meta,
            'development_partition': dev_info,
        }
        _atomic_write_text(exp_dir / 'experiment_config.json', json.dumps(config_doc, indent=2))

        metrics_doc = {
            'experiment_id': spec.experiment_id,
            'execution_id': execution_id,
            'status': 'COMPLETED',
            'mode': mode,
            'model_family': spec.model_family,
            'candidate_role': role,
            'feature_version': spec.feature_version,
            'eligible_for_selection': bool(spec.eligible_for_selection and spec.model_family != MODEL_FAMILY_DUMMY),
            'run_id': run_id,
            'configuration_fingerprint': config_fp,
            'artifact_schema_version': ARTIFACT_SCHEMA_VERSION,
            'artifact_path': (
                artifact_path.relative_to(root).as_posix() if root in artifact_path.parents else str(artifact_path)
            ),
            'artifact_size_bytes': int(artifact_path.stat().st_size),
            'artifact_sha256': artifact_sha256,
            'validation': val_metrics,
            'held_out_rows_used_for_fitting': False,
            'held_out_rows_used_for_threshold_selection': False,
            'held_out_rows_used_for_candidate_selection': False,
            'held_out_rows_scored': False,
        }
        _atomic_write_text(exp_dir / 'validation_metrics.json', json.dumps(metrics_doc, indent=2))
        _atomic_write_text(
            status_path,
            json.dumps({'experiment_id': spec.experiment_id, 'execution_id': execution_id, 'status': 'COMPLETED'}, indent=2),
        )

        pr_prec, pr_rec, _ = precision_recall_curve(y_val, val_scores)
        if len(pr_prec) > 500:
            idx = np.unique(np.linspace(0, len(pr_prec) - 1, 500, dtype=int))
            pr_prec_plot = pr_prec[idx].tolist()
            pr_rec_plot = pr_rec[idx].tolist()
        else:
            pr_prec_plot = pr_prec.tolist()
            pr_rec_plot = pr_rec.tolist()

        del model, val_scores
        gc.collect()

        return {
            **metrics_doc,
            '_pr_curve': {'precision': pr_prec_plot, 'recall': pr_rec_plot},
        }
    except Exception as exc:
        if tracemalloc.is_tracing():
            tracemalloc.stop()
        _atomic_write_text(
            status_path,
            json.dumps({'experiment_id': spec.experiment_id, 'execution_id': execution_id, 'status': 'FAILED', 'error': str(exc)}, indent=2),
        )
        raise


def _validate_candidate_row(row: dict[str, Any]) -> None:
    """Strictly validate candidate identity, roles, feature version, metric bounds, and confusion counts (REV-062)."""
    if not isinstance(row, dict):
        raise ValueError('Candidate record must be a dict')
    status = row.get('status')
    if status is not None and status != 'COMPLETED':
        raise ValueError(f'Incomplete or failed candidate {row.get("experiment_id")!r} (status={status!r}) cannot participate in selection')

    exp_id = row.get('experiment_id')
    if not isinstance(exp_id, str) or not exp_id:
        raise ValueError('Candidate record missing non-empty experiment_id')
    validate_safe_identifier(exp_id, 'experiment_id')

    run_id = row.get('run_id')
    if not isinstance(run_id, str) or not run_id.strip():
        raise ValueError(f'Candidate {exp_id!r} missing non-empty run_id')

    feat_ver = row.get('feature_version')
    if feat_ver not in (BASELINE_FEATURE_VERSION, ENGINEERED_FEATURE_VERSION):
        raise ValueError(f'Candidate {exp_id!r} has unsupported feature_version {feat_ver!r}')

    fam = row.get('model_family')
    if fam not in SUPPORTED_MODEL_FAMILIES:
        raise ValueError(f'Unsupported candidate model_family {fam!r}')

    role = row.get('candidate_role')
    if role not in SUPPORTED_CANDIDATE_ROLES:
        raise ValueError(f'Unsupported candidate_role {role!r}')
    if role != get_candidate_role(fam):
        raise ValueError(
            f'Candidate {exp_id!r} candidate_role {role!r} is inconsistent with model_family {fam!r}'
        )

    elig = row.get('eligible_for_selection')
    if not isinstance(elig, (bool, np.bool_)):
        raise ValueError(f'Candidate {exp_id!r} eligible_for_selection must be boolean, got {type(elig).__name__}')

    val = row.get('validation')
    if not isinstance(val, dict):
        raise ValueError(f'Candidate {exp_id!r} missing validation metrics')

    unit_interval_metrics = (
        'average_precision',
        'roc_auc',
        'f2',
        'f1',
        'precision',
        'recall',
        'accuracy',
        'false_positive_rate',
        'prevalence',
        'threshold',
    )
    for req_metric in unit_interval_metrics:
        mval = val.get(req_metric)
        if isinstance(mval, (bool, np.bool_)) or not isinstance(mval, (int, float, np.integer, np.floating)):
            raise ValueError(f'Candidate {exp_id!r} metric {req_metric} must be real numeric, got {mval!r}')
        fval = float(mval)
        if not np.isfinite(fval) or not (0.0 <= fval <= 1.0):
            raise ValueError(f'Candidate {exp_id!r} metric {req_metric}={fval!r} outside [0.0, 1.0]')

    if not isinstance(val.get('precision_target_met'), (bool, np.bool_)):
        raise ValueError(f'Candidate {exp_id!r} missing boolean precision_target_met')

    cm_counts: dict[str, int] = {}
    for count_key in ('tn', 'fp', 'fn', 'tp', 'rows'):
        cval = val.get(count_key)
        if isinstance(cval, (bool, np.bool_)) or not isinstance(cval, (int, np.integer)):
            raise ValueError(f'Candidate {exp_id!r} count {count_key}={cval!r} must be an exact non-boolean integer')
        ival = int(cval)
        if ival < 0:
            raise ValueError(f'Candidate {exp_id!r} count {count_key}={ival} cannot be negative')
        cm_counts[count_key] = ival

    cm_sum = cm_counts['tn'] + cm_counts['fp'] + cm_counts['fn'] + cm_counts['tp']
    if cm_counts['rows'] <= 0 or cm_sum != cm_counts['rows']:
        raise ValueError(
            f'Candidate {exp_id!r} confusion matrix sum ({cm_sum}) disagrees with rows ({cm_counts["rows"]})'
        )


def select_primary_candidate(results: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """Select champion strictly among approved PRIMARY_CANDIDATE (LR/RF) using full-precision primary rules (REV-048/053/054)."""
    for row in results:
        _validate_candidate_row(row)

    eligible = [
        r for r in results
        if r.get('model_family') in PRIMARY_MODEL_FAMILIES
        and r.get('model_family') != MODEL_FAMILY_DUMMY
        and r.get('candidate_role', get_candidate_role(r['model_family'])) == PRIMARY_CANDIDATE
        and r.get('eligible_for_selection', True)
    ]
    if not eligible:
        raise ValueError('No eligible primary candidate experiments available for selection')

    # Full-precision primary ordering:
    # 1. average_precision (desc)
    # 2. f2 (desc)
    # 3. baseline_v1 (0) preferred over engineered_v2 (1) on exact ties
    # 4. logistic_regression (0) preferred over random_forest (1) on exact ties
    # 5. ascending experiment_id
    def _primary_sort_key(row: dict[str, Any]) -> tuple[Any, ...]:
        val = row['validation']
        feat_rank = 0 if row['feature_version'] == BASELINE_FEATURE_VERSION else 1
        fam_rank = 0 if row['model_family'] == MODEL_FAMILY_LOGISTIC else 1
        return (
            -float(val['average_precision']),
            -float(val['f2']),
            feat_rank,
            fam_rank,
            str(row['experiment_id']),
        )

    return min(eligible, key=_primary_sort_key)


def select_exploratory_champion(results: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """Select champion across real PRIMARY + EXPLORATORY models, excluding dummy baseline unconditionally."""
    for row in results:
        _validate_candidate_row(row)

    eligible = [
        r for r in results
        if r.get('model_family') != MODEL_FAMILY_DUMMY
        and r.get('candidate_role', get_candidate_role(r['model_family'])) in (PRIMARY_CANDIDATE, EXPLORATORY_CANDIDATE)
        and r.get('eligible_for_selection', True)
    ]
    if not eligible:
        raise ValueError('No eligible exploratory/primary candidate experiments available for selection')

    def _exploratory_sort_key(row: dict[str, Any]) -> tuple[Any, ...]:
        val = row['validation']
        feat_rank = 0 if row['feature_version'] == BASELINE_FEATURE_VERSION else 1
        fam_rank = MODEL_COMPLEXITY_RANK.get(row['model_family'], 99)
        prec_rank = 0 if bool(val.get('precision_target_met')) else 1
        return (
            -float(val['average_precision']),
            -float(val['f2']),
            prec_rank,
            -float(val['roc_auc']),
            fam_rank,
            feat_rank,
            str(row['experiment_id']),
        )

    return min(eligible, key=_exploratory_sort_key)


def select_best_candidate(results: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """Default safe selector delegating strictly to approved primary candidate selection (REV-048)."""
    return select_primary_candidate(results)


def freeze_primary_selection(
    *,
    manifest_path: str | Path,
    manifest_doc: dict[str, Any],
) -> Path:
    """Write a frozen selection manifest atomically while rejecting overwrite of existing frozen files."""
    if '\x00' in str(manifest_path):
        raise ValueError('Frozen selection path contains NUL byte')
    _reject_symlinks_in_path(Path(manifest_path))
    target = Path(os.path.realpath(Path(manifest_path))).resolve()
    if target.exists():
        raise FileExistsError(f'Refusing to overwrite existing frozen selection manifest: {target}')
    _atomic_write_text(target, json.dumps(manifest_doc, indent=2))
    return target


def _export_comparison_plots(
    *,
    mode: str,
    results: Sequence[dict[str, Any]],
    champion_id: str,
    report_dir: Path,
) -> list[str]:
    report_dir.mkdir(parents=True, exist_ok=True)
    exported: list[str] = []

    sorted_rows = sorted(
        results,
        key=lambda r: (r['validation']['average_precision'], r['validation']['f2']),
        reverse=False,
    )
    labels_txt = [
        f"{r['model_family']}\n({r['feature_version']})"
        + (' [PRIMARY SELECTED]' if r['experiment_id'] == champion_id else '')
        for r in sorted_rows
    ]
    ap_vals = [r['validation']['average_precision'] for r in sorted_rows]
    colors = [
        '#1b7837' if r['experiment_id'] == champion_id
        else '#999999' if r['model_family'] == MODEL_FAMILY_DUMMY
        else '#762a83' if r['feature_version'] == ENGINEERED_FEATURE_VERSION
        else '#2166ac'
        for r in sorted_rows
    ]

    fig, ax = plt.subplots(figsize=(9, 5.2))
    bars = ax.barh(labels_txt, ap_vals, color=colors)
    ax.set_xlim(0.0, min(1.05, max(ap_vals + [0.5]) + 0.08))
    ax.set_xlabel('Validation Average Precision (AP)')
    ax.set_title(f'{mode.upper()} Validation Average Precision Comparison (Development Split Only)')
    for bar, val in zip(bars, ap_vals):
        ax.text(val + 0.01, bar.get_y() + bar.get_height() / 2, f'{val:.4f}', va='center', fontsize=8.5)
    fig.tight_layout()
    ap_bar_path = report_dir / f'{mode}_ap_comparison.png'
    fig.savefig(ap_bar_path, dpi=160)
    plt.close(fig)
    exported.append(ap_bar_path.name)

    fig, ax = plt.subplots(figsize=(7.5, 5.5))
    for r in sorted_rows:
        curve = r.get('_pr_curve')
        if not curve:
            continue
        lw = 2.4 if r['experiment_id'] == champion_id else 1.3
        ls = '-' if r['feature_version'] == ENGINEERED_FEATURE_VERSION else '--'
        lbl = f"{r['model_family']} ({r['feature_version']}) AP={r['validation']['average_precision']:.3f}"
        ax.plot(curve['recall'], curve['precision'], lw=lw, ls=ls, label=lbl)
    prevalence = sorted_rows[0]['validation']['prevalence']
    ax.axhline(prevalence, color='gray', ls=':', lw=1.2, label=f'Prior prevalence ({prevalence:.3f})')
    ax.axhline(0.60, color='#d95f02', ls='-.', lw=1.0, label='Precision target (0.60)')
    ax.set_xlim(0.0, 1.0)
    ax.set_ylim(0.0, 1.05)
    ax.set_xlabel('Validation Recall')
    ax.set_ylabel('Validation Precision')
    ax.set_title(f'{mode.upper()} Validation Precision-Recall Curves')
    ax.legend(loc='lower left', fontsize=7.5)
    fig.tight_layout()
    pr_curves_path = report_dir / f'{mode}_validation_pr_curves.png'
    fig.savefig(pr_curves_path, dpi=160)
    plt.close(fig)
    exported.append(pr_curves_path.name)

    fig, ax = plt.subplots(figsize=(8.0, 5.2))
    for r in results:
        v = r['validation']
        marker = '*' if r['experiment_id'] == champion_id else ('^' if r['feature_version'] == ENGINEERED_FEATURE_VERSION else 'o')
        size = 180 if r['experiment_id'] == champion_id else 80
        ax.scatter(
            v['recall'],
            v['precision'],
            s=size,
            marker=marker,
            label=f"{r['model_family']} ({r['feature_version']}) F2={v['f2']:.3f}",
        )
    ax.axhline(0.60, color='#d95f02', ls='-.', lw=1.0, label='Min precision target (0.60)')
    ax.set_xlim(0.0, 1.05)
    ax.set_ylim(0.0, 1.05)
    ax.set_xlabel('Validation Recall at Selected Threshold')
    ax.set_ylabel('Validation Precision at Selected Threshold')
    ax.set_title(f'{mode.upper()} Precision vs Recall Tradeoff (F2-Optimal Thresholds)')
    ax.legend(loc='lower left', fontsize=7.5)
    fig.tight_layout()
    tradeoff_path = report_dir / f'{mode}_f2_recall_precision_tradeoff.png'
    fig.savefig(tradeoff_path, dpi=160)
    plt.close(fig)
    exported.append(tradeoff_path.name)

    return exported


def run_development_experiments(
    mode: str,
    *,
    project_root: str | Path = '.',
    train_path: str | Path | None = None,
    output_dir: str | Path = 'outputs/experiments',
    report_dir: str | Path = 'reports/model_development',
    seed: int = 42,
    trees: int = 120,
    n_jobs: int = -1,
    min_precision: float = 0.60,
    experiments: Sequence[CandidateSpec] | None = None,
    include_exploratory: bool = False,
    execution_id: str | None = None,
    allow_artificial_fixture: bool = False,
) -> dict[str, Any]:
    """Execute immutable development-only model comparison inside `executions/<execution_id>/`."""
    if mode not in ('synthetic', 'unsw'):
        raise ValueError(f"Unsupported mode {mode!r}; expected 'synthetic' or 'unsw'")

    out_root, rep_root = _validate_safe_execution_roots(output_dir, report_dir)
    exec_id = execution_id if execution_id is not None else _generate_execution_id()
    validate_safe_identifier(exec_id, 'execution_id')

    exec_dir = out_root / mode / 'executions' / exec_id
    if exec_dir.exists():
        raise FileExistsError(f'Refusing to reuse existing execution directory: {exec_dir}')

    rep_exec_dir = rep_root / 'executions' / exec_id
    if rep_exec_dir.exists():
        raise FileExistsError(f'Refusing to reuse existing report execution directory: {rep_exec_dir}')

    root = Path(os.path.realpath(Path(project_root))).resolve()
    raw_df, source_meta = load_development_source_frame(
        mode,
        project_root=root,
        train_path=train_path,
        allow_artificial_fixture=allow_artificial_fixture,
    )
    train_df, val_df, dev_info = prepare_development_partitions(raw_df, mode, seed=seed)
    del raw_df
    gc.collect()

    exec_dir.mkdir(parents=True, exist_ok=False)
    rep_exec_dir.mkdir(parents=True, exist_ok=False)
    _atomic_write_text(
        exec_dir / 'execution_status.json',
        json.dumps({'execution_id': exec_id, 'mode': mode, 'status': 'RUNNING'}, indent=2),
    )

    impl_fp = compute_source_implementation_fingerprint()
    grid = (
        list(experiments)
        if experiments is not None
        else get_default_experiment_grid(include_exploratory=include_exploratory)
    )

    results: list[dict[str, Any]] = []
    try:
        for spec in grid:
            res = run_candidate_experiment(
                spec,
                train_df,
                val_df,
                mode=mode,
                dev_info=dev_info,
                source_meta=source_meta,
                execution_dir=exec_dir,
                execution_id=exec_id,
                seed=seed,
                trees=trees,
                n_jobs=n_jobs,
                min_precision=min_precision,
                project_root=root,
                implementation_fingerprint=impl_fp,
            )
            results.append(res)

        primary_champion = select_primary_candidate(results)
        exploratory_rows = [r for r in results if r['candidate_role'] == EXPLORATORY_CANDIDATE]
        exploratory_champion = select_exploratory_champion(results) if exploratory_rows else None

        exported_plots = _export_comparison_plots(
            mode=mode,
            results=results,
            champion_id=primary_champion['experiment_id'],
            report_dir=rep_exec_dir,
        )

        dummy_ref = next((r for r in results if r['model_family'] == MODEL_FAMILY_DUMMY), None)
        rf_base_ref = next(
            (
                r
                for r in results
                if r['model_family'] == MODEL_FAMILY_RANDOM_FOREST
                and r['feature_version'] == BASELINE_FEATURE_VERSION
            ),
            None,
        )

        summary_rows: list[dict[str, Any]] = []
        for r in sorted(results, key=lambda x: x['validation']['average_precision'], reverse=True):
            v = r['validation']
            ap_vs_dummy = (v['average_precision'] - dummy_ref['validation']['average_precision']) if dummy_ref else None
            ap_vs_rf_base = (v['average_precision'] - rf_base_ref['validation']['average_precision']) if rf_base_ref else None
            summary_rows.append(
                {
                    'experiment_id': r['experiment_id'],
                    'execution_id': exec_id,
                    'model_family': r['model_family'],
                    'candidate_role': r['candidate_role'],
                    'feature_version': r['feature_version'],
                    'eligible_for_selection': r['eligible_for_selection'],
                    'is_selected_champion': r['experiment_id'] == primary_champion['experiment_id'],
                    'is_exploratory_champion': bool(
                        exploratory_champion and r['experiment_id'] == exploratory_champion['experiment_id']
                    ),
                    'average_precision': v['average_precision'],
                    'roc_auc': v['roc_auc'],
                    'f2': v['f2'],
                    'f1': v['f1'],
                    'precision': v['precision'],
                    'recall': v['recall'],
                    'accuracy': v['accuracy'],
                    'false_positive_rate': v['false_positive_rate'],
                    'threshold': v['threshold'],
                    'precision_target_met': v['precision_target_met'],
                    'tn': v['tn'],
                    'fp': v['fp'],
                    'fn': v['fn'],
                    'tp': v['tp'],
                    'fit_seconds': v['fit_seconds'],
                    'val_predict_seconds': v['val_predict_seconds'],
                    'peak_traced_memory_mb': v['peak_traced_memory_mb'],
                    'delta_ap_vs_dummy_prior': ap_vs_dummy,
                    'delta_ap_vs_rf_baseline_v1': ap_vs_rf_base,
                    'run_id': r['run_id'],
                    'configuration_fingerprint': r['configuration_fingerprint'],
                    'artifact_sha256': r['artifact_sha256'],
                    'artifact_size_bytes': r['artifact_size_bytes'],
                }
            )

        csv_path = rep_exec_dir / f'{mode}_experiment_comparison.csv'
        pd.DataFrame(summary_rows).to_csv(csv_path, index=False)

        primary_rule = {
            'primary_metric': 'average_precision (full precision)',
            'secondary_metric': 'f2 (full precision)',
            'tie_break_order': [
                'average_precision (desc, unrounded)',
                'f2 (desc, unrounded)',
                'baseline_v1 preference over engineered_v2',
                'logistic_regression preference over random_forest',
                'experiment_id (asc)',
            ],
            'approved_primary_families': list(PRIMARY_MODEL_FAMILIES),
            'dummy_baseline_excluded_unconditionally': True,
        }

        comparison_report = {
            'mode': mode,
            'execution_id': exec_id,
            'generated_scope': 'DEVELOPMENT_ONLY_NO_HELD_OUT_TEST_SCORING',
            'final_evaluation_status': 'NOT PERFORMED',
            'is_verified_public_benchmark': source_meta['is_verified_public_benchmark'],
            'source_metadata': source_meta,
            'development_partition': dev_info,
            'selection_criterion': primary_rule,
            'selected_champion': {
                'experiment_id': primary_champion['experiment_id'],
                'model_family': primary_champion['model_family'],
                'candidate_role': primary_champion['candidate_role'],
                'feature_version': primary_champion['feature_version'],
                'run_id': primary_champion['run_id'],
                'configuration_fingerprint': primary_champion['configuration_fingerprint'],
                'artifact_schema_version': ARTIFACT_SCHEMA_VERSION,
                'artifact_path': primary_champion['artifact_path'],
                'artifact_sha256': primary_champion['artifact_sha256'],
                'artifact_size_bytes': primary_champion['artifact_size_bytes'],
                'validation': primary_champion['validation'],
            },
            'exploratory_champion': {
                'experiment_id': exploratory_champion['experiment_id'],
                'model_family': exploratory_champion['model_family'],
                'candidate_role': exploratory_champion['candidate_role'],
                'feature_version': exploratory_champion['feature_version'],
                'run_id': exploratory_champion['run_id'],
                'average_precision': exploratory_champion['validation']['average_precision'],
            }
            if exploratory_champion
            else None,
            'candidates': summary_rows,
            'exported_charts': exported_plots,
        }
        rep_json_path = rep_exec_dir / f'{mode}_experiment_comparison.json'
        _atomic_write_text(rep_json_path, json.dumps(comparison_report, indent=2))
        _atomic_write_text(exec_dir / 'comparison_report.json', json.dumps(comparison_report, indent=2))

        selection_manifest = {
            'manifest_schema_version': 2,
            'selection_policy_id': 'approved_primary_protocol_v1',
            'mode': mode,
            'execution_id': exec_id,
            'selected_experiment_id': primary_champion['experiment_id'],
            'model_family': primary_champion['model_family'],
            'candidate_role': primary_champion['candidate_role'],
            'feature_version': primary_champion['feature_version'],
            'artifact_schema_version': ARTIFACT_SCHEMA_VERSION,
            'artifact_path': primary_champion['artifact_path'],
            'artifact_sha256': primary_champion['artifact_sha256'],
            'artifact_size_bytes': primary_champion['artifact_size_bytes'],
            'run_id': primary_champion['run_id'],
            'configuration_fingerprint': primary_champion['configuration_fingerprint'],
            'implementation_fingerprint': impl_fp,
            'threshold': primary_champion['validation']['threshold'],
            'precision_target_met': primary_champion['validation']['precision_target_met'],
            'validation_metrics': primary_champion['validation'],
            'source_dataset_sha256': source_meta['source_sha256'],
            'is_verified_public_benchmark': source_meta['is_verified_public_benchmark'],
            'development_partition': dev_info,
            'selection_criterion': primary_rule,
            'final_evaluation_status': 'NOT PERFORMED',
        }
        _atomic_write_text(exec_dir / 'selection_manifest.json', json.dumps(selection_manifest, indent=2))
        _atomic_write_text(
            exec_dir / 'execution_status.json',
            json.dumps({'execution_id': exec_id, 'mode': mode, 'status': 'COMPLETED'}, indent=2),
        )
        return comparison_report
    except Exception as exc:
        _atomic_write_text(
            exec_dir / 'execution_status.json',
            json.dumps({'execution_id': exec_id, 'mode': mode, 'status': 'FAILED', 'error': str(exc)}, indent=2),
        )
        raise


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        description='Run immutable, leak-free development-only model comparisons and record selection manifest.'
    )
    parser.add_argument('--mode', choices=['synthetic', 'unsw'], required=True)
    parser.add_argument('--train', default=None, help='Optional override path to development training CSV.')
    parser.add_argument('--output-dir', default='outputs/experiments')
    parser.add_argument('--report-dir', default='reports/model_development')
    parser.add_argument('--seed', type=int, default=42)
    parser.add_argument('--trees', type=int, default=120)
    parser.add_argument('--n-jobs', type=int, default=-1)
    parser.add_argument('--min-precision', type=float, default=0.60)
    parser.add_argument(
        '--include-exploratory',
        action='store_true',
        help='Include exploratory Extra Trees & HistGradientBoosting families alongside approved LR/RF primary matrix.',
    )
    args = parser.parse_args(argv)

    summary = run_development_experiments(
        args.mode,
        train_path=args.train,
        output_dir=args.output_dir,
        report_dir=args.report_dir,
        seed=args.seed,
        trees=args.trees,
        n_jobs=args.n_jobs,
        min_precision=args.min_precision,
        include_exploratory=args.include_exploratory,
    )
    champ = summary['selected_champion']
    print(
        json.dumps(
            {
                'mode': summary['mode'],
                'execution_id': summary['execution_id'],
                'final_evaluation_status': summary['final_evaluation_status'],
                'selected_primary_champion': {
                    'experiment_id': champ['experiment_id'],
                    'model_family': champ['model_family'],
                    'candidate_role': champ['candidate_role'],
                    'feature_version': champ['feature_version'],
                    'average_precision': champ['validation']['average_precision'],
                    'f2': champ['validation']['f2'],
                    'precision': champ['validation']['precision'],
                    'recall': champ['validation']['recall'],
                    'threshold': champ['validation']['threshold'],
                    'run_id': champ['run_id'],
                    'configuration_fingerprint': champ['configuration_fingerprint'],
                },
            },
            indent=2,
        )
    )


if __name__ == '__main__':
    main()
