"""Frozen final model evaluation, subset generalization analysis, and alert-burden reporting (TASK 006)."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import gc
import hashlib
import io
import json
import math
import os
from pathlib import Path
import platform
import shutil
import stat
import subprocess
import sys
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
    average_precision_score,
    confusion_matrix,
    precision_recall_curve,
    roc_auc_score,
    roc_curve,
)

from .alerts import validate_probability_scores
from .ingestion import load_csv, read_raw_bytes
from .model_development import (
    OFFICIAL_UNSW_TESTING_SHA256,
    OFFICIAL_UNSW_TRAINING_SHA256,
    prepare_development_partitions,
)
from .model_pipeline import (
    ARTIFACT_SCHEMA_VERSION,
    PRIMARY_MODEL_FAMILIES,
    _validate_threshold_scalar,
    load_frozen_selection,
    predict_positive_scores,
    validate_safe_identifier,
)
from .schema import FEATURES, analyze_numeric_series, features, labels, normalize

FROZEN_PROTOCOL_SHA256 = 'B622F45F368586B42120AF9F2048447992492B3755988AAEE0270EA85AB2D6AA'
FROZEN_SYNTHETIC_MANIFEST_SHA256 = '6F8941764780EE3D3AE590D29B5B70C2C8E2F5563D2C59CA92C194521BA98DC2'
FROZEN_UNSW_MANIFEST_SHA256 = 'FC72A88828F0C63DF41DAB6D3DF999C5EE3E17CA686FD36EB5D94F07BC3CC984'
SIMULATE_PY_EXPECTED_SHA256 = 'EC880A001ECCDBF3537BC5F4C57CF18B898BA8A9A2B294A100B01A08917D6652'

UNSW_TEST_EXPECTED_SIZE = 15380800
UNSW_TEST_EXPECTED_ROWS = 82332
UNSW_TRAIN_EXPECTED_SIZE = 32293018
UNSW_TRAIN_EXPECTED_ROWS = 175341

SYNTHETIC_EXPECTED_SCENARIOS = frozenset({
    'normal_web',
    'normal_dns',
    'normal_bulk',
    'normal_failed',
    'scan_like',
    'flood_like',
    'unusual_transfer',
})

_REPO_ROOT = Path(__file__).resolve().parent.parent


def _sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest().upper()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as handle:
        while chunk := handle.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest().upper()


def _reject_symlinks_in_path(cand: Path) -> None:
    probe = cand if cand.is_absolute() else (Path.cwd() / cand)
    for anc in (probe, *probe.parents):
        try:
            if anc.is_symlink():
                raise ValueError(f'Refusing symlinked path component ({anc})')
        except OSError:
            pass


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


def _strict_json_dumps(obj: Any) -> str:
    return json.dumps(obj, indent=2, allow_nan=False)


def _compute_eval_implementation_fingerprint() -> str:
    pkg_dir = Path(__file__).resolve().parent
    tracked = ['schema.py', 'ingestion.py', 'feature_engineering.py', 'model_pipeline.py', 'evaluation.py', 'simulate.py']
    payload = {f: (_sha256_file(pkg_dir / f) if (pkg_dir / f).is_file() else None) for f in tracked}
    return _sha256_bytes(json.dumps(payload, sort_keys=True, separators=(',', ':')).encode('utf-8'))


_UNSET = object()


def load_final_evaluation_protocol(
    project_root: str | Path = '.',
    *,
    protocol_relpath: str = 'outputs/experiments/evaluation_protocol/task006_protocol.json',
    expected_protocol_sha256: Any = _UNSET,
) -> tuple[dict[str, Any], str]:
    """Load and verify the immutable pre-registered TASK 006 evaluation protocol."""
    if '\x00' in str(project_root) or '\x00' in str(protocol_relpath):
        raise ValueError('Protocol path contains invalid NUL byte')
    root = Path(os.path.realpath(Path(project_root))).resolve()
    _reject_symlinks_in_path(root / protocol_relpath)
    proto_path = Path(os.path.realpath(root / protocol_relpath)).resolve()
    if root not in proto_path.parents or not proto_path.is_file():
        raise FileNotFoundError(f'Frozen evaluation protocol not found inside root: {proto_path}')

    raw_bytes = proto_path.read_bytes()
    actual_sha = _sha256_bytes(raw_bytes)
    exp_sha = FROZEN_PROTOCOL_SHA256 if expected_protocol_sha256 is _UNSET else expected_protocol_sha256
    if exp_sha is not None:
        if actual_sha != exp_sha.strip().upper():
            raise ValueError(
                f'Frozen protocol SHA-256 mismatch: expected {exp_sha.upper()}, got {actual_sha}'
            )

    try:
        protocol = json.loads(raw_bytes.decode('utf-8'))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f'Malformed frozen protocol JSON: {exc}') from exc

    if not isinstance(protocol, dict):
        raise ValueError('Frozen protocol must decode to a JSON object')
    if protocol.get('protocol_schema_version') != 1:
        raise ValueError(f'Unsupported protocol_schema_version {protocol.get("protocol_schema_version")!r}')
    if protocol.get('protocol_id') != 'task006_final_evaluation_protocol_v1':
        raise ValueError(f'Unexpected protocol_id {protocol.get("protocol_id")!r}')
    if protocol.get('final_evaluation_status') != 'NOT PERFORMED':
        raise ValueError(
            f'Pre-evaluation protocol status must remain "NOT PERFORMED", got {protocol.get("final_evaluation_status")!r}'
        )
    if not isinstance(protocol.get('synthetic_final_evaluation'), dict) or not isinstance(protocol.get('unsw_final_evaluation'), dict):
        raise ValueError('Frozen protocol missing required synthetic_final_evaluation or unsw_final_evaluation blocks')
    return protocol, actual_sha


def verify_evaluation_readiness(
    mode: str,
    *,
    project_root: str | Path = '.',
    protocol_relpath: str = 'outputs/experiments/evaluation_protocol/task006_protocol.json',
    manifest_relpath: str | None = None,
    expected_protocol_sha256: Any = _UNSET,
    expected_manifest_sha256: str | None = None,
    verify_simulator_hash: bool = True,
    verify_dev_fingerprints: bool = True,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]:
    """Run all Section 13 frozen-artifact readiness gates before generating or scoring evaluation data."""
    if mode not in ('synthetic', 'unsw'):
        raise ValueError(f"Unsupported mode {mode!r}; expected 'synthetic' or 'unsw'")

    root = Path(os.path.realpath(Path(project_root))).resolve()
    protocol, protocol_sha = load_final_evaluation_protocol(
        root,
        protocol_relpath=protocol_relpath,
        expected_protocol_sha256=expected_protocol_sha256,
    )

    proto_block = protocol['synthetic_final_evaluation'] if mode == 'synthetic' else protocol['unsw_final_evaluation']
    resolved_manifest_rel = manifest_relpath or proto_block.get('frozen_primary_manifest')
    if not isinstance(resolved_manifest_rel, str) or not resolved_manifest_rel:
        raise ValueError(f'Missing frozen_primary_manifest in protocol for {mode}')
    _reject_symlinks_in_path(root / resolved_manifest_rel)
    man_path = Path(os.path.realpath(root / resolved_manifest_rel)).resolve()
    if root not in man_path.parents or not man_path.is_file():
        raise FileNotFoundError(f'Frozen selection manifest missing: {man_path}')

    man_sha = _sha256_file(man_path)
    default_expected_man_sha = (
        FROZEN_SYNTHETIC_MANIFEST_SHA256 if mode == 'synthetic' else FROZEN_UNSW_MANIFEST_SHA256
    )
    exp_m_sha = expected_manifest_sha256 if expected_manifest_sha256 is not None else default_expected_man_sha
    if exp_m_sha is not None and man_sha != exp_m_sha.strip().upper():
        raise ValueError(
            f'Frozen {mode} manifest SHA-256 mismatch: expected {exp_m_sha.upper()}, got {man_sha}'
        )

    t_model0 = time.perf_counter()
    manifest, bundle = load_frozen_selection(
        man_path,
        project_root=root,
        expected_mode=mode,
        verify_metrics_report=True,
        strict_task006=True,
    )
    model_load_seconds = time.perf_counter() - t_model0

    # Cross-check frozen manifest vs frozen protocol commitment
    for field_m, field_p in (
        ('selected_experiment_id', 'frozen_experiment_id'),
        ('run_id', 'frozen_run_id'),
        ('artifact_path', 'frozen_artifact_path'),
        ('artifact_sha256', 'frozen_artifact_sha256'),
    ):
        if manifest.get(field_m) != proto_block.get(field_p):
            raise ValueError(f'Manifest {field_m} disagrees with protocol {field_p}')
    if float(manifest['threshold']) != float(proto_block['frozen_threshold']):
        raise ValueError('Manifest threshold disagrees with protocol frozen_threshold')

    sim_candidate = Path(os.path.realpath(root / 'threat_detection' / 'simulate.py')).resolve()
    sim_path = sim_candidate if sim_candidate.is_file() else (Path(__file__).resolve().parent / 'simulate.py')
    sim_sha = _sha256_file(sim_path) if sim_path.is_file() else None
    if verify_simulator_hash:
        if sim_sha != SIMULATE_PY_EXPECTED_SHA256:
            raise ValueError(
                f'Simulator source SHA-256 mismatch: expected {SIMULATE_PY_EXPECTED_SHA256}, got {sim_sha}'
            )

    dev_reconstruct_ok = False
    if verify_dev_fingerprints:
        src_rel = 'data/synthetic.csv' if mode == 'synthetic' else 'data/raw/UNSW_NB15_training-set.csv'
        cols = (FEATURES + ['label', 'episode']) if mode == 'synthetic' else (FEATURES + ['label'])
        dev_raw_path = Path(os.path.realpath(root / src_rel)).resolve()
        dev_bytes = read_raw_bytes(dev_raw_path)
        dev_src_sha = _sha256_bytes(dev_bytes)
        if dev_src_sha != manifest['source_dataset_sha256']:
            raise ValueError(f'Development source SHA-256 mismatch: expected {manifest["source_dataset_sha256"]}, got {dev_src_sha}')
        dev_df = load_csv(io.BytesIO(dev_bytes), selected_columns=cols)
        _, _, dev_info = prepare_development_partitions(dev_df, mode, seed=42)
        if dev_info['train_partition_fingerprint'] != manifest['train_partition_fingerprint']:
            raise ValueError('Reconstructed train_partition_fingerprint disagrees with frozen manifest')
        if dev_info['validation_partition_fingerprint'] != manifest['validation_partition_fingerprint']:
            raise ValueError('Reconstructed validation_partition_fingerprint disagrees with frozen manifest')
        del dev_df
        gc.collect()
        dev_reconstruct_ok = True

    readiness = {
        'mode': mode,
        'protocol_sha256': protocol_sha,
        'manifest_sha256': man_sha,
        'artifact_sha256': manifest['artifact_sha256'],
        'artifact_size_bytes': manifest['artifact_size_bytes'],
        'run_id': manifest['run_id'],
        'selected_experiment_id': manifest['selected_experiment_id'],
        'model_family': manifest['model_family'],
        'feature_version': manifest['feature_version'],
        'frozen_threshold': float(manifest['threshold']),
        'n_estimators': int(bundle['model'].named_steps['classifier'].n_estimators),
        'simulator_sha256': sim_sha,
        'dev_partition_fingerprints_verified': dev_reconstruct_ok,
        'model_load_seconds': round(float(model_load_seconds), 4),
        'sklearn_version': sklearn.__version__,
        'readiness_passed': True,
    }
    return protocol, manifest, bundle, readiness


def _validate_iso_timestamps(series: pd.Series) -> None:
    try:
        parsed = pd.to_datetime(series, utc=True, format='ISO8601')
    except Exception as exc:
        raise ValueError(f'Invalid synthetic evaluation timestamps: {exc}') from exc
    if parsed.isna().any():
        raise ValueError('Synthetic evaluation CSV contains invalid timestamps')


def generate_synthetic_final_dataset(
    project_root: str | Path = '.',
    *,
    python_executable: str | Path | None = None,
    protocol: dict[str, Any] | None = None,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Generate fresh synthetic evaluation CSV strictly once using frozen seed=314159 without altering dev data."""
    root = Path(os.path.realpath(Path(project_root))).resolve()
    if protocol is None:
        protocol, _ = load_final_evaluation_protocol(root)
    syn_cfg = protocol['synthetic_final_evaluation']

    out_rel = str(syn_cfg['output_path'])
    out_path = Path(os.path.realpath(root / out_rel)).resolve()
    if root not in out_path.parents:
        raise ValueError(f'Invalid evaluation output path outside root: {out_path}')
    if out_path.exists():
        raise FileExistsError(
            f'Refusing to overwrite existing synthetic final evaluation dataset: {out_path}'
        )

    seed = int(syn_cfg['seed'])
    episodes = int(syn_cfg['episodes'])
    rows_per_ep = int(syn_cfg['rows_per_episode'])
    prefix = str(syn_cfg['prefix'])
    expected_total = int(syn_cfg['total_records'])

    py_exec = str(python_executable or sys.executable)
    cmd = [
        py_exec,
        '-m',
        'threat_detection.simulate',
        '--out',
        out_rel,
        '--seed',
        str(seed),
        '--episodes',
        str(episodes),
        '--rows',
        str(rows_per_ep),
        '--prefix',
        prefix,
    ]
    out_path.parent.mkdir(parents=True, exist_ok=True)
    sub_env = dict(os.environ)
    existing_pp = sub_env.get('PYTHONPATH', '')
    sub_env['PYTHONPATH'] = f'{_REPO_ROOT}{os.pathsep}{existing_pp}' if existing_pp else str(_REPO_ROOT)
    proc = subprocess.run(cmd, cwd=str(root), env=sub_env, capture_output=True, text=True, encoding='utf-8')
    if proc.returncode != 0:
        raise RuntimeError(f'Simulator failed (exit {proc.returncode}): {proc.stdout}\n{proc.stderr}')
    if not out_path.is_file():
        raise FileNotFoundError(f'Expected synthetic evaluation file missing after simulation: {out_path}')

    raw_bytes = read_raw_bytes(out_path)
    actual_sha = _sha256_bytes(raw_bytes)
    eval_df = load_csv(io.BytesIO(raw_bytes))

    # Schema & completeness checks
    features(eval_df)
    y_s = labels(eval_df)
    if len(eval_df) != expected_total:
        raise ValueError(f'Expected {expected_total} rows, got {len(eval_df)}')
    if eval_df['episode'].nunique() != episodes:
        raise ValueError(f'Expected {episodes} episodes, got {eval_df["episode"].nunique()}')
    ep_counts = eval_df['episode'].value_counts()
    if not bool((ep_counts == rows_per_ep).all()):
        raise ValueError(f'Not all episodes contain {rows_per_ep} rows')
    if eval_df['flow_id'].nunique() != expected_total:
        raise ValueError('Duplicate flow_id values generated in synthetic_final.csv')
    actual_scenarios = set(eval_df['scenario'].astype(str).unique())
    if actual_scenarios != SYNTHETIC_EXPECTED_SCENARIOS:
        raise ValueError(f'Expected scenarios {sorted(SYNTHETIC_EXPECTED_SCENARIOS)}, got {sorted(actual_scenarios)}')
    _validate_iso_timestamps(eval_df['timestamp'])

    # Verify independence against development synthetic.csv
    dev_csv = Path(os.path.realpath(root / 'data' / 'synthetic.csv')).resolve()
    dev_df = load_csv(dev_csv)
    ep_overlap = sorted(set(eval_df['episode'].astype(str)) & set(dev_df['episode'].astype(str)))
    fid_overlap = sorted(set(eval_df['flow_id'].astype(str)) & set(dev_df['flow_id'].astype(str)))
    if ep_overlap:
        raise ValueError(f'Episode overlap with synthetic.csv detected: {ep_overlap[:5]}')
    if fid_overlap:
        raise ValueError(f'flow_id overlap with synthetic.csv detected: {fid_overlap[:5]}')

    dev_train_df, dev_val_df, _ = prepare_development_partitions(dev_df, 'synthetic', seed=42)
    dev_only_df = pd.concat([dev_train_df, dev_val_df], ignore_index=True)

    overlap_dev = compute_feature_overlap_masks(eval_df, dev_only_df)
    overlap_full = compute_feature_overlap_masks(eval_df, dev_df)

    # Internal repeated 8-feature signatures inside synthetic_final.csv
    eval_tuples = _normalized_feature_tuples(eval_df)
    unique_eval_tuples = len(set(eval_tuples))

    sim_candidate = root / 'threat_detection' / 'simulate.py'
    sim_sha = _sha256_file(sim_candidate if sim_candidate.is_file() else (Path(__file__).resolve().parent / 'simulate.py'))
    scenario_counts = {str(k): int(v) for k, v in eval_df['scenario'].astype(str).value_counts().sort_index().items()}
    pos_count = int(y_s.sum())
    neg_count = int(len(y_s) - pos_count)

    meta = {
        'output_path': out_rel,
        'generation_command': f'.\\.venv\\Scripts\\python.exe -m threat_detection.simulate --out {out_rel} --seed {seed} --episodes {episodes} --rows {rows_per_ep} --prefix {prefix}',
        'simulator_sha256': sim_sha,
        'seed': seed,
        'episodes': episodes,
        'rows_per_episode': rows_per_ep,
        'prefix': prefix,
        'total_records': int(len(eval_df)),
        'file_size_bytes': len(raw_bytes),
        'dataset_sha256': actual_sha,
        'actual_label_distribution': {
            'benign_0': neg_count,
            'suspicious_1': pos_count,
            'prevalence': float(pos_count / len(y_s)),
        },
        'scenario_distribution': scenario_counts,
        'independence_verification': {
            'distinct_generation_seed': seed != 42,
            'episode_overlap_with_synthetic_csv': 0,
            'flow_id_overlap_with_synthetic_csv': 0,
            'exact_8_feature_overlap_with_dev_7200': int(overlap_dev['observed_in_dev'].sum()),
            'exact_8_feature_overlap_with_full_9000': int(overlap_full['observed_in_dev'].sum()),
            'internal_unique_8_feature_tuples': unique_eval_tuples,
            'internal_duplicate_feature_rows': int(len(eval_df) - unique_eval_tuples),
            'same_simulator_distribution_note': (
                'Fresh observations generated from the same simulator distribution under a separate seed (314159); '
                'does not establish generalization to unseen real-world attack distributions.'
            ),
        },
        'generated_utc': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
    }
    return eval_df, meta


def load_verified_unsw_test(
    project_root: str | Path = '.',
    *,
    expected_test_sha256: str = OFFICIAL_UNSW_TESTING_SHA256,
    expected_test_size: int = UNSW_TEST_EXPECTED_SIZE,
    expected_test_rows: int = UNSW_TEST_EXPECTED_ROWS,
    expected_train_sha256: str = OFFICIAL_UNSW_TRAINING_SHA256,
    expected_train_rows: int = UNSW_TRAIN_EXPECTED_ROWS,
) -> tuple[pd.DataFrame, pd.DataFrame, dict[str, Any]]:
    """Verify acquisition manifest and load official UNSW testing + development CSVs via same-content SHA checks."""
    root = Path(os.path.realpath(Path(project_root))).resolve()
    man_rel = 'data/raw/unsw_acquisition_manifest.json'
    _reject_symlinks_in_path(root / man_rel)
    man_path = Path(os.path.realpath(root / man_rel)).resolve()
    if not man_path.is_file():
        raise FileNotFoundError(f'UNSW acquisition manifest missing: {man_path}')

    manifest = json.loads(man_path.read_text(encoding='utf-8'))
    files = manifest.get('files', {})
    tr_meta = files.get('training', {})
    te_meta = files.get('testing', {})

    if str(tr_meta.get('expected_sha256', '')).upper() != expected_train_sha256.upper():
        raise ValueError('UNSW manifest training SHA-256 mismatch')
    if str(te_meta.get('expected_sha256', '')).upper() != expected_test_sha256.upper():
        raise ValueError('UNSW manifest testing SHA-256 mismatch')

    te_rel = str(te_meta['local_mapped_filename'])
    tr_rel = str(tr_meta['local_mapped_filename'])
    _reject_symlinks_in_path(root / te_rel)
    _reject_symlinks_in_path(root / tr_rel)
    te_path = Path(os.path.realpath(root / te_rel)).resolve()
    tr_path = Path(os.path.realpath(root / tr_rel)).resolve()
    if root not in te_path.parents or not te_path.is_file():
        raise FileNotFoundError(f'UNSW testing CSV missing: {te_path}')
    if root not in tr_path.parents or not tr_path.is_file():
        raise FileNotFoundError(f'UNSW training CSV missing: {tr_path}')

    t0 = time.perf_counter()
    te_raw = read_raw_bytes(te_path)
    te_sha = _sha256_bytes(te_raw)
    if len(te_raw) != expected_test_size:
        raise ValueError(f'UNSW testing CSV byte size mismatch: expected {expected_test_size}, got {len(te_raw)}')
    if te_sha != expected_test_sha256.upper():
        raise ValueError(f'UNSW testing CSV SHA-256 mismatch: expected {expected_test_sha256}, got {te_sha}')

    # Validate complete CSV structure before projecting modeling + evaluation columns (REV-047)
    sel_te_cols = FEATURES + ['label', 'attack_cat', 'id']
    test_df = load_csv(io.BytesIO(te_raw), selected_columns=sel_te_cols)
    load_te_s = time.perf_counter() - t0
    del te_raw

    t_schema0 = time.perf_counter()
    features(test_df)
    y_test = labels(test_df)
    schema_s = time.perf_counter() - t_schema0
    if len(test_df) != expected_test_rows:
        raise ValueError(f'UNSW testing CSV expected {expected_test_rows} rows, got {len(test_df)}')

    tr_raw = read_raw_bytes(tr_path)
    tr_sha = _sha256_bytes(tr_raw)
    if tr_sha != expected_train_sha256.upper():
        raise ValueError(f'UNSW training CSV SHA-256 mismatch: expected {expected_train_sha256}, got {tr_sha}')
    dev_df = load_csv(io.BytesIO(tr_raw), selected_columns=FEATURES + ['label'])
    del tr_raw
    if len(dev_df) != expected_train_rows:
        raise ValueError(f'UNSW training CSV expected {expected_train_rows} rows, got {len(dev_df)}')

    pos_te = int(y_test.sum())
    neg_te = int(len(y_test) - pos_te)
    cat_counts = {str(k): int(v) for k, v in test_df['attack_cat'].astype(str).value_counts().sort_index().items()}

    provenance = {
        'source_path': te_rel,
        'dataset_sha256': te_sha,
        'file_size_bytes': expected_test_size,
        'total_records': int(len(test_df)),
        'development_source_path': tr_rel,
        'development_dataset_sha256': tr_sha,
        'development_records': int(len(dev_df)),
        'provenance_note': (
            'Verified copy of pinned third-party Hugging Face mirror (Mireu-Lab/UNSW-NB15); partition identity '
            'corroborated by official counts (175,341 / 82,332) and published class/category distributions. '
            'Direct byte-level authentication against original UNSW-hosted files remains unverified.'
        ),
        'actual_label_distribution': {
            'normal_0': neg_te,
            'attack_1': pos_te,
            'prevalence': float(pos_te / len(y_test)),
        },
        'attack_cat_distribution': cat_counts,
        'test_load_seconds': round(float(load_te_s), 4),
        'schema_validation_seconds': round(float(schema_s), 4),
        'projected_dataframe_memory_mb': round(float(test_df.memory_usage(deep=True).sum() / 1e6), 2),
    }
    return test_df, dev_df, provenance


def _safe_ratio(num: int, den: int) -> float | None:
    return float(num / den) if den > 0 else None


def _exact_nonneg_int(val: Any, name: str) -> int:
    if isinstance(val, (bool, np.bool_)) or not isinstance(val, (int, np.integer)):
        raise ValueError(f'{name} must be an exact non-negative integer, got {val!r}')
    iv = int(val)
    if iv < 0:
        raise ValueError(f'{name} cannot be negative, got {iv}')
    return iv


def _validate_unit_float_or_none(val: Any, name: str, *, allow_none: bool = True) -> float | None:
    if val is None:
        if not allow_none:
            raise ValueError(f'{name} cannot be None')
        return None
    if isinstance(val, (bool, np.bool_)) or not isinstance(val, (int, float, np.integer, np.floating)):
        raise ValueError(f'{name} must be a finite real float in [0.0, 1.0], got {val!r}')
    fv = float(val)
    if not math.isfinite(fv) or fv < 0.0 or fv > 1.0:
        raise ValueError(f'{name} must be finite within [0.0, 1.0], got {val!r}')
    return fv


def _validate_evaluation_inputs(
    y_true: Any,
    scores: Any,
    threshold: Any,
    *,
    frame: pd.DataFrame | None = None,
    observed_mask: Any = None,
) -> tuple[np.ndarray, np.ndarray, float, pd.DataFrame | None, np.ndarray | None]:
    """Validate binary labels, scores, threshold, and optional frame/mask alignment (REV-065)."""
    clean_thresh = _validate_threshold_scalar(threshold)
    if isinstance(y_true, pd.DataFrame) or isinstance(scores, pd.DataFrame):
        raise ValueError('y_true and scores must be 1D sequences, not DataFrames')

    if isinstance(y_true, pd.Series) and isinstance(scores, pd.Series):
        if not y_true.index.equals(scores.index):
            raise ValueError('y_true and scores Series indices must match identically')

    norm_frame: pd.DataFrame | None = None
    if frame is not None:
        if not isinstance(frame, pd.DataFrame):
            raise ValueError('frame must be a pandas DataFrame')
        if isinstance(y_true, pd.Series) and not frame.index.equals(y_true.index):
            raise ValueError('frame and y_true Series indices must match identically')
        if isinstance(scores, pd.Series) and not frame.index.equals(scores.index):
            raise ValueError('frame and scores Series indices must match identically')
        norm_frame = normalize(frame).reset_index(drop=True)

    if isinstance(y_true, (np.ndarray, pd.Series)):
        y_raw = y_true.to_numpy() if isinstance(y_true, pd.Series) else y_true
        if y_raw.ndim != 1:
            raise ValueError(f'y_true must be 1D, got shape {y_raw.shape}')
        y_series = pd.Series(y_raw)
    else:
        y_list = list(y_true)
        if any(isinstance(el, (list, tuple, np.ndarray, pd.Series)) for el in y_list):
            raise ValueError('y_true must be 1D')
        y_series = pd.Series(y_list, dtype=object) if len(y_list) > 0 else pd.Series([], dtype=np.int64)

    if isinstance(scores, (np.ndarray, pd.Series)):
        score_raw = scores.to_numpy() if isinstance(scores, pd.Series) else scores
        if score_raw.ndim != 1:
            raise ValueError(f'scores must be 1D, got shape {score_raw.shape}')
        score_series = pd.Series(score_raw)
        score_len = len(score_raw)
    else:
        score_list = list(scores)
        if any(isinstance(el, (list, tuple, np.ndarray, pd.Series)) for el in score_list):
            raise ValueError('scores must be 1D')
        score_raw = np.asarray(score_list, dtype=object)
        score_series = pd.Series(score_list, dtype=object) if len(score_list) > 0 else pd.Series([], dtype=np.float64)
        score_len = len(score_list)

    if len(y_series) != score_len:
        raise ValueError(f'y_true ({len(y_series)}) and scores ({score_len}) length mismatch')
    if norm_frame is not None and len(norm_frame) != len(y_series):
        raise ValueError(f'frame ({len(norm_frame)}) and y_true ({len(y_series)}) length mismatch')

    if len(y_series) > 0:
        diag_y = analyze_numeric_series(y_series, check_integer=True)
        y_valid = (
            diag_y['finite']
            & (~diag_y['missing'])
            & (~diag_y['whitespace_only'])
            & (~diag_y['unsupported_type'])
            & (~diag_y['parse_failure'])
            & (~diag_y['non_finite'])
            & (~diag_y['fractional'])
            & (~diag_y['overflow'])
            & (~diag_y['underflow'])
            & (~diag_y['negative'])
            & (~diag_y['out_of_range'])
            & diag_y['coerced'].isin([0.0, 1.0])
        )
        if not bool(y_valid.all()):
            raise ValueError('y_true must contain exact binary integers {0, 1} (booleans/fractional rejected)')
        y_arr = diag_y['coerced'].to_numpy(dtype=np.int64)
        score_arr = validate_probability_scores(scores)
    else:
        y_arr = np.asarray([], dtype=np.int64)
        score_arr = validate_probability_scores(scores)

    mask_arr: np.ndarray | None = None
    if observed_mask is not None:
        if isinstance(observed_mask, pd.DataFrame):
            raise ValueError('observed_mask must be 1D, not DataFrame')
        if isinstance(observed_mask, pd.Series) and norm_frame is not None and isinstance(frame, pd.DataFrame):
            if not frame.index.equals(observed_mask.index):
                raise ValueError('frame and observed_mask Series indices must match identically')
        raw_mask = observed_mask.to_numpy() if isinstance(observed_mask, pd.Series) else np.asarray(observed_mask)
        if raw_mask.ndim != 1 or len(raw_mask) != len(y_arr):
            raise ValueError('observed_mask must be 1D with the same length as y_true')
        if not np.issubdtype(raw_mask.dtype, np.bool_):
            raise ValueError('observed_mask must contain boolean values')
        mask_arr = raw_mask.astype(bool, copy=False)

    return y_arr, score_arr, clean_thresh, norm_frame, mask_arr


def evaluate_binary_predictions(
    y_true: np.ndarray | pd.Series | Sequence[Any],
    scores: np.ndarray | pd.Series | Sequence[Any],
    threshold: float,
) -> dict[str, Any]:
    """Compute complete binary evaluation metrics strictly without refitting or NaN/Inf JSON leakage."""
    y_arr, score_arr, clean_thresh, _, _ = _validate_evaluation_inputs(y_true, scores, threshold)

    if len(y_arr) == 0:
        empty_res = {
            'rows': 0,
            'actual_benign': 0,
            'actual_positive': 0,
            'predicted_benign': 0,
            'predicted_suspicious': 0,
            'prevalence': None,
            'predicted_alert_rate': None,
            'tn': 0,
            'fp': 0,
            'fn': 0,
            'tp': 0,
            'accuracy': None,
            'balanced_accuracy': None,
            'precision': None,
            'recall': None,
            'specificity': None,
            'f1': None,
            'f2': None,
            'average_precision': None,
            'roc_auc': None,
            'false_positive_rate': None,
            'false_negative_rate': None,
            'brier_score': None,
            'threshold': clean_thresh,
            'undefined_metrics_notes': ['Empty subset (0 rows): all rate and ranking metrics omitted (null).'],
        }
        verify_metric_consistency(empty_res)
        return empty_res

    pred_arr = (score_arr >= clean_thresh).astype(np.int64)
    tn, fp, fn, tp = map(int, confusion_matrix(y_arr, pred_arr, labels=[0, 1]).ravel())
    total = int(len(y_arr))
    actual_pos = int(tp + fn)
    actual_neg = int(tn + fp)
    pred_pos = int(tp + fp)
    pred_neg = int(tn + fn)

    notes: list[str] = []
    accuracy = _safe_ratio(tp + tn, total)
    precision = _safe_ratio(tp, tp + fp)
    if precision is None:
        notes.append('precision undefined (TP + FP == 0; zero predicted suspicious alerts).')
    recall = _safe_ratio(tp, tp + fn)
    if recall is None:
        notes.append('recall undefined (TP + FN == 0; zero actual positives).')
    specificity = _safe_ratio(tn, tn + fp)
    if specificity is None:
        notes.append('specificity undefined (TN + FP == 0; zero actual benign records).')

    fpr = _safe_ratio(fp, fp + tn)
    if fpr is None:
        notes.append('false_positive_rate undefined (FP + TN == 0; zero actual benign records).')
    fnr = _safe_ratio(fn, fn + tp)
    if fnr is None:
        notes.append('false_negative_rate undefined (FN + TP == 0; zero actual positive records).')

    balanced_acc = float((recall + specificity) / 2.0) if (recall is not None and specificity is not None) else None
    if balanced_acc is None:
        notes.append('balanced_accuracy undefined (requires both classes in subset).')

    if precision is None or recall is None:
        f1 = None
        f2 = None
        notes.append('f1/f2 omitted (requires both actual positives and predicted positives or defined precision/recall).')
    elif (precision + recall) == 0.0:
        f1 = 0.0
        f2 = 0.0
    else:
        f1 = float((2.0 * precision * recall) / (precision + recall))
        f2 = float((5.0 * precision * recall) / (4.0 * precision + recall))

    unique_classes = np.unique(y_arr)
    if unique_classes.size == 2:
        ap = float(average_precision_score(y_arr, score_arr))
        roc = float(roc_auc_score(y_arr, score_arr))
    else:
        ap = None
        roc = None
        notes.append(f'average_precision and roc_auc not reported for single-class subset (classes present={unique_classes.tolist()}).')

    brier = float(np.mean((score_arr - y_arr) ** 2))

    result = {
        'rows': total,
        'actual_benign': actual_neg,
        'actual_positive': actual_pos,
        'predicted_benign': pred_neg,
        'predicted_suspicious': pred_pos,
        'prevalence': float(actual_pos / total),
        'predicted_alert_rate': float(pred_pos / total),
        'tn': tn,
        'fp': fp,
        'fn': fn,
        'tp': tp,
        'accuracy': accuracy,
        'balanced_accuracy': balanced_acc,
        'precision': precision,
        'recall': recall,
        'specificity': specificity,
        'f1': f1,
        'f2': f2,
        'average_precision': ap,
        'roc_auc': roc,
        'false_positive_rate': fpr,
        'false_negative_rate': fnr,
        'brier_score': brier,
        'threshold': clean_thresh,
        'undefined_metrics_notes': notes,
    }
    verify_metric_consistency(result)
    return result


def verify_metric_consistency(m: dict[str, Any]) -> None:
    """Strictly verify exact confusion-count types, formulas, bounds, undefined policy, and JSON validity (REV-068)."""
    if not isinstance(m, dict):
        raise ValueError('Metric payload must be a dictionary')

    required_keys = (
        'rows', 'actual_benign', 'actual_positive', 'predicted_benign', 'predicted_suspicious',
        'prevalence', 'predicted_alert_rate', 'tn', 'fp', 'fn', 'tp',
        'accuracy', 'balanced_accuracy', 'precision', 'recall', 'specificity',
        'f1', 'f2', 'average_precision', 'roc_auc',
        'false_positive_rate', 'false_negative_rate', 'brier_score', 'threshold',
        'undefined_metrics_notes',
    )
    missing = [k for k in required_keys if k not in m]
    if missing:
        raise ValueError(f'Metric payload missing required keys: {missing}')

    try:
        json.dumps(m, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ValueError(f'Metric payload is not strict finite JSON: {exc}') from exc

    if not isinstance(m['undefined_metrics_notes'], list) or not all(
        isinstance(note, str) for note in m['undefined_metrics_notes']
    ):
        raise ValueError('undefined_metrics_notes must be a list of strings')

    _validate_threshold_scalar(m['threshold'])

    tn = _exact_nonneg_int(m['tn'], 'tn')
    fp = _exact_nonneg_int(m['fp'], 'fp')
    fn = _exact_nonneg_int(m['fn'], 'fn')
    tp = _exact_nonneg_int(m['tp'], 'tp')
    total = _exact_nonneg_int(m['rows'], 'rows')
    actual_positive = _exact_nonneg_int(m['actual_positive'], 'actual_positive')
    actual_benign = _exact_nonneg_int(m['actual_benign'], 'actual_benign')
    predicted_suspicious = _exact_nonneg_int(m['predicted_suspicious'], 'predicted_suspicious')
    predicted_benign = _exact_nonneg_int(m['predicted_benign'], 'predicted_benign')

    if tn + fp + fn + tp != total:
        raise ValueError(f'Confusion sum ({tn + fp + fn + tp}) != total rows ({total})')
    if tp + fn != actual_positive:
        raise ValueError('TP + FN != actual_positive')
    if tn + fp != actual_benign:
        raise ValueError('TN + FP != actual_benign')
    if tp + fp != predicted_suspicious:
        raise ValueError('TP + FP != predicted_suspicious')
    if tn + fn != predicted_benign:
        raise ValueError('TN + FN != predicted_benign')

    rate_fields = (
        'prevalence', 'predicted_alert_rate', 'accuracy', 'balanced_accuracy',
        'precision', 'recall', 'specificity', 'f1', 'f2',
        'average_precision', 'roc_auc', 'false_positive_rate', 'false_negative_rate',
        'brier_score',
    )
    validated: dict[str, float | None] = {
        k: _validate_unit_float_or_none(m[k], k, allow_none=True) for k in rate_fields
    }

    tol = 1e-12
    if total == 0:
        non_null = [k for k, v in validated.items() if v is not None]
        if non_null:
            raise ValueError(f'Empty-subset metrics must all be None, found values for {non_null}')
        return

    def _expect_ratio(field: str, num: int, den: int) -> float | None:
        actual = validated[field]
        if den == 0:
            if actual is not None:
                raise ValueError(f'{field} must be None when denominator is 0, got {actual!r}')
            return None
        if actual is None:
            raise ValueError(f'{field} cannot be None when denominator is {den}')
        expected = float(num / den)
        if abs(actual - expected) > tol:
            raise ValueError(f'{field} mismatch: expected {expected}, got {actual}')
        return actual

    _expect_ratio('prevalence', actual_positive, total)
    _expect_ratio('predicted_alert_rate', predicted_suspicious, total)
    _expect_ratio('accuracy', tp + tn, total)
    prec = _expect_ratio('precision', tp, tp + fp)
    rec = _expect_ratio('recall', tp, actual_positive)
    spec = _expect_ratio('specificity', tn, actual_benign)
    fpr = _expect_ratio('false_positive_rate', fp, actual_benign)
    fnr = _expect_ratio('false_negative_rate', fn, actual_positive)

    if rec is not None and fpr is not None and spec is not None and abs((1.0 - spec) - fpr) > tol:
        raise ValueError('false_positive_rate disagrees with 1 - specificity')
    if rec is not None and fnr is not None and abs((1.0 - rec) - fnr) > tol:
        raise ValueError('false_negative_rate disagrees with 1 - recall')

    bal = validated['balanced_accuracy']
    if rec is None or spec is None:
        if bal is not None:
            raise ValueError('balanced_accuracy must be None for single-class subset')
    else:
        exp_bal = float((rec + spec) / 2.0)
        if bal is None or abs(bal - exp_bal) > tol:
            raise ValueError(f'balanced_accuracy mismatch: expected {exp_bal}, got {bal}')

    f1_val, f2_val = validated['f1'], validated['f2']
    if prec is None or rec is None:
        if f1_val is not None or f2_val is not None:
            raise ValueError('f1/f2 must be None when precision or recall is undefined')
    elif (prec + rec) == 0.0:
        if f1_val != 0.0 or f2_val != 0.0:
            raise ValueError('f1/f2 must equal 0.0 when precision == 0 and recall == 0')
    else:
        exp_f1 = float((2.0 * prec * rec) / (prec + rec))
        exp_f2 = float((5.0 * prec * rec) / (4.0 * prec + rec))
        if f1_val is None or abs(f1_val - exp_f1) > tol:
            raise ValueError(f'f1 mismatch: expected {exp_f1}, got {f1_val}')
        if f2_val is None or abs(f2_val - exp_f2) > tol:
            raise ValueError(f'f2 mismatch: expected {exp_f2}, got {f2_val}')

    # AP, ROC-AUC and Brier cannot be derived from confusion counts; verify bounds & class-presence policy
    if actual_positive > 0 and actual_benign > 0:
        if validated['average_precision'] is None or validated['roc_auc'] is None:
            raise ValueError('average_precision and roc_auc must be finite floats in [0, 1] when both classes exist')
    else:
        if validated['average_precision'] is not None or validated['roc_auc'] is not None:
            raise ValueError('average_precision and roc_auc must be None for single-class subsets')
    if validated['brier_score'] is None:
        raise ValueError('brier_score must be a finite float in [0, 1] when rows > 0')


def _normalized_feature_tuples(frame: pd.DataFrame) -> list[tuple[Any, ...]]:
    feat_df = features(frame)[FEATURES]
    cols = [feat_df[col].tolist() for col in FEATURES]
    return list(zip(*cols))


def compute_feature_overlap_masks(
    test_frame: pd.DataFrame,
    dev_frame: pd.DataFrame,
    *,
    train_frame: pd.DataFrame | None = None,
    val_frame: pd.DataFrame | None = None,
) -> dict[str, np.ndarray]:
    """Compute exact normalized 8-feature tuple overlap masks (REV-017) ignoring labels and metadata."""
    dev_tuples = set(_normalized_feature_tuples(dev_frame))
    test_tuples = _normalized_feature_tuples(test_frame)
    observed = np.fromiter((t in dev_tuples for t in test_tuples), dtype=bool, count=len(test_tuples))
    novel = ~observed

    if not np.array_equal(observed | novel, np.ones(len(test_tuples), dtype=bool)):
        raise RuntimeError('Feature overlap masks fail exhaustive coverage invariant')
    if np.any(observed & novel):
        raise RuntimeError('Feature overlap masks fail mutual exclusivity invariant')

    result: dict[str, np.ndarray] = {
        'observed_in_dev': observed,
        'novel_to_dev': novel,
    }
    if train_frame is not None and val_frame is not None:
        tr_tuples = set(_normalized_feature_tuples(train_frame))
        va_tuples = set(_normalized_feature_tuples(val_frame))
        in_train = np.fromiter((t in tr_tuples for t in test_tuples), dtype=bool, count=len(test_tuples))
        in_val = np.fromiter((t in va_tuples for t in test_tuples), dtype=bool, count=len(test_tuples))
        val_only = (~in_train) & in_val
        neither = ~(in_train | val_only)
        if not np.array_equal(in_train | val_only, observed):
            raise RuntimeError('Train + val-only union disagrees with dev observed mask')
        if not np.array_equal(neither, novel):
            raise RuntimeError('Complement of train | val disagrees with novel mask')
        if np.any(in_train & val_only):
            raise RuntimeError('Train and val-only overlap masks are not mutually exclusive')
        result['supplementary_observed_in_train'] = in_train
        result['supplementary_observed_val_only'] = val_only
        result['supplementary_novel_to_dev'] = neither

    return result


def evaluate_category_performance(
    frame: pd.DataFrame,
    y_true: np.ndarray | pd.Series | Sequence[Any],
    scores: np.ndarray | pd.Series | Sequence[Any],
    threshold: float,
    category_col: str,
) -> dict[str, Any]:
    """Evaluate aggregate detection recall / FPR across categories or simulation scenarios without row leakage."""
    y_arr, score_arr, clean_thresh, norm_df, _ = _validate_evaluation_inputs(
        y_true, scores, threshold, frame=frame
    )
    if norm_df is None or category_col not in norm_df.columns:
        raise ValueError(f'Missing category column {category_col!r}')

    cats = norm_df[category_col].astype(str)
    rows_out: list[dict[str, Any]] = []
    for cat_name in sorted(cats.unique().tolist()):
        mask = (cats == cat_name).to_numpy()
        y_sub = y_arr[mask]
        s_sub = score_arr[mask]
        p_sub = (s_sub >= clean_thresh).astype(np.int64)
        tn, fp, fn, tp = map(int, confusion_matrix(y_sub, p_sub, labels=[0, 1]).ravel())
        n_rec = int(len(y_sub))
        act_ben = int(tn + fp)
        act_pos = int(tp + fn)
        pred_susp = int(tp + fp)
        pred_ben = int(tn + fn)
        cat_type = 'benign_only' if act_pos == 0 else ('positive_only' if act_ben == 0 else 'mixed')
        rows_out.append({
            'category': cat_name,
            'category_type': cat_type,
            'records': n_rec,
            'actual_benign': act_ben,
            'actual_positive': act_pos,
            'predicted_suspicious': pred_susp,
            'predicted_benign': pred_ben,
            'tn': tn,
            'fp': fp,
            'fn': fn,
            'tp': tp,
            'alert_rate': float(pred_susp / n_rec),
            'detection_recall': _safe_ratio(tp, act_pos),
            'missed_positive_records': fn,
            'false_positive_rate': _safe_ratio(fp, act_ben),
            'score_mean': float(np.mean(s_sub)),
            'score_median': float(np.median(s_sub)),
            'small_sample_flag': bool(n_rec < 100),
        })

    if sum(r['records'] for r in rows_out) != len(norm_df):
        raise RuntimeError('Category performance row counts failed to sum to total records')
    return {
        'category_column': category_col,
        'total_records': int(len(norm_df)),
        'category_count': len(rows_out),
        'categories': rows_out,
        'note': (
            f'Ground-truth {category_col} labels evaluate binary suspicious-vs-benign prediction behavior only; '
            'the model does not predict multiclass category names.'
        ),
    }


def analyze_error_characteristics(
    frame: pd.DataFrame,
    y_true: np.ndarray | pd.Series | Sequence[Any],
    scores: np.ndarray | pd.Series | Sequence[Any],
    threshold: float,
    category_col: str,
    *,
    observed_mask: np.ndarray | pd.Series | Sequence[bool] | None = None,
) -> dict[str, Any]:
    """Compute strictly aggregate false-positive and false-negative breakdowns."""
    y_arr, score_arr, clean_thresh, norm_df, obs_arr = _validate_evaluation_inputs(
        y_true, scores, threshold, frame=frame, observed_mask=observed_mask
    )
    if norm_df is None or category_col not in norm_df.columns:
        raise ValueError(f'Missing category column {category_col!r}')
    pred_arr = (score_arr >= clean_thresh).astype(np.int64)

    fp_mask = (y_arr == 0) & (pred_arr == 1)
    fn_mask = (y_arr == 1) & (pred_arr == 0)
    total_alerts = int((pred_arr == 1).sum())
    actual_benign = int((y_arr == 0).sum())
    actual_pos = int((y_arr == 1).sum())

    def _quantiles(arr: np.ndarray) -> dict[str, float | None]:
        if len(arr) == 0:
            return {'min': None, 'p25': None, 'median': None, 'p75': None, 'max': None, 'mean': None}
        q25, q50, q75 = np.quantile(arr, [0.25, 0.5, 0.75])
        return {
            'min': float(np.min(arr)),
            'p25': float(q25),
            'median': float(q50),
            'p75': float(q75),
            'max': float(np.max(arr)),
            'mean': float(np.mean(arr)),
        }

    cats = norm_df[category_col].astype(str)
    fp_by_cat = {str(k): int(v) for k, v in cats[fp_mask].value_counts().sort_values(ascending=False).items()}
    fn_by_cat = {str(k): int(v) for k, v in cats[fn_mask].value_counts().sort_values(ascending=False).items()}

    fp_count = int(fp_mask.sum())
    fn_count = int(fn_mask.sum())
    out: dict[str, Any] = {
        'false_positives': {
            'total_fp': fp_count,
            'overall_fpr': _safe_ratio(fp_count, actual_benign),
            'share_of_total_alerts': _safe_ratio(fp_count, total_alerts),
            'by_category': fp_by_cat,
            'score_distribution': _quantiles(score_arr[fp_mask]),
        },
        'false_negatives': {
            'total_fn': fn_count,
            'overall_fnr': _safe_ratio(fn_count, actual_pos),
            'by_category': fn_by_cat,
            'score_distribution': _quantiles(score_arr[fn_mask]),
            'terminology_note': 'Missed records represent missed attack-labeled flow records, not confirmed organizational security incidents.',
        },
    }
    if obs_arr is not None:
        out['false_positives']['observed_in_dev_fp'] = int((fp_mask & obs_arr).sum())
        out['false_positives']['novel_to_dev_fp'] = int((fp_mask & (~obs_arr)).sum())
        out['false_negatives']['observed_in_dev_fn'] = int((fn_mask & obs_arr).sum())
        out['false_negatives']['novel_to_dev_fn'] = int((fn_mask & (~obs_arr)).sum())
    return out


def analyze_alert_burden(
    eval_metrics: dict[str, Any],
    *,
    hypothetical_volume: int = 10000,
    prevalences: Sequence[float] = (0.001, 0.005, 0.01, 0.05, 0.10),
) -> dict[str, Any]:
    """Translate measured final evaluation metrics into alert burden and hypothetical prevalence curves."""
    if isinstance(hypothetical_volume, bool) or not isinstance(hypothetical_volume, int) or hypothetical_volume <= 0:
        raise ValueError('hypothetical_volume must be a positive integer')

    recall = eval_metrics.get('recall')
    fpr = eval_metrics.get('false_positive_rate')
    tp = int(eval_metrics['tp'])
    fp = int(eval_metrics['fp'])
    fn = int(eval_metrics['fn'])
    tn = int(eval_metrics['tn'])
    total = int(eval_metrics['rows'])
    if total <= 0:
        raise ValueError('Cannot analyze alert burden on empty metrics')

    actual_summary = {
        'evaluated_records': total,
        'predicted_alert_count': int(tp + fp),
        'actual_alert_rate': float((tp + fp) / total),
        'false_alerts_per_1000_benign': float((1000.0 * fp) / (fp + tn)) if (fp + tn) > 0 else None,
        'missed_positives_per_1000_positive': float((1000.0 * fn) / (fn + tp)) if (fn + tp) > 0 else None,
        'fraction_of_alerts_positive': float(tp / (tp + fp)) if (tp + fp) > 0 else None,
    }

    sensitivity_rows = []
    for p in prevalences:
        if isinstance(p, bool) or not isinstance(p, (int, float)) or not np.isfinite(float(p)) or not (0.0 < float(p) < 1.0):
            raise ValueError(f'Invalid hypothetical prevalence {p!r}; expected finite value strictly in (0, 1)')
        prev = float(p)
        exp_pos = hypothetical_volume * prev
        exp_neg = hypothetical_volume * (1.0 - prev)
        if recall is not None and fpr is not None:
            exp_tp = exp_pos * float(recall)
            exp_fp = exp_neg * float(fpr)
            exp_total_alerts = exp_tp + exp_fp
            hyp_prec = float(exp_tp / exp_total_alerts) if exp_total_alerts > 0.0 else None
        else:
            exp_tp = exp_fp = exp_total_alerts = hyp_prec = None
        sensitivity_rows.append({
            'prevalence': prev,
            'prevalence_pct': round(prev * 100.0, 4),
            'hypothetical_flows': hypothetical_volume,
            'expected_positives': float(exp_pos),
            'expected_negatives': float(exp_neg),
            'expected_true_alerts': exp_tp,
            'expected_false_alerts': exp_fp,
            'expected_total_alerts': exp_total_alerts,
            'hypothetical_precision': hyp_prec,
        })

    return {
        'actual_evaluation_burden': actual_summary,
        'hypothetical_volume': hypothetical_volume,
        'hypothetical_sensitivity': sensitivity_rows,
        'assumption_note': (
            'Hypothetical calculations assume measured final recall and FPR stay constant across varying malicious '
            'traffic prevalences; not established for live enterprise environments.'
        ),
    }


def compare_validation_vs_final(val_metrics: dict[str, Any], final_metrics: dict[str, Any]) -> dict[str, Any]:
    """Build Section 31 validation-vs-final delta table cleanly distinguishing absolute vs relative changes."""
    metric_keys = [
        'average_precision', 'roc_auc', 'accuracy', 'precision', 'recall', 'f1', 'f2', 'false_positive_rate', 'prevalence'
    ]
    rows = []
    for k in metric_keys:
        v = val_metrics.get(k)
        f = final_metrics.get(k)
        abs_diff = (float(f) - float(v)) if (v is not None and f is not None) else None
        rel_pct = ((abs_diff / float(v)) * 100.0) if (abs_diff is not None and float(v) != 0.0) else None
        rows.append({
            'metric': k,
            'validation_value': v,
            'final_evaluation_value': f,
            'absolute_difference': abs_diff,
            'percentage_point_difference': (abs_diff * 100.0) if abs_diff is not None else None,
            'relative_percentage_change': rel_pct,
        })
    return {
        'validation_rows': int(val_metrics['rows']),
        'final_evaluation_rows': int(final_metrics['rows']),
        'metric_deltas': rows,
    }


def _export_evaluation_charts(
    *,
    mode: str,
    y_arr: np.ndarray,
    score_arr: np.ndarray,
    final_metrics: dict[str, Any],
    cat_perf: dict[str, Any],
    val_comp: dict[str, Any],
    out_dirs: Sequence[Path],
    subset_metrics: dict[str, Any] | None = None,
) -> list[str]:
    exported: list[str] = []

    def _save_fig(fig: Any, fname: str) -> None:
        for d in out_dirs:
            d.mkdir(parents=True, exist_ok=True)
            fig.savefig(d / fname, dpi=160)
        plt.close(fig)
        exported.append(fname)

    # 1. Confusion matrix
    cm = np.array([[final_metrics['tn'], final_metrics['fp']], [final_metrics['fn'], final_metrics['tp']]], dtype=int)
    fig, ax = plt.subplots(figsize=(5.5, 4.5))
    ax.imshow(cm, cmap='Blues', interpolation='nearest')
    for i in range(2):
        for j in range(2):
            val = cm[i, j]
            ax.text(j, i, f'{val:,}', ha='center', va='center', color=('white' if val > cm.max() * 0.5 else 'black'), fontsize=12, fontweight='bold')
    ax.set_xticks([0, 1], ['Predicted Benign (0)', 'Predicted Suspicious (1)'])
    ax.set_yticks([0, 1], ['Actual Benign (0)', 'Actual Suspicious (1)'])
    ax.set_title(f'{mode.upper()} Final Evaluation Confusion Matrix\n(Frozen Threshold = {final_metrics["threshold"]:.4f})')
    fig.tight_layout()
    _save_fig(fig, f'{mode}_confusion_matrix.png')

    # 2. Precision-Recall Curve
    prec_c, rec_c, _ = precision_recall_curve(y_arr, score_arr)
    fig, ax = plt.subplots(figsize=(6.8, 4.8))
    ax.plot(rec_c, prec_c, lw=2.0, color='#1b7837', label=f'Frozen Model (AP = {final_metrics["average_precision"]:.4f})')
    ax.axhline(final_metrics['prevalence'], ls='--', color='gray', lw=1.2, label=f'Prevalence baseline ({final_metrics["prevalence"]:.4f})')
    if final_metrics['recall'] is not None and final_metrics['precision'] is not None:
        ax.scatter([final_metrics['recall']], [final_metrics['precision']], s=110, color='#d95f02', zorder=5, label=f'Frozen operating point (t={final_metrics["threshold"]:.4f})')
    ax.set_xlim(0.0, 1.0)
    ax.set_ylim(0.0, 1.05)
    ax.set_xlabel('Recall')
    ax.set_ylabel('Precision')
    ax.set_title(f'{mode.upper()} Final Evaluation Precision-Recall Curve')
    ax.legend(loc='lower left', fontsize=8.5)
    fig.tight_layout()
    _save_fig(fig, f'{mode}_precision_recall_curve.png')

    # 3. ROC Curve
    fpr_c, tpr_c, _ = roc_curve(y_arr, score_arr)
    fig, ax = plt.subplots(figsize=(6.5, 4.8))
    ax.plot(fpr_c, tpr_c, lw=2.0, color='#2166ac', label=f'Frozen Model (ROC-AUC = {final_metrics["roc_auc"]:.4f})')
    ax.plot([0, 1], [0, 1], ls='--', color='gray', lw=1.2, label='Random baseline (0.500)')
    if final_metrics['false_positive_rate'] is not None and final_metrics['recall'] is not None:
        ax.scatter([final_metrics['false_positive_rate']], [final_metrics['recall']], s=110, color='#d95f02', zorder=5, label='Frozen operating point')
    ax.set_xlim(0.0, 1.0)
    ax.set_ylim(0.0, 1.05)
    ax.set_xlabel('False Positive Rate')
    ax.set_ylabel('True Positive Rate (Recall)')
    ax.set_title(f'{mode.upper()} Final Evaluation ROC Curve')
    ax.legend(loc='lower right', fontsize=8.5)
    fig.tight_layout()
    _save_fig(fig, f'{mode}_roc_curve.png')

    # 4. Category / Scenario Performance
    cats = cat_perf['categories']
    cat_labels = [
        f"{c['category']} (n={c['records']:,})" + ('*' if c['small_sample_flag'] else '')
        for c in cats
    ]
    metric_vals = [
        (c['false_positive_rate'] if c['category_type'] == 'benign_only' else c['detection_recall']) or 0.0
        for c in cats
    ]
    bar_colors = [
        '#b2182b' if c['category_type'] == 'benign_only' else '#1b7837'
        for c in cats
    ]
    fig, ax = plt.subplots(figsize=(8.8, max(4.5, 0.45 * len(cats) + 1.5)))
    bars = ax.barh(cat_labels, metric_vals, color=bar_colors)
    ax.set_xlim(0.0, 1.15)
    ax.set_xlabel('Rate (Red = Benign False Positive Rate | Green = Positive Detection Recall)')
    ax.set_title(f'{mode.upper()} Final Evaluation Category Performance (* denotes n < 100)')
    for bar, c, val in zip(bars, cats, metric_vals):
        tag = 'FPR' if c['category_type'] == 'benign_only' else 'Recall'
        ax.text(val + 0.015, bar.get_y() + bar.get_height() / 2, f'{tag}={val:.3f}', va='center', fontsize=8)
    fig.tight_layout()
    cat_fname = 'synthetic_scenario_performance.png' if mode == 'synthetic' else 'unsw_attack_category_performance.png'
    _save_fig(fig, cat_fname)

    # 5. Validation vs Final Comparison
    comp_keys = ['average_precision', 'roc_auc', 'precision', 'recall', 'f2', 'false_positive_rate']
    comp_map = {r['metric']: r for r in val_comp['metric_deltas']}
    v_vals = [comp_map[k]['validation_value'] for k in comp_keys]
    f_vals = [comp_map[k]['final_evaluation_value'] for k in comp_keys]
    x = np.arange(len(comp_keys))
    w = 0.36
    fig, ax = plt.subplots(figsize=(8.5, 4.8))
    ax.bar(x - w / 2, v_vals, w, label=f'Historical Validation (n={val_comp["validation_rows"]:,})', color='#4393c3')
    ax.bar(x + w / 2, f_vals, w, label=f'Final Evaluation (n={val_comp["final_evaluation_rows"]:,})', color='#1b7837')
    ax.set_xticks(x, [k.replace('_', '\n') for k in comp_keys], fontsize=8.5)
    ax.set_ylim(0.0, 1.12)
    ax.set_ylabel('Score / Rate')
    ax.set_title(f'{mode.upper()} Historical Validation vs. Final Evaluation')
    ax.legend()
    fig.tight_layout()
    _save_fig(fig, f'{mode}_validation_comparison.png')

    # 6. Score Distribution (shared bins for benign vs suspicious)
    bins = np.linspace(0.0, 1.0, 26)
    fig, ax = plt.subplots(figsize=(7.5, 4.6))
    ax.hist(score_arr[y_arr == 0], bins=bins, density=True, alpha=0.55, color='#2166ac', label='Actual Benign (0)')
    ax.hist(score_arr[y_arr == 1], bins=bins, density=True, alpha=0.55, color='#d95f02', label='Actual Suspicious (1)')
    ax.axvline(final_metrics['threshold'], color='black', ls='--', lw=1.8, label=f'Frozen threshold ({final_metrics["threshold"]:.4f})')
    ax.set_xlabel('Suspicious-Class Score (Uncalibrated)')
    ax.set_ylabel('Density')
    ax.set_title(f'{mode.upper()} Final Evaluation Score Distribution')
    ax.legend()
    fig.tight_layout()
    _save_fig(fig, f'{mode}_score_distribution.png')

    # 7. UNSW Subset Comparison
    if subset_metrics is not None:
        sub_names = ['full_official_test', 'previously_observed_in_dev', 'novel_to_dev']
        sub_labels = ['Full Test\n(82,332)', 'Previously Observed\n(in Dev)', 'Novel\n(Not in Dev)']
        sub_keys = ['average_precision', 'precision', 'recall', 'f2', 'false_positive_rate']
        fig, ax = plt.subplots(figsize=(9.2, 5.0))
        x_s = np.arange(len(sub_keys))
        width = 0.25
        for idx, (s_key, s_lbl) in enumerate(zip(sub_names, sub_labels)):
            vals = [subset_metrics[s_key][mk] or 0.0 for mk in sub_keys]
            ax.bar(x_s + (idx - 1) * width, vals, width, label=s_lbl)
        ax.set_xticks(x_s, [k.replace('_', '\n') for k in sub_keys], fontsize=8.5)
        ax.set_ylim(0.0, 1.12)
        ax.set_ylabel('Metric Value')
        ax.set_title('UNSW-NB15 Final Evaluation: Full Test vs. Observed vs. Novel 8-Feature Subsets')
        ax.legend()
        fig.tight_layout()
        _save_fig(fig, 'unsw_subset_comparison.png')

    return exported


CANONICAL_TASK006_EXECUTIONS: dict[str, str] = {
    'synthetic': 'eval_20261204T092442Z_84d4a87d',
    'unsw': 'eval_20261204T092453Z_14ef4373',
}
_REAL_FROZEN_PROTOCOL_SHA256 = 'B622F45F368586B42120AF9F2048447992492B3755988AAEE0270EA85AB2D6AA'


def _verify_canonical_execution_integrity(
    root: Path,
    mode: str,
    exec_dir: Path,
    manifest_obj: dict[str, Any],
) -> None:
    """Authenticate completed canonical TASK 006 evidence against protocol, primary manifest, and summary reports (REV-075, REV-079)."""
    exec_dir_res = Path(os.path.realpath(exec_dir)).resolve()
    exec_base_res = Path(os.path.realpath(root / 'outputs' / 'evaluations' / 'task006' / mode)).resolve()
    if exec_base_res not in exec_dir_res.parents or _is_reparse_or_symlink_path(exec_dir):
        raise RuntimeError(f'Canonical execution directory escapes or is symlinked: {exec_dir}')

    exec_id = exec_dir.name
    if manifest_obj.get('mode') != mode or manifest_obj.get('evaluation_execution_id') != exec_id:
        raise RuntimeError(f'Canonical {exec_id} mode/execution_id mismatch (REV-079)')
    if manifest_obj.get('evaluation_completion_status') != 'COMPLETED':
        raise RuntimeError(f'Canonical {exec_id} completion status is not COMPLETED (REV-079)')

    expected_proto_sha = FROZEN_PROTOCOL_SHA256
    expected_man_sha = FROZEN_SYNTHETIC_MANIFEST_SHA256 if mode == 'synthetic' else FROZEN_UNSW_MANIFEST_SHA256
    if manifest_obj.get('frozen_protocol_sha256') != expected_proto_sha:
        raise RuntimeError(f'Canonical {exec_id} frozen_protocol_sha256 mismatch (REV-075)')
    if manifest_obj.get('frozen_selection_manifest_sha256') != expected_man_sha:
        raise RuntimeError(f'Canonical {exec_id} frozen_selection_manifest_sha256 mismatch (REV-075)')

    _, frozen_man, _, _ = verify_evaluation_readiness(
        mode,
        project_root=root,
        verify_simulator_hash=False,
        verify_dev_fingerprints=False,
    )
    if manifest_obj.get('frozen_artifact_sha256') != frozen_man['artifact_sha256']:
        raise RuntimeError(f'Canonical {exec_id} frozen_artifact_sha256 disagrees with frozen manifest (REV-075)')
    if (
        isinstance(manifest_obj.get('frozen_threshold'), bool)
        or not isinstance(manifest_obj.get('frozen_threshold'), (int, float))
        or float(manifest_obj.get('frozen_threshold', -1.0)) != float(frozen_man['threshold'])
    ):
        raise RuntimeError(f'Canonical {exec_id} frozen_threshold disagrees with frozen manifest (REV-075)')

    ds_sha = manifest_obj.get('dataset_sha256')
    if not isinstance(ds_sha, str) or len(ds_sha) != 64:
        raise RuntimeError(f'Canonical {exec_id} missing valid dataset_sha256 (REV-075)')
    if mode == 'unsw' and ds_sha != OFFICIAL_UNSW_TESTING_SHA256:
        raise RuntimeError(f'Canonical {exec_id} dataset_sha256 disagrees with pinned UNSW test SHA-256 (REV-075)')

    act_metrics = manifest_obj.get('actual_final_metrics')
    verify_metric_consistency(act_metrics)
    if manifest_obj.get('actual_evaluation_record_count') != act_metrics['rows']:
        raise RuntimeError(f'Canonical {exec_id} record count mismatch (REV-075)')

    gen_reports = manifest_obj.get('generated_reports')
    if not isinstance(gen_reports, list) or not gen_reports:
        raise RuntimeError(f'Canonical {exec_id} missing generated_reports list (REV-075)')
    for rep_name in gen_reports:
        rep_p = exec_dir / str(rep_name)
        _reject_symlinks_in_path(rep_p)
        rep_res = Path(os.path.realpath(rep_p)).resolve()
        if exec_dir_res not in rep_res.parents or not rep_p.is_file() or rep_p.stat().st_size == 0:
            raise RuntimeError(f'Canonical {exec_id} missing/empty/unsafe generated report {rep_name!r} (REV-075)')

    final_metrics_path = exec_dir / f'{mode}_final_metrics.json'
    if not final_metrics_path.is_file():
        raise RuntimeError(f'Canonical {exec_id} missing {mode}_final_metrics.json (REV-075)')
    final_doc = json.loads(final_metrics_path.read_text(encoding='utf-8'))
    if (
        not isinstance(final_doc, dict)
        or final_doc.get('evaluation_execution_id') != exec_id
        or final_doc.get('frozen_artifact_sha256') != manifest_obj['frozen_artifact_sha256']
        or final_doc.get('metrics') != act_metrics
    ):
        raise RuntimeError(f'Canonical {exec_id} {mode}_final_metrics.json disagrees with completion manifest (REV-075)')

    # Verify published reports/evaluation summary & inventory copies match canonical execution evidence
    pub_dir = root / 'reports' / 'evaluation'
    pub_final = pub_dir / f'{mode}_final_metrics.json'
    if pub_final.is_file():
        _reject_symlinks_in_path(pub_final)
        pub_doc = json.loads(pub_final.read_text(encoding='utf-8'))
        if (
            not isinstance(pub_doc, dict)
            or pub_doc.get('evaluation_execution_id') != exec_id
            or pub_doc.get('frozen_artifact_sha256') != manifest_obj['frozen_artifact_sha256']
            or pub_doc.get('metrics') != act_metrics
        ):
            raise RuntimeError(f'Published {mode}_final_metrics.json disagrees with canonical completion manifest (REV-079)')


def _is_reparse_or_symlink_path(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
        if path.exists():
            st = os.lstat(path)
            reparse_flag = getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0)
            if reparse_flag and (getattr(st, 'st_file_attributes', 0) & reparse_flag):
                return True
    except OSError:
        return False
    return False


def _find_completed_canonical_evaluation(root: Path, mode: str) -> list[tuple[str, dict[str, Any]]]:
    """Authenticate and return completed canonical TASK 006 evaluations; block on damaged canonical evidence (REV-075, REV-079)."""
    if mode not in ('synthetic', 'unsw'):
        raise ValueError(f'Unsupported evaluation mode {mode!r}')
    base_dir = root / 'outputs' / 'evaluations' / 'task006' / mode
    _reject_symlinks_in_path(base_dir)
    if _is_reparse_or_symlink_path(base_dir):
        raise RuntimeError(f'Refusing symlink/reparse canonical evaluation base directory: {base_dir}')
    completed: list[tuple[str, dict[str, Any]]] = []
    pinned_exec_id = CANONICAL_TASK006_EXECUTIONS[mode]
    is_real_protocol = (FROZEN_PROTOCOL_SHA256 == _REAL_FROZEN_PROTOCOL_SHA256)

    # Against genuine TASK 006 protocol commitment, damaged, failed, missing, or inconsistent canonical assets MUST block
    if is_real_protocol:
        pinned_dir = base_dir / pinned_exec_id
        _reject_symlinks_in_path(pinned_dir)
        if _is_reparse_or_symlink_path(pinned_dir) or not pinned_dir.is_dir():
            raise RuntimeError(
                f'Expected canonical TASK 006 execution {pinned_exec_id} is missing or unsafe for {mode!r}; '
                'refusing to allow canonical re-evaluation (REV-079).'
            )
        pub_rep = root / 'reports' / 'evaluation' / f'{mode}_final_metrics.json'
        _reject_symlinks_in_path(pub_rep)
        if _is_reparse_or_symlink_path(pub_rep) or not pub_rep.is_file():
            raise RuntimeError(
                f'Canonical summary report {pub_rep} is missing or unsafe for {mode!r}; '
                'refusing duplicate final evaluation (REV-079).'
            )

    if not base_dir.is_dir():
        return []
    for child in sorted(base_dir.iterdir()):
        if _is_reparse_or_symlink_path(child) or not child.is_dir():
            continue
        status_path = child / 'execution_status.json'
        man_path = child / 'final_evaluation_manifest.json'
        is_pinned = (child.name == pinned_exec_id) and is_real_protocol

        if not status_path.is_file():
            if is_pinned or man_path.is_file():
                raise RuntimeError(
                    f'Canonical TASK 006 directory {child.name} is missing execution_status.json (REV-079)'
                )
            continue
        try:
            st = json.loads(status_path.read_text(encoding='utf-8'))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RuntimeError(f'Malformed execution_status.json in canonical directory {child.name}: {exc} (REV-079)') from exc
        if not isinstance(st, dict):
            raise RuntimeError(f'Malformed execution_status.json object in {child.name} (REV-079)')

        if not man_path.is_file():
            if is_pinned or st.get('status') == 'COMPLETED':
                raise RuntimeError(
                    f'Canonical TASK 006 directory {child.name} missing final_evaluation_manifest.json (REV-079)'
                )
            continue
        try:
            man = json.loads(man_path.read_text(encoding='utf-8'))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RuntimeError(f'Malformed final_evaluation_manifest.json in {child.name}: {exc} (REV-079)') from exc
        if not isinstance(man, dict):
            raise RuntimeError(f'Malformed final_evaluation_manifest.json object in {child.name} (REV-079)')

        # For genuine pinned canonical evaluation directory OR any manifest claiming COMPLETED, strictly enforce BOTH files!
        if is_pinned or st.get('status') == 'COMPLETED' or man.get('evaluation_completion_status') == 'COMPLETED':
            if st.get('status') != 'COMPLETED':
                raise RuntimeError(
                    f'Canonical TASK 006 directory {child.name} has non-COMPLETED status {st.get("status")!r}; '
                    'blocking re-evaluation on incomplete/failed canonical evidence (REV-079).'
                )
            if st.get('mode') != mode or st.get('execution_id') != child.name:
                raise RuntimeError(
                    f'Canonical TASK 006 directory {child.name} execution_status.json identity mismatch (REV-079)'
                )
            if man.get('evaluation_completion_status') != 'COMPLETED':
                raise RuntimeError(
                    f'Canonical TASK 006 directory {child.name} manifest completion status is {man.get("evaluation_completion_status")!r} (REV-079)'
                )
            _verify_canonical_execution_integrity(root, mode, child, man)
            completed.append((child.name, man))
    return completed


def _atomic_copy_file(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = dst.with_name(f'.tmp_{dst.name}_{os.getpid()}')
    try:
        shutil.copy2(src, tmp_path)
        os.replace(tmp_path, dst)
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def evaluate_frozen_model(
    mode: str,
    *,
    project_root: str | Path = '.',
    execution_id: str | None = None,
    allow_research_reevaluation: bool = False,
    research_authorization: str | None = None,
    research_output_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Execute frozen final evaluation with canonical-completion protection and verified completion ordering (REV-066, REV-067)."""
    if mode not in ('synthetic', 'unsw'):
        raise ValueError(f"Unsupported mode {mode!r}; expected 'synthetic' or 'unsw'")

    if '\x00' in str(project_root):
        raise ValueError('project_root contains invalid NUL byte')
    _reject_symlinks_in_path(Path(project_root))
    root = Path(os.path.realpath(Path(project_root))).resolve()
    exec_id = execution_id or f'eval_{datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")}_{uuid.uuid4().hex[:8]}'
    validate_safe_identifier(exec_id, 'execution_id')

    if allow_research_reevaluation:
        if not isinstance(research_authorization, str) or not research_authorization.strip():
            raise ValueError('Explicit non-empty research_authorization is required for future research reevaluation')
        if research_output_dir is None:
            raise ValueError('Research reevaluation requires an explicit non-canonical research_output_dir')
        _reject_symlinks_in_path(Path(research_output_dir))
        res_base = Path(os.path.realpath(Path(research_output_dir))).resolve()
        canonical_root = (root / 'outputs' / 'evaluations' / 'task006').resolve()
        if res_base == canonical_root or canonical_root in res_base.parents:
            raise ValueError('Research reevaluation output directory cannot target canonical outputs/evaluations/task006')
        if root not in res_base.parents and res_base != root:
            raise ValueError('Research reevaluation output directory must remain within project_root')
        exec_dir = res_base / mode / exec_id
    else:
        exec_base = root / 'outputs' / 'evaluations' / 'task006' / mode
        _reject_symlinks_in_path(exec_base)
        exec_dir = exec_base / exec_id

    if exec_dir.exists():
        raise FileExistsError(f'Refusing to reuse existing evaluation directory: {exec_dir}')

    if not allow_research_reevaluation:
        completed_canonical = _find_completed_canonical_evaluation(root, mode)
        if completed_canonical:
            existing_ids = [c[0] for c in completed_canonical]
            raise FileExistsError(
                f'Canonical TASK 006 evaluation already completed for {mode!r} ({existing_ids}); '
                'refusing duplicate final evaluation or silent summary replacement (REV-066).'
            )
        rep_pub_dir = root / 'reports' / 'evaluation'
        _reject_symlinks_in_path(rep_pub_dir)
    else:
        rep_pub_dir = None

    # 1. Mandatory Frozen Artifact & Protocol Readiness Gate
    protocol, manifest, bundle, readiness = verify_evaluation_readiness(mode, project_root=root)
    frozen_thresh = float(manifest['threshold'])
    model = bundle['model']
    impl_fp = _compute_eval_implementation_fingerprint()

    exec_dir.mkdir(parents=True, exist_ok=False)
    _atomic_write_text(
        exec_dir / 'execution_status.json',
        _strict_json_dumps({'execution_id': exec_id, 'mode': mode, 'status': 'RUNNING'}),
    )

    try:
        # 2. Load / Generate Domain Evaluation Data + Reference Dev Data
        if mode == 'synthetic':
            t_load0 = time.perf_counter()
            eval_df, dataset_meta = generate_synthetic_final_dataset(root, protocol=protocol)
            load_seconds = time.perf_counter() - t_load0
            category_col = 'scenario'
            dev_ref_df = None
            train_ref_df = None
            val_ref_df = None
        else:
            eval_df, dev_ref_df, dataset_meta = load_verified_unsw_test(root)
            load_seconds = float(dataset_meta['test_load_seconds'])
            category_col = 'attack_cat'
            train_ref_df, val_ref_df, _ = prepare_development_partitions(dev_ref_df, 'unsw', seed=42)

        y_arr = labels(eval_df).to_numpy(dtype=np.int64)
        eval_snapshot_cols = list(eval_df.columns)
        eval_row_count = len(eval_df)

        # 3. Frozen Model Scoring (NEVER calling fit / choose_threshold)
        tracemalloc.start()
        t_pred0 = time.perf_counter()
        scores = predict_positive_scores(model, eval_df)
        predict_seconds = time.perf_counter() - t_pred0
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        if len(scores) != eval_row_count or list(eval_df.columns) != eval_snapshot_cols:
            raise RuntimeError('Prediction mutated input frame or altered row length/ordering')

        final_metrics = evaluate_binary_predictions(y_arr, scores, frozen_thresh)
        cat_perf = evaluate_category_performance(eval_df, y_arr, scores, frozen_thresh, category_col)
        val_comp = compare_validation_vs_final(manifest['validation_metrics'], final_metrics)
        burden = analyze_alert_burden(final_metrics)

        subset_metrics_doc: dict[str, Any] | None = None
        observed_mask_for_err: np.ndarray | None = None
        if mode == 'unsw' and dev_ref_df is not None:
            masks = compute_feature_overlap_masks(
                eval_df,
                dev_ref_df,
                train_frame=train_ref_df,
                val_frame=val_ref_df,
            )
            obs_m = masks['observed_in_dev']
            nov_m = masks['novel_to_dev']
            observed_mask_for_err = obs_m

            m_obs = evaluate_binary_predictions(y_arr[obs_m], scores[obs_m], frozen_thresh)
            m_nov = evaluate_binary_predictions(y_arr[nov_m], scores[nov_m], frozen_thresh)

            # Verify exact confusion count conservation across subsets explicitly (no bare assert)
            for ck in ('rows', 'tn', 'fp', 'fn', 'tp'):
                if m_obs[ck] + m_nov[ck] != final_metrics[ck]:
                    raise RuntimeError(f'Subset conservation failed on {ck}: {m_obs[ck]} + {m_nov[ck]} != {final_metrics[ck]}')

            sup_tr_m = masks['supplementary_observed_in_train']
            sup_vo_m = masks['supplementary_observed_val_only']
            sup_nov_m = masks['supplementary_novel_to_dev']
            subset_metrics_doc = {
                'full_official_test': final_metrics,
                'previously_observed_in_dev': m_obs,
                'novel_to_dev': m_nov,
                'overlap_summary': {
                    'total_test_records': int(eval_row_count),
                    'previously_observed_records': int(obs_m.sum()),
                    'novel_records': int(nov_m.sum()),
                    'overlap_fraction': float(obs_m.sum() / eval_row_count),
                    'mutually_exclusive_and_exhaustive': True,
                    'confusion_sums_equal_full_test': True,
                },
                'supplementary_exposure_breakdown': {
                    'observed_in_train_only_or_both': evaluate_binary_predictions(y_arr[sup_tr_m], scores[sup_tr_m], frozen_thresh),
                    'observed_validation_only': evaluate_binary_predictions(y_arr[sup_vo_m], scores[sup_vo_m], frozen_thresh),
                    'novel_to_complete_dev': evaluate_binary_predictions(y_arr[sup_nov_m], scores[sup_nov_m], frozen_thresh),
                    'scope_note': 'Supplementary analysis decomposing dev exposure into actual train-fitted vs validation-only tuples.',
                },
            }

        err_analysis = analyze_error_characteristics(
            eval_df,
            y_arr,
            scores,
            frozen_thresh,
            category_col,
            observed_mask=observed_mask_for_err,
        )

        # 4. Numerical Reproducibility Verification on fixed deterministic fixture slice (first 256 rows)
        repro_slice = eval_df.iloc[: min(256, len(eval_df))].copy()
        man_path = root / protocol['synthetic_final_evaluation' if mode == 'synthetic' else 'unsw_final_evaluation']['frozen_primary_manifest']
        _, reload_bundle = load_frozen_selection(man_path, project_root=root, expected_mode=mode, strict_task006=True)
        scores_reload = predict_positive_scores(reload_bundle['model'], repro_slice)
        scores_orig_slice = scores[: len(repro_slice)]
        max_repro_diff = float(np.max(np.abs(scores_orig_slice - scores_reload)))
        repro_agree = float(np.mean((scores_orig_slice >= frozen_thresh) == (scores_reload >= frozen_thresh)))
        repro_doc = {
            'slice_rows': int(len(repro_slice)),
            'max_abs_score_difference': max_repro_diff,
            'classification_agreement': repro_agree,
            'boundary_flip_count': int(np.sum((scores_orig_slice >= frozen_thresh) != (scores_reload >= frozen_thresh))),
            'artifact_sha256_after_scoring': _sha256_file(root / manifest['artifact_path']),
        }

        total_runtime_s = load_seconds + float(readiness['model_load_seconds']) + predict_seconds
        perf_doc = {
            'domain': mode,
            'cpu_count': os.cpu_count(),
            'classifier_n_jobs': bundle['model'].named_steps['classifier'].get_params().get('n_jobs'),
            'load_seconds': round(float(load_seconds), 4),
            'model_load_seconds': float(readiness['model_load_seconds']),
            'transform_and_predict_seconds': round(float(predict_seconds), 4),
            'total_core_runtime_seconds': round(float(total_runtime_s), 4),
            'records_per_second_predict': round(float(eval_row_count / max(predict_seconds, 1e-9)), 2),
            'artifact_size_bytes': int(manifest['artifact_size_bytes']),
            'dataframe_memory_mb': round(float(eval_df.memory_usage(deep=True).sum() / 1e6), 2),
            'tracemalloc_predict_peak_mb': round(float(peak_bytes / 1e6), 2),
            'memory_measurement_note': 'tracemalloc measures Python heap allocations during transform/predict, not total OS RSS.',
        }

        # 5. Stage Reports & Charts strictly inside exec_dir FIRST (REV-067)
        charts = _export_evaluation_charts(
            mode=mode,
            y_arr=y_arr,
            score_arr=scores,
            final_metrics=final_metrics,
            cat_perf=cat_perf,
            val_comp=val_comp,
            out_dirs=[exec_dir],
            subset_metrics=subset_metrics_doc,
        )

        provenance_header = {
            'evaluation_domain': mode,
            'evaluation_execution_id': exec_id,
            'canonical_execution_dir': exec_dir.relative_to(root).as_posix(),
            'dataset_identity': dataset_meta['output_path'] if mode == 'synthetic' else dataset_meta['source_path'],
            'dataset_sha256': dataset_meta['dataset_sha256'],
            'frozen_model_experiment_id': manifest['selected_experiment_id'],
            'frozen_model_run_id': manifest['run_id'],
            'frozen_artifact_sha256': manifest['artifact_sha256'],
            'feature_version': manifest['feature_version'],
            'frozen_threshold': frozen_thresh,
            'analysis_scope': 'FINAL_HELD_OUT_EVALUATION_NO_REFITTING',
        }

        docs_to_write = {
            f'{mode}_final_metrics.json': {**provenance_header, 'metrics': final_metrics, 'dataset_metadata': dataset_meta, 'performance': perf_doc, 'reproducibility': repro_doc},
            f'{mode}_category_performance.json': {**provenance_header, **cat_perf},
            f'{mode}_error_analysis.json': {**provenance_header, **err_analysis},
            f'{mode}_validation_comparison.json': {**provenance_header, **val_comp},
            f'{mode}_alert_burden.json': {**provenance_header, **burden},
        }
        if subset_metrics_doc is not None:
            docs_to_write['unsw_subset_metrics.json'] = {**provenance_header, **subset_metrics_doc}

        for fname, doc_obj in docs_to_write.items():
            serialized = _strict_json_dumps(doc_obj)
            _atomic_write_text(exec_dir / fname, serialized)

        if mode == 'synthetic':
            err_df = eval_df.copy()
            err_df['score'] = scores
            err_df['prediction'] = (scores >= frozen_thresh).astype(int)
            err_df['outcome'] = np.select(
                [(y_arr == 1) & (err_df['prediction'] == 1), (y_arr == 0) & (err_df['prediction'] == 1), (y_arr == 1) & (err_df['prediction'] == 0)],
                ['TP', 'FP', 'FN'],
                default='TN',
            )
            sample_csv = err_df.groupby('outcome', group_keys=False).head(10).to_csv(index=False)
            _atomic_write_text(exec_dir / 'synthetic_final_error_examples.csv', sample_csv)

        # 6. Verify historical preservation BEFORE publishing summaries or marking COMPLETED (REV-067)
        if _sha256_file(root / 'outputs/experiments/evaluation_protocol/task006_protocol.json') != readiness['protocol_sha256']:
            raise RuntimeError('Frozen task006_protocol.json checksum changed during evaluation')
        if _sha256_file(man_path) != readiness['manifest_sha256']:
            raise RuntimeError('Frozen selection manifest checksum changed during evaluation')
        if _sha256_file(root / manifest['artifact_path']) != manifest['artifact_sha256']:
            raise RuntimeError('Frozen artifact checksum changed during evaluation')

        # 7. Verify output inventory inside exec_dir explicitly BEFORE publication or COMPLETED
        expected_outputs = sorted(docs_to_write.keys()) + sorted(charts)
        if mode == 'synthetic':
            expected_outputs = sorted(expected_outputs + ['synthetic_final_error_examples.csv'])
        for out_name in expected_outputs:
            out_file = exec_dir / out_name
            if not out_file.is_file() or out_file.stat().st_size == 0:
                raise RuntimeError(f'Missing or empty expected evaluation output: {out_name}')
            if out_name.endswith('.json'):
                json.loads(out_file.read_text(encoding='utf-8'))

        # 8. Publish convenience copies ONLY after preservation & inventory checks pass (and never overwrite completed summary reports on research runs)
        if rep_pub_dir is not None:
            for existing_summary in list(docs_to_write.keys()) + list(charts):
                if (rep_pub_dir / existing_summary).exists():
                    raise FileExistsError(
                        f'Refusing to silently overwrite existing publication report: {rep_pub_dir / existing_summary}'
                    )
            rep_pub_dir.mkdir(parents=True, exist_ok=True)
            for fname in list(docs_to_write.keys()) + list(charts):
                _atomic_copy_file(exec_dir / fname, rep_pub_dir / fname)

        # 9. Final completion manifest & COMPLETED status STRICTLY LAST (REV-067)
        result_manifest = {
            'result_manifest_schema_version': 1,
            'mode': mode,
            'evaluation_execution_id': exec_id,
            'evaluation_completion_status': 'COMPLETED',
            'frozen_protocol_sha256': readiness['protocol_sha256'],
            'frozen_selection_manifest_sha256': readiness['manifest_sha256'],
            'frozen_artifact_sha256': manifest['artifact_sha256'],
            'frozen_threshold': frozen_thresh,
            'dataset_sha256': dataset_meta['dataset_sha256'],
            'actual_evaluation_record_count': int(eval_row_count),
            'actual_final_metrics': final_metrics,
            'canonical_report_directory': exec_dir.relative_to(root).as_posix(),
            'evaluation_implementation_fingerprint': impl_fp,
            'execution_timestamp_utc': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
            'refitting_performed': False,
            'threshold_recalculation_performed': False,
            'test_based_model_selection_performed': False,
            'test_based_calibration_performed': False,
            'exploratory_model_scoring_performed': False,
            'records_removed_for_performance_improvement': False,
            'operational_model_promotion_performed': False,
            'generated_reports': sorted(docs_to_write.keys()) + sorted(charts),
        }
        _atomic_write_text(exec_dir / 'final_evaluation_manifest.json', _strict_json_dumps(result_manifest))
        _atomic_write_text(
            exec_dir / 'execution_status.json',
            _strict_json_dumps({'execution_id': exec_id, 'mode': mode, 'status': 'COMPLETED'}),
        )

        return {
            'result_manifest': result_manifest,
            'final_metrics': final_metrics,
            'subset_metrics': subset_metrics_doc,
            'category_performance': cat_perf,
            'error_analysis': err_analysis,
            'validation_comparison': val_comp,
            'alert_burden': burden,
            'dataset_metadata': dataset_meta,
            'performance': perf_doc,
            'reproducibility': repro_doc,
            'readiness': readiness,
        }
    except Exception as exc:
        if tracemalloc.is_tracing():
            tracemalloc.stop()
        bad_manifest = exec_dir / 'final_evaluation_manifest.json'
        if bad_manifest.exists():
            try:
                bad_manifest.unlink()
            except OSError:
                pass
        _atomic_write_text(
            exec_dir / 'execution_status.json',
            _strict_json_dumps({'execution_id': exec_id, 'mode': mode, 'status': 'FAILED', 'error': str(exc)}),
        )
        raise


def run_final_evaluation(
    mode: str = 'all',
    *,
    project_root: str | Path = '.',
) -> dict[str, Any]:
    """Run final frozen evaluation for `synthetic`, `unsw`, or `all` sequentially."""
    modes = ['synthetic', 'unsw'] if mode == 'all' else [mode]
    out: dict[str, Any] = {}
    for m in modes:
        out[m] = evaluate_frozen_model(m, project_root=project_root)
    return out


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        description='Execute frozen TASK 006 final model evaluation without refitting or threshold optimization.'
    )
    parser.add_argument('--mode', choices=['synthetic', 'unsw', 'all'], required=True)
    args = parser.parse_args(argv)
    results = run_final_evaluation(args.mode, project_root='.')
    compact = {
        m: {
            'execution_id': r['result_manifest']['evaluation_execution_id'],
            'status': r['result_manifest']['evaluation_completion_status'],
            'rows': r['final_metrics']['rows'],
            'average_precision': r['final_metrics']['average_precision'],
            'roc_auc': r['final_metrics']['roc_auc'],
            'f2': r['final_metrics']['f2'],
            'precision': r['final_metrics']['precision'],
            'recall': r['final_metrics']['recall'],
            'false_positive_rate': r['final_metrics']['false_positive_rate'],
        }
        for m, r in results.items()
    }
    print(json.dumps(compact, indent=2))


if __name__ == '__main__':
    main()
