"""Reproducible synthetic demonstration-model bootstrap and cloud runtime helpers (TASK 009C)."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import io
import json
import math
import os
from pathlib import Path
import re
import tempfile
import threading
import time
from typing import Any

import joblib
import numpy as np
import pandas as pd
import sklearn

from .detect import _reject_symlinks
from .model_registry import LEGACY_V1_PROFILE, _resolve_safe_root
from .schema import FEATURES
from .simulate import generate as generate_synthetic_flows
from .train import train as train_baseline_model

PUBLIC_DEMO_MODE_ENV = 'SOC_PUBLIC_DEMO_MODE'
DEFAULT_CLOUD_MODEL_SUBDIR = 'outputs/cloud_demo/models'
DEFAULT_CLOUD_REPORT_SUBDIR = 'outputs/cloud_demo/reports'
DEMO_BOOTSTRAP_MANIFEST_NAME = 'demo_bootstrap_manifest.json'
EXPECTED_SYNTHETIC_ROWS = 9000

PUBLIC_DEMO_INPUT_SOURCES: dict[str, dict[str, str]] = {
    'Bundled Sample': {
        'source_mode': 'bundled_demo',
        'relpath': 'data/sample/demo_flows.csv',
        'description': '200 synthetic network flow records (offline demonstration sample)',
    },
    'Artificial Mixed Sample': {
        'source_mode': 'artificial_mixed_sample',
        'relpath': 'data/sample/uat/uat_valid_mixed_flows.csv',
        'description': 'Artificial verification sample covering mixed network flow scenarios',
    },
}

_BOOTSTRAP_LOCK = threading.Lock()
_SHA256_RE = re.compile(r'^[A-F0-9]{64}$')


def is_public_demo_mode(env_override: str | None = None) -> bool:
    """Return True when running in Public Demonstration Mode (default on streamlit-demo)."""
    raw = os.environ.get(PUBLIC_DEMO_MODE_ENV) if env_override is None else env_override
    if raw is None or not str(raw).strip():
        return True
    return str(raw).strip().lower() not in {'0', 'false', 'no', 'off'}


def _sha256_upper(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest().upper()


def _compute_high_band(threshold: float) -> float:
    return float(threshold + 0.5 * (1.0 - threshold))


def _is_writable_dir(target: Path) -> bool:
    """Safely check directory creation and write permission without following symlinks."""
    try:
        _reject_symlinks(target, 'cloud_demo_dir')
        target.mkdir(parents=True, exist_ok=True)
        probe = target / f'.write_probe_{os.getpid()}'
        _reject_symlinks(probe, 'cloud_demo_probe')
        probe.write_text('ok', encoding='utf-8')
        probe.unlink()
        return True
    except (OSError, ValueError):
        return False


def _reject_unsafe_cloud_paths(root: Path, *targets: tuple[Path, str]) -> None:
    """Reject symlinks, reparse points, NUL bytes, and protected repository locations."""
    _reject_symlinks(root, 'project_root')
    protected_dirs = (
        root / 'models',
        root / 'reports',
        root / 'data',
        root / 'outputs' / 'review',
        root / 'outputs' / 'evaluations',
        root / 'outputs' / 'experiments' / 'synthetic',
        root / 'outputs' / 'experiments' / 'unsw',
        root / 'outputs' / 'experiments' / 'evaluation_protocol',
    )
    for target, label in targets:
        _reject_symlinks(target, label)
        probe = Path(os.path.realpath(target if target.is_absolute() else (Path.cwd() / target))).resolve()
        for prot in protected_dirs:
            prot_res = Path(os.path.realpath(prot)).resolve()
            if probe == prot_res or prot_res in probe.parents:
                raise ValueError(f'Refusing cloud demo target inside protected directory ({label}): {probe}')


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    _reject_symlinks(path, 'manifest_write_path')
    tmp_path = path.with_name(f'.{path.name}.{os.getpid()}.tmp')
    _reject_symlinks(tmp_path, 'manifest_tmp_path')
    tmp_path.write_text(json.dumps(payload, indent=2), encoding='utf-8')
    os.replace(tmp_path, path)


def resolve_writable_cloud_demo_dirs(
    project_root: str | Path = '.',
    *,
    model_dir: str | Path | None = None,
    report_dir: str | Path | None = None,
) -> tuple[Path, Path, str]:
    """Resolve isolated non-protected directories for cloud demonstration artifacts."""
    root = _resolve_safe_root(project_root)

    if model_dir is not None and report_dir is not None:
        m_path = Path(model_dir) if Path(model_dir).is_absolute() else (root / model_dir)
        r_path = Path(report_dir) if Path(report_dir).is_absolute() else (root / report_dir)
        _reject_unsafe_cloud_paths(root, (m_path, 'explicit_model_dir'), (r_path, 'explicit_report_dir'))
        return m_path, r_path, 'explicit'

    ws_model_dir = root / DEFAULT_CLOUD_MODEL_SUBDIR
    ws_report_dir = root / DEFAULT_CLOUD_REPORT_SUBDIR
    if _is_writable_dir(ws_model_dir) and _is_writable_dir(ws_report_dir):
        _reject_unsafe_cloud_paths(root, (ws_model_dir, 'workspace_model_dir'), (ws_report_dir, 'workspace_report_dir'))
        return ws_model_dir, ws_report_dir, 'workspace_cache'

    root_tag = hashlib.sha256(str(root).encode('utf-8')).hexdigest()[:12]
    tmp_base = Path(tempfile.gettempdir()) / f'ctd_cloud_demo_{root_tag}'
    tmp_model_dir = tmp_base / 'models'
    tmp_report_dir = tmp_base / 'reports'
    if _is_writable_dir(tmp_model_dir) and _is_writable_dir(tmp_report_dir):
        _reject_unsafe_cloud_paths(root, (tmp_model_dir, 'temp_model_dir'), (tmp_report_dir, 'temp_report_dir'))
        return tmp_model_dir, tmp_report_dir, 'system_temp'

    raise PermissionError('Neither workspace cloud_demo directory nor system temporary directory is writable.')


def _is_valid_manifest_for_config(
    man_doc: Any,
    *,
    expected_seed: int,
    expected_trees: int,
) -> bool:
    """Validate bootstrap manifest structure, configuration, and dependency compatibility before loading."""
    if not isinstance(man_doc, dict):
        return False
    if (
        man_doc.get('bootstrap_origin') != 'synthetic_cloud_demo'
        or man_doc.get('domain') != 'synthetic'
        or man_doc.get('model_profile') != LEGACY_V1_PROFILE
        or man_doc.get('feature_version') != 'baseline_v1'
    ):
        return False

    run_id = man_doc.get('run_id')
    selected_model = man_doc.get('selected_model')
    if not isinstance(run_id, str) or not run_id.strip():
        return False
    if not isinstance(selected_model, str) or not selected_model.strip():
        return False

    thresh = man_doc.get('threshold')
    if isinstance(thresh, bool) or not isinstance(thresh, (int, float)):
        return False
    if not math.isfinite(float(thresh)) or not (0.0 <= float(thresh) <= 1.0):
        return False

    sha = man_doc.get('artifact_sha256')
    size_b = man_doc.get('artifact_size_bytes')
    if not isinstance(sha, str) or not _SHA256_RE.fullmatch(sha):
        return False
    if isinstance(size_b, bool) or not isinstance(size_b, int) or size_b <= 0:
        return False

    seed_v = man_doc.get('seed')
    trees_v = man_doc.get('trees')
    rows_v = man_doc.get('synthetic_rows')
    if (
        isinstance(seed_v, bool)
        or isinstance(trees_v, bool)
        or isinstance(rows_v, bool)
        or seed_v != expected_seed
        or trees_v != expected_trees
        or rows_v != EXPECTED_SYNTHETIC_ROWS
    ):
        return False

    if (
        man_doc.get('sklearn_version') != sklearn.__version__
        or man_doc.get('numpy_version') != np.__version__
        or man_doc.get('pandas_version') != pd.__version__
        or man_doc.get('joblib_version') != joblib.__version__
    ):
        return False

    return True


def _is_valid_metrics_report(
    rep_doc: Any,
    *,
    expected_run_id: str,
    expected_seed: int,
    expected_trees: int,
    expected_model: str,
    expected_threshold: float,
) -> bool:
    """Validate companion synthetic_metrics.json matches the bootstrap manifest before model loading."""
    if not isinstance(rep_doc, dict):
        return False
    if (
        rep_doc.get('mode') != 'synthetic'
        or rep_doc.get('run_id') != expected_run_id
        or rep_doc.get('selected_model') != expected_model
        or rep_doc.get('features') != FEATURES
        or rep_doc.get('sklearn_version') != sklearn.__version__
    ):
        return False
    if (
        isinstance(rep_doc.get('seed'), bool)
        or isinstance(rep_doc.get('trees'), bool)
        or rep_doc.get('seed') != expected_seed
        or rep_doc.get('trees') != expected_trees
    ):
        return False
    rep_thresh = rep_doc.get('threshold')
    if isinstance(rep_thresh, bool) or not isinstance(rep_thresh, (int, float)):
        return False
    if not math.isfinite(float(rep_thresh)) or float(rep_thresh) != float(expected_threshold):
        return False
    return isinstance(rep_doc.get('test'), dict)


def _deserialize_and_validate_captured_bytes(
    raw_bytes: bytes,
    *,
    art_path: Path,
    root: Path,
    expected_sha256: str,
    expected_size_bytes: int,
    expected_run_id: str,
    expected_model: str | None = None,
    expected_threshold: float | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Verify exact size and SHA-256 on captured bytes, then deserialize those same bytes once."""
    if len(raw_bytes) != expected_size_bytes:
        raise ValueError(
            f'Cached cloud model size mismatch: expected {expected_size_bytes} bytes, got {len(raw_bytes)}'
        )
    actual_sha = _sha256_upper(raw_bytes)
    if actual_sha != expected_sha256.strip().upper():
        raise ValueError(
            f'Cached cloud model SHA-256 mismatch: expected {expected_sha256.upper()}, got {actual_sha}'
        )

    # Security notice: joblib.load executes Python deserialization. Only locally generated
    # trusted artifacts created in this bootstrap workflow may be loaded here; checksums do not
    # make arbitrary or third-party Joblib files safe.
    bundle = joblib.load(io.BytesIO(raw_bytes))
    if not isinstance(bundle, dict):
        raise ValueError('Invalid cloud model bundle: expected dict')
    if (
        bundle.get('mode') != 'synthetic'
        or bundle.get('features') != FEATURES
        or bundle.get('sklearn_version') != sklearn.__version__
        or bundle.get('run_id') != expected_run_id
    ):
        raise ValueError('Cached cloud model metadata or dependency version mismatch')

    if expected_model is not None and bundle.get('name') != expected_model:
        raise ValueError('Cached cloud model estimator name mismatch')

    thresh = bundle.get('threshold')
    if isinstance(thresh, (bool, np.bool_)) or not isinstance(thresh, (int, float, np.integer, np.floating)):
        raise ValueError('Invalid threshold type inside cloud model bundle')
    thresh_f = float(thresh)
    if not math.isfinite(thresh_f) or not (0.0 <= thresh_f <= 1.0):
        raise ValueError('Cloud model threshold outside valid [0.0, 1.0] bounds')
    if expected_threshold is not None and thresh_f != float(expected_threshold):
        raise ValueError('Cloud model threshold disagrees with bootstrap manifest')

    rel_art = art_path.relative_to(root).as_posix() if root in art_path.parents else art_path.name
    descriptor = {
        'domain': 'synthetic',
        'model_profile': LEGACY_V1_PROFILE,
        'model_family': str(bundle.get('name', 'legacy_baseline')),
        'feature_version': 'baseline_v1',
        'artifact_schema_version': 1,
        'run_id': str(bundle['run_id']),
        'artifact_path': rel_art,
        'resolved_artifact_path': str(art_path),
        'artifact_sha256': actual_sha,
        'artifact_size_bytes': len(raw_bytes),
        'threshold': thresh_f,
        'high_priority_threshold': _compute_high_band(thresh_f),
        'required_raw_features': list(FEATURES),
        'evaluation_status': 'LEGACY_BASELINE_SCHEMA_V1',
        'is_cloud_demo_baseline': True,
        'historical_evaluation_context': {
            'status': 'LEGACY_BASELINE',
            'disclaimer': 'Cloud synthetic demonstration baseline; separate from validated full-research evaluated_v2 models.',
        },
    }
    return bundle, descriptor


def _enrich_cloud_bundle(bundle: dict[str, Any], descriptor: dict[str, Any]) -> dict[str, Any]:
    """Attach operational registry metadata cleanly to a verified cloud demo bundle."""
    enriched = dict(bundle)
    enriched['model_profile'] = LEGACY_V1_PROFILE
    enriched['feature_version'] = 'baseline_v1'
    enriched['artifact_schema_version'] = 1
    enriched['artifact_sha256'] = descriptor['artifact_sha256']
    enriched['artifact_size_bytes'] = descriptor['artifact_size_bytes']
    enriched['model_descriptor'] = descriptor
    return enriched


def verify_cloud_demo_artifact_intact(
    descriptor: dict[str, Any],
    *,
    project_root: str | Path = '.',
) -> None:
    """Confirm the on-disk cloud artifact still matches its trusted bootstrap identity without deserializing."""
    root = _resolve_safe_root(project_root)
    raw_path = descriptor.get('resolved_artifact_path')
    exp_sha = descriptor.get('artifact_sha256')
    exp_size = descriptor.get('artifact_size_bytes')
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ValueError('Missing resolved_artifact_path in cloud model descriptor')
    if not isinstance(exp_sha, str) or not _SHA256_RE.fullmatch(exp_sha):
        raise ValueError('Missing or invalid expected SHA-256 in cloud model descriptor')
    if isinstance(exp_size, bool) or not isinstance(exp_size, int) or exp_size <= 0:
        raise ValueError('Missing or invalid expected size in cloud model descriptor')

    art_path = Path(raw_path)
    _reject_unsafe_cloud_paths(root, (art_path, 'cloud_artifact_path'))
    if not art_path.is_file():
        raise FileNotFoundError(f'Verified cloud demonstration artifact is no longer present: {art_path.name}')

    raw_bytes = art_path.read_bytes()
    if len(raw_bytes) != exp_size:
        raise ValueError(
            f'Cloud demonstration artifact changed after bootstrap (expected {exp_size} bytes, got {len(raw_bytes)})'
        )
    actual_sha = _sha256_upper(raw_bytes)
    if actual_sha != exp_sha:
        raise ValueError(
            f'Cloud demonstration artifact checksum mismatch after bootstrap (expected {exp_sha}, got {actual_sha})'
        )


def _load_existing_bootstrap_if_valid(
    root: Path,
    model_dir: Path,
    report_dir: Path,
    *,
    seed: int = 42,
    trees: int = 120,
    expected_sha256: str | None = None,
    expected_size_bytes: int | None = None,
    expected_run_id: str | None = None,
) -> dict[str, Any] | None:
    """Verify manifest, metrics, size, and SHA-256 BEFORE any Joblib deserialization."""
    art_path = model_dir / 'synthetic.joblib'
    rep_path = report_dir / 'synthetic_metrics.json'
    man_path = model_dir / DEMO_BOOTSTRAP_MANIFEST_NAME

    # Symlink / reparse / protected-path checks MUST fail loudly and never bypass or overwrite targets.
    _reject_unsafe_cloud_paths(
        root,
        (model_dir, 'model_dir'),
        (report_dir, 'report_dir'),
        (art_path, 'cloud_artifact_path'),
        (rep_path, 'cloud_report_path'),
        (man_path, 'cloud_manifest_path'),
    )

    if not (art_path.is_file() and rep_path.is_file() and man_path.is_file()):
        return None

    try:
        man_doc = json.loads(man_path.read_text(encoding='utf-8'))
        rep_doc = json.loads(rep_path.read_text(encoding='utf-8'))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None

    if not _is_valid_manifest_for_config(man_doc, expected_seed=seed, expected_trees=trees):
        return None
    if expected_sha256 is not None and str(man_doc['artifact_sha256']) != expected_sha256.strip().upper():
        return None
    if expected_size_bytes is not None and int(man_doc['artifact_size_bytes']) != int(expected_size_bytes):
        return None
    if expected_run_id is not None and str(man_doc['run_id']) != str(expected_run_id):
        return None
    if not _is_valid_metrics_report(
        rep_doc,
        expected_run_id=str(man_doc['run_id']),
        expected_seed=seed,
        expected_trees=trees,
        expected_model=str(man_doc['selected_model']),
        expected_threshold=float(man_doc['threshold']),
    ):
        return None

    # Capture artifact bytes once and verify exact size + SHA-256 BEFORE deserializing anything.
    try:
        raw_bytes = art_path.read_bytes()
        bundle, loaded_desc = _deserialize_and_validate_captured_bytes(
            raw_bytes,
            art_path=art_path,
            root=root,
            expected_sha256=expected_sha256 or str(man_doc['artifact_sha256']),
            expected_size_bytes=expected_size_bytes if expected_size_bytes is not None else int(man_doc['artifact_size_bytes']),
            expected_run_id=expected_run_id or str(man_doc['run_id']),
            expected_model=str(man_doc['selected_model']),
            expected_threshold=float(man_doc['threshold']),
        )
    except Exception:
        return None

    return {
        'status': 'CACHED_READY',
        'model_dir': str(model_dir),
        'report_dir': str(report_dir),
        'bundle': _enrich_cloud_bundle(bundle, loaded_desc),
        'descriptor': loaded_desc,
        'bootstrap_manifest': man_doc,
        'elapsed_seconds': 0.0,
    }


def load_verified_cloud_demo_model(
    *,
    expected_sha256: str,
    expected_size_bytes: int,
    expected_run_id: str,
    project_root: str | Path = '.',
    model_dir: str | Path | None = None,
    report_dir: str | Path | None = None,
    seed: int = 42,
    trees: int = 120,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Reload the cloud demo artifact strictly pinned to its bootstrap identity (never accepts changed bytes)."""
    root = _resolve_safe_root(project_root)
    resolved_model_dir, resolved_report_dir, _storage_kind = resolve_writable_cloud_demo_dirs(
        root,
        model_dir=model_dir,
        report_dir=report_dir,
    )
    loaded = _load_existing_bootstrap_if_valid(
        root,
        resolved_model_dir,
        resolved_report_dir,
        seed=seed,
        trees=trees,
        expected_sha256=expected_sha256,
        expected_size_bytes=expected_size_bytes,
        expected_run_id=expected_run_id,
    )
    if loaded is None:
        raise ValueError(
            'Cached cloud demonstration artifact failed verification against its trusted bootstrap identity '
            '(refusing to recompute or accept modified Joblib bytes).'
        )
    return loaded['bundle'], loaded['descriptor']


def ensure_cloud_demo_model(
    *,
    project_root: str | Path = '.',
    model_dir: str | Path | None = None,
    report_dir: str | Path | None = None,
    seed: int = 42,
    trees: int = 120,
    force_retrain: bool = False,
) -> dict[str, Any]:
    """Ensure an isolated synthetic legacy_v1 demonstration baseline exists once per deployment."""
    root = _resolve_safe_root(project_root)
    resolved_model_dir, resolved_report_dir, storage_kind = resolve_writable_cloud_demo_dirs(
        root,
        model_dir=model_dir,
        report_dir=report_dir,
    )

    with _BOOTSTRAP_LOCK:
        if not force_retrain:
            cached = _load_existing_bootstrap_if_valid(
                root,
                resolved_model_dir,
                resolved_report_dir,
                seed=seed,
                trees=trees,
            )
            if cached is not None:
                cached['storage_kind'] = storage_kind
                return cached

        t0 = time.perf_counter()
        syn_df = generate_synthetic_flows(seed=seed, episodes=180, rows_per_episode=50, prefix='train')
        report = train_baseline_model(
            syn_df,
            'synthetic',
            model_dir=str(resolved_model_dir),
            report_dir=str(resolved_report_dir),
            seed=seed,
            trees=trees,
        )

        art_path = resolved_model_dir / 'synthetic.joblib'
        _reject_unsafe_cloud_paths(root, (art_path, 'generated_cloud_artifact_path'))
        raw_bytes = art_path.read_bytes()
        expected_sha = _sha256_upper(raw_bytes)
        bundle, loaded_desc = _deserialize_and_validate_captured_bytes(
            raw_bytes,
            art_path=art_path,
            root=root,
            expected_sha256=expected_sha,
            expected_size_bytes=len(raw_bytes),
            expected_run_id=str(report['run_id']),
            expected_model=str(report['selected_model']),
            expected_threshold=float(report['threshold']),
        )
        elapsed = round(time.perf_counter() - t0, 4)

        manifest = {
            'bootstrap_origin': 'synthetic_cloud_demo',
            'domain': 'synthetic',
            'model_profile': LEGACY_V1_PROFILE,
            'feature_version': 'baseline_v1',
            'selected_model': str(loaded_desc['model_family']),
            'run_id': str(loaded_desc['run_id']),
            'threshold': float(loaded_desc['threshold']),
            'high_priority_threshold': float(loaded_desc['high_priority_threshold']),
            'artifact_sha256': str(loaded_desc['artifact_sha256']),
            'artifact_size_bytes': int(loaded_desc['artifact_size_bytes']),
            'seed': int(seed),
            'trees': int(trees),
            'synthetic_rows': int(len(syn_df)),
            'sklearn_version': str(sklearn.__version__),
            'numpy_version': str(np.__version__),
            'pandas_version': str(pd.__version__),
            'joblib_version': str(joblib.__version__),
            'storage_kind': storage_kind,
            'initialized_at_utc': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
            'elapsed_seconds': elapsed,
        }
        _atomic_write_json(resolved_model_dir / DEMO_BOOTSTRAP_MANIFEST_NAME, manifest)

        return {
            'status': 'INITIALIZED',
            'storage_kind': storage_kind,
            'model_dir': str(resolved_model_dir),
            'report_dir': str(resolved_report_dir),
            'bundle': _enrich_cloud_bundle(bundle, loaded_desc),
            'descriptor': loaded_desc,
            'bootstrap_manifest': manifest,
            'elapsed_seconds': elapsed,
        }
