"""Reproducible synthetic demonstration-model bootstrap and cloud runtime helpers (TASK 009C)."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import tempfile
import threading
import time
from typing import Any

from .model_registry import LEGACY_V1_PROFILE, _resolve_safe_root, load_operational_model, resolve_model_profile
from .simulate import generate as generate_synthetic_flows
from .train import train as train_baseline_model

PUBLIC_DEMO_MODE_ENV = 'SOC_PUBLIC_DEMO_MODE'
DEFAULT_CLOUD_MODEL_SUBDIR = 'outputs/cloud_demo/models'
DEFAULT_CLOUD_REPORT_SUBDIR = 'outputs/cloud_demo/reports'
DEMO_BOOTSTRAP_MANIFEST_NAME = 'demo_bootstrap_manifest.json'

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


def is_public_demo_mode(env_override: str | None = None) -> bool:
    """Return True when running in Public Demonstration Mode (default on streamlit-demo)."""
    raw = os.environ.get(PUBLIC_DEMO_MODE_ENV) if env_override is None else env_override
    if raw is None or not str(raw).strip():
        return True
    return str(raw).strip().lower() not in {'0', 'false', 'no', 'off'}


def _is_writable_dir(target: Path) -> bool:
    """Safely check directory creation and write permission without following symlinks."""
    try:
        for anc in (target, *target.parents):
            try:
                if anc.is_symlink():
                    return False
            except OSError:
                continue
        target.mkdir(parents=True, exist_ok=True)
        probe = target / f'.write_probe_{os.getpid()}'
        probe.write_text('ok', encoding='utf-8')
        probe.unlink()
        return True
    except OSError:
        return False


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    tmp_path = path.with_name(f'.{path.name}.{os.getpid()}.tmp')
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
        return m_path, r_path, 'explicit'

    ws_model_dir = root / DEFAULT_CLOUD_MODEL_SUBDIR
    ws_report_dir = root / DEFAULT_CLOUD_REPORT_SUBDIR
    if _is_writable_dir(ws_model_dir) and _is_writable_dir(ws_report_dir):
        return ws_model_dir, ws_report_dir, 'workspace_cache'

    root_tag = hashlib.sha256(str(root).encode('utf-8')).hexdigest()[:12]
    tmp_base = Path(tempfile.gettempdir()) / f'ctd_cloud_demo_{root_tag}'
    tmp_model_dir = tmp_base / 'models'
    tmp_report_dir = tmp_base / 'reports'
    if _is_writable_dir(tmp_model_dir) and _is_writable_dir(tmp_report_dir):
        return tmp_model_dir, tmp_report_dir, 'system_temp'

    raise PermissionError('Neither workspace cloud_demo directory nor system temporary directory is writable.')


def _load_existing_bootstrap_if_valid(
    root: Path,
    model_dir: Path,
    report_dir: Path,
) -> dict[str, Any] | None:
    """Return verified cached cloud demo artifact details if intact and matching run_id."""
    art_path = model_dir / 'synthetic.joblib'
    rep_path = report_dir / 'synthetic_metrics.json'
    man_path = model_dir / DEMO_BOOTSTRAP_MANIFEST_NAME
    if not (art_path.is_file() and rep_path.is_file() and man_path.is_file()):
        return None
    try:
        descriptor = resolve_model_profile(
            'synthetic',
            LEGACY_V1_PROFILE,
            project_root=root,
            model_dir=model_dir,
        )
        bundle, loaded_desc = load_operational_model(
            'synthetic',
            LEGACY_V1_PROFILE,
            project_root=root,
            model_dir=model_dir,
        )
        man_doc = json.loads(man_path.read_text(encoding='utf-8'))
        rep_doc = json.loads(rep_path.read_text(encoding='utf-8'))
    except Exception:
        return None

    if not isinstance(man_doc, dict) or not isinstance(rep_doc, dict):
        return None
    if (
        man_doc.get('bootstrap_origin') != 'synthetic_cloud_demo'
        or man_doc.get('model_profile') != LEGACY_V1_PROFILE
        or man_doc.get('feature_version') != 'baseline_v1'
        or man_doc.get('artifact_sha256') != descriptor.get('artifact_sha256')
        or man_doc.get('run_id') != loaded_desc.get('run_id')
        or rep_doc.get('run_id') != loaded_desc.get('run_id')
        or bundle.get('run_id') != loaded_desc.get('run_id')
    ):
        return None

    return {
        'status': 'CACHED_READY',
        'model_dir': str(model_dir),
        'report_dir': str(report_dir),
        'descriptor': loaded_desc,
        'bootstrap_manifest': man_doc,
        'elapsed_seconds': 0.0,
    }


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
            cached = _load_existing_bootstrap_if_valid(root, resolved_model_dir, resolved_report_dir)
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
        _bundle, loaded_desc = load_operational_model(
            'synthetic',
            LEGACY_V1_PROFILE,
            project_root=root,
            model_dir=resolved_model_dir,
        )
        elapsed = round(time.perf_counter() - t0, 4)

        manifest = {
            'bootstrap_origin': 'synthetic_cloud_demo',
            'domain': 'synthetic',
            'model_profile': LEGACY_V1_PROFILE,
            'feature_version': 'baseline_v1',
            'selected_model': str(report.get('selected_model', loaded_desc.get('model_family', 'unknown'))),
            'run_id': str(loaded_desc['run_id']),
            'threshold': float(loaded_desc['threshold']),
            'high_priority_threshold': float(loaded_desc['high_priority_threshold']),
            'artifact_sha256': str(loaded_desc['artifact_sha256']),
            'artifact_size_bytes': int(loaded_desc['artifact_size_bytes']),
            'seed': int(seed),
            'trees': int(trees),
            'synthetic_rows': int(len(syn_df)),
            'sklearn_version': str(report.get('sklearn_version', '')),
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
            'descriptor': loaded_desc,
            'bootstrap_manifest': manifest,
            'elapsed_seconds': elapsed,
        }
