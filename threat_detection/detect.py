"""Local batch scoring, versioned model integration, and analyst-facing alert generation."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import io
import json
import math
import os
from pathlib import Path
import stat
from typing import Any, Sequence
import uuid

import joblib
import numpy as np
import pandas as pd
import sklearn

from .alerts import (
    ALERT_IDENTITY_VERSION,
    NON_ALERT_TRIAGE_STATUS,
    assign_review_priority,
    compute_alert_and_observation_ids,
    generate_alerts,
    summarize_detection_batch,
    validate_source_namespace,
)
from .ingestion import load_csv, read_raw_bytes
from .model_pipeline import predict_positive_scores, validate_safe_identifier
from .model_registry import LEGACY_V1_PROFILE, EVALUATED_V2_PROFILE, load_operational_model
from .schema import FEATURES, features, normalize
from .triage import (
    persist_triage_history,
    reset_immutable_triage_baseline,
    synchronize_dataframe_triage_states,
    validate_triage_history_events,
)

_REPO_ROOT = Path(__file__).resolve().parent.parent
_SHA256_UPPER = lambda raw: hashlib.sha256(raw).hexdigest().upper()
_FORMULA_PREFIXES = ('=', '+', '-', '@')
_FORMULA_CTRL_PREFIXES = ('\t', '\r', '\n')


_PROTECTED_ROOT_FILES = frozenset({
    'README.md',
    'SECURITY.md',
    'CONTRIBUTING.md',
    'app.py',
    'requirements.txt',
    'requirements-dev.txt',
    '.gitignore',
    'PROJECT_STATE.md',
})


def _is_reparse_or_symlink(path: Path) -> bool:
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


def _reject_symlinks(path: Path, label: str) -> None:
    if '\x00' in str(path):
        raise ValueError(f'{label} contains invalid NUL byte')
    probe = path if path.is_absolute() else (Path.cwd() / path)
    for anc in (probe, *probe.parents):
        if _is_reparse_or_symlink(anc):
            raise ValueError(f'Refusing symlink/reparse path component in {label}: {anc}')


def _is_protected_repo_target(target_resolved: Path, root: Path = _REPO_ROOT) -> bool:
    root_res = root.resolve()
    repo_res = _REPO_ROOT.resolve()
    for base in (root_res, repo_res):
        if target_resolved == base:
            return True
        if target_resolved.name in _PROTECTED_ROOT_FILES and target_resolved.parent == base:
            return True
        if base == repo_res and target_resolved.parent == repo_res:
            return True
        protected_dirs = (
            base / 'data',
            base / 'models',
            base / 'reports',
            base / 'outputs' / 'review',
            base / 'outputs' / 'experiments',
            base / 'outputs' / 'evaluations',
            base / 'threat_detection',
            base / 'tests',
            base / 'docs',
            base / 'notebooks',
            base / '.github',
            base / '.streamlit',
        )
        for pd_dir in protected_dirs:
            pr = pd_dir.resolve()
            if target_resolved == pr or pr in target_resolved.parents:
                return True
    return False


def _validate_output_target(target: str | Path, *, label: str, root: Path = _REPO_ROOT) -> Path:
    if '\x00' in str(target):
        raise ValueError(f'{label} contains invalid NUL byte')
    raw = Path(target)
    if '..' in raw.parts:
        raise ValueError(f'Path traversal rejected in {label}: {target}')
    _reject_symlinks(raw, label)
    resolved = Path(os.path.realpath(raw if raw.is_absolute() else (Path.cwd() / raw))).resolve()
    if _is_protected_repo_target(resolved, root=root):
        raise ValueError(f'Refusing write into protected project path for {label}: {resolved}')
    repo_res = _REPO_ROOT.resolve()
    if repo_res in resolved.parents:
        allowed_det_root = (repo_res / 'outputs' / 'detection').resolve()
        if allowed_det_root not in resolved.parents and resolved != allowed_det_root:
            raise ValueError(
                f'Writes inside repository are strictly confined to outputs/detection, got {resolved}'
            )
    return resolved


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f'.tmp_{path.name}_{os.getpid()}_{uuid.uuid4().hex[:8]}')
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
    return json.dumps(obj, indent=2, allow_nan=False, ensure_ascii=False) + '\n'


def sanitize_formula_text(val: Any) -> Any:
    """Neutralize leading spreadsheet formula triggers in textual export cells."""
    if not isinstance(val, str):
        return val
    cleaned = val.replace('\x00', '')
    if cleaned.lstrip().startswith(_FORMULA_PREFIXES) or cleaned.startswith(_FORMULA_CTRL_PREFIXES):
        return "'" + cleaned
    return cleaned


def safe_csv(frame: pd.DataFrame) -> str:
    """Neutralize spreadsheet formula prefixes in untrusted text fields without mutating caller input."""
    out = frame.copy()
    for c in out.select_dtypes(include=['object', 'string']).columns:
        out[c] = out[c].map(sanitize_formula_text)
    return out.to_csv(index=False)


def safe_json_records(frame: pd.DataFrame) -> list[dict[str, Any]]:
    """Serialize alert records cleanly for strict UTF-8 JSON (formula-safe text, no NaN/Inf)."""
    if len(frame) == 0:
        return []
    out = frame.copy()
    str_cols = set(out.select_dtypes(include=['object', 'string']).columns)
    records = out.to_dict(orient='records')
    clean_rows: list[dict[str, Any]] = []
    for row in records:
        clean_row: dict[str, Any] = {}
        for k, v in row.items():
            if isinstance(v, (np.floating, float)):
                fv = float(v)
                clean_row[k] = None if not math.isfinite(fv) else fv
            elif isinstance(v, (np.integer, int)) and not isinstance(v, (bool, np.bool_)):
                clean_row[k] = int(v)
            elif isinstance(v, (bool, np.bool_)):
                clean_row[k] = bool(v)
            elif k in str_cols and isinstance(v, str):
                clean_row[k] = v.replace('\x00', '')
            elif pd.isna(v):
                clean_row[k] = None
            else:
                clean_row[k] = v
        clean_rows.append(clean_row)
    return clean_rows


def load_model(
    mode: str,
    model_dir: str | Path = 'models',
    *,
    expected_sha256: str | None = None,
) -> dict[str, Any]:
    """Load and validate a locally generated schema-v1 legacy model artifact from verified single-read bytes."""
    if mode not in ('synthetic', 'unsw'):
        raise ValueError('Invalid mode')
    if '\x00' in str(model_dir):
        raise ValueError('Invalid NUL byte in model_dir')
    base_dir = Path(model_dir)
    _reject_symlinks(base_dir, 'model_dir')
    path = base_dir / f'{mode}.joblib'
    _reject_symlinks(path, 'model_artifact_path')
    if not path.is_file():
        raise FileNotFoundError(f'Train the {mode} model first: {path}')

    raw_bytes = path.read_bytes()
    actual_sha = _SHA256_UPPER(raw_bytes)
    if expected_sha256 is not None and actual_sha != expected_sha256.strip().upper():
        raise ValueError(
            f'Legacy model SHA-256 mismatch for {path}: expected {expected_sha256.upper()}, got {actual_sha}'
        )

    # joblib can execute code. Only load artifacts you created and trust locally.
    bundle = joblib.load(io.BytesIO(raw_bytes))
    if not isinstance(bundle, dict):
        raise ValueError('Incompatible model artifact; expected dict bundle')
    if (
        bundle.get('mode') != mode
        or bundle.get('features') != FEATURES
        or bundle.get('sklearn_version') != sklearn.__version__
    ):
        raise ValueError('Incompatible model artifact; retrain locally')

    thresh = bundle.get('threshold')
    if isinstance(thresh, (bool, np.bool_)) or not isinstance(thresh, (int, float, np.integer, np.floating)):
        raise ValueError('Incompatible model artifact; invalid threshold')
    if not math.isfinite(float(thresh)) or float(thresh) < 0.0 or float(thresh) > 1.0:
        raise ValueError('Incompatible model artifact; threshold outside [0.0, 1.0]')
    run_id = bundle.get('run_id')
    if not isinstance(run_id, str) or not run_id.strip():
        raise ValueError('Incompatible model artifact; missing run_id')

    enriched = dict(bundle)
    enriched.setdefault('model_profile', LEGACY_V1_PROFILE)
    enriched.setdefault('feature_version', 'baseline_v1')
    enriched.setdefault('artifact_schema_version', 1)
    enriched.setdefault('artifact_sha256', actual_sha)
    enriched.setdefault('artifact_size_bytes', len(raw_bytes))
    return enriched


def score_records(
    frame: pd.DataFrame,
    bundle: dict[str, Any],
    *,
    source_namespace: str = 'default-batch',
) -> pd.DataFrame:
    """Score flow records without mutating caller input, producing stable ALT2 alert IDs (REV-039)."""
    if not isinstance(frame, pd.DataFrame):
        raise ValueError('frame must be a pandas DataFrame')
    if not isinstance(bundle, dict) or 'model' not in bundle or 'threshold' not in bundle:
        raise ValueError('Invalid model bundle passed to score_records')

    ns = validate_source_namespace(source_namespace)
    norm_df = normalize(frame).reset_index(drop=True)
    x = features(norm_df)

    from .alerts import compute_high_priority_boundary

    model = bundle['model']
    compute_high_priority_boundary(bundle['threshold'])
    threshold = float(bundle['threshold'])
    model_mode = str(bundle['mode'])
    model_run = str(bundle['run_id'])
    model_profile = str(bundle.get('model_profile', LEGACY_V1_PROFILE))
    model_family = str(bundle.get('model_family', bundle.get('name', 'unknown')))
    feature_version = str(bundle.get('feature_version', 'baseline_v1'))
    artifact_identity = str(bundle.get('artifact_sha256') or model_run)

    if len(x) == 0:
        scores = np.asarray([], dtype=np.float64)
    else:
        scores = predict_positive_scores(model, x)

    flagged, priorities, high_band = assign_review_priority(scores, threshold)

    result = x.copy()
    if 'flow_id' in norm_df.columns:
        result['flow_id'] = norm_df['flow_id'].astype(str).str.slice(0, 128)
        evt_series = result['flow_id']
    elif 'id' in norm_df.columns:
        evt_series = norm_df['id'].astype(str).str.slice(0, 128)
    else:
        evt_series = None

    if 'timestamp' in norm_df.columns:
        result['timestamp'] = norm_df['timestamp'].astype(str).str.slice(0, 128)

    result['source_namespace'] = ns
    result['source_event_id'] = evt_series if evt_series is not None else ''
    if 'timestamp' in norm_df.columns:
        result['observed_timestamp'] = result['timestamp']

    obs_ids, alert_ids, occ_numbers = compute_alert_and_observation_ids(
        x,
        source_namespace=ns,
        domain=model_mode,
        model_artifact_identity=artifact_identity,
        flagged=flagged,
        source_event_ids=evt_series,
    )

    result['observation_id'] = obs_ids
    result['occurrence_index'] = occ_numbers
    result['score'] = scores
    result['threshold'] = threshold
    result['high_priority_threshold'] = high_band
    result['prediction'] = np.where(flagged, 'suspicious', 'benign')
    result['priority'] = priorities
    result['model_run'] = model_run
    result['model_mode'] = model_mode
    result['model_domain'] = model_mode
    result['model_profile'] = model_profile
    result['model_family'] = model_family
    result['feature_version'] = feature_version
    result['alert_id'] = alert_ids
    result['triage_status'] = np.where(flagged, 'new', NON_ALERT_TRIAGE_STATUS)
    return result


def export_detection_results(
    scored_records: pd.DataFrame,
    model_descriptor: dict[str, Any],
    *,
    batch_id: str,
    source_namespace: str,
    input_source_identity: str,
    input_sha256: str,
    output_dir: str | Path = 'outputs/detection',
    project_root: str | Path = '.',
    include_derived_context: bool = True,
    initial_triage_events: Sequence[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Export an immutable isolated detection batch verifying the full target path tree (REV-070, REV-074)."""
    if not isinstance(scored_records, pd.DataFrame):
        raise ValueError('scored_records must be a pandas DataFrame')
    if not isinstance(model_descriptor, dict):
        raise ValueError('model_descriptor must be a dictionary')

    validate_safe_identifier(batch_id, 'batch_id')
    ns = validate_source_namespace(source_namespace)
    mode = str(model_descriptor.get('domain', ''))
    if mode not in ('synthetic', 'unsw'):
        raise ValueError(f'Invalid domain {mode!r} in model_descriptor')

    # REV-074: verify model_descriptor matches scored_records provenance when rows exist
    desc_thresh = float(model_descriptor['threshold'])
    if len(scored_records) > 0:
        if 'model_mode' in scored_records.columns and not scored_records['model_mode'].astype(str).eq(mode).all():
            raise ValueError('scored_records model_mode disagrees with model_descriptor domain')
        if 'model_run' in scored_records.columns and model_descriptor.get('run_id') is not None:
            if not scored_records['model_run'].astype(str).eq(str(model_descriptor['run_id'])).all():
                raise ValueError('scored_records model_run disagrees with model_descriptor run_id')
        if 'feature_version' in scored_records.columns and model_descriptor.get('feature_version') is not None:
            if not scored_records['feature_version'].astype(str).eq(str(model_descriptor['feature_version'])).all():
                raise ValueError('scored_records feature_version disagrees with model_descriptor feature_version')
        if 'threshold' in scored_records.columns:
            if not np.allclose(scored_records['threshold'].astype(float).to_numpy(), desc_thresh, atol=1e-12, rtol=0.0):
                raise ValueError('scored_records threshold disagrees with model_descriptor threshold')
        if 'source_namespace' in scored_records.columns:
            if not scored_records['source_namespace'].astype(str).eq(ns).all():
                raise ValueError('scored_records source_namespace disagrees with export source_namespace')

    immutable_scored = reset_immutable_triage_baseline(scored_records)
    valid_alert_ids = {
        str(val)
        for flag, val in zip(
            immutable_scored['prediction'].astype(str).tolist(),
            immutable_scored['alert_id'].astype(str).tolist(),
        )
        if flag == 'suspicious' and str(val)
    }
    validated_triage: list[dict[str, Any]] = []
    if initial_triage_events:
        validated_triage = validate_triage_history_events(
            list(initial_triage_events),
            expected_batch_id=batch_id,
            valid_alert_ids=valid_alert_ids,
            require_batch_id=True,
        )

    if '\x00' in str(project_root):
        raise ValueError('project_root contains invalid NUL byte')
    _reject_symlinks(Path(project_root), 'project_root')
    root = Path(os.path.realpath(Path(project_root))).resolve()

    raw_out = Path(output_dir)
    if '..' in raw_out.parts:
        raise ValueError(f'Path traversal rejected in output_dir: {output_dir}')
    out_probe = raw_out if raw_out.is_absolute() else (root / raw_out)
    out_base = _validate_output_target(out_probe, label='output_dir', root=root)

    # REV-070: inspect complete domain/batch target hierarchy BEFORE mkdir() or writing anything
    domain_dir = out_base / mode
    _reject_symlinks(domain_dir, 'detection_domain_dir')
    domain_res = Path(os.path.realpath(domain_dir)).resolve()
    if out_base not in domain_res.parents:
        raise ValueError(f'Detection domain directory escapes output root: {domain_res}')
    if _is_protected_repo_target(domain_res, root=root):
        raise ValueError(f'Detection domain directory resolves into protected path: {domain_res}')

    batch_probe = domain_dir / batch_id
    _reject_symlinks(batch_probe, 'detection_batch_dir')
    batch_res = Path(os.path.realpath(batch_probe)).resolve()
    if out_base not in batch_res.parents or domain_res not in batch_res.parents:
        raise ValueError(f'Detection batch directory escapes approved output hierarchy: {batch_res}')
    if _is_protected_repo_target(batch_res, root=root):
        raise ValueError(f'Detection batch directory resolves into protected path: {batch_res}')
    if batch_probe.exists() or batch_res.exists():
        raise FileExistsError(f'Refusing to overwrite existing detection batch directory: {batch_res}')

    out_base.mkdir(parents=True, exist_ok=True)
    if _is_reparse_or_symlink(out_base) or Path(os.path.realpath(out_base)).resolve() != out_base:
        raise ValueError(f'Output base changed into symlink/reparse point: {out_base}')
    domain_dir.mkdir(exist_ok=True)
    if _is_reparse_or_symlink(domain_dir) or Path(os.path.realpath(domain_dir)).resolve() != domain_res:
        raise ValueError(f'Domain directory changed into symlink/reparse point: {domain_dir}')

    batch_dir = domain_dir / batch_id
    batch_dir.mkdir(parents=False, exist_ok=False)
    if _is_reparse_or_symlink(batch_dir) or Path(os.path.realpath(batch_dir)).resolve() != batch_res:
        raise RuntimeError(f'Created batch directory resolves outside verified location: {batch_dir}')
    _atomic_write_text(
        batch_dir / 'execution_status.json',
        _strict_json_dumps({'batch_id': batch_id, 'mode': mode, 'status': 'RUNNING'}),
    )

    try:
        immutable_alerts_df = generate_alerts(
            immutable_scored,
            model_descriptor=model_descriptor,
            include_derived_context=include_derived_context,
        )
        batch_summary = summarize_detection_batch(
            immutable_scored,
            batch_id=batch_id,
            source_namespace=ns,
            input_source_identity=input_source_identity,
            model_descriptor=model_descriptor,
        )

        pred_csv = safe_csv(immutable_scored)
        alert_csv = safe_csv(immutable_alerts_df)
        alerts_json_doc = {
            'batch_id': batch_id,
            'source_namespace': ns,
            'alert_identity_version': ALERT_IDENTITY_VERSION,
            'model_profile': model_descriptor.get('model_profile'),
            'model_domain': mode,
            'model_run_id': model_descriptor.get('run_id'),
            'feature_version': model_descriptor.get('feature_version'),
            'threshold': float(model_descriptor['threshold']),
            'high_priority_threshold': float(model_descriptor['high_priority_threshold']),
            'alert_count': int(len(immutable_alerts_df)),
            'csv_escaping_note': (
                'CSV exports prefix untrusted leading =, +, -, @, tab, CR, or LF tokens with a single '
                'quote for spreadsheet formula protection (so legitimate service "-" remains "-" internally '
                'and in JSON while prefixed in CSV cells).'
            ),
            'alerts': safe_json_records(immutable_alerts_df),
        }

        payloads = {
            'predictions.csv': pred_csv,
            'alerts.csv': alert_csv,
            'alerts.json': _strict_json_dumps(alerts_json_doc),
            'batch_summary.json': _strict_json_dumps(batch_summary),
        }
        output_inventory: dict[str, dict[str, Any]] = {}
        for fname, content in payloads.items():
            target = batch_dir / fname
            _atomic_write_text(target, content)
            raw_written = target.read_bytes()
            output_inventory[fname] = {
                'size_bytes': len(raw_written),
                'sha256': _SHA256_UPPER(raw_written),
            }

        for req_json in ('alerts.json', 'batch_summary.json'):
            json.loads((batch_dir / req_json).read_text(encoding='utf-8'))

        if validated_triage:
            persist_triage_history(
                batch_dir / 'triage_events.jsonl',
                validated_triage,
                allowed_root=batch_dir,
                expected_batch_id=batch_id,
                valid_alert_ids=valid_alert_ids,
            )

        manifest = {
            'batch_manifest_schema_version': 1,
            'batch_id': batch_id,
            'input_source_identity': input_source_identity,
            'input_sha256': input_sha256,
            'source_namespace': ns,
            'record_count': int(len(immutable_scored)),
            'alert_count': int(len(immutable_alerts_df)),
            'model_profile': model_descriptor.get('model_profile'),
            'model_domain': mode,
            'model_family': model_descriptor.get('model_family'),
            'model_artifact_sha256': model_descriptor.get('artifact_sha256'),
            'model_run_id': model_descriptor.get('run_id'),
            'feature_version': model_descriptor.get('feature_version'),
            'threshold': float(model_descriptor['threshold']),
            'high_priority_threshold': float(model_descriptor['high_priority_threshold']),
            'alert_identity_version': ALERT_IDENTITY_VERSION,
            'initial_triage_event_count': len(validated_triage),
            'created_utc': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
            'output_inventory': output_inventory,
            'completion_status': 'COMPLETED',
        }
        _atomic_write_text(batch_dir / 'batch_manifest.json', _strict_json_dumps(manifest))
        _atomic_write_text(
            batch_dir / 'execution_status.json',
            _strict_json_dumps({'batch_id': batch_id, 'mode': mode, 'status': 'COMPLETED'}),
        )
        synced_predictions = synchronize_dataframe_triage_states(immutable_scored, validated_triage)
        synced_alerts = generate_alerts(
            synced_predictions,
            model_descriptor=model_descriptor,
            include_derived_context=include_derived_context,
        )
        return {
            'batch_dir': str(batch_dir),
            'predictions': synced_predictions,
            'alerts': synced_alerts,
            'batch_summary': batch_summary,
            'batch_manifest': manifest,
            'triage_history': list(validated_triage),
        }
    except Exception as exc:
        bad_manifest = batch_dir / 'batch_manifest.json'
        if bad_manifest.exists():
            try:
                bad_manifest.unlink()
            except OSError:
                pass
        _atomic_write_text(
            batch_dir / 'execution_status.json',
            _strict_json_dumps({'batch_id': batch_id, 'mode': mode, 'status': 'FAILED', 'error': str(exc)}),
        )
        raise


def run_detection_batch(
    *,
    mode: str,
    model_profile: str,
    input_path: str | Path,
    source_namespace: str = 'default-batch',
    batch_id: str | None = None,
    output_dir: str | Path = 'outputs/detection',
    model_dir: str | Path = 'models',
    project_root: str | Path = '.',
    include_derived_context: bool = True,
    max_bytes: int | None = None,
    max_rows: int | None = None,
) -> dict[str, Any]:
    """End-to-end verified model loading, single-read CSV scoring, and isolated batch export."""
    root = Path(os.path.realpath(Path(project_root))).resolve()
    bundle, descriptor = load_operational_model(
        mode,
        model_profile,
        project_root=root,
        model_dir=model_dir,
    )
    resolved_batch_id = batch_id or f'batch_{datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")}_{uuid.uuid4().hex[:8]}'
    validate_safe_identifier(resolved_batch_id, 'batch_id')

    raw_in = Path(input_path)
    in_path = raw_in if (raw_in.is_absolute() or raw_in.exists()) else (root / raw_in)
    _reject_symlinks(in_path, 'input_path')
    raw_input = read_raw_bytes(in_path, max_bytes=max_bytes)
    input_sha256 = _SHA256_UPPER(raw_input)
    df = load_csv(io.BytesIO(raw_input), max_bytes=max_bytes, max_rows=max_rows)
    scored = score_records(df, bundle, source_namespace=source_namespace)

    in_res = in_path.resolve()
    in_identity = (
        in_res.relative_to(root).as_posix()
        if in_path.is_file() and root in in_res.parents
        else in_path.name
    )
    return export_detection_results(
        scored,
        descriptor,
        batch_id=resolved_batch_id,
        source_namespace=source_namespace,
        input_source_identity=in_identity,
        input_sha256=input_sha256,
        output_dir=output_dir,
        project_root=root,
        include_derived_context=include_derived_context,
    )


def main(argv: Sequence[str] | None = None) -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--mode', choices=['synthetic', 'unsw'], default='synthetic')
    p.add_argument('--model-profile', choices=[LEGACY_V1_PROFILE, EVALUATED_V2_PROFILE], default=LEGACY_V1_PROFILE)
    p.add_argument('--input', default='data/sample/demo_flows.csv')
    p.add_argument('--out', default=None, help='Optional legacy CSV prediction output path.')
    p.add_argument('--model-dir', default='models')
    p.add_argument('--source-namespace', default='default-batch')
    p.add_argument('--batch-id', default=None)
    p.add_argument('--output-dir', default='outputs/detection')
    p.add_argument('--no-derived-context', action='store_true')
    a = p.parse_args(argv)

    # Preserve simple `--out` compatibility path when --out is given without --batch-id under legacy_v1
    if a.out is not None and a.batch_id is None and a.model_profile == LEGACY_V1_PROFILE:
        out_path = _validate_output_target(a.out, label='--out')
        bundle, _ = load_operational_model(a.mode, a.model_profile, project_root='.', model_dir=a.model_dir)
        raw_input = read_raw_bytes(Path(a.input))
        scored = score_records(
            load_csv(io.BytesIO(raw_input)),
            bundle,
            source_namespace=a.source_namespace,
        )
        _atomic_write_text(out_path, safe_csv(scored))
        print(f'{len(scored)} records; {(scored.prediction=="suspicious").sum()} alerts; saved {out_path}')
        return

    res = run_detection_batch(
        mode=a.mode,
        model_profile=a.model_profile,
        input_path=a.input,
        source_namespace=a.source_namespace,
        batch_id=a.batch_id,
        output_dir=a.output_dir,
        model_dir=a.model_dir,
        project_root='.',
        include_derived_context=(not a.no_derived_context),
    )
    if a.out is not None:
        out_path = _validate_output_target(a.out, label='--out')
        _atomic_write_text(out_path, safe_csv(res['predictions']))

    s = res['batch_summary']
    rate_pct = f"{s['alert_rate']:.2%}" if s['alert_rate'] is not None else 'n/a'
    cwd_res = Path('.').resolve()
    bpath = Path(res['batch_dir']).resolve()
    display_dir = bpath.relative_to(cwd_res).as_posix() if cwd_res in bpath.parents else bpath.name
    print(
        f"profile={s['model_profile']} domain={s['model_domain']} features={s['feature_version']} "
        f"records={s['total_records']} alerts={s['suspicious_predictions']} "
        f"(high={s['high_priority_alerts']}, medium={s['medium_priority_alerts']}) "
        f"alert_rate={rate_pct} output_dir={display_dir}"
    )


if __name__ == '__main__':
    main()
