"""UI-independent dashboard helpers for TASK 008 Local SOC Analyst Console."""
from __future__ import annotations

from datetime import datetime, timezone
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import struct
from typing import Any
import uuid

import numpy as np
import pandas as pd

from .alerts import (
    STATIC_ANALYST_CHECKLIST,
    generate_alerts,
    summarize_detection_batch,
    validate_source_namespace,
)
from .detect import (
    _is_reparse_or_symlink,
    _strict_json_dumps,
    _validate_output_target,
    export_detection_results,
    safe_csv,
    safe_json_records,
    score_records,
)
from .evaluation import verify_metric_consistency
from .ingestion import load_csv
from .model_pipeline import validate_safe_identifier
from .model_registry import (
    APPROVED_EVALUATED_V2_SPECS,
    EVALUATED_V2_PROFILE,
    LEGACY_V1_PROFILE,
    _read_historical_evaluation_context,
    _resolve_subpath,
    resolve_model_profile,
)
from .schema import FEATURES, features, normalize
from .triage import (
    ALLOWED_TRIAGE_TRANSITIONS,
    MAX_ANALYST_NOTE_LENGTH,
    apply_triage_decision,
    load_triage_history,
    synchronize_dataframe_triage_states,
)

MAX_UPLOAD_BYTES = 10 * 1024 * 1024
MAX_UPLOAD_ROWS = 50_000

DASHBOARD_SECTIONS: tuple[str, ...] = (
    'Security Overview',
    'Analyze Traffic',
    'Alert Queue',
    'Analyst Triage',
    'Model Evaluation',
    'System Information',
)

SAFE_DOWNLOAD_FILENAMES: dict[str, str] = {
    'predictions_csv': 'predictions.csv',
    'alerts_csv': 'alerts.csv',
    'filtered_alerts_csv': 'filtered_alerts.csv',
    'alerts_json': 'alerts.json',
    'batch_summary_json': 'batch_summary.json',
    'triage_history_json': 'triage_history.json',
}


def compute_bytes_sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest().upper()


def compute_analysis_context_key(
    *,
    input_sha256: str,
    domain: str,
    profile: str,
    artifact_sha256: str,
    source_namespace: str,
) -> str:
    payload = f'{input_sha256}|{domain}|{profile}|{artifact_sha256}|{source_namespace}'
    return hashlib.sha256(payload.encode('utf-8')).hexdigest()[:24]


def load_and_validate_input_source(
    source_mode: str,
    *,
    project_root: str | Path = '.',
    uploaded_bytes: bytes | None = None,
    source_label: str = 'uploaded.csv',
) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Load and validate bundled sample or in-memory uploaded CSV bytes without persisting raw uploads."""
    root = Path(os.path.realpath(Path(project_root))).resolve()

    if source_mode == 'bundled_demo':
        demo_path = _resolve_subpath(root, 'data/sample/demo_flows.csv', 'bundled_demo_csv')
        if not demo_path.is_file():
            raise FileNotFoundError(f'Bundled demonstration CSV missing: {demo_path}')
        raw_bytes = demo_path.read_bytes()
        label = 'data/sample/demo_flows.csv'
    elif source_mode == 'artificial_mixed_sample':
        sample_path = _resolve_subpath(root, 'data/sample/uat/uat_valid_mixed_flows.csv', 'artificial_mixed_sample_csv')
        if not sample_path.is_file():
            raise FileNotFoundError(f'Artificial mixed sample CSV missing: {sample_path}')
        raw_bytes = sample_path.read_bytes()
        label = 'data/sample/uat/uat_valid_mixed_flows.csv'
    elif source_mode == 'uploaded_csv':
        if uploaded_bytes is None:
            raise ValueError('No CSV file uploaded')
        if len(uploaded_bytes) > MAX_UPLOAD_BYTES:
            raise ValueError(
                f'Uploaded CSV exceeds maximum size limit ({MAX_UPLOAD_BYTES // (1024 * 1024)} MB)'
            )
        raw_bytes = bytes(uploaded_bytes)
        # Keep display label sanitized without host paths
        label = Path(str(source_label)).name[:96] or 'uploaded.csv'
    else:
        raise ValueError(f'Unsupported input source mode {source_mode!r}')

    df = load_csv(io.BytesIO(raw_bytes), max_bytes=MAX_UPLOAD_BYTES, max_rows=MAX_UPLOAD_ROWS)
    # Enforce schema normalization & 8-feature validation upfront so bad inputs fail cleanly before inference
    norm_df = normalize(df)
    _ = features(norm_df)

    meta = {
        'source_mode': source_mode,
        'source_label': label,
        'input_sha256': compute_bytes_sha256(raw_bytes),
        'size_bytes': len(raw_bytes),
        'rows': int(len(df)),
        'columns': list(norm_df.columns),
    }
    return df, meta


def run_dashboard_analysis(
    frame: pd.DataFrame,
    bundle: dict[str, Any],
    descriptor: dict[str, Any],
    *,
    input_meta: dict[str, Any],
    source_namespace: str,
    batch_id: str | None = None,
) -> dict[str, Any]:
    """Execute verified single-pass scoring, alert generation, and batch summary cleanly in memory."""
    ns = validate_source_namespace(source_namespace)
    resolved_batch_id = batch_id or f'batch_ui_{datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")}_{uuid.uuid4().hex[:8]}'
    validate_safe_identifier(resolved_batch_id, 'batch_id')

    scored_df = score_records(frame, bundle, source_namespace=ns)
    alerts_df = generate_alerts(scored_df, model_descriptor=descriptor, include_derived_context=True)
    summary = summarize_detection_batch(
        scored_df,
        batch_id=resolved_batch_id,
        source_namespace=ns,
        input_source_identity=str(input_meta['source_label']),
        model_descriptor=descriptor,
    )
    context_key = compute_analysis_context_key(
        input_sha256=str(input_meta['input_sha256']),
        domain=str(descriptor['domain']),
        profile=str(descriptor['model_profile']),
        artifact_sha256=str(descriptor['artifact_sha256']),
        source_namespace=ns,
    )
    return {
        'batch_id': resolved_batch_id,
        'context_key': context_key,
        'input_sha256': str(input_meta['input_sha256']),
        'input_label': str(input_meta['source_label']),
        'source_namespace': ns,
        'descriptor': dict(descriptor),
        'scored_df': scored_df,
        'alerts_df': alerts_df,
        'summary': summary,
        'persisted': False,
        'batch_dir': None,
        'triage_history': [],
    }


def compute_monitoring_chart_frames(
    scored_df: pd.DataFrame,
    alerts_df: pd.DataFrame,
) -> dict[str, Any]:
    """Build clean DataFrames for dashboard overview charts without synthetic timestamps."""
    pred_counts = (
        scored_df['prediction'].astype(str).value_counts().reindex(['benign', 'suspicious'], fill_value=0)
        if len(scored_df) > 0
        else pd.Series([0, 0], index=['benign', 'suspicious'])
    )
    prio_counts = (
        alerts_df['priority'].astype(str).value_counts().reindex(['high', 'medium'], fill_value=0)
        if len(alerts_df) > 0
        else pd.Series([0, 0], index=['high', 'medium'])
    )

    def _alert_group(col: str) -> pd.DataFrame:
        if len(alerts_df) == 0 or col not in alerts_df.columns:
            return pd.DataFrame({col: pd.Series([], dtype=str), 'alerts': pd.Series([], dtype=int)})
        vc = alerts_df[col].astype(str).value_counts()
        return pd.DataFrame({col: vc.index.tolist(), 'alerts': vc.values.astype(int).tolist()})

    scores = scored_df['score'].astype(float).to_numpy() if len(scored_df) > 0 else np.asarray([], dtype=float)
    edges = np.linspace(0.0, 1.0, 11)
    hist_counts, _ = np.histogram(scores, bins=edges) if len(scores) > 0 else (np.zeros(10, dtype=int), edges)
    bin_labels = [f'{edges[i]:.1f}-{edges[i + 1]:.1f}' for i in range(10)]
    score_hist_df = pd.DataFrame({'score_bin': bin_labels, 'flows': hist_counts.astype(int).tolist()})

    # Optional recorded-time distribution when timestamps exist and parse cleanly
    ts_df = pd.DataFrame({'recorded_time': pd.Series([], dtype=str), 'alerts': pd.Series([], dtype=int)})
    ts_status = 'UNAVAILABLE'
    if len(alerts_df) > 0 and 'observed_timestamp' in alerts_df.columns:
        raw_ts = alerts_df['observed_timestamp'].astype(str).str.strip()
        non_empty = raw_ts[raw_ts != '']
        if len(non_empty) > 0:
            parsed = pd.to_datetime(non_empty, utc=True, errors='coerce')
            valid = parsed.dropna()
            if len(valid) > 0:
                span_hours = (valid.max() - valid.min()).total_seconds() / 3600.0
                freq = 'min' if span_hours <= 6.0 else 'h'
                bucketed = valid.dt.floor(freq).value_counts().sort_index()
                ts_df = pd.DataFrame({
                    'recorded_time': [t.strftime('%Y-%m-%d %H:%M UTC') for t in bucketed.index],
                    'alerts': bucketed.values.astype(int).tolist(),
                })
                ts_status = 'AVAILABLE'

    return {
        'prediction_counts': pd.DataFrame({'prediction': pred_counts.index.tolist(), 'flows': pred_counts.values.astype(int).tolist()}),
        'priority_counts': pd.DataFrame({'priority': prio_counts.index.tolist(), 'alerts': prio_counts.values.astype(int).tolist()}),
        'alerts_by_protocol': _alert_group('proto'),
        'alerts_by_service': _alert_group('service'),
        'alerts_by_state': _alert_group('state'),
        'score_histogram': score_hist_df,
        'recorded_time_alerts': ts_df,
        'timestamp_status': ts_status,
    }


def filter_alerts_dataframe(
    alerts_df: pd.DataFrame,
    *,
    priorities: list[str] | None = None,
    protos: list[str] | None = None,
    services: list[str] | None = None,
    states: list[str] | None = None,
    triage_states: list[str] | None = None,
    score_range: tuple[float, float] = (0.0, 1.0),
    alert_id_query: str = '',
    sort_by: str = 'score',
    ascending: bool = False,
) -> pd.DataFrame:
    """Display-only filter and sort on alerts DataFrame; never alters classifier scores or thresholds."""
    if len(alerts_df) == 0:
        return alerts_df.copy()

    mask = pd.Series(True, index=alerts_df.index)
    if priorities is not None:
        mask &= alerts_df['priority'].astype(str).isin(priorities)
    if protos is not None:
        mask &= alerts_df['proto'].astype(str).isin(protos)
    if services is not None:
        mask &= alerts_df['service'].astype(str).isin(services)
    if states is not None:
        mask &= alerts_df['state'].astype(str).isin(states)
    if triage_states is not None:
        mask &= alerts_df['triage_status'].astype(str).isin(triage_states)

    low_s, high_s = float(score_range[0]), float(score_range[1])
    scores = alerts_df['score'].astype(float)
    mask &= (scores >= low_s) & (scores <= high_s)

    q = str(alert_id_query or '').strip().lower()
    if q:
        aid_match = alerts_df['alert_id'].astype(str).str.lower().str.contains(q, regex=False)
        evt_match = (
            alerts_df['source_event_id'].astype(str).str.lower().str.contains(q, regex=False)
            if 'source_event_id' in alerts_df.columns
            else pd.Series(False, index=alerts_df.index)
        )
        mask &= (aid_match | evt_match)

    filtered = alerts_df.loc[mask].copy()
    if sort_by in filtered.columns and len(filtered) > 0:
        filtered = filtered.sort_values(by=sort_by, ascending=ascending, kind='mergesort')
    return filtered.reset_index(drop=True)


def build_alert_detail_payload(alert_row: pd.Series, model_descriptor: dict[str, Any]) -> dict[str, Any]:
    """Assemble factual inspection payload for one selected suspicious alert."""
    score = float(alert_row['score'])
    thresh = float(alert_row['threshold'])
    high_band = float(alert_row.get('high_priority_threshold', thresh + 0.5 * (1.0 - thresh)))
    prio = str(alert_row['priority'])
    margin = score - thresh

    ctx_fields = {
        k[4:]: (int(alert_row[k]) if k == 'ctx_zero_duration' else float(alert_row[k]))
        for k in alert_row.index
        if str(k).startswith('ctx_') and pd.notna(alert_row[k])
    }

    return {
        'identifiers': {
            'alert_id': str(alert_row['alert_id']),
            'observation_id': str(alert_row.get('observation_id', '')),
            'source_namespace': str(alert_row.get('source_namespace', '')),
            'source_event_id': str(alert_row.get('source_event_id', '')),
            'occurrence_index': int(alert_row.get('occurrence_index', 1)),
            'observed_timestamp': str(alert_row.get('observed_timestamp', '')),
        },
        'model_identity': {
            'domain': str(model_descriptor.get('domain', alert_row.get('model_domain', ''))),
            'model_profile': str(model_descriptor.get('model_profile', alert_row.get('model_profile', ''))),
            'model_family': str(model_descriptor.get('model_family', alert_row.get('model_family', ''))),
            'feature_version': str(model_descriptor.get('feature_version', alert_row.get('feature_version', ''))),
            'run_id': str(model_descriptor.get('run_id', alert_row.get('model_run', ''))),
        },
        'scoring_and_priority': {
            'score': score,
            'frozen_threshold': thresh,
            'high_priority_threshold': high_band,
            'score_margin_above_threshold': margin,
            'priority': prio,
            'triage_status': str(alert_row.get('triage_status', 'new')),
            'priority_explanation': (
                f'Score {score:.4f} meets or exceeds high-priority band {high_band:.4f} (threshold {thresh:.4f}). '
                'This score band sets review order only and does not represent calibrated incident probability or severity.'
                if prio == 'high'
                else f'Score {score:.4f} falls in medium review band [{thresh:.4f}, {high_band:.4f}). '
                'This score band sets review order only and does not represent calibrated incident probability or severity.'
            ),
        },
        'raw_flow_measurements': {
            col: (str(alert_row[col]) if col in ('proto', 'service', 'state') else float(alert_row[col]))
            for col in FEATURES
        },
        'descriptive_engineered_context': {
            'disclaimer': 'Factual row-local engineered measurements only; NOT XAI feature attribution or causal explanation.',
            'values': ctx_fields,
        },
        'analyst_checklist': list(STATIC_ANALYST_CHECKLIST),
    }


def save_dashboard_batch(
    analysis_result: dict[str, Any],
    *,
    project_root: str | Path = '.',
    output_dir: str | Path = 'outputs/detection',
) -> dict[str, Any]:
    """Persist current in-memory detection batch and validated session triage events atomically."""
    if analysis_result.get('persisted') and analysis_result.get('batch_dir'):
        raise FileExistsError(f'Batch is already persisted at {analysis_result["batch_dir"]}')

    export_res = export_detection_results(
        analysis_result['scored_df'],
        analysis_result['descriptor'],
        batch_id=str(analysis_result['batch_id']),
        source_namespace=str(analysis_result['source_namespace']),
        input_source_identity=str(analysis_result['input_label']),
        input_sha256=str(analysis_result['input_sha256']),
        output_dir=output_dir,
        project_root=project_root,
        include_derived_context=True,
        initial_triage_events=list(analysis_result.get('triage_history', [])),
    )
    updated = dict(analysis_result)
    updated['persisted'] = True
    updated['batch_dir'] = export_res['batch_dir']
    updated['batch_manifest'] = export_res['batch_manifest']
    updated['scored_df'] = export_res['predictions']
    updated['alerts_df'] = export_res['alerts']
    updated['summary'] = export_res['batch_summary']
    updated['triage_history'] = list(export_res.get('triage_history', []))
    return updated


def list_saved_detection_batches(
    domain: str,
    *,
    project_root: str | Path = '.',
    output_dir: str | Path = 'outputs/detection',
) -> list[str]:
    """List verified completed batch IDs under outputs/detection/<domain>/ safely."""
    if domain not in ('synthetic', 'unsw'):
        raise ValueError(f'Invalid domain {domain!r}')
    root = Path(os.path.realpath(Path(project_root))).resolve()
    raw_out = Path(output_dir)
    out_probe = raw_out if raw_out.is_absolute() else (root / raw_out)
    out_base = _validate_output_target(out_probe, label='output_dir', root=root)
    dom_dir = out_base / domain
    if _is_reparse_or_symlink(dom_dir) or not dom_dir.is_dir():
        return []

    found: list[str] = []
    for child in sorted(dom_dir.iterdir(), reverse=True):
        if _is_reparse_or_symlink(child) or not child.is_dir():
            continue
        man_p = child / 'batch_manifest.json'
        st_p = child / 'execution_status.json'
        if not (man_p.is_file() and st_p.is_file()):
            continue
        try:
            st = json.loads(st_p.read_text(encoding='utf-8'))
            man = json.loads(man_p.read_text(encoding='utf-8'))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            continue
        if (
            isinstance(st, dict)
            and isinstance(man, dict)
            and st.get('status') == 'COMPLETED'
            and man.get('completion_status') == 'COMPLETED'
            and man.get('model_domain') == domain
        ):
            found.append(child.name)
    return found


def reopen_saved_batch(
    domain: str,
    batch_id: str,
    *,
    project_root: str | Path = '.',
    output_dir: str | Path = 'outputs/detection',
) -> dict[str, Any]:
    """Safely reopen a persisted batch verifying manifest, output checksums, model identity, and triage history."""
    if domain not in ('synthetic', 'unsw'):
        raise ValueError(f'Invalid domain {domain!r}')
    validate_safe_identifier(batch_id, 'batch_id')
    root = Path(os.path.realpath(Path(project_root))).resolve()
    raw_out = Path(output_dir)
    out_probe = raw_out if raw_out.is_absolute() else (root / raw_out)
    out_base = _validate_output_target(out_probe, label='output_dir', root=root)
    dom_dir = out_base / domain
    if _is_reparse_or_symlink(dom_dir):
        raise ValueError(f'Refusing symlink/reparse directory: {dom_dir}')
    batch_dir = dom_dir / batch_id
    if _is_reparse_or_symlink(batch_dir):
        raise ValueError(f'Refusing symlink/reparse batch directory: {batch_dir}')
    batch_res = Path(os.path.realpath(batch_dir)).resolve()
    if out_base not in batch_res.parents or not batch_res.is_dir():
        raise FileNotFoundError(f'Saved detection batch not found: {batch_id}')

    st_p = batch_res / 'execution_status.json'
    man_p = batch_res / 'batch_manifest.json'
    if not (st_p.is_file() and man_p.is_file()):
        raise ValueError(f'Saved batch {batch_id!r} missing execution_status.json or batch_manifest.json')
    try:
        st_doc = json.loads(st_p.read_text(encoding='utf-8'))
        man_doc = json.loads(man_p.read_text(encoding='utf-8'))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f'Saved batch {batch_id!r} has unreadable or malformed status/manifest JSON: {exc}') from exc

    if not isinstance(st_doc, dict) or not isinstance(man_doc, dict):
        raise ValueError(f'Saved batch {batch_id!r} status and manifest must be JSON objects')
    if st_doc.get('status') != 'COMPLETED' or man_doc.get('completion_status') != 'COMPLETED':
        raise ValueError(f'Saved batch {batch_id!r} is not COMPLETED')
    if st_doc.get('batch_id') != batch_id or st_doc.get('mode') != domain:
        raise ValueError(f'Saved batch execution_status.json identity mismatch for {batch_id!r}')
    if man_doc.get('batch_manifest_schema_version') != 1:
        raise ValueError(f'Unsupported batch_manifest_schema_version in {batch_id!r}')
    if man_doc.get('model_domain') != domain or man_doc.get('batch_id') != batch_id:
        raise ValueError(f'Saved batch manifest domain/batch_id mismatch for {batch_id!r}')
    for req_str_key in ('input_sha256', 'input_source_identity', 'source_namespace', 'model_profile'):
        if not isinstance(man_doc.get(req_str_key), str) or not str(man_doc[req_str_key]).strip():
            raise ValueError(f'Saved batch manifest missing required field {req_str_key!r}')
    for req_int_key in ('record_count', 'alert_count'):
        iv = man_doc.get(req_int_key)
        if isinstance(iv, bool) or not isinstance(iv, int) or iv < 0:
            raise ValueError(f'Saved batch manifest invalid integer field {req_int_key!r}')
    for req_thr_key in ('threshold', 'high_priority_threshold'):
        tv = man_doc.get(req_thr_key)
        if isinstance(tv, bool) or not isinstance(tv, (int, float)) or not (0.0 <= float(tv) <= 1.0):
            raise ValueError(f'Saved batch manifest invalid threshold field {req_thr_key!r}')

    # Verify every recorded inventory file size and SHA-256 checksum
    inv = man_doc.get('output_inventory', {})
    if not isinstance(inv, dict):
        raise ValueError(f'Saved batch manifest output_inventory must be a JSON object')
    required_files = ('predictions.csv', 'alerts.csv', 'alerts.json', 'batch_summary.json')
    for fname in required_files:
        if fname not in inv or not isinstance(inv[fname], dict):
            raise ValueError(f'Saved batch manifest missing output inventory entry for {fname!r}')
        fp = batch_res / fname
        if _is_reparse_or_symlink(fp) or not fp.is_file():
            raise ValueError(f'Saved batch missing output file {fname!r}')
        raw = fp.read_bytes()
        if len(raw) != inv[fname].get('size_bytes'):
            raise ValueError(f'Byte size mismatch on saved batch output {fname!r}')
        if compute_bytes_sha256(raw) != str(inv[fname].get('sha256', '')).upper():
            raise ValueError(f'SHA-256 mismatch on saved batch output {fname!r}')

    summary = json.loads((batch_res / 'batch_summary.json').read_text(encoding='utf-8'))
    alerts_json_doc = json.loads((batch_res / 'alerts.json').read_text(encoding='utf-8'))
    if not isinstance(summary, dict) or not isinstance(alerts_json_doc, dict):
        raise ValueError(f'Saved batch {batch_id!r} summary or alerts JSON must be objects')
    alerts_by_id = {
        str(rec['alert_id']): rec
        for rec in alerts_json_doc.get('alerts', [])
        if isinstance(rec, dict) and rec.get('alert_id')
    }

    pred_bytes = (batch_res / 'predictions.csv').read_bytes()
    csv_rows = [
        r for r in csv.reader(io.StringIO(pred_bytes.decode('utf-8'), newline=''), strict=True)
        if len(r) > 0
    ]
    if not csv_rows:
        raise ValueError('Saved predictions.csv is empty')
    scored_df = pd.DataFrame(csv_rows[1:], columns=csv_rows[0])
    # Preserve authentic leading apostrophes where possible: restore exact raw alert strings from verified alerts.json,
    # and unescape formula prefixes on categorical telemetry or predictions.csv cells safely.
    text_restore_cols = ('flow_id', 'source_event_id', 'service', 'proto', 'state', 'timestamp', 'observed_timestamp')
    if len(scored_df) > 0 and 'alert_id' in scored_df.columns:
        aid_col = scored_df['alert_id'].astype(str).tolist()
        for col in text_restore_cols:
            if col not in scored_df.columns:
                continue
            restored_vals: list[str] = []
            for row_aid, raw_val in zip(aid_col, scored_df[col].astype(str).tolist()):
                if row_aid and row_aid in alerts_by_id and col in alerts_by_id[row_aid]:
                    restored_vals.append(str(alerts_by_id[row_aid][col]))
                elif col in ('service', 'proto', 'state') and raw_val.startswith(("'=", "'+", "'-", "'@", "'\t", "'\r", "'\n")):
                    restored_vals.append(raw_val[1:])
                else:
                    restored_vals.append(raw_val)
            scored_df[col] = restored_vals
    for num_col in ('score', 'threshold', 'high_priority_threshold', 'dur', 'spkts', 'dpkts', 'sbytes', 'dbytes'):
        if num_col in scored_df.columns:
            scored_df[num_col] = scored_df[num_col].astype(float)
    if 'occurrence_index' in scored_df.columns:
        scored_df['occurrence_index'] = scored_df['occurrence_index'].astype(int)

    profile = str(man_doc.get('model_profile', EVALUATED_V2_PROFILE))
    if profile not in (EVALUATED_V2_PROFILE, LEGACY_V1_PROFILE):
        raise ValueError(f'Unsupported model_profile {profile!r} in saved batch manifest')
    try:
        resolved_desc = resolve_model_profile(domain, profile, project_root=root)
        if man_doc.get('model_artifact_sha256') and resolved_desc.get('artifact_sha256') != man_doc.get('model_artifact_sha256'):
            raise ValueError('Saved batch model_artifact_sha256 disagrees with verified workspace model')
        descriptor = dict(resolved_desc)
        descriptor['model_verification_status'] = 'VERIFIED_ACTIVE'
        descriptor['artifact_available'] = True
    except FileNotFoundError:
        descriptor = {
            'domain': domain,
            'model_profile': profile,
            'model_family': man_doc.get('model_family', 'unknown'),
            'feature_version': man_doc.get('feature_version', 'unknown'),
            'run_id': man_doc.get('model_run_id', ''),
            'artifact_sha256': man_doc.get('model_artifact_sha256', ''),
            'threshold': float(man_doc['threshold']),
            'high_priority_threshold': float(man_doc['high_priority_threshold']),
            'evaluation_status': 'SAVED_BATCH_METADATA',
            'model_verification_status': 'SAVED_METADATA_ONLY_ARTIFACT_UNAVAILABLE',
            'artifact_available': False,
            'historical_evaluation_context': summary.get('historical_evaluation_context', {}),
        }

    valid_alert_ids = {
        str(val)
        for flag, val in zip(
            scored_df['prediction'].astype(str).tolist(),
            scored_df['alert_id'].astype(str).tolist(),
        )
        if flag == 'suspicious' and str(val)
    }
    tlog = batch_res / 'triage_events.jsonl'
    events = (
        load_triage_history(
            tlog,
            allowed_root=batch_res,
            expected_batch_id=batch_id,
            valid_alert_ids=valid_alert_ids,
        )
        if tlog.exists()
        else []
    )
    scored_synced = synchronize_dataframe_triage_states(scored_df, events)
    alerts_df = generate_alerts(scored_synced, model_descriptor=descriptor, include_derived_context=True)

    return {
        'batch_id': batch_id,
        'context_key': compute_analysis_context_key(
            input_sha256=str(man_doc['input_sha256']),
            domain=domain,
            profile=profile,
            artifact_sha256=str(man_doc.get('model_artifact_sha256', '')),
            source_namespace=str(man_doc['source_namespace']),
        ),
        'input_sha256': str(man_doc['input_sha256']),
        'input_label': str(man_doc['input_source_identity']),
        'source_namespace': str(man_doc['source_namespace']),
        'descriptor': descriptor,
        'scored_df': scored_synced,
        'alerts_df': alerts_df,
        'summary': summary,
        'persisted': True,
        'batch_dir': str(batch_res),
        'batch_manifest': man_doc,
        'triage_history': events,
    }


def submit_dashboard_triage_decision(
    analysis_result: dict[str, Any],
    alert_id: str,
    new_state: str,
    *,
    analyst_note: str = '',
    expected_previous_state: str | None = None,
    submission_token: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Submit a triage decision (persisted to triage_events.jsonl when batch is saved, or session-only otherwise)."""
    is_persisted = bool(analysis_result.get('persisted') and analysis_result.get('batch_dir'))
    if not is_persisted and submission_token is not None and isinstance(submission_token, str):
        clean_tok = submission_token.strip()
        if any(ev.get('submission_token') == clean_tok for ev in analysis_result.get('triage_history', [])):
            raise ValueError(f'Duplicate triage submission rejected for token {clean_tok!r}')
    if is_persisted:
        bdir = Path(str(analysis_result['batch_dir']))
        tlog: Path | None = bdir / 'triage_events.jsonl'
        allowed_root: Path | None = bdir
    else:
        tlog = None
        allowed_root = None

    updated_scored, event = apply_triage_decision(
        analysis_result['scored_df'],
        alert_id,
        new_state,
        analyst_note=analyst_note,
        triage_log_path=tlog,
        allowed_root=allowed_root,
        batch_id=str(analysis_result['batch_id']),
        expected_previous_state=expected_previous_state,
        submission_token=submission_token,
    )

    if is_persisted and tlog is not None:
        events = load_triage_history(tlog, allowed_root=allowed_root, expected_batch_id=str(analysis_result['batch_id']))
        updated_scored = synchronize_dataframe_triage_states(updated_scored, events)
    else:
        events = list(analysis_result.get('triage_history', [])) + [event]

    updated_alerts = generate_alerts(updated_scored, model_descriptor=analysis_result['descriptor'], include_derived_context=True)
    updated_res = dict(analysis_result)
    updated_res['scored_df'] = updated_scored
    updated_res['alerts_df'] = updated_alerts
    updated_res['triage_history'] = events
    return updated_res, event


def build_export_payloads(
    analysis_result: dict[str, Any],
    *,
    filtered_alerts_df: pd.DataFrame | None = None,
) -> dict[str, bytes]:
    """Generate formula-safe CSV and strict finite UTF-8 JSON export bytes in memory."""
    scored_df = analysis_result['scored_df']
    alerts_df = analysis_result['alerts_df']
    summary = analysis_result['summary']
    descriptor = analysis_result['descriptor']
    triage_events = analysis_result.get('triage_history', [])

    alerts_json_doc = {
        'batch_id': analysis_result['batch_id'],
        'source_namespace': analysis_result['source_namespace'],
        'model_profile': descriptor.get('model_profile'),
        'model_domain': descriptor.get('domain'),
        'model_run_id': descriptor.get('run_id'),
        'threshold': float(descriptor['threshold']),
        'high_priority_threshold': float(descriptor['high_priority_threshold']),
        'alert_count': int(len(alerts_df)),
        'alerts': safe_json_records(alerts_df),
    }
    triage_json_doc = {
        'batch_id': analysis_result['batch_id'],
        'persisted': bool(analysis_result.get('persisted', False)),
        'event_count': len(triage_events),
        'events': triage_events,
    }

    payloads = {
        'predictions_csv': safe_csv(scored_df).encode('utf-8'),
        'alerts_csv': safe_csv(alerts_df).encode('utf-8'),
        'alerts_json': _strict_json_dumps(alerts_json_doc).encode('utf-8'),
        'batch_summary_json': _strict_json_dumps(summary).encode('utf-8'),
        'triage_history_json': _strict_json_dumps(triage_json_doc).encode('utf-8'),
    }
    if filtered_alerts_df is not None:
        payloads['filtered_alerts_csv'] = safe_csv(filtered_alerts_df).encode('utf-8')
    return payloads


def _verify_category_report(
    root: Path,
    *,
    domain: str,
    exec_id: str,
    expected_rows: int,
    ctx: dict[str, Any],
    verified_reports: set[str],
    can_dir_rel: str,
    expected_threshold: float,
) -> tuple[list[dict[str, Any]], str, list[str]]:
    """Verify category/scenario breakdown JSON against canonical TASK 006 evidence and recomputed metrics (REV-080)."""
    warnings: list[str] = []
    fname = f'{domain}_category_performance.json'
    cat_rel = f'reports/evaluation/{fname}'
    cat_can_rel = f'{can_dir_rel}/{fname}' if can_dir_rel else ''
    try:
        if fname not in verified_reports or not cat_can_rel:
            return [], 'UNVERIFIED', ['Category report is not listed in verified canonical manifest.']
        cat_p = _resolve_subpath(root, cat_rel, 'cat_report')
        cat_can_p = _resolve_subpath(root, cat_can_rel, 'cat_can_report')
        if not cat_p.is_file() or not cat_can_p.is_file():
            return [], 'MISSING', ['Category performance report or its canonical copy is missing.']

        cat_bytes = cat_p.read_bytes()
        cat_can_bytes = cat_can_p.read_bytes()
        cat_doc = json.loads(cat_bytes.decode('utf-8'))
        if not isinstance(cat_doc, dict):
            return [], 'MALFORMED', ['Category report must be a JSON object.']
        if (
            cat_doc.get('evaluation_execution_id') != exec_id
            or cat_doc.get('evaluation_domain') != domain
            or cat_doc.get('frozen_model_run_id') != ctx.get('frozen_model_run_id')
            or cat_doc.get('frozen_artifact_sha256') != ctx.get('frozen_artifact_sha256')
            or isinstance(cat_doc.get('frozen_threshold'), bool)
            or not isinstance(cat_doc.get('frozen_threshold'), (int, float))
            or abs(float(cat_doc['frozen_threshold']) - expected_threshold) > 1e-12
        ):
            return [], 'STALE', ['Category report identity disagrees with verified canonical execution.']

        raw_cats = cat_doc.get('categories')
        if not isinstance(raw_cats, list) or len(raw_cats) == 0:
            return [], 'MALFORMED', ['Category report categories field must be a non-empty JSON list.']

        tol = 1e-9
        valid_cats: list[dict[str, Any]] = []
        sum_records = 0
        sum_tn = sum_fp = sum_fn = sum_tp = 0
        for row in raw_cats:
            if not isinstance(row, dict) or not isinstance(row.get('category'), str) or not row['category'].strip():
                return [], 'MALFORMED', ['Category report contains a malformed category label.']
            rec_n = row.get('records')
            if isinstance(rec_n, bool) or not isinstance(rec_n, int) or rec_n <= 0:
                return [], 'MALFORMED', ['Category report contains a non-positive record count.']
            cm: dict[str, int] = {}
            for ckey in ('tn', 'fp', 'fn', 'tp'):
                cv = row.get(ckey)
                if isinstance(cv, bool) or not isinstance(cv, int) or cv < 0:
                    return [], 'MALFORMED', [f'Category report has invalid integer count for {ckey}.']
                cm[ckey] = cv
            if cm['tn'] + cm['fp'] + cm['fn'] + cm['tp'] != rec_n:
                return [], 'MALFORMED', ['Category report confusion counts do not sum to category records.']

            act_pos = cm['tp'] + cm['fn']
            act_ben = cm['tn'] + cm['fp']
            pred_pos = cm['tp'] + cm['fp']
            pred_ben = cm['tn'] + cm['fn']
            int_checks = (
                ('actual_positive', act_pos),
                ('actual_benign', act_ben),
                ('predicted_suspicious', pred_pos),
                ('predicted_benign', pred_ben),
                ('missed_positive_records', cm['fn']),
            )
            for fk, expected_int in int_checks:
                if fk in row and (isinstance(row[fk], bool) or row[fk] != expected_int):
                    return [], 'MALFORMED', [f'Category report field {fk} disagrees with confusion counts.']

            # Recompute threshold-dependent metrics directly from confusion counts (REV-080)
            alert_r = row.get('alert_rate')
            if isinstance(alert_r, bool) or not isinstance(alert_r, (int, float)) or not np.isfinite(float(alert_r)):
                return [], 'MALFORMED', ['Category report missing finite alert_rate.']
            if abs(float(alert_r) - (pred_pos / rec_n)) > tol:
                return [], 'MALFORMED', ['Category alert_rate disagrees with recomputed (TP + FP) / records.']

            rec_val = row.get('detection_recall')
            if act_pos > 0:
                if isinstance(rec_val, bool) or not isinstance(rec_val, (int, float)) or not np.isfinite(float(rec_val)):
                    return [], 'MALFORMED', [f"Category {row['category']!r} missing valid detection_recall."]
                if abs(float(rec_val) - (cm['tp'] / act_pos)) > tol:
                    return [], 'MALFORMED', [f"Category {row['category']!r} detection_recall disagrees with recomputed TP / (TP + FN)."]
            elif rec_val is not None:
                return [], 'MALFORMED', [f"Benign-only category {row['category']!r} must have null detection_recall."]

            fpr_val = row.get('false_positive_rate')
            if act_ben > 0:
                if isinstance(fpr_val, bool) or not isinstance(fpr_val, (int, float)) or not np.isfinite(float(fpr_val)):
                    return [], 'MALFORMED', [f"Category {row['category']!r} missing valid false_positive_rate."]
                if abs(float(fpr_val) - (cm['fp'] / act_ben)) > tol:
                    return [], 'MALFORMED', [f"Category {row['category']!r} false_positive_rate disagrees with recomputed FP / (TN + FP)."]
            elif fpr_val is not None:
                return [], 'MALFORMED', [f"Positive-only category {row['category']!r} must have null false_positive_rate."]

            sum_records += rec_n
            sum_tn += cm['tn']
            sum_fp += cm['fp']
            sum_fn += cm['fn']
            sum_tp += cm['tp']
            valid_cats.append(dict(row))

        if (
            sum_records != expected_rows
            or sum_tn != int(ctx['tn'])
            or sum_fp != int(ctx['fp'])
            or sum_fn != int(ctx['fn'])
            or sum_tp != int(ctx['tp'])
        ):
            return [], 'MALFORMED', ['Category report aggregated confusion counts disagree with verified full-test totals.']

        if compute_bytes_sha256(cat_bytes) != compute_bytes_sha256(cat_can_bytes):
            return [], 'UNVERIFIED', ['Category report bytes failed canonical SHA-256 verification.']

        return valid_cats, 'VERIFIED', warnings
    except (ValueError, OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return [], 'MALFORMED', [f'Failed parsing category performance report cleanly: {exc}']


def _verify_unsw_subset_report(
    root: Path,
    *,
    exec_id: str,
    expected_rows: int,
    ctx: dict[str, Any],
    verified_reports: set[str],
    can_dir_rel: str,
    expected_threshold: float,
) -> tuple[dict[str, Any], str, list[str]]:
    """Verify UNSW overlap/novel subset metrics report against canonical TASK 006 evidence and recomputed rates (REV-080)."""
    warnings: list[str] = []
    fname = 'unsw_subset_metrics.json'
    if fname not in verified_reports or not can_dir_rel:
        return {}, 'UNVERIFIED', ['UNSW subset report not verified against canonical manifest.']
    try:
        sub_p = _resolve_subpath(root, f'reports/evaluation/{fname}', 'sub_report')
        sub_can_p = _resolve_subpath(root, f'{can_dir_rel}/{fname}', 'sub_can_report')
        if not sub_p.is_file() or not sub_can_p.is_file():
            return {}, 'MISSING', ['UNSW subset metrics report is missing.']

        sub_bytes = sub_p.read_bytes()
        sub_can_bytes = sub_can_p.read_bytes()
        sub_doc = json.loads(sub_bytes.decode('utf-8'))
        if not isinstance(sub_doc, dict):
            return {}, 'MALFORMED', ['UNSW subset report must decode to a JSON object.']
        if (
            sub_doc.get('evaluation_execution_id') != exec_id
            or sub_doc.get('evaluation_domain') != 'unsw'
            or sub_doc.get('frozen_model_run_id') != ctx.get('frozen_model_run_id')
            or sub_doc.get('frozen_artifact_sha256') != ctx.get('frozen_artifact_sha256')
            or isinstance(sub_doc.get('frozen_threshold'), bool)
            or not isinstance(sub_doc.get('frozen_threshold'), (int, float))
            or abs(float(sub_doc['frozen_threshold']) - expected_threshold) > 1e-12
        ):
            return {}, 'STALE', ['UNSW subset report identity disagrees with verified canonical execution.']

        obs = sub_doc.get('previously_observed_in_dev')
        nov = sub_doc.get('novel_to_dev')
        ov_sum = sub_doc.get('overlap_summary')
        if not isinstance(obs, dict) or not isinstance(nov, dict) or not isinstance(ov_sum, dict):
            return {}, 'MALFORMED', ['UNSW subset report missing required subset objects.']

        # Recompute and strictly check every threshold-dependent metric via canonical evaluation verifier (REV-080)
        verify_metric_consistency(obs)
        verify_metric_consistency(nov)

        if (
            obs['rows'] <= 0
            or nov['rows'] <= 0
            or (obs['rows'] + nov['rows'] != expected_rows)
            or (obs['tn'] + nov['tn'] != int(ctx['tn']))
            or (obs['fp'] + nov['fp'] != int(ctx['fp']))
            or (obs['fn'] + nov['fn'] != int(ctx['fn']))
            or (obs['tp'] + nov['tp'] != int(ctx['tp']))
            or abs(float(obs['threshold']) - expected_threshold) > 1e-12
            or abs(float(nov['threshold']) - expected_threshold) > 1e-12
            or ov_sum.get('total_test_records') != expected_rows
            or ov_sum.get('previously_observed_records') != obs['rows']
            or ov_sum.get('novel_records') != nov['rows']
            or ov_sum.get('mutually_exclusive_and_exhaustive') is not True
            or ov_sum.get('confusion_sums_equal_full_test') is not True
        ):
            return {}, 'MALFORMED', ['UNSW subset confusion sums or overlap summary failed consistency checks.']

        if compute_bytes_sha256(sub_bytes) != compute_bytes_sha256(sub_can_bytes):
            return {}, 'UNVERIFIED', ['UNSW subset report bytes failed canonical SHA-256 verification.']

        return (
            {
                'previously_observed_in_dev': obs,
                'novel_to_dev': nov,
                'overlap_summary': ov_sum,
            },
            'VERIFIED',
            warnings,
        )
    except (ValueError, OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return {}, 'MALFORMED', [f'Failed parsing UNSW subset report cleanly: {exc}']


def load_verified_historical_evaluation_bundle(
    domain: str,
    profile: str,
    *,
    project_root: str | Path = '.',
    loaded_bundle: dict[str, Any] | None = None,
    legacy_report_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Load verified TASK 006 historical evaluation context & matching charts (or verified legacy report)."""
    root = Path(os.path.realpath(Path(project_root))).resolve()

    if profile == LEGACY_V1_PROFILE:
        if loaded_bundle is None:
            return {
                'status': 'UNAVAILABLE',
                'note': 'Legacy artifact is unavailable; legacy evaluation metrics cannot be verified without a matching model artifact.',
                'charts': {},
            }
        run_id = str(loaded_bundle.get('run_id', ''))
        candidates: list[Path] = []
        if legacy_report_dir is not None:
            lrd = Path(legacy_report_dir)
            candidates.append((lrd if lrd.is_absolute() else (root / lrd)) / f'{domain}_metrics.json')
        candidates.extend([
            root / 'outputs' / 'experiments' / 'legacy' / f'{domain}_metrics.json',
            root / 'reports' / f'{domain}_metrics.json',
        ])
        for cand in candidates:
            if not _is_reparse_or_symlink(cand) and cand.is_file():
                try:
                    doc = json.loads(cand.read_text(encoding='utf-8'))
                    if isinstance(doc, dict) and doc.get('run_id') == run_id and isinstance(doc.get('test'), dict):
                        charts = {}
                        for suffix in ('confusion', 'pr'):
                            img = cand.parent / f'{domain}_{suffix}.png'
                            if img.is_file() and not _is_reparse_or_symlink(img):
                                charts[suffix] = str(img)
                        return {
                            'status': 'VERIFIED_LEGACY',
                            'report': doc,
                            'charts': charts,
                            'note': 'Verified legacy baseline report matching loaded schema-v1 run_id.',
                        }
                except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                    continue
        return {
            'status': 'UNAVAILABLE',
            'note': 'No matching legacy evaluation report found for the loaded legacy run_id (never displays V2 metrics as legacy).',
            'charts': {},
        }

    # evaluated_v2 profile: strictly read via REV-073 / REV-078 validator
    ctx = _read_historical_evaluation_context(root, domain)
    charts: dict[str, str] = {}
    categories: list[dict[str, Any]] = []
    subsets: dict[str, Any] = {}
    auxiliary_warnings: list[str] = []
    categories_status = 'UNAVAILABLE'
    subsets_status = 'NOT_APPLICABLE' if domain != 'unsw' else 'UNAVAILABLE'
    charts_status = 'UNAVAILABLE'

    if ctx.get('status') == 'VERIFIED':
        exec_id = str(ctx.get('evaluation_execution_id', ''))
        expected_rows = int(ctx['records'])
        verified_reports = set(ctx.get('verified_generated_reports', []))
        can_dir_rel = str(ctx.get('canonical_exec_dir_rel', ''))

        # Verify displayed PNG charts against canonical execution PNGs + valid PNG dimensions (REV-078)
        chart_names = [
            f'{domain}_confusion_matrix.png',
            f'{domain}_precision_recall_curve.png',
            f'{domain}_roc_curve.png',
            f'{domain}_validation_comparison.png',
            'synthetic_scenario_performance.png' if domain == 'synthetic' else 'unsw_attack_category_performance.png',
        ]
        if domain == 'unsw':
            chart_names.append('unsw_subset_comparison.png')

        chart_failures = 0
        for cname in chart_names:
            try:
                if cname not in verified_reports or not can_dir_rel:
                    chart_failures += 1
                    auxiliary_warnings.append(f'Chart {cname} is absent from canonical generated_reports manifest.')
                    continue
                pub_cp = _resolve_subpath(root, f'reports/evaluation/{cname}', f'chart_{cname}')
                can_cp = _resolve_subpath(root, f'{can_dir_rel}/{cname}', f'canonical_chart_{cname}')
                if not pub_cp.is_file() or not can_cp.is_file():
                    chart_failures += 1
                    auxiliary_warnings.append(f'Chart {cname} or its canonical copy is missing.')
                    continue
                pub_bytes = pub_cp.read_bytes()
                can_bytes = can_cp.read_bytes()
                if len(pub_bytes) < 24 or pub_bytes[:8] != b'\x89PNG\r\n\x1a\n':
                    chart_failures += 1
                    auxiliary_warnings.append(f'Chart {cname} is not a valid PNG image.')
                    continue
                w, h = struct.unpack('>II', pub_bytes[16:24])
                if w <= 0 or h <= 0 or compute_bytes_sha256(pub_bytes) != compute_bytes_sha256(can_bytes):
                    chart_failures += 1
                    auxiliary_warnings.append(f'Chart {cname} failed canonical SHA-256 verification.')
                    continue
                charts[cname] = str(pub_cp)
            except (ValueError, OSError, struct.error) as exc:
                chart_failures += 1
                auxiliary_warnings.append(f'Chart {cname} verification error: {exc}')
        charts_status = 'VERIFIED' if (charts and chart_failures == 0) else ('PARTIAL' if charts else 'UNVERIFIED')

        # Strictly validate nested category/scenario & UNSW subset reports against canonical evidence + recomputed metrics (REV-078 / REV-080)
        expected_thresh = float(APPROVED_EVALUATED_V2_SPECS[domain]['expected_threshold'])
        categories, categories_status, cat_warns = _verify_category_report(
            root,
            domain=domain,
            exec_id=exec_id,
            expected_rows=expected_rows,
            ctx=ctx,
            verified_reports=verified_reports,
            can_dir_rel=can_dir_rel,
            expected_threshold=expected_thresh,
        )
        auxiliary_warnings.extend(cat_warns)

        if domain == 'unsw':
            subsets, subsets_status, sub_warns = _verify_unsw_subset_report(
                root,
                exec_id=exec_id,
                expected_rows=expected_rows,
                ctx=ctx,
                verified_reports=verified_reports,
                can_dir_rel=can_dir_rel,
                expected_threshold=expected_thresh,
            )
            auxiliary_warnings.extend(sub_warns)

    return {
        'status': ctx.get('status', 'UNVERIFIED'),
        'context': ctx,
        'charts': charts,
        'charts_status': charts_status,
        'categories': categories,
        'categories_status': categories_status,
        'subsets': subsets,
        'subsets_status': subsets_status,
        'auxiliary_warnings': auxiliary_warnings,
    }


def compute_hypothetical_burden_projection(
    recall: float,
    fpr: float,
    *,
    volume: int = 10_000,
    prevalence: float = 0.01,
) -> dict[str, Any]:
    """Illustrative hypothetical alert-burden calculator under constant-rate assumptions."""
    if volume <= 0 or not (0.0 < prevalence < 1.0):
        raise ValueError('volume must be > 0 and prevalence strictly in (0.0, 1.0)')
    exp_pos = volume * prevalence
    exp_neg = volume * (1.0 - prevalence)
    exp_tp = exp_pos * float(recall)
    exp_fp = exp_neg * float(fpr)
    tot_alerts = exp_tp + exp_fp
    hyp_prec = (exp_tp / tot_alerts) if tot_alerts > 0 else None
    return {
        'hypothetical_volume': int(volume),
        'hypothetical_prevalence': float(prevalence),
        'expected_true_alerts': float(exp_tp),
        'expected_false_alerts': float(exp_fp),
        'expected_total_alerts': float(tot_alerts),
        'hypothetical_precision': hyp_prec,
        'warning': 'Hypothetical constant-Recall/FPR projection only; NOT verified for live networks.',
    }
