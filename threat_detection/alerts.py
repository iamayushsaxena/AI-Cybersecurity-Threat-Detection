"""Deterministic alert identity, score-band review priorities, analyst context, and batch summaries (REV-039)."""
from __future__ import annotations

import hashlib
import json
import math
import re
from typing import Any

import numpy as np
import pandas as pd

from .feature_engineering import DERIVED_FEATURES, build_features
from .schema import COUNT_COLUMNS, FEATURES, _exceeds_float64_precision, features, normalize

ALERT_IDENTITY_VERSION = 'alt2_v1'
OBSERVATION_IDENTITY_VERSION = 'obs2_v1'
VALID_NAMESPACE_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$')
NON_ALERT_TRIAGE_STATUS = 'not_applicable'
INITIAL_ALERT_TRIAGE_STATUS = 'new'

STATIC_ANALYST_CHECKLIST: tuple[str, ...] = (
    'Verify whether the traffic matches expected authorized application activity.',
    'Review connection protocol, service, state, byte/packet counts, and duration.',
    'Check authorized supporting telemetry (host, proxy, DNS, or firewall logs).',
    'Compare flow behavior against established legitimate baselines (note benchmark FPR and uncalibrated scores).',
    'Determine and document whether further analyst investigation is warranted; never auto-block.',
)


def validate_source_namespace(source_namespace: str) -> str:
    if not isinstance(source_namespace, str):
        raise ValueError('source_namespace must be a string')
    clean = source_namespace.strip()
    if not VALID_NAMESPACE_RE.match(clean):
        raise ValueError(
            f'Invalid source_namespace {source_namespace!r}; expected 1..64 safe characters [A-Za-z0-9._-]'
        )
    return clean


def compute_high_priority_boundary(threshold: float) -> float:
    if isinstance(threshold, (bool, np.bool_)) or not isinstance(threshold, (int, float, np.integer, np.floating)):
        raise ValueError(f'Invalid threshold {threshold!r}; expected finite float in [0.0, 1.0]')
    t = float(threshold)
    if not math.isfinite(t) or t < 0.0 or t > 1.0:
        raise ValueError(f'Threshold out of range [0.0, 1.0]: {t}')
    return float(t + 0.5 * (1.0 - t))


def validate_probability_scores(scores: Any) -> np.ndarray:
    """Strictly validate 1D numeric probability scores in [0.0, 1.0] (REV-074)."""
    if isinstance(scores, pd.DataFrame):
        raise ValueError('scores must be 1D, not a DataFrame')

    if isinstance(scores, pd.Series):
        raw_vals = scores.to_numpy()
        dtype = scores.dtype
    elif isinstance(scores, np.ndarray):
        raw_vals = scores
        dtype = scores.dtype
    else:
        raw_list = list(scores)
        for v in raw_list:
            if isinstance(v, (list, tuple, np.ndarray, pd.Series)):
                raise ValueError('scores must be 1D')
            if isinstance(v, (bool, np.bool_, complex, np.complexfloating, str, bytes)):
                raise ValueError('scores must contain finite numeric probabilities in [0.0, 1.0] (booleans/strings/complex rejected)')
            if not isinstance(v, (int, float, np.integer, np.floating)):
                raise ValueError('scores must contain finite numeric probabilities in [0.0, 1.0]')
            if isinstance(v, np.floating) and _exceeds_float64_precision(type(v)):
                raise ValueError('scores exceed binary64 floating-point precision')
        score_arr = np.asarray(raw_list, dtype=np.float64)
        if score_arr.ndim != 1:
            raise ValueError(f'scores must be 1D, got shape {score_arr.shape}')
        if not np.all(np.isfinite(score_arr)) or np.any((score_arr < 0.0) | (score_arr > 1.0)):
            raise ValueError('scores must contain finite values within [0.0, 1.0]')
        return score_arr

    if raw_vals.ndim != 1:
        raise ValueError(f'scores must be 1D, got shape {raw_vals.shape}')
    if _exceeds_float64_precision(dtype):
        raise ValueError('scores exceed binary64 floating-point precision')
    if (
        np.issubdtype(dtype, np.bool_)
        or np.issubdtype(dtype, np.complexfloating)
        or getattr(dtype, 'kind', '') in ('U', 'S', 'V', 'M', 'm')
    ):
        raise ValueError('scores must contain finite numeric values within [0.0, 1.0] (booleans/strings/complex/temporal rejected)')

    if dtype == object:
        for v in raw_vals.tolist():
            if isinstance(v, (bool, np.bool_, complex, np.complexfloating, str, bytes)):
                raise ValueError('scores cannot contain booleans, strings, or complex values')
            if not isinstance(v, (int, float, np.integer, np.floating)):
                raise ValueError('scores must contain finite numeric probabilities in [0.0, 1.0]')
            if isinstance(v, np.floating) and _exceeds_float64_precision(type(v)):
                raise ValueError('scores exceed binary64 floating-point precision')

    try:
        score_arr = np.asarray(raw_vals, dtype=np.float64)
    except (TypeError, ValueError) as exc:
        raise ValueError('scores must contain finite numeric values in [0.0, 1.0]') from exc
    if not np.all(np.isfinite(score_arr)) or np.any((score_arr < 0.0) | (score_arr > 1.0)):
        raise ValueError('scores must contain finite values within [0.0, 1.0]')
    return score_arr


def assign_review_priority(
    scores: np.ndarray | pd.Series,
    threshold: float,
) -> tuple[np.ndarray, np.ndarray, float]:
    """Classify scores into (flagged_mask, priority_labels, high_band_boundary)."""
    high = compute_high_priority_boundary(threshold)
    t = float(threshold)
    score_arr = validate_probability_scores(scores)
    flagged = score_arr >= t
    priorities = np.where(~flagged, 'none', np.where(score_arr >= high, 'high', 'medium'))
    return flagged, priorities, high


def _canonical_numeric_token(val: Any, *, integer: bool) -> str:
    fv = float(val)
    if not math.isfinite(fv) or fv < 0.0:
        raise ValueError(f'Invalid canonical feature value: {val!r}')
    if integer:
        return str(int(round(fv)))
    if fv == 0.0:
        return '0'
    return format(fv, '.17g')


def canonicalize_feature_record(validated_row: dict[str, Any]) -> dict[str, str]:
    """Serialize one validated 8-feature row canonically without Python randomized hash()."""
    int_cols = set(COUNT_COLUMNS)
    out: dict[str, str] = {}
    for col in FEATURES:
        if col in int_cols:
            out[col] = _canonical_numeric_token(validated_row[col], integer=True)
        elif col == 'dur':
            out[col] = _canonical_numeric_token(validated_row[col], integer=False)
        else:
            out[col] = str(validated_row[col])
    return out


def compute_alert_and_observation_ids(
    validated_features: pd.DataFrame,
    *,
    source_namespace: str,
    domain: str,
    model_artifact_identity: str,
    flagged: np.ndarray,
    source_event_ids: pd.Series | None = None,
) -> tuple[list[str], list[str], list[int]]:
    """Compute score-independent deterministic observation IDs and ALT2 alert IDs (REV-039)."""
    ns = validate_source_namespace(source_namespace)
    if domain not in ('synthetic', 'unsw'):
        raise ValueError(f'Invalid domain {domain!r}')
    if not isinstance(model_artifact_identity, str) or not model_artifact_identity.strip():
        raise ValueError('model_artifact_identity must be a non-empty string')

    feat_only = validated_features[FEATURES]
    if len(feat_only) != len(flagged):
        raise ValueError('validated_features and flagged length mismatch')

    evt_list: list[str]
    if source_event_ids is not None:
        evt_list = [
            '' if pd.isna(v) else str(v).replace('\x00', '').strip()[:128]
            for v in source_event_ids.tolist()
        ]
    else:
        evt_list = [''] * len(feat_only)

    seen_counts: dict[tuple[str, str], int] = {}
    obs_ids: list[str] = []
    alert_ids: list[str] = []
    occ_numbers: list[int] = []

    records = feat_only.to_dict(orient='records')
    for idx, (row_dict, is_flagged, evt_id) in enumerate(zip(records, flagged.tolist(), evt_list)):
        canon_feats = canonicalize_feature_record(row_dict)
        feat_json = json.dumps(canon_feats, sort_keys=True, separators=(',', ':'), ensure_ascii=True)
        dup_key = (evt_id, feat_json)
        occ = seen_counts.get(dup_key, 0) + 1
        seen_counts[dup_key] = occ
        occ_numbers.append(occ)

        obs_payload = json.dumps(
            {
                'v': OBSERVATION_IDENTITY_VERSION,
                'ns': ns,
                'evt': evt_id,
                'occ': occ,
                'feat': canon_feats,
            },
            sort_keys=True,
            separators=(',', ':'),
            ensure_ascii=True,
        )
        obs_digest = hashlib.sha256(obs_payload.encode('utf-8')).hexdigest()[:24]
        obs_ids.append(f'OBS2-{obs_digest}')

        if is_flagged:
            alt_payload = json.dumps(
                {
                    'v': ALERT_IDENTITY_VERSION,
                    'ns': ns,
                    'domain': domain,
                    'art': model_artifact_identity.strip(),
                    'evt': evt_id,
                    'occ': occ,
                    'feat': canon_feats,
                },
                sort_keys=True,
                separators=(',', ':'),
                ensure_ascii=True,
            )
            alt_digest = hashlib.sha256(alt_payload.encode('utf-8')).hexdigest()[:32]
            alert_ids.append(f'ALT2-{alt_digest}')
        else:
            alert_ids.append('')

    return obs_ids, alert_ids, occ_numbers


def build_analyst_context_frame(
    scored_records: pd.DataFrame,
    *,
    include_derived_context: bool = True,
) -> pd.DataFrame:
    """Attach optional factual engineered_v2 descriptive context strictly outside classifier attribution."""
    out = scored_records.copy()
    if include_derived_context:
        if len(out) == 0:
            for col in DERIVED_FEATURES:
                out[f'ctx_{col}'] = pd.Series([], dtype=float)
            return out
        raw_valid = features(normalize(out))
        eng = build_features(raw_valid, version='engineered_v2')
        derived_cols = [c for c in eng.columns if c not in FEATURES]
        for col in derived_cols:
            out[f'ctx_{col}'] = eng[col].to_numpy()
    return out


def generate_alerts(
    scored_records: pd.DataFrame,
    model_descriptor: dict[str, Any] | None = None,
    *,
    include_derived_context: bool = True,
) -> pd.DataFrame:
    """Build analyst-facing DataFrame of suspicious alerts with factual context and static checklist."""
    if not isinstance(scored_records, pd.DataFrame):
        raise ValueError('scored_records must be a DataFrame')

    alerts_df = scored_records[scored_records['prediction'] == 'suspicious'].copy()
    alerts_df = build_analyst_context_frame(alerts_df, include_derived_context=include_derived_context)

    if model_descriptor is not None:
        if 'model_family' not in alerts_df.columns:
            alerts_df['model_family'] = str(model_descriptor.get('model_family', 'unknown'))
        if 'model_profile' not in alerts_df.columns:
            alerts_df['model_profile'] = str(model_descriptor.get('model_profile', 'unknown'))
        if 'feature_version' not in alerts_df.columns:
            alerts_df['feature_version'] = str(model_descriptor.get('feature_version', 'unknown'))

    checklist_str = ' | '.join(STATIC_ANALYST_CHECKLIST)
    alerts_df['analyst_checklist'] = checklist_str
    return alerts_df.sort_values(['score', 'alert_id'], ascending=[False, True]).reset_index(drop=True)


def summarize_detection_batch(
    scored_records: pd.DataFrame,
    *,
    batch_id: str = 'adhoc-batch',
    source_namespace: str = 'default-batch',
    input_source_identity: str = 'in-memory-dataframe',
    model_descriptor: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compute strictly factual batch-level monitoring summary without label-based metrics."""
    if not isinstance(scored_records, pd.DataFrame):
        raise ValueError('scored_records must be a DataFrame')

    total = int(len(scored_records))
    pred_series = scored_records['prediction'].astype(str) if total > 0 else pd.Series([], dtype=str)
    prio_series = scored_records['priority'].astype(str) if total > 0 else pd.Series([], dtype=str)

    benign_count = int((pred_series == 'benign').sum())
    suspicious_count = int((pred_series == 'suspicious').sum())
    medium_count = int(((pred_series == 'suspicious') & (prio_series == 'medium')).sum())
    high_count = int(((pred_series == 'suspicious') & (prio_series == 'high')).sum())

    if benign_count + suspicious_count != total:
        raise RuntimeError(
            f'Batch prediction count conservation failed: {benign_count} + {suspicious_count} != {total}'
        )
    if medium_count + high_count != suspicious_count:
        raise RuntimeError(
            f'Alert priority count conservation failed: {medium_count} + {high_count} != {suspicious_count}'
        )

    scores = scored_records['score'].astype(float).to_numpy() if total > 0 else np.asarray([], dtype=float)
    alerts_only = scored_records[pred_series == 'suspicious'] if total > 0 else scored_records

    def _grouped_counts(col: str) -> dict[str, int]:
        if len(alerts_only) == 0 or col not in alerts_only.columns:
            return {}
        vc = alerts_only[col].astype(str).value_counts().sort_index()
        return {str(k): int(v) for k, v in vc.items()}

    desc = model_descriptor or {}
    return {
        'batch_id': batch_id,
        'source_namespace': source_namespace,
        'input_source_identity': input_source_identity,
        'model_profile': desc.get('model_profile', scored_records['model_profile'].iloc[0] if (total > 0 and 'model_profile' in scored_records.columns) else None),
        'model_domain': desc.get('domain', scored_records['model_mode'].iloc[0] if total > 0 else None),
        'model_family': desc.get('model_family'),
        'feature_version': desc.get('feature_version', scored_records['feature_version'].iloc[0] if (total > 0 and 'feature_version' in scored_records.columns) else None),
        'model_run_id': desc.get('run_id', scored_records['model_run'].iloc[0] if total > 0 else None),
        'threshold': desc.get('threshold', float(scored_records['threshold'].iloc[0]) if total > 0 else None),
        'high_priority_threshold': desc.get('high_priority_threshold', float(scored_records['high_priority_threshold'].iloc[0]) if (total > 0 and 'high_priority_threshold' in scored_records.columns) else None),
        'alert_identity_version': ALERT_IDENTITY_VERSION,
        'total_records': total,
        'benign_predictions': benign_count,
        'suspicious_predictions': suspicious_count,
        'medium_priority_alerts': medium_count,
        'high_priority_alerts': high_count,
        'alert_rate': float(suspicious_count / total) if total > 0 else None,
        'score_min': float(np.min(scores)) if total > 0 else None,
        'score_max': float(np.max(scores)) if total > 0 else None,
        'score_mean': float(np.mean(scores)) if total > 0 else None,
        'score_median': float(np.median(scores)) if total > 0 else None,
        'alerts_by_protocol': _grouped_counts('proto'),
        'alerts_by_service': _grouped_counts('service'),
        'alerts_by_state': _grouped_counts('state'),
        'count_conservation_verified': True,
        'historical_evaluation_context': desc.get('historical_evaluation_context', {}),
    }
