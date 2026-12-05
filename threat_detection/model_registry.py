"""Trusted operational model profile resolution and verification (REV-069)."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

from .model_pipeline import (
    ARTIFACT_SCHEMA_VERSION,
    ENGINEERED_FEATURE_VERSION,
    PRIMARY_MODEL_FAMILIES,
    load_frozen_selection,
)
from .schema import FEATURES

LEGACY_V1_PROFILE = 'legacy_v1'
EVALUATED_V2_PROFILE = 'evaluated_v2'
SUPPORTED_MODEL_PROFILES = frozenset({LEGACY_V1_PROFILE, EVALUATED_V2_PROFILE})
SUPPORTED_DOMAINS = frozenset({'synthetic', 'unsw'})

# Pinned approved TASK 005-R1 / TASK 006 frozen primary model identities.
APPROVED_EVALUATED_V2_SPECS: dict[str, dict[str, Any]] = {
    'synthetic': {
        'manifest_relpath': 'outputs/experiments/synthetic/frozen_selections/task005_primary.json',
        'expected_manifest_sha256': '6F8941764780EE3D3AE590D29B5B70C2C8E2F5563D2C59CA92C194521BA98DC2',
        'expected_experiment_id': 'exp_05_random_forest__engineered_v2',
        'expected_model_family': 'random_forest',
        'expected_feature_version': ENGINEERED_FEATURE_VERSION,
        'expected_run_id': '01a9f5f2987d2f9b',
        'expected_artifact_relpath': 'outputs/experiments/synthetic/exp_05_random_forest__engineered_v2/model.joblib',
        'expected_artifact_sha256': 'E682DECFA6DA63610129572241230A781FB96F218AAD4BA5D8EF790E6D06B7E8',
        'expected_artifact_size_bytes': 6457994,
        'expected_threshold': 0.4080757234422016,
        'evaluation_report_relpath': 'reports/evaluation/synthetic_final_metrics.json',
        'subset_report_relpath': None,
    },
    'unsw': {
        'manifest_relpath': 'outputs/experiments/unsw/frozen_selections/task005_primary.json',
        'expected_manifest_sha256': 'FC72A88828F0C63DF41DAB6D3DF999C5EE3E17CA686FD36EB5D94F07BC3CC984',
        'expected_experiment_id': 'exp_05_random_forest__engineered_v2',
        'expected_model_family': 'random_forest',
        'expected_feature_version': ENGINEERED_FEATURE_VERSION,
        'expected_run_id': '1535ef7b8eb58fec',
        'expected_artifact_relpath': 'outputs/experiments/unsw/exp_05_random_forest__engineered_v2/model.joblib',
        'expected_artifact_sha256': '7A0B7BCB7A6B9E01D5F4D600BE57A92E3FCBA33BF74E54A829B1EA8D6ECAD668',
        'expected_artifact_size_bytes': 39584668,
        'expected_threshold': 0.13213972748955305,
        'evaluation_report_relpath': 'reports/evaluation/unsw_final_metrics.json',
        'subset_report_relpath': 'reports/evaluation/unsw_subset_metrics.json',
    },
}


def _reject_symlinks(path: Path, label: str) -> None:
    if '\x00' in str(path):
        raise ValueError(f'{label} contains invalid NUL byte')
    for anc in (path, *path.parents):
        try:
            if anc.is_symlink():
                raise ValueError(f'Refusing symlinked path component in {label}: {anc}')
        except OSError:
            pass


def _resolve_safe_root(project_root: str | Path) -> Path:
    if '\x00' in str(project_root):
        raise ValueError('project_root contains invalid NUL byte')
    probe = Path(project_root)
    _reject_symlinks(probe, 'project_root')
    return Path(os.path.realpath(probe)).resolve()


def _resolve_subpath(root: Path, sub: str | Path, label: str) -> Path:
    if '\x00' in str(sub):
        raise ValueError(f'{label} contains invalid NUL byte')
    sub_path = Path(sub)
    if sub_path.is_absolute():
        probe = sub_path
    else:
        probe = root / sub_path
    _reject_symlinks(probe, label)
    resolved = Path(os.path.realpath(probe)).resolve()
    if root not in resolved.parents and resolved != root:
        raise ValueError(f'{label} escapes project root: {resolved}')
    return resolved


def _sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest().upper()


def _compute_high_band(threshold: float) -> float:
    return float(threshold + 0.5 * (1.0 - threshold))


def _is_valid_unit_metric(val: Any) -> bool:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return False
    fv = float(val)
    return fv == fv and 0.0 <= fv <= 1.0


def _read_historical_evaluation_context(root: Path, mode: str) -> dict[str, Any]:
    """Load and authenticate non-binding historical TASK 006 summary metrics from disk (REV-073)."""
    spec = APPROVED_EVALUATED_V2_SPECS[mode]
    eval_rel = spec['evaluation_report_relpath']
    sub_rel = spec['subset_report_relpath']
    expected_canonical_exec = (
        'eval_20261204T092442Z_84d4a87d' if mode == 'synthetic' else 'eval_20261204T092453Z_14ef4373'
    )
    disclaimer = (
        'Historical TASK 006 frozen held-out evaluation context only; NOT measured on the current '
        'unlabeled batch. Classifier scores are uncalibrated.'
    )
    caveat = (
        'UNSW primary classifier exhibits high recall (~99.97%) alongside a high historical '
        'false-positive burden (46.23% overall test FPR; ~49.98% on novel 8-feature tuples).'
        if mode == 'unsw'
        else 'Synthetic model reflects simulator assumptions (historical 13.08% FPR overall; 48.96% on normal_failed).'
    )
    context: dict[str, Any] = {
        'status': 'MISSING',
        'disclaimer': disclaimer,
        'operational_caveat': caveat,
    }

    try:
        eval_path = _resolve_subpath(root, eval_rel, 'historical_evaluation_report')
    except ValueError as exc:
        context['status'] = 'UNVERIFIED'
        context['validation_error'] = str(exc)
        return context

    if not eval_path.is_file():
        return context

    try:
        doc = json.loads(eval_path.read_text(encoding='utf-8'))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        context['status'] = 'MALFORMED'
        context['validation_error'] = f'Malformed evaluation JSON: {exc}'
        return context

    if not isinstance(doc, dict):
        context['status'] = 'MALFORMED'
        context['validation_error'] = 'Evaluation report top-level JSON must be an object'
        return context

    m = doc.get('metrics')
    if not isinstance(m, dict):
        context['status'] = 'MALFORMED'
        context['validation_error'] = 'Evaluation report missing valid metrics object'
        return context

    req_rate_keys = (
        'prevalence', 'average_precision', 'roc_auc',
        'precision', 'recall', 'false_positive_rate', 'f1', 'f2', 'accuracy',
    )
    rows_val = m.get('rows')
    if isinstance(rows_val, bool) or not isinstance(rows_val, int) or rows_val <= 0:
        context['status'] = 'MALFORMED'
        context['validation_error'] = 'Evaluation report rows must be a positive integer'
        return context
    for rk in req_rate_keys:
        if rk not in m or not _is_valid_unit_metric(m[rk]):
            context['status'] = 'MALFORMED'
            context['validation_error'] = f'Invalid or missing evaluation metric {rk!r}'
            return context

    try:
        from .evaluation import verify_metric_consistency

        verify_metric_consistency(m)
    except Exception as exc:
        context['status'] = 'MALFORMED'
        context['validation_error'] = f'Metric consistency verification failed: {exc}'
        return context

    # Authenticate provenance fields against pinned frozen champion identity
    if (
        doc.get('evaluation_domain') != mode
        or doc.get('frozen_model_run_id') != spec['expected_run_id']
        or doc.get('feature_version') != spec['expected_feature_version']
        or doc.get('frozen_artifact_sha256') != spec['expected_artifact_sha256']
        or isinstance(doc.get('frozen_threshold'), bool)
        or not isinstance(doc.get('frozen_threshold'), (int, float))
        or float(doc['frozen_threshold']) != float(spec['expected_threshold'])
    ):
        context['status'] = 'STALE'
        context['validation_error'] = 'Historical report identity disagrees with approved frozen V2 champion'
        return context

    exec_id = doc.get('evaluation_execution_id')
    if exec_id != expected_canonical_exec:
        context['status'] = 'UNVERIFIED'
        context['validation_error'] = f'Unexpected evaluation_execution_id {exec_id!r}'
        return context

    # Cross-check against canonical execution manifest and frozen protocol (REV-078: required, never optional)
    proto_sha_expected = 'B622F45F368586B42120AF9F2048447992492B3755988AAEE0270EA85AB2D6AA'
    try:
        proto_path = _resolve_subpath(root, 'outputs/experiments/evaluation_protocol/task006_protocol.json', 'canonical_protocol')
        can_dir_rel = f'outputs/evaluations/task006/{mode}/{expected_canonical_exec}'
        can_man_path = _resolve_subpath(root, f'{can_dir_rel}/final_evaluation_manifest.json', 'canonical_eval_manifest')
        can_st_path = _resolve_subpath(root, f'{can_dir_rel}/execution_status.json', 'canonical_eval_status')
        can_met_path = _resolve_subpath(root, f'{can_dir_rel}/{mode}_final_metrics.json', 'canonical_eval_metrics')
    except ValueError as exc:
        context['status'] = 'UNVERIFIED'
        context['validation_error'] = str(exc)
        return context

    if not proto_path.is_file():
        context['status'] = 'MISSING'
        context['validation_error'] = 'Canonical TASK 006 protocol file is missing; cannot verify historical evaluation'
        return context
    if _sha256_bytes(proto_path.read_bytes()) != proto_sha_expected:
        context['status'] = 'UNVERIFIED'
        context['validation_error'] = 'Canonical TASK 006 protocol checksum mismatch'
        return context

    if not can_man_path.is_file() or not can_st_path.is_file() or not can_met_path.is_file():
        context['status'] = 'MISSING'
        context['validation_error'] = (
            'Canonical TASK 006 execution status or final_evaluation_manifest.json is missing; '
            'cannot verify historical summary report'
        )
        return context

    try:
        can_st = json.loads(can_st_path.read_text(encoding='utf-8'))
        can_man = json.loads(can_man_path.read_text(encoding='utf-8'))
        can_met = json.loads(can_met_path.read_text(encoding='utf-8'))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        context['status'] = 'MALFORMED'
        context['validation_error'] = f'Malformed canonical manifest or status JSON: {exc}'
        return context

    if (
        not isinstance(can_st, dict)
        or can_st.get('status') != 'COMPLETED'
        or can_st.get('mode') != mode
        or can_st.get('execution_id') != expected_canonical_exec
    ):
        context['status'] = 'STALE'
        context['validation_error'] = 'Canonical TASK 006 execution_status.json is not cleanly COMPLETED'
        return context

    if (
        not isinstance(can_man, dict)
        or not isinstance(can_met, dict)
        or can_man.get('evaluation_completion_status') != 'COMPLETED'
        or can_man.get('mode') != mode
        or can_man.get('evaluation_execution_id') != expected_canonical_exec
        or can_man.get('frozen_protocol_sha256') != proto_sha_expected
        or can_man.get('frozen_selection_manifest_sha256') != spec['expected_manifest_sha256']
        or can_man.get('frozen_artifact_sha256') != spec['expected_artifact_sha256']
        or isinstance(can_man.get('frozen_threshold'), bool)
        or not isinstance(can_man.get('frozen_threshold'), (int, float))
        or float(can_man['frozen_threshold']) != float(spec['expected_threshold'])
        or can_man.get('actual_evaluation_record_count') != rows_val
        or can_man.get('actual_final_metrics') != m
        or can_met.get('evaluation_execution_id') != expected_canonical_exec
        or can_met.get('metrics') != m
        or not isinstance(can_man.get('generated_reports'), list)
        or not can_man.get('generated_reports')
    ):
        context['status'] = 'STALE'
        context['validation_error'] = 'Summary evaluation report disagrees with canonical TASK 006 manifest'
        return context

    context.update({
        'status': 'VERIFIED',
        'evaluation_execution_id': exec_id,
        'canonical_exec_dir_rel': can_dir_rel,
        'verified_generated_reports': [str(x) for x in can_man['generated_reports']],
        'dataset_identity': doc.get('dataset_identity'),
        'frozen_model_run_id': spec['expected_run_id'],
        'frozen_artifact_sha256': spec['expected_artifact_sha256'],
        'records': rows_val,
        'prevalence': float(m['prevalence']),
        'average_precision': float(m['average_precision']),
        'roc_auc': float(m['roc_auc']),
        'precision': float(m['precision']),
        'recall': float(m['recall']),
        'false_positive_rate': float(m['false_positive_rate']),
        'accuracy': float(m['accuracy']),
        'f1': float(m['f1']),
        'f2': float(m['f2']),
        'tn': int(m['tn']),
        'fp': int(m['fp']),
        'fn': int(m['fn']),
        'tp': int(m['tp']),
    })

    if sub_rel is not None:
        try:
            sub_path = _resolve_subpath(root, sub_rel, 'historical_subset_report')
            if sub_path.is_file():
                sub_doc = json.loads(sub_path.read_text(encoding='utf-8'))
                if not isinstance(sub_doc, dict) or sub_doc.get('evaluation_execution_id') != exec_id:
                    context['subset_status'] = 'STALE'
                else:
                    obs = sub_doc.get('previously_observed_in_dev')
                    nov = sub_doc.get('novel_to_dev')
                    if (
                        isinstance(obs, dict)
                        and isinstance(nov, dict)
                        and isinstance(obs.get('rows'), int)
                        and isinstance(nov.get('rows'), int)
                        and (obs['rows'] + nov['rows'] == rows_val)
                        and _is_valid_unit_metric(obs.get('false_positive_rate'))
                        and _is_valid_unit_metric(nov.get('false_positive_rate'))
                        and _is_valid_unit_metric(nov.get('precision'))
                    ):
                        context['subset_status'] = 'VERIFIED'
                        context['subset_generalization'] = {
                            'previously_observed_records': int(obs['rows']),
                            'previously_observed_fpr': float(obs['false_positive_rate']),
                            'previously_observed_precision': float(obs['precision']) if _is_valid_unit_metric(obs.get('precision')) else None,
                            'novel_records': int(nov['rows']),
                            'novel_fpr': float(nov['false_positive_rate']),
                            'novel_precision': float(nov['precision']),
                        }
                    else:
                        context['subset_status'] = 'MALFORMED'
            else:
                context['subset_status'] = 'MISSING'
        except (ValueError, OSError, UnicodeDecodeError, json.JSONDecodeError):
            context['subset_status'] = 'MALFORMED'
    return context


def validate_domain_and_profile(mode: str, profile: str) -> None:
    if mode not in SUPPORTED_DOMAINS:
        raise ValueError(f'Unsupported model domain {mode!r}; expected one of {sorted(SUPPORTED_DOMAINS)}')
    if profile not in SUPPORTED_MODEL_PROFILES:
        raise ValueError(
            f'Unsupported model profile {profile!r}; expected one of {sorted(SUPPORTED_MODEL_PROFILES)}'
        )


def resolve_model_profile(
    mode: str,
    profile: str,
    *,
    project_root: str | Path = '.',
    model_dir: str | Path = 'models',
) -> dict[str, Any]:
    """Resolve expected artifact metadata and trust constraints without silent profile fallback."""
    validate_domain_and_profile(mode, profile)
    root = _resolve_safe_root(project_root)

    if profile == LEGACY_V1_PROFILE:
        base_dir = Path(model_dir) if Path(model_dir).is_absolute() else (root / model_dir)
        _reject_symlinks(base_dir, 'model_dir')
        art_path = base_dir / f'{mode}.joblib'
        _reject_symlinks(art_path, 'legacy_artifact_path')
        if not art_path.is_file():
            raise FileNotFoundError(
                f'Legacy {mode} model not found at {art_path}; no silent fallback to evaluated_v2 is permitted.'
            )
        raw = art_path.read_bytes()
        rel_art = art_path.relative_to(root).as_posix() if root in art_path.parents else art_path.name
        return {
            'domain': mode,
            'model_profile': LEGACY_V1_PROFILE,
            'model_family': 'legacy_baseline',
            'feature_version': 'baseline_v1',
            'artifact_schema_version': 1,
            'run_id': None,
            'artifact_path': rel_art,
            'resolved_artifact_path': str(art_path),
            'artifact_sha256': _sha256_bytes(raw),
            'artifact_size_bytes': len(raw),
            'threshold': None,
            'high_priority_threshold': None,
            'required_raw_features': list(FEATURES),
            'evaluation_status': 'LEGACY_BASELINE_SCHEMA_V1',
            'historical_evaluation_context': {
                'status': 'LEGACY_BASELINE',
                'disclaimer': 'Schema-v1 operational baseline; separate from frozen TASK 005-R1/006 V2 models.',
            },
        }

    # evaluated_v2 profile: strictly require pinned frozen primary manifest & identity
    spec = APPROVED_EVALUATED_V2_SPECS[mode]
    man_path = _resolve_subpath(root, spec['manifest_relpath'], 'frozen_manifest_path')
    if not man_path.is_file():
        raise FileNotFoundError(
            f'Frozen primary manifest missing for {mode!r}: {man_path}; '
            'no silent fallback to legacy_v1 or exploratory models is permitted.'
        )

    man_raw = man_path.read_bytes()
    actual_man_sha = _sha256_bytes(man_raw)
    if actual_man_sha != spec['expected_manifest_sha256']:
        raise ValueError(
            f'Frozen manifest SHA-256 mismatch for {mode!r}: expected {spec["expected_manifest_sha256"]}, got {actual_man_sha}'
        )
    manifest = json.loads(man_raw.decode('utf-8'))

    if manifest.get('mode') != mode:
        raise ValueError(f'Manifest mode {manifest.get("mode")!r} disagrees with {mode!r}')
    if manifest.get('model_family') not in PRIMARY_MODEL_FAMILIES or manifest.get('model_family') != spec['expected_model_family']:
        raise ValueError(f'Unauthorized or mismatched model_family {manifest.get("model_family")!r} for {mode!r}')
    if manifest.get('feature_version') != spec['expected_feature_version']:
        raise ValueError(f'Feature version mismatch: expected {spec["expected_feature_version"]!r}, got {manifest.get("feature_version")!r}')
    if manifest.get('run_id') != spec['expected_run_id']:
        raise ValueError(f'Pinned run_id mismatch for {mode!r}: expected {spec["expected_run_id"]!r}, got {manifest.get("run_id")!r}')
    if manifest.get('selected_experiment_id') != spec['expected_experiment_id']:
        raise ValueError(f'Experiment ID mismatch for {mode!r}: {manifest.get("selected_experiment_id")!r}')
    if manifest.get('artifact_path') != spec['expected_artifact_relpath']:
        raise ValueError(f'Artifact path mismatch for {mode!r}: {manifest.get("artifact_path")!r}')
    if manifest.get('artifact_sha256') != spec['expected_artifact_sha256']:
        raise ValueError(f'Pinned artifact SHA-256 mismatch for {mode!r}')
    if manifest.get('artifact_size_bytes') != spec['expected_artifact_size_bytes']:
        raise ValueError(f'Pinned artifact size mismatch for {mode!r}')
    thresh = float(manifest['threshold'])
    if thresh != float(spec['expected_threshold']):
        raise ValueError(f'Frozen threshold mismatch for {mode!r}: expected {spec["expected_threshold"]}, got {thresh}')

    art_path = _resolve_subpath(root, spec['expected_artifact_relpath'], 'frozen_artifact_path')
    if not art_path.is_file():
        raise FileNotFoundError(
            f'Frozen V2 artifact missing for {mode!r}: {art_path}; '
            'no silent fallback to legacy_v1 or exploratory artifacts is permitted.'
        )

    return {
        'domain': mode,
        'model_profile': EVALUATED_V2_PROFILE,
        'model_family': manifest['model_family'],
        'feature_version': manifest['feature_version'],
        'artifact_schema_version': ARTIFACT_SCHEMA_VERSION,
        'run_id': manifest['run_id'],
        'selected_experiment_id': manifest['selected_experiment_id'],
        'manifest_path': spec['manifest_relpath'],
        'manifest_sha256': actual_man_sha,
        'artifact_path': spec['expected_artifact_relpath'],
        'resolved_artifact_path': str(art_path),
        'artifact_sha256': spec['expected_artifact_sha256'],
        'artifact_size_bytes': spec['expected_artifact_size_bytes'],
        'threshold': thresh,
        'high_priority_threshold': _compute_high_band(thresh),
        'required_raw_features': list(FEATURES),
        'evaluation_status': 'EVALUATED_TASK006',
        'historical_evaluation_context': _read_historical_evaluation_context(root, mode),
    }


def load_operational_model(
    mode: str,
    profile: str,
    *,
    project_root: str | Path = '.',
    model_dir: str | Path = 'models',
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Load and validate either a legacy_v1 or frozen evaluated_v2 operational model."""
    descriptor = resolve_model_profile(mode, profile, project_root=project_root, model_dir=model_dir)
    root = _resolve_safe_root(project_root)

    if profile == LEGACY_V1_PROFILE:
        from .detect import load_model as load_legacy_v1_model

        bundle = load_legacy_v1_model(
            mode,
            model_dir=Path(descriptor['resolved_artifact_path']).parent,
            expected_sha256=descriptor['artifact_sha256'],
        )
        descriptor = dict(descriptor)
        descriptor.update({
            'model_family': str(bundle.get('name', 'legacy_baseline')),
            'run_id': str(bundle['run_id']),
            'threshold': float(bundle['threshold']),
            'high_priority_threshold': _compute_high_band(float(bundle['threshold'])),
        })
        enriched = dict(bundle)
        enriched['model_profile'] = LEGACY_V1_PROFILE
        enriched['feature_version'] = 'baseline_v1'
        enriched['artifact_schema_version'] = 1
        enriched['artifact_sha256'] = descriptor['artifact_sha256']
        enriched['artifact_size_bytes'] = descriptor['artifact_size_bytes']
        enriched['model_descriptor'] = descriptor
        return enriched, descriptor

    man_path = _resolve_subpath(root, descriptor['manifest_path'], 'frozen_manifest_path')
    _, bundle = load_frozen_selection(
        man_path,
        project_root=root,
        expected_mode=mode,
        expected_manifest_sha256=descriptor['manifest_sha256'],
        verify_metrics_report=True,
        strict_task006=True,
    )
    enriched = dict(bundle)
    enriched['model_profile'] = EVALUATED_V2_PROFILE
    enriched['artifact_sha256'] = descriptor['artifact_sha256']
    enriched['artifact_size_bytes'] = descriptor['artifact_size_bytes']
    enriched['model_descriptor'] = descriptor
    return enriched, descriptor
