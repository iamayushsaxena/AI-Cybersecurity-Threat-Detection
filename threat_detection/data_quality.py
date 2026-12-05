"""Non-mutating aggregate data-quality, duplicate, conflict, and deterministic bound auditing."""
from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any, Sequence

import pandas as pd

from .ingestion import load_csv

from .schema import (
    CATEGORICAL,
    COUNT_COLUMNS,
    FEATURES,
    MAX_CATEGORY_LENGTH,
    MAX_EXACT_COUNT,
    NUMERIC,
    analyze_categorical_series,
    analyze_numeric_series,
    features,
    labels,
    normalize,
)


def audit_numeric_columns(
    frame: pd.DataFrame,
    numeric_columns: Sequence[str] = NUMERIC,
    count_columns: Sequence[str] = COUNT_COLUMNS,
) -> dict[str, Any]:
    """Audit numeric columns without mutating frame, separating missing, unsupported-type, overflow, and parse failures.

    Fractional-count and `MAX_EXACT_COUNT` range checks evaluate `COUNT_COLUMNS` only and exclude
    continuous `dur`. Syntactically valid decimal literals that exceed binary64 finite range
    (`1e309`, `-1e309`) are classified under `numeric_overflow`, distinct from ordinary non-numeric
    `numerical_parsing_failures` (`'abc'`) and literal `non_finite_numeric` (`'inf'`, `'NaN'`).
    """
    norm = normalize(frame)
    count_set = set(count_columns)
    missing_values: dict[str, int] = {}
    whitespace_only: dict[str, int] = {}
    unsupported_types: dict[str, int] = {}
    parsing_failures: dict[str, int] = {}
    non_finite_numeric: dict[str, int] = {}
    numeric_overflow: dict[str, int] = {}
    numeric_underflow: dict[str, int] = {}
    negative_numeric: dict[str, int] = {}
    fractional_counts: dict[str, int] = {}
    out_of_range_counts: dict[str, int] = {}

    for col in numeric_columns:
        if col not in norm.columns:
            continue
        is_count = col in count_set
        diag = analyze_numeric_series(norm[col], check_integer=is_count)
        missing_values[col] = int(diag['missing'].sum())
        whitespace_only[col] = int(diag['whitespace_only'].sum())
        unsupported_types[col] = int(diag['unsupported_type'].sum())
        parsing_failures[col] = int(diag['parse_failure'].sum())
        non_finite_numeric[col] = int(diag['non_finite'].sum())
        numeric_overflow[col] = int(diag['overflow'].sum())
        numeric_underflow[col] = int(diag['underflow'].sum())
        negative_numeric[col] = int(diag['negative'].sum())
        if is_count:
            fractional_counts[col] = int(diag['fractional'].sum())
            out_of_range_counts[col] = int(diag['out_of_range'].sum())

    return {
        'missing_values': missing_values,
        'whitespace_only_values': whitespace_only,
        'unsupported_type_values': unsupported_types,
        'numerical_parsing_failures': parsing_failures,
        'non_finite_numeric': non_finite_numeric,
        'numeric_overflow': numeric_overflow,
        'numeric_underflow': numeric_underflow,
        'negative_numeric': negative_numeric,
        'fractional_counts': fractional_counts,
        'out_of_range_counts': out_of_range_counts,
        'max_exact_count_safeguard': MAX_EXACT_COUNT,
        'fractional_count_columns_checked': [c for c in count_columns if c in norm.columns],
        'fractional_counts_excluded': ['dur'] if 'dur' in norm.columns else [],
        'overlapping_error_categories_note': (
            'Missing/blank values, unsupported Python/NumPy/Pandas types (bool, complex, datetime, '
            'timedelta), literal non-finite tokens (nan/inf), float64 overflow literals (1e309/-1e309), '
            'and ordinary non-numeric parsing failures (abc) are mutually exclusive. Finite negative '
            'fractional count values (e.g. -1.5 in spkts) appear in both negative_numeric and '
            'fractional_counts; count tokens like "9007199254740992.5" appear in both '
            'fractional_counts and out_of_range_counts. Nonzero decimals underflowing float64 '
            '(e.g. 1e-400, -1e-400) are tracked in numeric_underflow.'
        ),
    }


def audit_categorical_columns(
    frame: pd.DataFrame,
    categorical_columns: Sequence[str] = CATEGORICAL,
    max_length: int = MAX_CATEGORY_LENGTH,
) -> dict[str, dict[str, int]]:
    """Audit categorical columns for missing, whitespace-only, empty, and overlong values."""
    norm = normalize(frame)
    missing_values: dict[str, int] = {}
    whitespace_only: dict[str, int] = {}
    empty_categorical: dict[str, int] = {}
    overlong_categorical: dict[str, int] = {}

    for col in categorical_columns:
        if col not in norm.columns:
            continue
        diag = analyze_categorical_series(norm[col], max_length=max_length)
        missing_values[col] = int(diag['missing'].sum())
        whitespace_only[col] = int(diag['whitespace_only'].sum())
        empty_categorical[col] = int(diag['empty'].sum())
        overlong_categorical[col] = int(diag['overlong'].sum())

    return {
        'missing_values': missing_values,
        'whitespace_only_values': whitespace_only,
        'empty_categorical': empty_categorical,
        'overlong_categorical': overlong_categorical,
    }


def _audit_labels(frame: pd.DataFrame, *, require_labels: bool) -> dict[str, Any]:
    norm = normalize(frame)
    if 'label' not in norm.columns:
        if not require_labels:
            return {
                'status': 'NOT APPLICABLE',
                'label_column_present': False,
                'invalid_label_count': None,
                'class_distribution': None,
            }
        return {
            'status': 'MISSING_LABEL_COLUMN',
            'label_column_present': False,
            'invalid_label_count': None,
            'class_distribution': None,
        }

    diag = analyze_numeric_series(norm['label'], check_integer=True)
    y = diag['coerced']
    valid_mask = (
        diag['finite']
        & (~diag['unsupported_type'])
        & (~diag['fractional'])
        & (~diag['out_of_range'])
        & (~diag['overflow'])
        & y.isin([0.0, 1.0])
    )
    invalid_count = int((~valid_mask).sum())
    if invalid_count > 0:
        return {
            'status': 'FAIL',
            'label_column_present': True,
            'invalid_label_count': invalid_count,
            'class_distribution': None,
        }
    vc = y.astype(int).value_counts().sort_index()
    return {
        'status': 'PASS',
        'label_column_present': True,
        'invalid_label_count': 0,
        'class_distribution': {str(int(k)): int(v) for k, v in vc.items()},
    }


def audit_duplicates_and_conflicts(
    frame: pd.DataFrame,
    *,
    id_columns: Sequence[str] = ('id', 'flow_id'),
    metadata_columns: Sequence[str] = ('id', 'flow_id', 'timestamp', 'episode'),
    feature_columns: Sequence[str] = FEATURES,
    label_column: str = 'label',
) -> dict[str, Any]:
    """Audit exact duplicates, ID-excluded duplicates, 8-feature repetition, and label conflicts.

    Note: Repeated feature combinations indicate identical values in the selected 8-feature
    representation, not necessarily confirmed duplicate network events.
    """
    norm = normalize(frame)
    norm_id_cfg = [str(c).strip().lower() for c in id_columns]
    norm_meta_cfg = [str(c).strip().lower() for c in metadata_columns]
    excluded_id_cols = [c for c in norm_id_cfg if c in norm.columns]
    excluded_meta_cols = [c for c in norm_meta_cfg if c in norm.columns]

    complete_dups = int(norm.duplicated().sum())
    content_frame = norm.drop(columns=excluded_id_cols) if excluded_id_cols else norm
    content_dups_excl_ids = int(content_frame.duplicated().sum()) if not content_frame.empty else 0

    meta_frame = norm.drop(columns=excluded_meta_cols) if excluded_meta_cols else norm
    content_dups_excl_meta = int(meta_frame.duplicated().sum()) if not meta_frame.empty else 0

    result: dict[str, Any] = {
        'configured_id_columns': norm_id_cfg,
        'excluded_id_columns': excluded_id_cols,
        'configured_metadata_columns': norm_meta_cfg,
        'excluded_metadata_columns': excluded_meta_cols,
        'complete_row_duplicates': complete_dups,
        'repeated_record_content_excluding_ids': content_dups_excl_ids,
        'repeated_record_content_excluding_metadata': content_dups_excl_meta,
    }

    try:
        fx = features(norm)
    except ValueError as exc:
        result.update({
            'feature_group_status': 'UNAVAILABLE_INVALID_FEATURES',
            'feature_group_error': str(exc),
            'unique_normalized_feature_combinations': None,
            'excess_repeated_feature_rows': None,
            'feature_groups_appearing_more_than_once': None,
            'conflict_status': 'UNAVAILABLE_INVALID_FEATURES',
            'conflicting_label_feature_combinations': None,
            'rows_in_conflicting_label_groups': None,
        })
        return result

    feat_cols = list(feature_columns)
    group_sizes = fx.groupby(feat_cols, sort=False).size()
    unique_combos = int(len(group_sizes))
    excess_repeated = int(len(fx) - unique_combos)
    groups_gt1 = int((group_sizes > 1).sum())

    result.update({
        'feature_group_status': 'VALID',
        'unique_normalized_feature_combinations': unique_combos,
        'excess_repeated_feature_rows': excess_repeated,
        'feature_groups_appearing_more_than_once': groups_gt1,
    })

    if label_column not in norm.columns:
        result.update({
            'conflict_status': 'NOT APPLICABLE',
            'conflicting_label_feature_combinations': None,
            'rows_in_conflicting_label_groups': None,
        })
        return result

    try:
        ly = labels(norm)
    except ValueError as exc:
        result.update({
            'conflict_status': 'UNAVAILABLE_INVALID_LABELS',
            'conflict_error': str(exc),
            'conflicting_label_feature_combinations': None,
            'rows_in_conflicting_label_groups': None,
        })
        return result

    tmp = fx.copy()
    tmp['_label'] = ly.values
    grp = tmp.groupby(feat_cols, sort=False)['_label'].agg(['size', 'nunique'])
    conflict_mask = grp['nunique'] > 1
    result.update({
        'conflict_status': 'VALID',
        'conflicting_label_feature_combinations': int(conflict_mask.sum()),
        'rows_in_conflicting_label_groups': int(grp.loc[conflict_mask, 'size'].sum()),
    })
    return result


def deterministic_error_bound(
    frame: pd.DataFrame,
    feature_columns: Sequence[str] = FEATURES,
    label_column: str = 'label',
) -> dict[str, Any]:
    """Compute the empirical minimum deterministic classification error bound under the 8-feature representation.

    Calculates `sum(min(normal_count, attack_count))` over unique normalized feature groups.
    This is a dataset-specific empirical bound, NOT expected generalization accuracy.
    """
    norm = normalize(frame)
    fx = features(norm)
    if label_column not in norm.columns:
        raise ValueError('Deterministic error bound requires binary labels')
    ly = labels(norm)

    feat_cols = list(feature_columns)
    tmp = fx.copy()
    tmp['_is_zero'] = (ly.values == 0).astype(int)
    tmp['_is_one'] = (ly.values == 1).astype(int)
    grp = tmp.groupby(feat_cols, sort=False)[['_is_zero', '_is_one']].sum()

    min_per_group = grp[['_is_zero', '_is_one']].min(axis=1)
    conflict_mask = min_per_group > 0
    total_per_group = grp['_is_zero'] + grp['_is_one']

    rows_analyzed = int(len(fx))
    min_errors = int(min_per_group.sum())
    min_error_fraction = float(min_errors / rows_analyzed)
    return {
        'scope_note': (
            'Dataset-specific empirical minimum deterministic classification error bound under the '
            '8-feature representation; NOT expected generalization accuracy.'
        ),
        'rows_analyzed': rows_analyzed,
        'unique_feature_groups': int(len(grp)),
        'conflicting_groups': int(conflict_mask.sum()),
        'rows_affected': int(total_per_group.loc[conflict_mask].sum()),
        'minimum_unavoidable_errors': min_errors,
        'minimum_error_fraction': min_error_fraction,
        'empirical_max_deterministic_accuracy': float(1.0 - min_error_fraction),
    }


def deterministic_error_bound_for_features(
    feature_frame: pd.DataFrame,
    target_labels: pd.Series | Sequence[int],
    *,
    feature_columns: Sequence[str] | None = None,
    representation_label: str = 'custom',
) -> dict[str, Any]:
    """Compute the empirical minimum deterministic error bound on an explicit feature matrix.

    Preserves caller inputs and groups across all specified `feature_columns` (e.g. 17 engineered
    features vs. 8 baseline features) without modifying the 8-feature `deterministic_error_bound()`.

    Alignment policy:
    - If `target_labels` is a `pandas.Series`, its index must match `feature_frame.index` exactly.
    - Non-Series sequences are aligned positionally to `feature_frame` row order.
    """
    if not isinstance(feature_frame, pd.DataFrame) or feature_frame.empty:
        raise ValueError('feature_frame must be a non-empty DataFrame')
    if feature_frame.columns.duplicated().any():
        dups = sorted(feature_frame.columns[feature_frame.columns.duplicated()].unique().tolist())
        raise ValueError(f'feature_frame contains duplicate columns: {dups}')
    cols = list(feature_columns) if feature_columns is not None else list(feature_frame.columns)
    if not cols:
        raise ValueError('feature_columns must be non-empty')
    if len(set(cols)) != len(cols):
        seen_c: set[str] = set()
        dup_c = sorted({c for c in cols if c in seen_c or seen_c.add(c)})
        raise ValueError(f'feature_columns contains duplicates: {dup_c}')
    missing_cols = sorted(set(cols) - set(feature_frame.columns))
    if missing_cols:
        raise ValueError(f'Missing feature columns for error-bound analysis: {missing_cols}')

    if isinstance(target_labels, pd.Series):
        if not target_labels.index.equals(feature_frame.index):
            raise ValueError('target_labels Series index must match feature_frame index')
        lbl_series = target_labels.reset_index(drop=True)
    else:
        if isinstance(target_labels, (str, bytes)):
            raise ValueError('target_labels must be a sequence of binary integers, not a string')
        lbl_series = pd.Series(list(target_labels))
    if len(lbl_series) != len(feature_frame):
        raise ValueError('target_labels length must match feature_frame row count')

    diag_y = analyze_numeric_series(lbl_series, check_integer=True)
    y_num = diag_y['coerced']
    y_valid = (
        diag_y['finite']
        & (~diag_y['unsupported_type'])
        & (~diag_y['fractional'])
        & (~diag_y['overflow'])
        & (~diag_y['underflow'])
        & y_num.isin([0.0, 1.0])
    )
    if not y_valid.all():
        raise ValueError('target_labels must contain only binary 0 or 1 integers')

    fx = feature_frame[cols].copy()
    if fx.isna().any().any():
        raise ValueError('feature_frame contains missing values')

    zero_col = '__deb_is_zero__'
    one_col = '__deb_is_one__'
    while zero_col in cols:
        zero_col = f'_{zero_col}'
    while one_col in cols or one_col == zero_col:
        one_col = f'_{one_col}'

    fx[zero_col] = (y_num.to_numpy(dtype=int) == 0).astype(int)
    fx[one_col] = (y_num.to_numpy(dtype=int) == 1).astype(int)
    grp = fx.groupby(cols, sort=False)[[zero_col, one_col]].sum()

    min_per_group = grp[[zero_col, one_col]].min(axis=1)
    conflict_mask = min_per_group > 0
    total_per_group = grp[zero_col] + grp[one_col]
    rows_analyzed = int(len(feature_frame))
    min_errors = int(min_per_group.sum())
    min_error_fraction = float(min_errors / rows_analyzed)
    return {
        'scope_note': (
            f'Development-only empirical minimum deterministic error bound under {representation_label} '
            f'({len(cols)} features); NOT expected generalization accuracy.'
        ),
        'representation_label': representation_label,
        'feature_count': len(cols),
        'rows_analyzed': rows_analyzed,
        'unique_feature_groups': int(len(grp)),
        'conflicting_groups': int(conflict_mask.sum()),
        'rows_affected': int(total_per_group.loc[conflict_mask].sum()),
        'minimum_unavoidable_errors': min_errors,
        'minimum_error_fraction': min_error_fraction,
        'empirical_max_deterministic_accuracy': float(1.0 - min_error_fraction),
    }


def audit_dataset(
    frame: pd.DataFrame,
    *,
    require_labels: bool = True,
    include_error_bound: bool = False,
    id_columns: Sequence[str] = ('id', 'flow_id'),
) -> dict[str, Any]:
    """Run a comprehensive, non-mutating aggregate quality audit on a network-flow DataFrame.

    Deterministic error-bound calculation is opt-in (`include_error_bound=False` by default) so
    structural audits of held-out test partitions or full datasets do not trigger target-bound checks.
    """
    norm = normalize(frame)
    missing_required = sorted(set(FEATURES) - set(norm.columns))

    # Missing & whitespace-only across all present columns
    all_missing = {col: int(norm[col].isna().sum()) for col in norm.columns}
    all_whitespace = {
        col: int((~norm[col].isna() & (norm[col].astype('string').str.strip() == '')).sum())
        if not (
            pd.api.types.is_numeric_dtype(norm[col])
            or pd.api.types.is_bool_dtype(norm[col])
            or pd.api.types.is_complex_dtype(norm[col])
            or pd.api.types.is_datetime64_any_dtype(norm[col])
            or pd.api.types.is_timedelta64_dtype(norm[col])
        )
        else 0
        for col in norm.columns
    }

    numeric_audit = audit_numeric_columns(norm)
    categorical_audit = audit_categorical_columns(norm)
    label_audit = _audit_labels(norm, require_labels=require_labels)
    dup_conflict_audit = audit_duplicates_and_conflicts(norm, id_columns=id_columns)

    has_numeric_errors = any(
        sum(numeric_audit[k].values()) > 0
        for k in (
            'missing_values',
            'whitespace_only_values',
            'unsupported_type_values',
            'numerical_parsing_failures',
            'non_finite_numeric',
            'numeric_overflow',
            'numeric_underflow',
            'negative_numeric',
            'fractional_counts',
            'out_of_range_counts',
        )
    )
    has_cat_errors = any(
        sum(categorical_audit[k].values()) > 0
        for k in ('empty_categorical', 'overlong_categorical')
    )
    labels_ok = label_audit['status'] in ('PASS', 'NOT APPLICABLE')
    schema_ok = (len(norm) > 0) and (len(missing_required) == 0) and (not has_numeric_errors) and (not has_cat_errors) and labels_ok

    if not label_audit['label_column_present'] and not require_labels:
        bound: dict[str, Any] = {'status': 'NOT APPLICABLE'}
    elif not include_error_bound:
        bound = {
            'status': 'NOT REQUESTED',
            'reason': 'Opt-in only (include_error_bound=False by default); restrict error-bound calculation to development data.',
        }
    elif not schema_ok or not label_audit['label_column_present']:
        bound = {'status': 'UNAVAILABLE_INVALID_OR_UNLABELED_DATA'}
    else:
        bound = {'status': 'VALID', **deterministic_error_bound(norm)}

    return {
        'rows': int(len(norm)),
        'columns': int(norm.shape[1]),
        'missing_required_columns': missing_required,
        'all_columns_missing_values': all_missing,
        'all_columns_whitespace_only_values': all_whitespace,
        'numeric_audit': numeric_audit,
        'categorical_audit': categorical_audit,
        'label_audit': label_audit,
        'duplicates_and_conflicts': dup_conflict_audit,
        'deterministic_error_bound': bound,
        'validation_status': 'PASS' if schema_ok else 'FAIL',
    }


def _file_sha256_upper(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest().upper()


def _positive_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val > 0


def _find_stale_unsw_artifacts(project_root: Path) -> list[str]:
    candidates = [
        project_root / 'reports' / 'data_quality' / 'unsw_quality.json',
        project_root / 'reports' / 'eda' / 'unsw_integrity.json',
        project_root / 'reports' / 'eda' / 'unsw_profile.json',
        project_root / 'reports' / 'eda' / 'unsw_provenance.json',
        project_root / 'reports' / 'eda' / 'unsw_label_distribution.png',
        project_root / 'reports' / 'eda' / 'unsw_attack_distribution.png',
        project_root / 'reports' / 'eda' / 'unsw_protocol_distribution.png',
        project_root / 'reports' / 'eda' / 'unsw_feature_distributions.png',
    ]
    return [p.relative_to(project_root).as_posix() for p in candidates if p.is_file()]


def verify_unsw_acquisition(
    project_root: str | Path,
    manifest_relpath: str = 'data/raw/unsw_acquisition_manifest.json',
    *,
    load_files: bool = True,
) -> dict[str, Any]:
    """Validate preserved UNSW-NB15 acquisition manifest and CSVs without unhandled exceptions.

    Never overwrites or repairs `manifest_relpath`. When verification fails or files are absent,
    returns `available=False` with a structured failure reason and notes any pre-existing UNSW
    artifacts as stale/historical evidence from prior runs.
    """
    root = Path(project_root).resolve()
    stale_artifacts = _find_stale_unsw_artifacts(root)

    def _blocked(reason: str, manifest_obj: dict[str, Any] | None = None) -> dict[str, Any]:
        return {
            'available': False,
            'reason': reason,
            'manifest': manifest_obj,
            'files': {},
            'frames': {},
            'stale_prior_artifacts': stale_artifacts,
            'stale_notice': (
                'Previously generated UNSW reports/charts on disk are historical or stale evidence '
                'and were NOT produced by the current blocked execution.'
                if stale_artifacts
                else None
            ),
        }

    def _safe_resolve_under_root(rel_str: str, label: str) -> tuple[Path | None, str | None]:
        if not isinstance(rel_str, str) or not rel_str.strip() or '\x00' in rel_str:
            return None, f'Invalid path specification for {label}'
        try:
            candidate = (root / rel_str).resolve()
        except (OSError, ValueError) as exc:
            return None, f'Unresolvable path for {label}: {type(exc).__name__}'
        if root not in candidate.parents:
            return None, f'{label} path escapes project root'
        return candidate, None

    manifest_path, path_err = _safe_resolve_under_root(manifest_relpath, 'acquisition manifest')
    if path_err or manifest_path is None:
        return _blocked(path_err or 'Invalid manifest path')

    try:
        manifest_exists = manifest_path.is_file()
    except (OSError, ValueError) as exc:
        return _blocked(f'Cannot access acquisition manifest: {type(exc).__name__}')
    if not manifest_exists:
        return _blocked(f'Missing acquisition manifest: {manifest_relpath}')

    try:
        manifest_raw = manifest_path.read_text(encoding='utf-8')
        manifest = json.loads(manifest_raw)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return _blocked(f'Malformed acquisition manifest JSON: {exc}')

    if not isinstance(manifest, dict):
        return _blocked('Malformed acquisition manifest: top-level JSON value must be an object')

    for req_top in ('files', 'actual_mirror_source', 'source_revision', 'provenance_statement'):
        if req_top not in manifest:
            return _blocked(f'Acquisition manifest missing required key: {req_top}')
    if not isinstance(manifest['files'], dict):
        return _blocked('Acquisition manifest "files" field must be an object')
    for str_key in ('actual_mirror_source', 'source_revision', 'provenance_statement'):
        if not isinstance(manifest[str_key], str) or not manifest[str_key].strip():
            return _blocked(f'Acquisition manifest "{str_key}" must be a non-empty string')

    verified_files: dict[str, dict[str, Any]] = {}
    frames: dict[str, pd.DataFrame] = {}

    for role in ('training', 'testing'):
        info = manifest['files'].get(role)
        if not isinstance(info, dict):
            return _blocked(f'Acquisition manifest missing or invalid files.{role} object')

        for req_key in (
            'local_mapped_filename',
            'expected_sha256',
            'recorded_size_bytes',
            'expected_rows',
            'expected_columns',
        ):
            if req_key not in info:
                return _blocked(f'Acquisition manifest files.{role} missing required key: {req_key}')

        rel_csv = info['local_mapped_filename']
        exp_sha = info['expected_sha256']
        exp_size = info['recorded_size_bytes']
        exp_rows = info['expected_rows']
        exp_cols = info['expected_columns']

        if not isinstance(rel_csv, str) or not rel_csv.strip():
            return _blocked(f'Invalid files.{role}.local_mapped_filename')
        if not isinstance(exp_sha, str) or len(exp_sha.strip()) != 64:
            return _blocked(f'Invalid files.{role}.expected_sha256 checksum format')
        try:
            int(exp_sha.strip(), 16)
        except ValueError:
            return _blocked(f'Invalid files.{role}.expected_sha256 hex digest')
        if not _positive_int(exp_size) or not _positive_int(exp_rows) or not _positive_int(exp_cols):
            return _blocked(f'Invalid positive integer metadata in files.{role}')

        csv_path, csv_path_err = _safe_resolve_under_root(rel_csv, f'files.{role}.local_mapped_filename')
        if csv_path_err or csv_path is None:
            return _blocked(csv_path_err or f'Invalid CSV path for {role}')
        try:
            if not csv_path.is_file():
                return _blocked(f'Missing public CSV file for {role}: {rel_csv}')
            act_size = csv_path.stat().st_size
            if act_size != exp_size:
                return _blocked(
                    f'File size mismatch for {role} ({rel_csv}): expected {exp_size} bytes, got {act_size}'
                )
            act_sha = _file_sha256_upper(csv_path)
        except (OSError, ValueError) as exc:
            return _blocked(f'Filesystem access error reading {role} ({rel_csv}): {type(exc).__name__}')
        exp_sha_norm = exp_sha.strip().upper()
        if act_sha != exp_sha_norm:
            return _blocked(
                f'SHA-256 mismatch for {role} ({rel_csv}): expected {exp_sha_norm}, got {act_sha}'
            )

        file_record: dict[str, Any] = {
            'local_mapped_filename': rel_csv,
            'expected_sha256': exp_sha_norm,
            'actual_sha256': act_sha,
            'sha256_match': True,
            'expected_size_bytes': exp_size,
            'actual_size_bytes': act_size,
            'size_match': True,
            'expected_rows': exp_rows,
            'expected_columns': exp_cols,
        }

        if load_files:
            try:
                df = load_csv(csv_path, required_columns=FEATURES + ['label'])
                features(df)
                labels(df)
            except (ValueError, OSError, UnicodeError) as exc:
                return _blocked(f'Schema or CSV compatibility failure for {role} ({rel_csv}): {exc}')

            act_rows = int(len(df))
            act_cols = int(df.shape[1])
            if act_rows != exp_rows:
                return _blocked(
                    f'Row-count mismatch for {role} ({rel_csv}): expected {exp_rows}, got {act_rows}'
                )
            if act_cols != exp_cols:
                return _blocked(
                    f'Column-count mismatch for {role} ({rel_csv}): expected {exp_cols}, got {act_cols}'
                )
            file_record['actual_rows'] = act_rows
            file_record['actual_columns'] = act_cols
            frames[role] = df

        verified_files[role] = file_record

    return {
        'available': True,
        'reason': None,
        'manifest': manifest,
        'files': verified_files,
        'frames': frames,
        'stale_prior_artifacts': [],
        'stale_notice': None,
    }


def verify_project_interpreter(
    project_root: str | Path,
    *,
    executable: str | Path | None = None,
    prefix: str | Path | None = None,
    base_prefix: str | Path | None = None,
    platform_name: str | None = None,
) -> dict[str, Any]:
    """Portable check that the active Python kernel belongs to `<project_root>/.venv` (`REV-045`).

    Inspects `sys.prefix` against the project `.venv` directory AND checks expected Windows
    (`.venv/Scripts/python.exe`) or POSIX (`.venv/bin/python` / `.venv/bin/python3`) paths without
    resolving interpreter symlinks away from `.venv` or embedding private user-home paths.
    """
    root = Path(project_root).resolve()
    expected_venv = (root / '.venv').resolve()
    plat = platform_name or sys.platform
    is_win = str(plat).startswith('win')
    expected_rel = '.venv/Scripts/python.exe' if is_win else '.venv/bin/python'
    accepted_rels = (
        ('.venv/Scripts/python.exe',)
        if is_win
        else ('.venv/bin/python', '.venv/bin/python3')
    )

    act_exec = Path(executable if executable is not None else sys.executable)
    act_prefix = Path(prefix if prefix is not None else sys.prefix).resolve()
    act_base = Path(base_prefix if base_prefix is not None else sys.base_prefix).resolve()

    # Keep symlinked venv path intact via os.path.abspath instead of .resolve()
    abs_exec = Path(os.path.abspath(str(act_exec)))
    try:
        rel_exec = abs_exec.relative_to(root).as_posix()
    except ValueError:
        rel_exec = f'<external>/{abs_exec.name}'

    in_venv = act_prefix != act_base
    prefix_matches = act_prefix == expected_venv
    exec_matches = (rel_exec.lower() == expected_rel.lower()) if is_win else (rel_exec in accepted_rels)
    verified = in_venv and prefix_matches and exec_matches

    return {
        'verified': verified,
        'platform': str(plat),
        'python_version': sys.version.split()[0],
        'expected_interpreter_rel': expected_rel,
        'actual_interpreter_rel': rel_exec,
        'in_virtualenv': in_venv,
        'prefix_matches_project_venv': prefix_matches,
        'executable_matches_project_venv': exec_matches,
    }


def inspect_unsw_quality_report(
    project_root: str | Path,
    report_relpath: str = 'reports/data_quality/unsw_quality.json',
    manifest_relpath: str = 'data/raw/unsw_acquisition_manifest.json',
) -> dict[str, Any]:
    """Validate status of saved `unsw_quality.json` relative to live verified UNSW CSVs (`REV-046`).

    Distinguishes missing, malformed, invalid-structure, unverified-public-data, stale, and current
    reports without deleting prior files or blocking synthetic analysis.
    """
    if '\x00' in str(project_root) or '\x00' in str(report_relpath) or '\x00' in str(manifest_relpath):
        return {
            'status': 'MISSING',
            'is_current': False,
            'message': 'Invalid path containing NUL byte.',
            'acquisition_available': False,
            'acquisition_reason': 'invalid_path',
            'report': None,
        }
    try:
        root = Path(project_root).resolve()
        report_path = (root / report_relpath).resolve()
        acq = verify_unsw_acquisition(root, manifest_relpath, load_files=False)
        report_exists = root in report_path.parents and report_path.is_file()
    except (OSError, ValueError) as exc:
        return {
            'status': 'MISSING',
            'is_current': False,
            'message': f'Unable to inspect public quality report path: {exc}',
            'acquisition_available': False,
            'acquisition_reason': str(exc),
            'report': None,
        }

    if not report_exists:
        return {
            'status': 'MISSING',
            'is_current': False,
            'message': f'Public quality report {report_relpath} is missing.',
            'acquisition_available': acq['available'],
            'acquisition_reason': acq['reason'],
            'report': None,
        }

    try:
        report = json.loads(report_path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        return {
            'status': 'MALFORMED',
            'is_current': False,
            'message': f'Public quality report {report_relpath} is malformed JSON: {exc}',
            'acquisition_available': acq['available'],
            'acquisition_reason': acq['reason'],
            'report': None,
        }

    required_keys = (
        'file_hashes',
        'training_partition_structural_integrity',
        'testing_partition_structural_integrity',
        'development_only_empirical_error_bound',
    )
    if (
        not isinstance(report, dict)
        or any(not isinstance(report.get(k), dict) for k in required_keys)
        or not isinstance(report['testing_partition_structural_integrity'].get('deterministic_error_bound'), dict)
    ):
        return {
            'status': 'INVALID_STRUCTURE',
            'is_current': False,
            'message': f'Public quality report {report_relpath} is missing required structural sections or has invalid section types.',
            'acquisition_available': acq['available'],
            'acquisition_reason': acq['reason'],
            'report': None,
        }

    if not acq['available']:
        return {
            'status': 'UNVERIFIED_PUBLIC_DATA',
            'is_current': False,
            'message': (
                f'Report exists on disk as historical evidence only; current UNSW data is unavailable '
                f'or unverified ({acq["reason"]}).'
            ),
            'acquisition_available': False,
            'acquisition_reason': acq['reason'],
            'report': report,
        }

    rep_hashes = report['file_hashes']
    files_meta = acq.get('files', {}) if isinstance(acq.get('files'), dict) else {}
    tr_meta = files_meta.get('training')
    te_meta = files_meta.get('testing')
    if not isinstance(tr_meta, dict) or not isinstance(te_meta, dict):
        return {
            'status': 'INVALID_STRUCTURE',
            'is_current': False,
            'message': 'Acquisition verification metadata is missing expected training/testing entries.',
            'acquisition_available': acq['available'],
            'acquisition_reason': acq['reason'],
            'report': None,
        }
    exp_tr_sha = tr_meta.get('actual_sha256')
    exp_te_sha = te_meta.get('actual_sha256')
    tr_key = tr_meta.get('local_mapped_filename')
    te_key = te_meta.get('local_mapped_filename')
    hashes_match = (
        isinstance(tr_key, str)
        and isinstance(te_key, str)
        and isinstance(rep_hashes.get(tr_key), str)
        and isinstance(rep_hashes.get(te_key), str)
        and rep_hashes.get(tr_key) == exp_tr_sha
        and rep_hashes.get(te_key) == exp_te_sha
    )
    test_bound_status = report['testing_partition_structural_integrity']['deterministic_error_bound'].get('status')
    if not hashes_match or test_bound_status != 'NOT REQUESTED':
        return {
            'status': 'STALE',
            'is_current': False,
            'message': 'Saved UNSW quality report hashes or error-bound scope policy are stale relative to current data/code.',
            'acquisition_available': True,
            'acquisition_reason': None,
            'report': report,
        }

    return {
        'status': 'CURRENT',
        'is_current': True,
        'message': 'Saved UNSW quality report matches currently verified UNSW CSV hashes and scope policy.',
        'acquisition_available': True,
        'acquisition_reason': None,
        'report': report,
    }
