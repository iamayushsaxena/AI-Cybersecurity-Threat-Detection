"""Versioned, leak-free scikit-learn model pipelines and strict schema-v2 artifact helpers."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import re
from typing import Any
import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.compose import ColumnTransformer
from sklearn.dummy import DummyClassifier
from sklearn.ensemble import (
    ExtraTreesClassifier,
    HistGradientBoostingClassifier,
    RandomForestClassifier,
)
from sklearn.exceptions import NotFittedError
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, OneHotEncoder, StandardScaler
from sklearn.utils.validation import check_is_fitted

from .feature_engineering import (
    BASELINE_FEATURE_VERSION,
    ENGINEERED_FEATURE_VERSION,
    SUPPORTED_FEATURE_VERSIONS,
    build_features,
    get_feature_names,
)
from .schema import CATEGORICAL, FEATURES, NUMERIC

ARTIFACT_SCHEMA_VERSION = 2

MODEL_FAMILY_DUMMY = 'dummy_prior'
MODEL_FAMILY_LOGISTIC = 'logistic_regression'
MODEL_FAMILY_RANDOM_FOREST = 'random_forest'
MODEL_FAMILY_EXTRA_TREES = 'extra_trees'
MODEL_FAMILY_HIST_GBM = 'hist_gradient_boosting'

PRIMARY_CANDIDATE = 'PRIMARY_CANDIDATE'
EXPLORATORY_CANDIDATE = 'EXPLORATORY_CANDIDATE'
REFERENCE_BASELINE = 'REFERENCE_BASELINE'
SUPPORTED_CANDIDATE_ROLES = (
    PRIMARY_CANDIDATE,
    EXPLORATORY_CANDIDATE,
    REFERENCE_BASELINE,
)

PRIMARY_MODEL_FAMILIES = (
    MODEL_FAMILY_LOGISTIC,
    MODEL_FAMILY_RANDOM_FOREST,
)
EXPLORATORY_MODEL_FAMILIES = (
    MODEL_FAMILY_EXTRA_TREES,
    MODEL_FAMILY_HIST_GBM,
)
SUPPORTED_MODEL_FAMILIES = (
    MODEL_FAMILY_DUMMY,
    MODEL_FAMILY_LOGISTIC,
    MODEL_FAMILY_RANDOM_FOREST,
    MODEL_FAMILY_EXTRA_TREES,
    MODEL_FAMILY_HIST_GBM,
)

MODEL_FAMILY_TO_ROLE = {
    MODEL_FAMILY_DUMMY: REFERENCE_BASELINE,
    MODEL_FAMILY_LOGISTIC: PRIMARY_CANDIDATE,
    MODEL_FAMILY_RANDOM_FOREST: PRIMARY_CANDIDATE,
    MODEL_FAMILY_EXTRA_TREES: EXPLORATORY_CANDIDATE,
    MODEL_FAMILY_HIST_GBM: EXPLORATORY_CANDIDATE,
}

MODEL_FAMILY_ESTIMATOR_CLASSES = {
    MODEL_FAMILY_DUMMY: DummyClassifier,
    MODEL_FAMILY_LOGISTIC: LogisticRegression,
    MODEL_FAMILY_RANDOM_FOREST: RandomForestClassifier,
    MODEL_FAMILY_EXTRA_TREES: ExtraTreesClassifier,
    MODEL_FAMILY_HIST_GBM: HistGradientBoostingClassifier,
}

MODEL_COMPLEXITY_RANK = {
    MODEL_FAMILY_DUMMY: 0,
    MODEL_FAMILY_LOGISTIC: 1,
    MODEL_FAMILY_HIST_GBM: 2,
    MODEL_FAMILY_RANDOM_FOREST: 3,
    MODEL_FAMILY_EXTRA_TREES: 4,
}

ENGINEERED_LOG1P_DERIVED = [
    'total_packets',
    'total_bytes',
    'source_bytes_per_packet',
    'destination_bytes_per_packet',
]
ENGINEERED_SCALE_ONLY = [
    'source_packet_share',
    'source_byte_share',
    'log_packet_rate',
    'log_byte_rate',
]
ENGINEERED_BINARY_PASSTHROUGH = ['zero_duration']

_SAFE_ID_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$')
_SHA256_RE = re.compile(r'^[A-Fa-f0-9]{64}$')


def validate_safe_identifier(value: str, label: str = 'identifier') -> str:
    """Validate that an experiment/execution identifier is a safe single path component."""
    if not isinstance(value, str) or not value:
        raise ValueError(f'{label} must be a non-empty string')
    if '\x00' in value or '/' in value or '\\' in value or '..' in value or ':' in value:
        raise ValueError(f'Unsafe {label} {value!r}: path separators, traversal, or drive colons rejected')
    if not _SAFE_ID_RE.match(value):
        raise ValueError(f'Invalid {label} {value!r}: must match ^[A-Za-z0-9][A-Za-z0-9._-]{{0,127}}$')
    return value


def get_candidate_role(model_family: str) -> str:
    """Return canonical protocol role (`PRIMARY_CANDIDATE`, `EXPLORATORY_CANDIDATE`, or `REFERENCE_BASELINE`)."""
    if model_family not in MODEL_FAMILY_TO_ROLE:
        raise ValueError(
            f'Unsupported model family {model_family!r}; expected one of {SUPPORTED_MODEL_FAMILIES}'
        )
    return MODEL_FAMILY_TO_ROLE[model_family]


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as handle:
        while chunk := handle.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest().upper()


class FeatureVersionTransformer(BaseEstimator, TransformerMixin):
    """Scikit-learn transformer computing deterministic `baseline_v1` or `engineered_v2` features."""

    def __init__(self, version: str = BASELINE_FEATURE_VERSION) -> None:
        self.version = version

    def fit(self, X: pd.DataFrame, y: Any = None) -> 'FeatureVersionTransformer':
        if self.version not in SUPPORTED_FEATURE_VERSIONS:
            raise ValueError(
                f'Unsupported feature version {self.version!r}; expected one of {SUPPORTED_FEATURE_VERSIONS}'
            )
        if not isinstance(X, pd.DataFrame) or X.empty:
            raise ValueError('FeatureVersionTransformer requires a non-empty pandas DataFrame')
        transformed = build_features(X, version=self.version)
        self.feature_names_out_ = np.asarray(list(transformed.columns), dtype=object)
        self.is_fitted_ = True
        return self

    def transform(self, X: pd.DataFrame) -> pd.DataFrame:
        check_is_fitted(self, 'is_fitted_')
        if self.version not in SUPPORTED_FEATURE_VERSIONS:
            raise ValueError(
                f'Unsupported feature version {self.version!r}; expected one of {SUPPORTED_FEATURE_VERSIONS}'
            )
        if not isinstance(X, pd.DataFrame) or X.empty:
            raise ValueError('FeatureVersionTransformer requires a non-empty pandas DataFrame')
        return build_features(X, version=self.version)

    def get_feature_names_out(self, input_features: Any = None) -> np.ndarray:
        return np.asarray(get_feature_names(self.version), dtype=object)


def get_feature_preprocessing_spec(feature_version: str = BASELINE_FEATURE_VERSION) -> dict[str, Any]:
    """Return explicit feature preprocessing groups ensuring no double `log1p` on rate features."""
    if feature_version == BASELINE_FEATURE_VERSION:
        return {
            'feature_version': BASELINE_FEATURE_VERSION,
            'raw_log1p_scale': list(NUMERIC),
            'derived_log1p_scale': [],
            'scale_only_no_log1p': [],
            'passthrough_binary': [],
            'categorical_one_hot': list(CATEGORICAL),
            'double_log1p_prevented': True,
        }
    if feature_version == ENGINEERED_FEATURE_VERSION:
        return {
            'feature_version': ENGINEERED_FEATURE_VERSION,
            'raw_log1p_scale': list(NUMERIC),
            'derived_log1p_scale': list(ENGINEERED_LOG1P_DERIVED),
            'scale_only_no_log1p': list(ENGINEERED_SCALE_ONLY),
            'passthrough_binary': list(ENGINEERED_BINARY_PASSTHROUGH),
            'categorical_one_hot': list(CATEGORICAL),
            'double_log1p_prevented': True,
        }
    raise ValueError(
        f'Unsupported feature version {feature_version!r}; expected one of {SUPPORTED_FEATURE_VERSIONS}'
    )


def build_preprocessor(
    feature_version: str = BASELINE_FEATURE_VERSION,
    *,
    dense_output: bool = False,
) -> ColumnTransformer:
    """Build ColumnTransformer tailored to raw, log-rate, bounded share, binary, and categorical columns."""
    spec = get_feature_preprocessing_spec(feature_version)
    log_scale_cols = spec['raw_log1p_scale'] + spec['derived_log1p_scale']
    scale_only_cols = spec['scale_only_no_log1p']
    binary_cols = spec['passthrough_binary']
    cat_cols = spec['categorical_one_hot']

    transformers: list[tuple[str, Any, list[str]]] = [
        (
            'num_log1p',
            Pipeline(
                [
                    ('log1p', FunctionTransformer(np.log1p, feature_names_out='one-to-one')),
                    ('scale', StandardScaler()),
                ]
            ),
            log_scale_cols,
        )
    ]
    if scale_only_cols:
        transformers.append(
            (
                'num_scale_only',
                Pipeline([('scale', StandardScaler())]),
                scale_only_cols,
            )
        )
    if binary_cols:
        transformers.append(('num_binary', 'passthrough', binary_cols))
    transformers.append(
        (
            'cat',
            OneHotEncoder(handle_unknown='ignore', sparse_output=not dense_output),
            cat_cols,
        )
    )
    return ColumnTransformer(
        transformers=transformers,
        sparse_threshold=0.0 if dense_output else 0.3,
    )


def get_default_hyperparameters(
    model_family: str,
    *,
    seed: int = 42,
    trees: int = 120,
    n_jobs: int = -1,
) -> dict[str, Any]:
    """Return explicit deterministic hyperparameters for a supported model family."""
    if model_family == MODEL_FAMILY_DUMMY:
        return {'strategy': 'prior'}
    if model_family == MODEL_FAMILY_LOGISTIC:
        return {
            'max_iter': 1000,
            'class_weight': 'balanced',
            'random_state': seed,
        }
    if model_family == MODEL_FAMILY_RANDOM_FOREST:
        return {
            'n_estimators': trees,
            'min_samples_leaf': 3,
            'class_weight': 'balanced_subsample',
            'random_state': seed,
            'n_jobs': n_jobs,
        }
    if model_family == MODEL_FAMILY_EXTRA_TREES:
        return {
            'n_estimators': trees,
            'min_samples_leaf': 3,
            'class_weight': 'balanced_subsample',
            'random_state': seed,
            'n_jobs': n_jobs,
        }
    if model_family == MODEL_FAMILY_HIST_GBM:
        return {
            'max_iter': 150,
            'learning_rate': 0.08,
            'max_leaf_nodes': 31,
            'min_samples_leaf': 20,
            'class_weight': 'balanced',
            'random_state': seed,
        }
    raise ValueError(
        f'Unsupported model family {model_family!r}; expected one of {SUPPORTED_MODEL_FAMILIES}'
    )


def create_classifier(
    model_family: str,
    *,
    seed: int = 42,
    trees: int = 120,
    n_jobs: int = -1,
    hyperparameters: dict[str, Any] | None = None,
) -> BaseEstimator:
    """Instantiate a configured scikit-learn classifier with explicit hyperparameters."""
    params = get_default_hyperparameters(model_family, seed=seed, trees=trees, n_jobs=n_jobs)
    if hyperparameters:
        params = {**params, **hyperparameters}

    if model_family not in MODEL_FAMILY_ESTIMATOR_CLASSES:
        raise ValueError(
            f'Unsupported model family {model_family!r}; expected one of {SUPPORTED_MODEL_FAMILIES}'
        )
    cls = MODEL_FAMILY_ESTIMATOR_CLASSES[model_family]
    return cls(**params)


def build_model_pipeline(
    *,
    feature_version: str = BASELINE_FEATURE_VERSION,
    model_family: str = MODEL_FAMILY_RANDOM_FOREST,
    seed: int = 42,
    trees: int = 120,
    n_jobs: int = -1,
    hyperparameters: dict[str, Any] | None = None,
) -> Pipeline:
    """Create full feature-engineering + preprocessing + classifier scikit-learn Pipeline."""
    if feature_version not in SUPPORTED_FEATURE_VERSIONS:
        raise ValueError(
            f'Unsupported feature version {feature_version!r}; expected one of {SUPPORTED_FEATURE_VERSIONS}'
        )
    if model_family not in SUPPORTED_MODEL_FAMILIES:
        raise ValueError(
            f'Unsupported model family {model_family!r}; expected one of {SUPPORTED_MODEL_FAMILIES}'
        )
    dense_output = model_family == MODEL_FAMILY_HIST_GBM
    return Pipeline(
        [
            ('features', FeatureVersionTransformer(version=feature_version)),
            ('preprocess', build_preprocessor(feature_version, dense_output=dense_output)),
            (
                'classifier',
                create_classifier(
                    model_family,
                    seed=seed,
                    trees=trees,
                    n_jobs=n_jobs,
                    hyperparameters=hyperparameters,
                ),
            ),
        ]
    )


def get_positive_class_index(estimator: Any) -> int:
    """Locate column index for positive class label `1` using fitted exact `{0, 1}` classes_."""
    classes = getattr(estimator, 'classes_', None)
    if classes is None and hasattr(estimator, 'named_steps'):
        clf = estimator.named_steps.get('classifier')
        classes = getattr(clf, 'classes_', None)
    if classes is None:
        raise ValueError('Fitted estimator does not expose classes_')
    cls_list = list(classes)
    if len(cls_list) != 2:
        raise ValueError(f'Fitted estimator must expose exact binary classes {{0, 1}}, got {cls_list!r}')
    normalized_set: set[int] = set()
    pos_idx: int | None = None
    for idx, cls in enumerate(cls_list):
        if isinstance(cls, (bool, np.bool_)):
            raise ValueError(f'Boolean class labels are invalid in model contract: {cls_list!r}')
        if isinstance(cls, (int, np.integer)):
            val = int(cls)
        elif isinstance(cls, (float, np.floating)) and float(cls).is_integer():
            val = int(float(cls))
        else:
            raise ValueError(f'Non-integer class label in fitted classes_: {cls!r}')
        if val not in (0, 1):
            raise ValueError(f'Class labels must be subset of {{0, 1}}, found {cls_list!r}')
        normalized_set.add(val)
        if val == 1:
            pos_idx = idx
    if normalized_set != {0, 1} or pos_idx is None:
        raise ValueError(f'Fitted estimator must contain both binary classes {{0, 1}}, found {cls_list!r}')
    return pos_idx


def predict_positive_scores(estimator: Any, frame: pd.DataFrame) -> np.ndarray:
    """Predict finite positive-class probability scores for class `1` cleanly."""
    if not hasattr(estimator, 'predict_proba'):
        raise ValueError('Estimator must implement predict_proba()')
    probs = np.asarray(estimator.predict_proba(frame), dtype=np.float64)
    if probs.ndim != 2 or probs.shape[0] != len(frame):
        raise ValueError('Estimator predict_proba() returned invalid shape')
    pos_idx = get_positive_class_index(estimator)
    scores = probs[:, pos_idx]
    if not np.all(np.isfinite(scores)) or np.any((scores < 0.0) | (scores > 1.0)):
        raise ValueError('Estimator predict_proba() produced non-finite or out-of-range scores')
    return scores


def _validate_threshold_scalar(threshold: Any) -> float:
    if isinstance(threshold, (bool, np.bool_)):
        raise ValueError(f'Invalid boolean threshold {threshold!r}; expected float in [0, 1]')
    if not isinstance(threshold, (int, float, np.integer, np.floating)):
        raise ValueError(f'Invalid threshold type {type(threshold).__name__}; expected float in [0, 1]')
    val = float(threshold)
    if not np.isfinite(val) or not (0.0 <= val <= 1.0):
        raise ValueError(f'Threshold {val!r} must be finite and within [0.0, 1.0]')
    return val


def _validate_fitted_pipeline_semantics(
    model: Any,
    *,
    feature_version: str,
    model_family: str,
    expected_hyperparameters: dict[str, Any] | None = None,
) -> None:
    """Verify deep semantic agreement between declared metadata and actual sklearn Pipeline objects (REV-052 / REV-060)."""
    if not isinstance(model, Pipeline):
        raise ValueError('Artifact model must be a sklearn.pipeline.Pipeline')
    steps = list(model.named_steps.keys())
    if steps != ['features', 'preprocess', 'classifier']:
        raise ValueError(
            f'Pipeline steps {steps!r} do not match expected [\'features\', \'preprocess\', \'classifier\']'
        )

    feat_step = model.named_steps['features']
    if not isinstance(feat_step, FeatureVersionTransformer):
        raise ValueError(f'features step must be FeatureVersionTransformer, got {type(feat_step).__name__}')
    if feat_step.version != feature_version:
        raise ValueError(
            f'Pipeline FeatureVersionTransformer version {feat_step.version!r} '
            f'does not match declared feature_version {feature_version!r}'
        )
    try:
        check_is_fitted(feat_step, 'is_fitted_')
    except NotFittedError as exc:
        raise ValueError('FeatureVersionTransformer step is not fitted') from exc
    if list(feat_step.get_feature_names_out()) != get_feature_names(feature_version):
        raise ValueError('FeatureVersionTransformer output contract mismatch')

    prep_step = model.named_steps['preprocess']
    if not isinstance(prep_step, ColumnTransformer):
        raise ValueError(f'preprocess step must be ColumnTransformer, got {type(prep_step).__name__}')
    try:
        check_is_fitted(prep_step, 'transformers_')
    except NotFittedError as exc:
        raise ValueError('ColumnTransformer preprocess step is not fitted') from exc

    if getattr(prep_step, 'remainder', None) != 'drop':
        raise ValueError(f'Unexpected ColumnTransformer remainder policy: {getattr(prep_step, "remainder", None)!r}')

    expected_order = (
        ['num_log1p', 'num_scale_only', 'num_binary', 'cat']
        if feature_version == ENGINEERED_FEATURE_VERSION
        else ['num_log1p', 'cat']
    )
    actual_order = [name for name, _, _ in getattr(prep_step, 'transformers_', [])]
    if actual_order != expected_order:
        raise ValueError(f'ColumnTransformer order/names {actual_order!r} != expected {expected_order!r}')

    spec = get_feature_preprocessing_spec(feature_version)
    actual_cols_by_name = {
        name: list(cols)
        for name, _, cols in getattr(prep_step, 'transformers_', [])
    }
    expected_log_cols = spec['raw_log1p_scale'] + spec['derived_log1p_scale']
    if actual_cols_by_name.get('num_log1p') != expected_log_cols:
        raise ValueError(
            f'Preprocessor num_log1p columns mismatch: expected {expected_log_cols}, '
            f'got {actual_cols_by_name.get("num_log1p")}'
        )
    log_pipe = prep_step.named_transformers_.get('num_log1p')
    if not isinstance(log_pipe, Pipeline) or list(log_pipe.named_steps.keys()) != ['log1p', 'scale']:
        raise ValueError('Preprocessor num_log1p must be Pipeline([\'log1p\', \'scale\'])')
    log_ft = log_pipe.named_steps['log1p']
    log_scaler = log_pipe.named_steps['scale']
    if not isinstance(log_ft, FunctionTransformer) or log_ft.func is not np.log1p:
        raise ValueError('Preprocessor num_log1p log1p step must use numpy.log1p')
    if not isinstance(log_scaler, StandardScaler):
        raise ValueError(f'Preprocessor num_log1p scale step must be StandardScaler, got {type(log_scaler).__name__}')
    check_is_fitted(log_scaler, 'scale_')

    if spec['scale_only_no_log1p']:
        if actual_cols_by_name.get('num_scale_only') != spec['scale_only_no_log1p']:
            raise ValueError('Preprocessor num_scale_only columns mismatch')
        scale_pipe = prep_step.named_transformers_.get('num_scale_only')
        if not isinstance(scale_pipe, Pipeline) or list(scale_pipe.named_steps.keys()) != ['scale']:
            raise ValueError('Preprocessor num_scale_only must be Pipeline([\'scale\']) without log1p')
        if not isinstance(scale_pipe.named_steps['scale'], StandardScaler):
            raise ValueError('Preprocessor num_scale_only scale step must be StandardScaler')
        check_is_fitted(scale_pipe.named_steps['scale'], 'scale_')

    if spec['passthrough_binary']:
        if actual_cols_by_name.get('num_binary') != spec['passthrough_binary']:
            raise ValueError('Preprocessor num_binary columns mismatch')
        orig_raw_spec = {name: trans for name, trans, _ in getattr(prep_step, 'transformers', [])}
        bin_tr = prep_step.named_transformers_.get('num_binary')
        if orig_raw_spec.get('num_binary') != 'passthrough' or not isinstance(bin_tr, FunctionTransformer) or bin_tr.func is not None:
            raise ValueError('Preprocessor num_binary must be an unmodified passthrough transformer')

    if actual_cols_by_name.get('cat') != spec['categorical_one_hot']:
        raise ValueError('Preprocessor categorical columns mismatch')
    cat_enc = prep_step.named_transformers_.get('cat')
    if not isinstance(cat_enc, OneHotEncoder) or getattr(cat_enc, 'handle_unknown', None) != 'ignore':
        raise ValueError('Preprocessor cat must be OneHotEncoder(handle_unknown="ignore")')
    check_is_fitted(cat_enc, 'categories_')
    if len(cat_enc.categories_) != len(spec['categorical_one_hot']):
        raise ValueError('Fitted OneHotEncoder category column count mismatch')

    clf_step = model.named_steps['classifier']
    expected_cls = MODEL_FAMILY_ESTIMATOR_CLASSES[model_family]
    if not isinstance(clf_step, expected_cls):
        raise ValueError(
            f'Declared model_family {model_family!r} requires {expected_cls.__name__}, '
            f'but artifact contains {type(clf_step).__name__}'
        )
    try:
        check_is_fitted(clf_step)
    except NotFittedError as exc:
        raise ValueError('Classifier step is not fitted') from exc

    get_positive_class_index(clf_step)

    if expected_hyperparameters is not None:
        if not isinstance(expected_hyperparameters, dict):
            raise ValueError('expected_hyperparameters must be a dict')
        clf_params = clf_step.get_params()
        for k, exp_v in expected_hyperparameters.items():
            if k not in clf_params:
                raise ValueError(f'Recorded hyperparameter {k!r} not exposed by fitted {type(clf_step).__name__}')
            act_v = clf_params[k]
            if isinstance(exp_v, bool) != isinstance(act_v, bool) or act_v != exp_v:
                raise ValueError(
                    f'Fitted classifier hyperparameter mismatch on {k!r}: expected {exp_v!r}, got {act_v!r}'
                )


def save_experiment_artifact(
    path: str | Path,
    *,
    model: Pipeline,
    mode: str,
    feature_version: str,
    model_family: str,
    experiment_id: str,
    threshold: float,
    precision_target_met: bool,
    run_id: str,
    seed: int,
    hyperparameters: dict[str, Any],
    validation_metrics: dict[str, Any] | None = None,
    config_fingerprint: str | None = None,
    execution_id: str | None = None,
    candidate_role: str | None = None,
) -> Path:
    """Persist a schema-version-2 experimental model artifact atomically without overwriting existing files."""
    if mode not in ('synthetic', 'unsw'):
        raise ValueError(f'Invalid mode {mode!r}')
    if feature_version not in SUPPORTED_FEATURE_VERSIONS:
        raise ValueError(f'Unsupported feature version {feature_version!r}')
    if model_family not in SUPPORTED_MODEL_FAMILIES:
        raise ValueError(f'Unsupported model family {model_family!r}')
    validate_safe_identifier(experiment_id, 'experiment_id')
    if execution_id is not None:
        validate_safe_identifier(execution_id, 'execution_id')
    if '\x00' in str(path):
        raise ValueError('Artifact path contains invalid NUL byte')

    role = candidate_role if candidate_role is not None else get_candidate_role(model_family)
    if role not in SUPPORTED_CANDIDATE_ROLES:
        raise ValueError(f'Unsupported candidate_role {role!r}')
    if role != get_candidate_role(model_family):
        raise ValueError(f'candidate_role {role!r} disagrees with model_family {model_family!r}')

    clean_thresh = _validate_threshold_scalar(threshold)
    if not isinstance(precision_target_met, (bool, np.bool_)):
        raise ValueError('precision_target_met must be boolean')
    _validate_fitted_pipeline_semantics(
        model,
        feature_version=feature_version,
        model_family=model_family,
    )

    target = Path(path)
    if target.exists():
        raise FileExistsError(f'Refusing to overwrite existing experiment artifact: {target}')
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_target = target.with_name(f'.tmp_{target.name}_{os.getpid()}')

    bundle = {
        'artifact_schema_version': ARTIFACT_SCHEMA_VERSION,
        'mode': mode,
        'name': model_family,
        'model_family': model_family,
        'candidate_role': role,
        'feature_version': feature_version,
        'features': get_feature_names(feature_version),
        'raw_features': list(FEATURES),
        'preprocessing_spec': get_feature_preprocessing_spec(feature_version),
        'experiment_id': experiment_id,
        'execution_id': execution_id,
        'config_fingerprint': config_fingerprint,
        'model': model,
        'threshold': clean_thresh,
        'precision_target_met': bool(precision_target_met),
        'run_id': run_id,
        'seed': int(seed),
        'hyperparameters': dict(hyperparameters),
        'validation_metrics': dict(validation_metrics) if validation_metrics is not None else None,
        'sklearn_version': sklearn.__version__,
        'created_utc': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
    }
    try:
        joblib.dump(bundle, tmp_target)
        if target.exists():
            raise FileExistsError(f'Refusing to overwrite existing experiment artifact: {target}')
        os.replace(tmp_target, target)
    finally:
        if tmp_target.exists():
            try:
                tmp_target.unlink()
            except OSError:
                pass
    return target


def load_experiment_artifact(
    path: str | Path,
    *,
    expected_mode: str | None = None,
    expected_sha256: str | None = None,
    expected_size_bytes: int | None = None,
    expected_hyperparameters: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Load and strictly validate a locally trusted schema-version-2 artifact from verified single-read bytes (REV-061).

    Security note:
    - Size and SHA-256 verification are enforced on the single in-memory byte buffer BEFORE
      `joblib.load(io.BytesIO(raw_artifact))`. This verifies integrity for *locally generated
      trusted* artifacts only and NEVER makes untrusted pickle/joblib files safe to deserialize.
    """
    if '\x00' in str(path):
        raise ValueError('Artifact path contains invalid NUL byte')
    cand = Path(path)
    probe = cand if cand.is_absolute() else (Path.cwd() / cand)
    for anc in (probe, *probe.parents):
        try:
            if anc.is_symlink():
                raise ValueError(f'Refusing symlinked artifact path component ({anc})')
        except OSError:
            pass
    target = Path(os.path.realpath(probe)).resolve()
    if not target.is_file():
        raise FileNotFoundError(f'Experimental artifact not found: {target}')

    # Single-content byte read: verified bytes == deserialized bytes (REV-061)
    raw_artifact = target.read_bytes()
    if expected_size_bytes is not None:
        if isinstance(expected_size_bytes, bool) or not isinstance(expected_size_bytes, int) or expected_size_bytes <= 0:
            raise ValueError('expected_size_bytes must be a positive integer')
        if len(raw_artifact) != expected_size_bytes:
            raise ValueError(
                f'Artifact byte size mismatch for {target}: expected {expected_size_bytes}, got {len(raw_artifact)}'
            )

    actual_sha256 = hashlib.sha256(raw_artifact).hexdigest().upper()
    if expected_sha256 is not None:
        if not isinstance(expected_sha256, str) or not _SHA256_RE.match(expected_sha256.strip()):
            raise ValueError('expected_sha256 must be a 64-character hex string')
        if actual_sha256 != expected_sha256.strip().upper():
            raise ValueError(
                f'Artifact SHA-256 mismatch for {target}: expected {expected_sha256.upper()}, got {actual_sha256}'
            )

    # joblib can execute code. Only load artifacts you created and trust locally.
    bundle = joblib.load(io.BytesIO(raw_artifact))
    if not isinstance(bundle, dict):
        raise ValueError('Experimental artifact must deserialize to a mapping')
    if bundle.get('artifact_schema_version') != ARTIFACT_SCHEMA_VERSION:
        raise ValueError(
            f'Unsupported artifact_schema_version {bundle.get("artifact_schema_version")!r}; '
            f'expected {ARTIFACT_SCHEMA_VERSION}'
        )

    mode = bundle.get('mode')
    if mode not in ('synthetic', 'unsw'):
        raise ValueError(f'Invalid artifact mode {mode!r}')
    if expected_mode is not None and mode != expected_mode:
        raise ValueError(f'Artifact mode {mode!r} does not match expected {expected_mode!r}')

    feature_version = bundle.get('feature_version')
    if feature_version not in SUPPORTED_FEATURE_VERSIONS:
        raise ValueError(f'Unsupported artifact feature_version {feature_version!r}')

    model_family = bundle.get('model_family')
    if model_family not in SUPPORTED_MODEL_FAMILIES:
        raise ValueError(f'Unsupported artifact model_family {model_family!r}')
    if bundle.get('name') != model_family:
        raise ValueError(
            f'Artifact name {bundle.get("name")!r} inconsistent with model_family {model_family!r}'
        )

    declared_role = bundle.get('candidate_role')
    if declared_role is not None and declared_role != get_candidate_role(model_family):
        raise ValueError(
            f'Artifact candidate_role {declared_role!r} inconsistent with model_family {model_family!r}'
        )

    expected_features = get_feature_names(feature_version)
    if bundle.get('features') != expected_features:
        raise ValueError('Artifact feature list does not match declared feature_version contract')
    if bundle.get('raw_features') != list(FEATURES):
        raise ValueError('Artifact raw_features does not match canonical input contract')

    expected_spec = get_feature_preprocessing_spec(feature_version)
    actual_spec = bundle.get('preprocessing_spec')
    if not isinstance(actual_spec, dict) or actual_spec != expected_spec:
        raise ValueError('Artifact preprocessing_spec is missing, empty, or does not match feature_version')

    if bundle.get('sklearn_version') != sklearn.__version__:
        raise ValueError(
            f'Incompatible artifact sklearn_version {bundle.get("sklearn_version")!r}; '
            f'runtime has {sklearn.__version__!r}'
        )

    _validate_threshold_scalar(bundle.get('threshold'))
    if not isinstance(bundle.get('precision_target_met'), (bool, np.bool_)):
        raise ValueError('Artifact missing valid boolean precision_target_met')

    exp_id = bundle.get('experiment_id')
    if not isinstance(exp_id, str) or not exp_id:
        raise ValueError('Artifact missing non-empty experiment_id')
    validate_safe_identifier(exp_id, 'experiment_id')
    if not isinstance(bundle.get('run_id'), str) or not bundle['run_id']:
        raise ValueError('Artifact missing non-empty run_id')

    hp_to_check = expected_hyperparameters if expected_hyperparameters is not None else bundle.get('hyperparameters')
    _validate_fitted_pipeline_semantics(
        bundle.get('model'),
        feature_version=feature_version,
        model_family=model_family,
        expected_hyperparameters=hp_to_check,
    )
    return bundle


def _validate_manifest_relpath(root: Path, rel_str: Any, field_name: str) -> Path:
    if not isinstance(rel_str, str) or not rel_str.strip():
        raise ValueError(f'Frozen manifest missing valid relative path for {field_name}')
    if '\x00' in rel_str or Path(rel_str).is_absolute() or ':' in rel_str or '..' in Path(rel_str).parts:
        raise ValueError(f'Unsafe path in frozen manifest {field_name}: {rel_str!r}')
    raw_target = root / rel_str
    for anc in (raw_target, *raw_target.parents):
        try:
            if anc.is_symlink():
                raise ValueError(f'Refusing symlinked path in {field_name}: {anc}')
        except OSError:
            pass
    resolved = Path(os.path.realpath(raw_target)).resolve()
    if root not in resolved.parents or not resolved.is_file():
        raise ValueError(f'Referenced file {field_name} ({rel_str}) missing or escapes project root')
    return resolved


def load_frozen_selection(
    manifest_path: str | Path,
    *,
    project_root: str | Path = '.',
    expected_mode: str | None = None,
    expected_manifest_sha256: str | None = None,
    verify_metrics_report: bool = True,
    strict_task006: bool = True,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Strictly validate frozen primary selection manifest, checksums, config, metrics, and fitted pipeline (REV-059..061)."""
    if '\x00' in str(manifest_path) or '\x00' in str(project_root):
        raise ValueError('Invalid path containing NUL byte')
    root_probe = Path(project_root)
    for anc in (root_probe, *root_probe.parents):
        try:
            if anc.is_symlink():
                raise ValueError(f'Refusing symlinked project_root component: {anc}')
        except OSError:
            pass
    root = Path(os.path.realpath(root_probe)).resolve()
    raw_man_input = Path(manifest_path)
    man_probe = raw_man_input if raw_man_input.is_absolute() else (root / raw_man_input)
    for anc in (man_probe, *man_probe.parents):
        try:
            if anc.is_symlink():
                raise ValueError(f'Refusing symlinked frozen selection manifest component: {anc}')
        except OSError:
            pass
    man_file = Path(os.path.realpath(man_probe)).resolve()
    if root not in man_file.parents:
        raise ValueError(f'Frozen selection manifest escapes project root: {man_file}')
    if not man_file.is_file():
        raise FileNotFoundError(f'Frozen selection manifest not found: {man_file}')

    # Single-read byte capture before parsing and verification
    try:
        man_raw = man_file.read_bytes()
    except OSError as exc:
        raise ValueError(f'Cannot read frozen selection manifest: {exc}') from exc

    actual_manifest_sha256 = hashlib.sha256(man_raw).hexdigest().upper()
    if expected_manifest_sha256 is not None:
        if not isinstance(expected_manifest_sha256, str) or not _SHA256_RE.match(expected_manifest_sha256.strip()):
            raise ValueError('expected_manifest_sha256 must be a 64-character hex string')
        if actual_manifest_sha256 != expected_manifest_sha256.strip().upper():
            raise ValueError(
                f'Frozen manifest SHA-256 mismatch for {man_file}: '
                f'expected {expected_manifest_sha256.upper()}, got {actual_manifest_sha256}'
            )

    try:
        manifest = json.loads(man_raw.decode('utf-8'))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f'Malformed frozen selection manifest JSON: {exc}') from exc
    if not isinstance(manifest, dict):
        raise ValueError('Frozen selection manifest must be a JSON object')

    mode = manifest.get('mode')
    if mode not in ('synthetic', 'unsw'):
        raise ValueError(f'Invalid frozen manifest mode {mode!r}')
    if expected_mode is not None and mode != expected_mode:
        raise ValueError(f'Frozen manifest mode {mode!r} does not match expected {expected_mode!r}')

    if strict_task006:
        man_ver = manifest.get('manifest_schema_version')
        if isinstance(man_ver, bool) or man_ver != 2:
            raise ValueError(f'Unsupported manifest_schema_version {man_ver!r}; expected 2')
        if manifest.get('selection_policy_id') != 'approved_primary_protocol_v1':
            raise ValueError(
                f'Invalid selection_policy_id {manifest.get("selection_policy_id")!r}; expected "approved_primary_protocol_v1"'
            )
        if manifest.get('candidate_role') != PRIMARY_CANDIDATE:
            raise ValueError(
                f'Frozen selection must be PRIMARY_CANDIDATE, got {manifest.get("candidate_role")!r}'
            )
        if manifest.get('model_family') not in PRIMARY_MODEL_FAMILIES:
            raise ValueError(
                f'Frozen selection model_family {manifest.get("model_family")!r} is not an authorized primary family'
            )
        if manifest.get('feature_version') != ENGINEERED_FEATURE_VERSION:
            raise ValueError(
                f'Frozen selection feature_version {manifest.get("feature_version")!r}; expected {ENGINEERED_FEATURE_VERSION!r}'
            )
        art_schema = manifest.get('artifact_schema_version')
        if isinstance(art_schema, bool) or art_schema != ARTIFACT_SCHEMA_VERSION:
            raise ValueError(f'Invalid artifact_schema_version {art_schema!r}; expected {ARTIFACT_SCHEMA_VERSION}')
        if manifest.get('final_evaluation_status') != 'NOT PERFORMED':
            raise ValueError(
                f'Frozen historical manifest final_evaluation_status must remain "NOT PERFORMED", '
                f'got {manifest.get("final_evaluation_status")!r}'
            )
        for fp_key in (
            'source_dataset_sha256',
            'train_partition_fingerprint',
            'validation_partition_fingerprint',
            'combined_development_partition_fingerprint',
            'run_id',
            'selected_experiment_id',
        ):
            val = manifest.get(fp_key)
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f'Frozen manifest missing required string field {fp_key!r}')
        validate_safe_identifier(manifest['selected_experiment_id'], 'selected_experiment_id')

        man_size = manifest.get('artifact_size_bytes')
        if isinstance(man_size, bool) or not isinstance(man_size, int) or man_size <= 0:
            raise ValueError(f'Frozen manifest missing valid positive integer artifact_size_bytes: {man_size!r}')

    art_path = _validate_manifest_relpath(root, manifest.get('artifact_path'), 'artifact_path')

    expected_sha = manifest.get('artifact_sha256')
    if not isinstance(expected_sha, str) or not _SHA256_RE.match(expected_sha.strip()):
        raise ValueError('Frozen manifest missing valid artifact_sha256')
    expected_size = manifest.get('artifact_size_bytes')
    if expected_size is not None:
        if isinstance(expected_size, bool) or not isinstance(expected_size, int) or expected_size <= 0:
            raise ValueError('Frozen manifest artifact_size_bytes must be a positive integer')

    man_threshold = _validate_threshold_scalar(manifest.get('threshold'))

    cfg_hyperparams: dict[str, Any] | None = None
    if strict_task006:
        cfg_path = _validate_manifest_relpath(root, manifest.get('original_experiment_config_path'), 'original_experiment_config_path')
        try:
            cfg_doc = json.loads(cfg_path.read_bytes().decode('utf-8'))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(f'Malformed referenced experiment_config.json: {exc}') from exc
        if not isinstance(cfg_doc, dict):
            raise ValueError('Referenced experiment_config.json must be a dict')
        for field_c, field_m in (
            ('mode', 'mode'),
            ('experiment_id', 'selected_experiment_id'),
            ('model_family', 'model_family'),
            ('feature_version', 'feature_version'),
            ('run_id', 'run_id'),
        ):
            if cfg_doc.get(field_c) != manifest.get(field_m):
                raise ValueError(f'Referenced config {field_c} disagrees with frozen manifest {field_m}')
        if 'config_fingerprint' in manifest and 'config_fingerprint' in cfg_doc:
            if cfg_doc.get('config_fingerprint') != manifest.get('config_fingerprint'):
                raise ValueError('Referenced config config_fingerprint disagrees with frozen manifest')
        cfg_hyperparams = cfg_doc.get('hyperparameters')
        if not isinstance(cfg_hyperparams, dict) or not cfg_hyperparams:
            raise ValueError('Referenced experiment_config.json missing hyperparameters')
        if manifest['model_family'] == MODEL_FAMILY_RANDOM_FOREST and cfg_hyperparams.get('n_estimators') != 120:
            raise ValueError('Approved TASK 005/006 Random Forest requires n_estimators == 120')

    bundle = load_experiment_artifact(
        art_path,
        expected_mode=mode,
        expected_sha256=expected_sha,
        expected_size_bytes=expected_size,
        expected_hyperparameters=cfg_hyperparams,
    )

    if bundle['model_family'] != manifest.get('model_family'):
        raise ValueError('Artifact model_family disagrees with frozen manifest')
    if bundle['feature_version'] != manifest.get('feature_version'):
        raise ValueError('Artifact feature_version disagrees with frozen manifest')
    if bundle['run_id'] != manifest.get('run_id'):
        raise ValueError('Artifact run_id disagrees with frozen manifest')
    if bundle['experiment_id'] != manifest.get('selected_experiment_id'):
        raise ValueError('Artifact experiment_id disagrees with frozen manifest')
    if float(bundle['threshold']) != float(man_threshold):
        raise ValueError('Artifact threshold disagrees with frozen manifest')

    if verify_metrics_report:
        ref_rel = manifest.get('validation_metrics_path')
        if not isinstance(ref_rel, str) or not ref_rel:
            raise ValueError('Frozen manifest missing required validation_metrics_path')
        ref_path = _validate_manifest_relpath(root, ref_rel, 'validation_metrics_path')
        try:
            ref_doc = json.loads(ref_path.read_bytes().decode('utf-8'))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(f'Malformed referenced validation_metrics.json: {exc}') from exc
        if not isinstance(ref_doc, dict):
            raise ValueError('Referenced validation_metrics.json must be a JSON object')
        ref_val = ref_doc.get('validation')
        man_val = manifest.get('validation_metrics')
        if not isinstance(ref_val, dict) or not isinstance(man_val, dict):
            raise ValueError('Both frozen manifest and referenced metrics report must expose validation metric dicts')
        required_metric_keys = (
            'average_precision', 'roc_auc', 'f2', 'f1', 'precision', 'recall', 'tn', 'fp', 'fn', 'tp', 'rows'
        )
        for key in required_metric_keys:
            if key not in man_val:
                raise ValueError(f'Frozen manifest validation_metrics missing required key {key!r}')
            if key not in ref_val:
                raise ValueError(f'Referenced validation_metrics.json missing required key {key!r}')
            m_val, r_val = man_val[key], ref_val[key]
            if isinstance(m_val, bool) or isinstance(r_val, bool) or not isinstance(m_val, (int, float)) or not isinstance(r_val, (int, float)):
                raise ValueError(f'Invalid non-numeric or boolean value in validation metric {key!r}')
            if not np.isfinite(float(m_val)) or not np.isfinite(float(r_val)):
                raise ValueError(f'Non-finite value in validation metric {key!r}')
            if m_val != r_val:
                raise ValueError(f'Frozen validation metric mismatch on {key!r}: manifest={m_val}, report={r_val}')

    return manifest, bundle
