"""A small, explicit network-flow data contract; never use labels as features."""
import datetime
from decimal import Decimal, InvalidOperation
import math
import numpy as np
import pandas as pd

NUMERIC = ['dur', 'spkts', 'dpkts', 'sbytes', 'dbytes']
CATEGORICAL = ['proto', 'service', 'state']
FEATURES = NUMERIC + CATEGORICAL
COUNT_COLUMNS = ['spkts', 'dpkts', 'sbytes', 'dbytes']
MAX_CATEGORY_LENGTH = 64

# Project float64 exact-integer representation safeguard (largest consecutive integer
# representable without rounding in IEEE-754 binary64), not a physical network limit.
MAX_EXACT_COUNT = 2**53 - 1
_MAX_EXACT_COUNT_DECIMAL = Decimal(MAX_EXACT_COUNT)

_FLOAT64_INFO = np.finfo(np.float64)
_FLOAT64_NMANT = int(_FLOAT64_INFO.nmant)
_FLOAT64_MAXEXP = int(_FLOAT64_INFO.maxexp)


def _exceeds_float64_precision(dtype_or_type: object) -> bool:
    """Return True if a NumPy floating type has greater precision/exponent range than binary64.

    Platform note (`REV-042`): `np.longdouble` precision is platform-dependent (e.g. 64-bit
    binary64 equivalent on Windows MSVC vs. 80-bit/128-bit extended precision on some Linux/macOS
    builds). Using `np.finfo` checks actual precision rather than OS or type name assumptions.
    """
    try:
        np_dt = np.dtype(dtype_or_type)
    except (TypeError, ValueError):
        return False
    if not np.issubdtype(np_dt, np.floating):
        return False
    fi = np.finfo(np_dt)
    return int(fi.nmant) > _FLOAT64_NMANT or int(fi.maxexp) > _FLOAT64_MAXEXP

LITERAL_NON_FINITE_TOKENS = frozenset({
    'nan', '+nan', '-nan',
    'inf', '+inf', '-inf',
    'infinity', '+infinity', '-infinity',
})


def _is_non_string_typed_series(series: pd.Series) -> bool:
    return bool(
        pd.api.types.is_numeric_dtype(series)
        or pd.api.types.is_bool_dtype(series)
        or pd.api.types.is_complex_dtype(series)
        or pd.api.types.is_datetime64_any_dtype(series)
        or pd.api.types.is_timedelta64_dtype(series)
    )


def _is_unsupported_dtype(series: pd.Series) -> bool:
    if _exceeds_float64_precision(series.dtype):
        return True
    return bool(
        pd.api.types.is_bool_dtype(series)
        or pd.api.types.is_complex_dtype(series)
        or pd.api.types.is_datetime64_any_dtype(series)
        or pd.api.types.is_timedelta64_dtype(series)
    )


def _is_unsupported_value(val: object) -> bool:
    if val is pd.NaT:
        return True
    if isinstance(val, np.floating) and _exceeds_float64_precision(type(val)):
        return True
    if isinstance(
        val,
        (
            bool,
            np.bool_,
            complex,
            np.complexfloating,
            pd.Timestamp,
            np.datetime64,
            datetime.date,
            datetime.datetime,
            pd.Timedelta,
            np.timedelta64,
            datetime.timedelta,
        ),
    ):
        return True
    if val is None or val is pd.NA:
        return False
    return not isinstance(val, (int, float, np.integer, np.floating, Decimal, str))


def _decimal_is_exact_integer(dec: Decimal) -> bool:
    _, digits, exp = dec.as_tuple()
    if len(digits) == 0 or all(d == 0 for d in digits):
        return True
    if exp >= 0:
        return True
    frac_digits = digits[exp:] if -exp < len(digits) else digits
    return all(d == 0 for d in frac_digits)


def _classify_decimal(
    dec: Decimal,
    *,
    check_integer: bool,
) -> tuple[float, bool, bool, bool, bool, bool, bool, bool]:
    """Return (coerced, finite, non_finite, overflow, negative, fractional, out_of_range, underflow)."""
    if not dec.is_finite():
        return (np.nan, False, True, False, False, False, False, False)

    sign, digits, _ = dec.as_tuple()
    if len(digits) == 0 or all(d == 0 for d in digits):
        return (0.0, True, False, False, False, False, False, False)

    is_neg = sign == 1
    is_frac = check_integer and (not _decimal_is_exact_integer(dec))
    is_oor = check_integer and (not is_neg) and (dec > _MAX_EXACT_COUNT_DECIMAL)

    fv = float(dec)
    if not math.isfinite(fv):
        return (np.nan, False, False, True, is_neg, is_frac, is_oor, False)

    is_underflow = fv == 0.0
    return (fv, True, False, False, is_neg, is_frac, is_oor, is_underflow)


def _classify_scalar(
    val: object,
    *,
    check_integer: bool,
) -> tuple[float, bool, bool, bool, bool, bool, bool, bool, bool, bool, bool, bool]:
    """Classify one scalar into:
    (coerced, missing, ws_only, unsupported, non_finite, parse_failure,
     overflow, finite, negative, fractional, out_of_range, underflow).
    """
    if _is_unsupported_value(val):
        return (np.nan, False, False, True, False, False, False, False, False, False, False, False)

    if val is None or val is pd.NA:
        return (np.nan, True, False, False, False, False, False, False, False, False, False, False)

    if isinstance(val, (int, np.integer)):
        iv = int(val)
        is_neg = iv < 0
        is_oor = check_integer and (not is_neg) and (iv > MAX_EXACT_COUNT)
        try:
            fv = float(iv)
            is_ov = not math.isfinite(fv)
        except OverflowError:
            fv = np.nan
            is_ov = True
        return (fv, False, False, False, False, False, is_ov, not is_ov, is_neg, False, is_oor, False)

    if isinstance(val, (float, np.floating)):
        fv = float(val)
        if math.isnan(fv):
            return (np.nan, True, False, False, False, False, False, False, False, False, False, False)
        if not math.isfinite(fv):
            return (np.nan, False, False, False, True, False, False, False, False, False, False, False)
        is_neg = fv < 0.0
        is_frac = check_integer and ((fv % 1.0) != 0.0)
        is_oor = check_integer and (not is_neg) and (fv > MAX_EXACT_COUNT)
        return (fv, False, False, False, False, False, False, True, is_neg, is_frac, is_oor, False)

    if isinstance(val, Decimal):
        fv, fin, nf, ov, neg, frac, oor, uf = _classify_decimal(val, check_integer=check_integer)
        return (fv, False, False, False, nf, False, ov, fin, neg, frac, oor, uf)

    # str value
    stripped = val.strip()
    if stripped == '':
        return (np.nan, False, True, False, False, False, False, False, False, False, False, False)
    if stripped.lower() in LITERAL_NON_FINITE_TOKENS:
        return (np.nan, False, False, False, True, False, False, False, False, False, False, False)
    try:
        dec = Decimal(stripped)
    except InvalidOperation:
        return (np.nan, False, False, False, False, True, False, False, False, False, False, False)
    fv, fin, nf, ov, neg, frac, oor, uf = _classify_decimal(dec, check_integer=check_integer)
    return (fv, False, False, False, nf, False, ov, fin, neg, frac, oor, uf)


def normalize(frame: pd.DataFrame) -> pd.DataFrame:
    """Return a copy of frame with stripped lowercase headers, rejecting duplicates."""
    out = frame.copy()
    out.columns = out.columns.astype(str).str.strip().str.lower()
    if out.columns.duplicated().any():
        raise ValueError('Duplicate column names after normalization')
    return out


def is_missing_mask(series: pd.Series) -> pd.Series:
    """Return boolean mask for NA/None values or empty/whitespace-only strings."""
    na_mask = series.isna()
    if _is_non_string_typed_series(series):
        return na_mask
    stripped = series.astype('string').str.strip()
    return na_mask | (stripped == '')


def whitespace_only_mask(series: pd.Series) -> pd.Series:
    """Return boolean mask for non-NA values that are empty or whitespace-only."""
    if _is_non_string_typed_series(series):
        return pd.Series(False, index=series.index, dtype=bool)
    stripped = series.astype('string').str.strip()
    return (~series.isna()) & (stripped == '')


def analyze_numeric_series(series: pd.Series, *, check_integer: bool = False) -> dict[str, pd.Series]:
    """Classify numeric series without lossy premature float64 rounding or silent type coercion.

    Fast vectorized paths validate standard integer/float arrays and short ASCII decimal CSV
    tokens without invoking `Decimal`, while non-trivial textual tokens and mixed object values
    undergo exact arbitrary-precision `Decimal` and type inspection.
    """
    n = len(series)
    idx = series.index

    if _is_unsupported_dtype(series):
        false_s = pd.Series(False, index=idx, dtype=bool)
        true_s = pd.Series(True, index=idx, dtype=bool)
        return {
            'coerced': pd.Series(np.nan, index=idx, dtype=float),
            'missing': false_s.copy(),
            'whitespace_only': false_s.copy(),
            'missing_or_blank': false_s.copy(),
            'unsupported_type': true_s,
            'parse_failure': false_s.copy(),
            'non_finite': false_s.copy(),
            'overflow': false_s.copy(),
            'underflow': false_s.copy(),
            'finite': false_s.copy(),
            'negative': false_s.copy(),
            'fractional': false_s.copy(),
            'out_of_range': false_s.copy(),
        }

    # Vectorized exact integer dtype path (int8..int64, uint8..uint64, nullable Int64)
    if pd.api.types.is_integer_dtype(series):
        missing = series.isna()
        non_missing = ~missing
        negative = pd.Series(False, index=idx, dtype=bool)
        out_of_range = pd.Series(False, index=idx, dtype=bool)
        if non_missing.any():
            negative.loc[non_missing] = series.loc[non_missing] < 0
            if check_integer:
                out_of_range.loc[non_missing] = (~negative.loc[non_missing]) & (
                    series.loc[non_missing] > MAX_EXACT_COUNT
                )
        coerced = series.astype('float64')
        false_s = pd.Series(False, index=idx, dtype=bool)
        return {
            'coerced': coerced,
            'missing': missing,
            'whitespace_only': false_s.copy(),
            'missing_or_blank': missing.copy(),
            'unsupported_type': false_s.copy(),
            'parse_failure': false_s.copy(),
            'non_finite': false_s.copy(),
            'overflow': false_s.copy(),
            'underflow': false_s.copy(),
            'finite': non_missing,
            'negative': negative,
            'fractional': false_s.copy(),
            'out_of_range': out_of_range,
        }

    # Vectorized float dtype path (float inputs already hold at most binary64 precision)
    if pd.api.types.is_float_dtype(series):
        coerced = series.astype('float64')
        missing = coerced.isna()
        non_finite = (~missing) & (~np.isfinite(coerced))
        finite = (~missing) & (~non_finite)
        negative = finite & (coerced < 0.0)
        fractional = (finite & ((coerced % 1.0) != 0.0)) if check_integer else pd.Series(False, index=idx, dtype=bool)
        out_of_range = (
            (finite & (~negative) & (coerced > MAX_EXACT_COUNT))
            if check_integer
            else pd.Series(False, index=idx, dtype=bool)
        )
        false_s = pd.Series(False, index=idx, dtype=bool)
        return {
            'coerced': coerced,
            'missing': missing,
            'whitespace_only': false_s.copy(),
            'missing_or_blank': missing.copy(),
            'unsupported_type': false_s.copy(),
            'parse_failure': false_s.copy(),
            'non_finite': non_finite,
            'overflow': false_s.copy(),
            'underflow': false_s.copy(),
            'finite': finite,
            'negative': negative,
            'fractional': fractional,
            'out_of_range': out_of_range,
        }

    # String / object series: vectorized ASCII fast-path + exact Decimal/type fallback on leftovers.
    # For integers: 1..15 ASCII digits are guaranteed exact, nonnegative, and <= 999_999_999_999_999 < MAX_EXACT_COUNT.
    # For continuous dur: 1..15 ASCII digits with optional 1..15 fractional digits cannot overflow or underflow.
    fast_pattern = r'[0-9]{1,15}' if check_integer else r'[0-9]{1,15}(?:\.[0-9]{1,15})?'
    try:
        fast_ok = series.str.fullmatch(fast_pattern, na=False).to_numpy(dtype=bool, copy=False)
    except AttributeError:
        fast_ok = np.zeros(n, dtype=bool)

    coerced_arr = np.full(n, np.nan, dtype=np.float64)
    missing_arr = np.zeros(n, dtype=bool)
    ws_arr = np.zeros(n, dtype=bool)
    unsup_arr = np.zeros(n, dtype=bool)
    nf_arr = np.zeros(n, dtype=bool)
    pf_arr = np.zeros(n, dtype=bool)
    ov_arr = np.zeros(n, dtype=bool)
    fin_arr = np.zeros(n, dtype=bool)
    neg_arr = np.zeros(n, dtype=bool)
    frac_arr = np.zeros(n, dtype=bool)
    oor_arr = np.zeros(n, dtype=bool)
    uf_arr = np.zeros(n, dtype=bool)

    if fast_ok.any():
        coerced_arr[fast_ok] = series.iloc[fast_ok].astype(np.float64).to_numpy()
        fin_arr[fast_ok] = True

    slow_positions = np.flatnonzero(~fast_ok)
    if len(slow_positions) > 0:
        raw_vals = series.tolist()
        for pos in slow_positions:
            fv, m, w, u, nf, pf, ov, fin, neg, frac, oor, uf = _classify_scalar(
                raw_vals[pos], check_integer=check_integer
            )
            coerced_arr[pos] = fv
            missing_arr[pos] = m
            ws_arr[pos] = w
            unsup_arr[pos] = u
            nf_arr[pos] = nf
            pf_arr[pos] = pf
            ov_arr[pos] = ov
            fin_arr[pos] = fin
            neg_arr[pos] = neg
            frac_arr[pos] = frac
            oor_arr[pos] = oor
            uf_arr[pos] = uf

    missing_or_blank_arr = missing_arr | ws_arr
    return {
        'coerced': pd.Series(coerced_arr, index=idx, dtype=float),
        'missing': pd.Series(missing_arr, index=idx, dtype=bool),
        'whitespace_only': pd.Series(ws_arr, index=idx, dtype=bool),
        'missing_or_blank': pd.Series(missing_or_blank_arr, index=idx, dtype=bool),
        'unsupported_type': pd.Series(unsup_arr, index=idx, dtype=bool),
        'parse_failure': pd.Series(pf_arr, index=idx, dtype=bool),
        'non_finite': pd.Series(nf_arr, index=idx, dtype=bool),
        'overflow': pd.Series(ov_arr, index=idx, dtype=bool),
        'underflow': pd.Series(uf_arr, index=idx, dtype=bool),
        'finite': pd.Series(fin_arr, index=idx, dtype=bool),
        'negative': pd.Series(neg_arr, index=idx, dtype=bool),
        'fractional': pd.Series(frac_arr, index=idx, dtype=bool),
        'out_of_range': pd.Series(oor_arr, index=idx, dtype=bool),
    }


def analyze_categorical_series(
    series: pd.Series,
    *,
    max_length: int = MAX_CATEGORY_LENGTH,
) -> dict[str, pd.Series]:
    """Classify categorical series into missing, whitespace-only, overlong, and normalized values."""
    missing = series.isna()
    ws_only = whitespace_only_mask(series)
    stripped_lower = series.astype('string').str.strip().str.lower()
    overlong = (~missing) & (~ws_only) & (stripped_lower.str.len() > max_length)
    return {
        'normalized': stripped_lower,
        'missing': missing,
        'whitespace_only': ws_only,
        'empty': missing | ws_only,
        'overlong': overlong,
    }


def features(frame: pd.DataFrame) -> pd.DataFrame:
    """Validate and extract strictly the eight predictive features without mutating frame."""
    norm = normalize(frame)
    missing = sorted(set(FEATURES) - set(norm.columns))
    if missing:
        raise ValueError(f'Missing feature columns: {missing}')
    if norm.empty:
        raise ValueError('No rows to process')
    out = norm[FEATURES].copy()
    for col in NUMERIC:
        diag = analyze_numeric_series(out[col], check_integer=(col in COUNT_COLUMNS))
        if diag['unsupported_type'].any():
            raise ValueError(f'{col}: unsupported non-real or extended-precision data type')
        if diag['overflow'].any():
            raise ValueError(f'{col}: numeric value overflows IEEE-754 float64 range')
        if diag['underflow'].any():
            raise ValueError(f'{col}: nonzero value underflows IEEE-754 float64 to zero')
        if not diag['finite'].all() or diag['negative'].any():
            raise ValueError(f'{col}: expected finite nonnegative numbers')
        if col in COUNT_COLUMNS and diag['fractional'].any():
            raise ValueError(f'{col}: expected whole-number counts')
        if col in COUNT_COLUMNS and diag['out_of_range'].any():
            raise ValueError(f'{col}: count exceeds maximum exact integer safeguard ({MAX_EXACT_COUNT})')
        out[col] = diag['coerced']
    for col in CATEGORICAL:
        diag = analyze_categorical_series(out[col], max_length=MAX_CATEGORY_LENGTH)
        if diag['empty'].any() or diag['overlong'].any():
            raise ValueError(f'{col}: expected nonempty strings up to {MAX_CATEGORY_LENGTH} characters')
        out[col] = diag['normalized'].astype(str)
    return out


def labels(frame: pd.DataFrame) -> pd.Series:
    """Validate and return binary 0/1 target labels without mutating frame."""
    norm = normalize(frame)
    if 'label' not in norm:
        raise ValueError('Training requires a binary label column')
    diag = analyze_numeric_series(norm['label'], check_integer=True)
    if diag['unsupported_type'].any():
        raise ValueError('label must contain only integer 0 or 1; unsupported data type')
    y = diag['coerced']
    valid = (
        diag['finite']
        & (~diag['unsupported_type'])
        & (~diag['overflow'])
        & (~diag['underflow'])
        & (~diag['fractional'])
        & (~diag['out_of_range'])
        & y.isin([0.0, 1.0])
    )
    if not valid.all():
        raise ValueError('label must contain only 0 or 1')
    return y.astype(int)
