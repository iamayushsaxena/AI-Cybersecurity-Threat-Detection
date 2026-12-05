"""Deterministic, row-local, versioned network-flow feature engineering (experimental v2 alongside baseline v1)."""
from __future__ import annotations

import numpy as np
import pandas as pd

from .schema import FEATURES, NUMERIC, features

BASELINE_FEATURE_VERSION = 'baseline_v1'
ENGINEERED_FEATURE_VERSION = 'engineered_v2'
SUPPORTED_FEATURE_VERSIONS = (BASELINE_FEATURE_VERSION, ENGINEERED_FEATURE_VERSION)

DERIVED_FEATURES = [
    'total_packets',
    'total_bytes',
    'source_packet_share',
    'source_byte_share',
    'source_bytes_per_packet',
    'destination_bytes_per_packet',
    'zero_duration',
    'log_packet_rate',
    'log_byte_rate',
]

ENGINEERED_NUMERIC = NUMERIC + DERIVED_FEATURES
ENGINEERED_FEATURES = FEATURES + DERIVED_FEATURES


def get_feature_names(version: str = BASELINE_FEATURE_VERSION) -> list[str]:
    """Return the ordered list of predictive feature names for a supported feature version."""
    if version == BASELINE_FEATURE_VERSION:
        return list(FEATURES)
    if version == ENGINEERED_FEATURE_VERSION:
        return list(ENGINEERED_FEATURES)
    raise ValueError(
        f'Unsupported feature version {version!r}; expected one of {SUPPORTED_FEATURE_VERSIONS}'
    )


def _stable_log1p_rate(numerator: np.ndarray, dur: np.ndarray) -> np.ndarray:
    """Compute ln(1 + numerator / dur) safely via logaddexp(0, ln(numerator) - ln(dur)).

    Convention: returns 0.0 when dur == 0 (or numerator == 0). This is a zero-duration
    feature representation fallback, not a claim that the physical rate was zero.
    """
    out = np.zeros_like(numerator, dtype=np.float64)
    pos_mask = (numerator > 0.0) & (dur > 0.0)
    if np.any(pos_mask):
        log_ratio = np.log(numerator[pos_mask]) - np.log(dur[pos_mask])
        out[pos_mask] = np.logaddexp(0.0, log_ratio)
    return out


def _masked_ratio(numerator: np.ndarray, denominator: np.ndarray) -> np.ndarray:
    """Compute numerator / denominator where denominator > 0.0, returning 0.0 otherwise."""
    out = np.zeros_like(numerator, dtype=np.float64)
    pos = denominator > 0.0
    if np.any(pos):
        out[pos] = numerator[pos] / denominator[pos]
    return out


def build_features(
    frame: pd.DataFrame,
    *,
    version: str = BASELINE_FEATURE_VERSION,
) -> pd.DataFrame:
    """Build deterministic, row-local predictive features without mutating caller DataFrames.

    Note: While single raw count columns obey `schema.MAX_EXACT_COUNT` (`2**53 - 1`),
    derived totals (`total_packets`, `total_bytes`) use binary64 floating-point arithmetic and
    may legitimately exceed `2**53 - 1` at extreme valid magnitudes.
    """
    if version not in SUPPORTED_FEATURE_VERSIONS:
        raise ValueError(
            f'Unsupported feature version {version!r}; expected one of {SUPPORTED_FEATURE_VERSIONS}'
        )

    base = features(frame)
    if version == BASELINE_FEATURE_VERSION:
        return base

    dur = base['dur'].to_numpy(dtype=np.float64, copy=False)
    spkts = base['spkts'].to_numpy(dtype=np.float64, copy=False)
    dpkts = base['dpkts'].to_numpy(dtype=np.float64, copy=False)
    sbytes = base['sbytes'].to_numpy(dtype=np.float64, copy=False)
    dbytes = base['dbytes'].to_numpy(dtype=np.float64, copy=False)

    total_packets = spkts + dpkts
    total_bytes = sbytes + dbytes
    source_packet_share = np.clip(_masked_ratio(spkts, total_packets), 0.0, 1.0)
    source_byte_share = np.clip(_masked_ratio(sbytes, total_bytes), 0.0, 1.0)
    source_bytes_per_packet = _masked_ratio(sbytes, spkts)
    destination_bytes_per_packet = _masked_ratio(dbytes, dpkts)
    zero_duration = (dur == 0.0).astype(np.int64)
    log_packet_rate = _stable_log1p_rate(total_packets, dur)
    log_byte_rate = _stable_log1p_rate(total_bytes, dur)

    derived_map = {
        'total_packets': total_packets,
        'total_bytes': total_bytes,
        'source_packet_share': source_packet_share,
        'source_byte_share': source_byte_share,
        'source_bytes_per_packet': source_bytes_per_packet,
        'destination_bytes_per_packet': destination_bytes_per_packet,
        'zero_duration': zero_duration,
        'log_packet_rate': log_packet_rate,
        'log_byte_rate': log_byte_rate,
    }
    for col_name, arr in derived_map.items():
        if not np.all(np.isfinite(arr)):
            raise ValueError(f'{col_name}: derived engineered feature produced non-finite value')

    out = base.copy()
    for col_name in DERIVED_FEATURES:
        out[col_name] = derived_map[col_name]
    return out
