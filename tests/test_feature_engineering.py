import math
import numpy as np
import pandas as pd
import pytest

from threat_detection import schema
from threat_detection.data_quality import (
    deterministic_error_bound,
    deterministic_error_bound_for_features,
)
from threat_detection.feature_engineering import (
    BASELINE_FEATURE_VERSION,
    DERIVED_FEATURES,
    ENGINEERED_FEATURE_VERSION,
    ENGINEERED_FEATURES,
    build_features,
    get_feature_names,
)


def _sample_flows() -> pd.DataFrame:
    return pd.DataFrame(
        [
            {
                "dur": 2.0,
                "spkts": 100,
                "dpkts": 40,
                "sbytes": 12000,
                "dbytes": 4000,
                "proto": "TCP",
                "service": "HTTP",
                "state": "FIN",
                "label": 1,
                "flow_id": "flw-1",
                "episode": "ep-1",
                "scenario": "bulk",
                "timestamp": "2025-01-01T00:00:00Z",
            },
            {
                "dur": 0.0,
                "spkts": 1,
                "dpkts": 0,
                "sbytes": 64,
                "dbytes": 0,
                "proto": "udp",
                "service": "-",
                "state": "INT",
                "label": 0,
                "flow_id": "flw-2",
                "episode": "ep-2",
                "scenario": "normal",
                "timestamp": "2025-01-01T00:00:05Z",
            },
        ],
        index=[10, 25],
    )


def test_version_contract_and_baseline_equivalence():
    df = _sample_flows()
    assert get_feature_names(BASELINE_FEATURE_VERSION) == schema.FEATURES
    assert get_feature_names(ENGINEERED_FEATURE_VERSION) == ENGINEERED_FEATURES
    assert len(ENGINEERED_FEATURES) == 17
    assert len(DERIVED_FEATURES) == 9

    base = build_features(df, version=BASELINE_FEATURE_VERSION)
    pd.testing.assert_frame_equal(base, schema.features(df))

    eng = build_features(df, version=ENGINEERED_FEATURE_VERSION)
    assert list(eng.columns) == ENGINEERED_FEATURES
    for col in DERIVED_FEATURES:
        assert col in eng.columns


def test_unsupported_version_and_invalid_inputs_rejected():
    df = _sample_flows()
    with pytest.raises(ValueError, match="Unsupported feature version"):
        build_features(df, version="v999")

    with pytest.raises(ValueError, match="Missing feature columns"):
        build_features(df.drop(columns=["proto"]), version=ENGINEERED_FEATURE_VERSION)

    for col, bad in [("dur", -1), ("spkts", 1.5), ("dur", "1e-400"), ("spkts", schema.MAX_EXACT_COUNT + 1)]:
        bad_df = df.copy()
        bad_df[col] = bad_df[col].astype(object)
        bad_df.loc[10, col] = bad
        with pytest.raises(ValueError):
            build_features(bad_df, version=ENGINEERED_FEATURE_VERSION)


def test_non_mutation_index_determinism_label_metadata_and_row_locality():
    df = _sample_flows()
    snapshot = df.copy(deep=True)

    eng1 = build_features(df, version=ENGINEERED_FEATURE_VERSION)
    eng2 = build_features(df, version=ENGINEERED_FEATURE_VERSION)
    pd.testing.assert_frame_equal(df, snapshot)
    pd.testing.assert_frame_equal(eng1, eng2)
    assert eng1.index.tolist() == [10, 25]

    # Independent of labels & metadata
    stripped = df.drop(columns=["label", "flow_id", "episode", "scenario", "timestamp"])
    pd.testing.assert_frame_equal(build_features(stripped, version=ENGINEERED_FEATURE_VERSION), eng1)

    flipped = df.copy()
    flipped["label"] = [0, 1]
    flipped["flow_id"] = ["other-a", "other-b"]
    pd.testing.assert_frame_equal(build_features(flipped, version=ENGINEERED_FEATURE_VERSION), eng1)

    # Row-local equivalence
    row0_only = build_features(df.iloc[[0]], version=ENGINEERED_FEATURE_VERSION)
    row1_only = build_features(df.iloc[[1]], version=ENGINEERED_FEATURE_VERSION)
    pd.testing.assert_frame_equal(row0_only, eng1.iloc[[0]])
    pd.testing.assert_frame_equal(row1_only, eng1.iloc[[1]])


def test_hand_calculable_fixture_exact_formulas():
    df = _sample_flows().iloc[[0]]
    out = build_features(df, version=ENGINEERED_FEATURE_VERSION).iloc[0]

    assert out["total_packets"] == pytest.approx(140.0)
    assert out["total_bytes"] == pytest.approx(16000.0)
    assert out["source_packet_share"] == pytest.approx(100.0 / 140.0)
    assert out["source_byte_share"] == pytest.approx(0.75)
    assert out["source_bytes_per_packet"] == pytest.approx(120.0)
    assert out["destination_bytes_per_packet"] == pytest.approx(100.0)
    assert out["zero_duration"] == 0
    assert out["log_packet_rate"] == pytest.approx(math.log(71.0))
    assert out["log_byte_rate"] == pytest.approx(math.log(8001.0))


@pytest.mark.parametrize("case,row,expected", [
    (
        "zero_packet_and_byte_totals",
        {"dur": 1.0, "spkts": 0, "dpkts": 0, "sbytes": 0, "dbytes": 0, "proto": "tcp", "service": "-", "state": "int"},
        {"total_packets": 0.0, "total_bytes": 0.0, "source_packet_share": 0.0, "source_byte_share": 0.0, "source_bytes_per_packet": 0.0, "destination_bytes_per_packet": 0.0, "zero_duration": 0, "log_packet_rate": 0.0, "log_byte_rate": 0.0},
    ),
    (
        "zero_source_packets_only",
        {"dur": 2.0, "spkts": 0, "dpkts": 5, "sbytes": 0, "dbytes": 500, "proto": "udp", "service": "dns", "state": "con"},
        {"total_packets": 5.0, "total_bytes": 500.0, "source_packet_share": 0.0, "source_byte_share": 0.0, "source_bytes_per_packet": 0.0, "destination_bytes_per_packet": 100.0, "zero_duration": 0, "log_packet_rate": math.log(3.5), "log_byte_rate": math.log(251.0)},
    ),
    (
        "zero_dest_packets_only",
        {"dur": 2.0, "spkts": 4, "dpkts": 0, "sbytes": 400, "dbytes": 0, "proto": "tcp", "service": "-", "state": "req"},
        {"total_packets": 4.0, "total_bytes": 400.0, "source_packet_share": 1.0, "source_byte_share": 1.0, "source_bytes_per_packet": 100.0, "destination_bytes_per_packet": 0.0, "zero_duration": 0, "log_packet_rate": math.log(3.0), "log_byte_rate": math.log(201.0)},
    ),
    (
        "zero_duration",
        {"dur": 0.0, "spkts": 10, "dpkts": 5, "sbytes": 1000, "dbytes": 500, "proto": "tcp", "service": "-", "state": "fin"},
        {"total_packets": 15.0, "total_bytes": 1500.0, "source_packet_share": 10.0 / 15.0, "source_byte_share": 1000.0 / 1500.0, "source_bytes_per_packet": 100.0, "destination_bytes_per_packet": 100.0, "zero_duration": 1, "log_packet_rate": 0.0, "log_byte_rate": 0.0},
    ),
])
def test_zero_denominator_and_zero_duration_cases(case, row, expected):
    df = pd.DataFrame([row])
    out = build_features(df, version=ENGINEERED_FEATURE_VERSION).iloc[0]
    for k, v in expected.items():
        assert out[k] == pytest.approx(v), f"{case} mismatch on {k}"


def test_extreme_small_duration_and_max_counts_remain_finite():
    tiny_dur = float(np.nextafter(0.0, 1.0))  # ~5e-324, smallest subnormal positive float64
    max_c = schema.MAX_EXACT_COUNT
    df = pd.DataFrame([
        {
            "dur": tiny_dur,
            "spkts": max_c,
            "dpkts": max_c,
            "sbytes": max_c,
            "dbytes": max_c,
            "proto": "tcp",
            "service": "-",
            "state": "fin",
        }
    ])
    out = build_features(df, version=ENGINEERED_FEATURE_VERSION)
    num_vals = out.drop(columns=schema.CATEGORICAL).to_numpy(dtype=np.float64)
    assert np.all(np.isfinite(num_vals))
    assert not np.any(np.isnan(num_vals))
    assert 0.0 <= float(out.loc[0, "source_packet_share"]) <= 1.0
    assert 0.0 <= float(out.loc[0, "source_byte_share"]) <= 1.0
    assert int(out.loc[0, "zero_duration"]) == 0
    assert float(out.loc[0, "total_packets"]) > float(schema.MAX_EXACT_COUNT)


def test_baseline_and_engineered_identical_feature_ambiguity_invariance():
    g1 = {"dur": 0.5, "spkts": 2, "dpkts": 1, "sbytes": 100, "dbytes": 50, "proto": "tcp", "service": "-", "state": "fin"}
    g2 = {"dur": 1.5, "spkts": 10, "dpkts": 5, "sbytes": 900, "dbytes": 300, "proto": "udp", "service": "dns", "state": "con"}
    df = pd.DataFrame([
        {**g1, "label": 0},
        {**g1, "label": 0},
        {**g1, "label": 1},
        {**g2, "label": 1},
        {**g2, "label": 0},
    ])
    x_base = build_features(df, version=BASELINE_FEATURE_VERSION)
    x_eng = build_features(df, version=ENGINEERED_FEATURE_VERSION)
    y = schema.labels(df)

    b8_legacy = deterministic_error_bound(df)
    b8 = deterministic_error_bound_for_features(x_base, y, feature_columns=x_base.columns, representation_label=BASELINE_FEATURE_VERSION)
    b17 = deterministic_error_bound_for_features(x_eng, y, feature_columns=x_eng.columns, representation_label=ENGINEERED_FEATURE_VERSION)

    assert b8["feature_count"] == 8
    assert b17["feature_count"] == 17
    for key in ("rows_analyzed", "unique_feature_groups", "conflicting_groups", "rows_affected", "minimum_unavoidable_errors"):
        assert b8_legacy[key] == b8[key] == b17[key]
