import datetime
from decimal import Decimal
import io
import numpy as np
import pandas as pd
import pytest

from threat_detection import schema
from threat_detection.ingestion import load_csv
from threat_detection.train import partition


def _valid_df() -> pd.DataFrame:
    return pd.DataFrame([
        {
            "dur": 0.25,
            "spkts": 10,
            "dpkts": 8,
            "sbytes": 1200,
            "dbytes": 900,
            "proto": "tcp",
            "service": "http",
            "state": "fin",
            "label": 0,
        },
        {
            "dur": 1.5,
            "spkts": 4,
            "dpkts": 2,
            "sbytes": 300,
            "dbytes": 120,
            "proto": "udp",
            "service": "dns",
            "state": "con",
            "label": 1,
        },
    ])


def _synthetic_fixture_rows(episodes: int = 10, rows_per_ep: int = 2) -> pd.DataFrame:
    rows = []
    for ep in range(episodes):
        for r in range(rows_per_ep):
            rows.append({
                "dur": 0.5 + 0.1 * r,
                "spkts": 2 + r,
                "dpkts": 1,
                "sbytes": 100 + 10 * r,
                "dbytes": 50,
                "proto": "tcp" if r == 0 else "udp",
                "service": "http" if r == 0 else "-",
                "state": "fin" if r == 0 else "con",
                "label": r % 2,
                "episode": f"ep-{ep:03d}",
            })
    return pd.DataFrame(rows)


@pytest.mark.parametrize("col", schema.NUMERIC)
@pytest.mark.parametrize("bad_val", [np.nan, None, "", "   ", "abc", float("inf"), float("-inf"), "inf", "-inf", -1])
def test_numeric_invalid_values_rejected(col, bad_val):
    df = _valid_df()
    df[col] = df[col].astype(object)
    df.loc[0, col] = bad_val
    with pytest.raises(ValueError):
        schema.features(df)


@pytest.mark.parametrize("col", schema.COUNT_COLUMNS)
def test_fractional_packet_and_byte_counts_rejected(col):
    df = _valid_df()
    df[col] = df[col].astype(float)
    df.loc[0, col] = 2.5
    with pytest.raises(ValueError, match="whole-number counts"):
        schema.features(df)


@pytest.mark.parametrize("bad_count", [
    "9007199254740992.5",
    "10.00000000000000001",
    "9007199254740992",
    2**53,
    float(2**53),
    "1e-400",
    "-1e-400",
    Decimal("10.00000000000000001"),
    True,
    False,
])
def test_exact_integer_count_validation_direct_df(bad_count):
    df = _valid_df()
    df["spkts"] = df["spkts"].astype(object)
    df.loc[0, "spkts"] = bad_count
    with pytest.raises(ValueError):
        schema.features(df)


@pytest.mark.parametrize("bad_token", [
    "9007199254740992.5",
    "10.00000000000000001",
    "9007199254740992",
    "1e-400",
    "-1e-400",
    "1e309",
    "-1e309",
    "true",
])
def test_exact_integer_count_validation_via_csv_ingestion(bad_token):
    csv_text = (
        "dur,spkts,dpkts,sbytes,dbytes,proto,service,state\n"
        f"0.5,{bad_token},1,100,50,tcp,http,fin\n"
    )
    frame = load_csv(io.StringIO(csv_text))
    with pytest.raises(ValueError):
        schema.features(frame)


@pytest.mark.parametrize("good_count,expected", [
    (0, 0.0),
    (10, 10.0),
    (10.0, 10.0),
    ("10", 10.0),
    ("10.0", 10.0),
    ("1e3", 1000.0),
    (9007199254740991, 9007199254740991.0),
    ("9007199254740991", 9007199254740991.0),
])
def test_valid_exact_integer_counts_accepted_df_and_csv(good_count, expected):
    df = _valid_df()
    df["spkts"] = df["spkts"].astype(object)
    df.loc[0, "spkts"] = good_count
    out = schema.features(df)
    assert out.loc[0, "spkts"] == expected

    csv_text = (
        "dur,spkts,dpkts,sbytes,dbytes,proto,service,state\n"
        f"0.5,{good_count},1,100,50,tcp,http,fin\n"
    )
    out_csv = schema.features(load_csv(io.StringIO(csv_text)))
    assert out_csv.loc[0, "spkts"] == expected


def test_valid_zero_and_fractional_dur_and_float_int_counts():
    df = pd.DataFrame([
        {
            "dur": 0.0,
            "spkts": 1.0,
            "dpkts": 0.0,
            "sbytes": 64.0,
            "dbytes": 0.0,
            "proto": "custom_proto",
            "service": "-",
            "state": "custom_state",
        },
        {
            "dur": 0.00256,
            "spkts": "4.0",
            "dpkts": 0,
            "sbytes": 256,
            "dbytes": 0,
            "proto": "TCP",
            "service": "HTTP",
            "state": "FIN",
        },
    ])
    out = schema.features(df)
    assert list(out.columns) == schema.FEATURES
    assert out.loc[0, "dur"] == 0.0
    assert out.loc[1, "dur"] == pytest.approx(0.00256)
    assert out.loc[1, "spkts"] == 4.0
    assert out.loc[0, "proto"] == "custom_proto"
    assert out.loc[0, "service"] == "-"


@pytest.mark.parametrize("col", schema.CATEGORICAL)
@pytest.mark.parametrize("bad_cat", [None, np.nan, "", "   ", "x" * 65])
def test_categorical_empty_whitespace_and_overlong_rejected(col, bad_cat):
    df = _valid_df()
    df[col] = df[col].astype(object)
    df.loc[0, col] = bad_cat
    with pytest.raises(ValueError):
        schema.features(df)


def test_categorical_exact_64_chars_allowed():
    df = _valid_df()
    df.loc[0, "proto"] = "p" * 64
    out = schema.features(df)
    assert len(out.loc[0, "proto"]) == 64


@pytest.mark.parametrize("bad_label", [
    -1,
    2,
    0.5,
    np.nan,
    "attack",
    True,
    False,
    "1.00000000000000001",
    "0.00000000000000001",
    "1e-400",
    "-1e-400",
    "1e309",
    2 + 3j,
    pd.Timestamp("2020-01-01"),
])
def test_invalid_binary_labels_rejected_direct_df(bad_label):
    df = _valid_df()
    df["label"] = df["label"].astype(object)
    df.loc[0, "label"] = bad_label
    with pytest.raises(ValueError):
        schema.labels(df)


@pytest.mark.parametrize("bad_label_tok", [
    "1.00000000000000001",
    "0.00000000000000001",
    "1e-400",
    "-1e-400",
    "9007199254740992",
    "true",
])
def test_invalid_binary_labels_rejected_via_csv_ingestion(bad_label_tok):
    csv_text = (
        "dur,spkts,dpkts,sbytes,dbytes,proto,service,state,label\n"
        f"0.5,2,1,100,50,tcp,http,fin,{bad_label_tok}\n"
    )
    frame = load_csv(io.StringIO(csv_text))
    with pytest.raises(ValueError):
        schema.labels(frame)


@pytest.mark.parametrize("good_label,expected", [
    (0, 0),
    (1, 1),
    (0.0, 0),
    (1.0, 1),
    ("0", 0),
    ("1", 1),
    ("0.0", 0),
    ("1.0", 1),
    ("1e0", 1),
])
def test_valid_exact_binary_labels_accepted(good_label, expected):
    df = _valid_df()
    df["label"] = df["label"].astype(object)
    df.loc[0, "label"] = good_label
    assert schema.labels(df).iloc[0] == expected


@pytest.mark.parametrize("bad_typed_val", [
    2 + 3j,
    np.complex128(2 + 3j),
    pd.Timestamp("2020-01-01"),
    np.datetime64("2020-01-01"),
    datetime.datetime(2020, 1, 1),
    pd.Timedelta("1s"),
    np.timedelta64(1, "s"),
    pd.NaT,
    True,
    False,
])
def test_unsupported_measurement_types_rejected_rev034(bad_typed_val):
    df = _valid_df()
    df["spkts"] = df["spkts"].astype(object)
    df.loc[0, "spkts"] = bad_typed_val
    with pytest.raises(ValueError):
        schema.features(df)


def test_unsupported_typed_columns_rejected_rev034():
    for col_series in [
        pd.Series([2 + 3j, 4 + 0j]),
        pd.Series(pd.to_datetime(["2020-01-01", "2020-01-02"])),
        pd.Series(pd.to_timedelta(["1s", "2s"])),
        pd.Series([True, False]),
    ]:
        df = _valid_df()
        df["dur"] = col_series
        with pytest.raises(ValueError):
            schema.features(df)


def test_overflow_and_underflow_numeric_validation_rev036_rev043():
    for bad_dur in ["1e309", "-1e309", "1e-400", "-1e-400"]:
        csv_text = (
            "dur,spkts,dpkts,sbytes,dbytes,proto,service,state\n"
            f"{bad_dur},2,1,100,50,tcp,http,fin\n"
        )
        frame = load_csv(io.StringIO(csv_text))
        with pytest.raises(ValueError):
            schema.features(frame)

        df_direct = _valid_df()
        df_direct["dur"] = df_direct["dur"].astype(object)
        df_direct.loc[0, "dur"] = bad_dur
        with pytest.raises(ValueError):
            schema.features(df_direct)

    # Exact zero and normal positive small durations remain preserved
    for ok_dur, exp in [(0, 0.0), ("0", 0.0), ("0.0", 0.0), (0.00256, 0.00256)]:
        csv_ok = (
            "dur,spkts,dpkts,sbytes,dbytes,proto,service,state\n"
            f"{ok_dur},2,1,100,50,tcp,http,fin\n"
        )
        assert schema.features(load_csv(io.StringIO(csv_ok))).loc[0, "dur"] == pytest.approx(exp)


def test_extended_precision_float_policy_rev042(monkeypatch):
    # Standard binary32 / binary64 floats remain valid
    df_f32 = _valid_df()
    df_f32["dur"] = df_f32["dur"].astype(np.float32)
    assert schema.features(df_f32)["dur"].dtype == np.float64

    # Platform-aware wider precision check
    has_wider_ld = np.finfo(np.longdouble).nmant > np.finfo(np.float64).nmant
    if has_wider_ld:
        df_ld = _valid_df()
        df_ld["spkts"] = pd.Series([np.longdouble("10.000000000000000001"), np.longdouble("4.0")], dtype=np.longdouble)
        with pytest.raises(ValueError, match="extended-precision"):
            schema.features(df_ld)

        df_lbl = _valid_df()
        df_lbl["label"] = df_lbl["label"].astype(object)
        df_lbl.loc[0, "label"] = np.longdouble("1.0000000000000000001")
        with pytest.raises(ValueError, match="unsupported"):
            schema.labels(df_lbl)

    # Verify precision-guard logic directly even on platforms where np.longdouble is 64-bit
    orig_fn = schema._exceeds_float64_precision
    monkeypatch.setattr(schema, "_exceeds_float64_precision", lambda dt: dt == np.longdouble or orig_fn(dt))
    df_hom = _valid_df()
    df_hom["dur"] = df_hom["dur"].astype(np.longdouble)
    with pytest.raises(ValueError, match="extended-precision"):
        schema.features(df_hom)

    df_mix = _valid_df()
    df_mix["spkts"] = df_mix["spkts"].astype(object)
    df_mix.loc[0, "spkts"] = np.longdouble("10.0")
    with pytest.raises(ValueError, match="extended-precision"):
        schema.features(df_mix)

    df_lbl_mix = _valid_df()
    df_lbl_mix["label"] = df_lbl_mix["label"].astype(object)
    df_lbl_mix.loc[0, "label"] = np.longdouble("1.0")
    with pytest.raises(ValueError, match="unsupported"):
        schema.labels(df_lbl_mix)


def test_unlabeled_inference_data_accepted_by_features():
    df = _valid_df().drop(columns=["label"])
    out = schema.features(df)
    assert len(out) == 2


def test_invalid_training_mode_rejected_rev004():
    df = _valid_df()
    df["episode"] = ["e1", "e2"]
    with pytest.raises(ValueError, match="Unsupported mode"):
        partition(df, mode="invalid_mode")


@pytest.mark.parametrize("bad_ep", [None, np.nan, "", "   "])
def test_blank_and_missing_episode_ids_rejected_direct_and_csv_rev031(bad_ep):
    df = _synthetic_fixture_rows(episodes=10, rows_per_ep=2)
    df.loc[0, "episode"] = bad_ep
    with pytest.raises(ValueError, match="episode"):
        partition(df, mode="synthetic")

    if isinstance(bad_ep, str):
        csv_text = df.to_csv(index=False)
        loaded = load_csv(io.StringIO(csv_text))
        with pytest.raises(ValueError, match="episode"):
            partition(loaded, mode="synthetic")

    with pytest.raises(ValueError, match="episode"):
        partition(df.drop(columns=["episode"]), mode="synthetic")


def test_schema_functions_do_not_mutate_input_dataframe():
    df = _valid_df().rename(columns={"dur": " DUR ", "proto": "Proto"})
    df["Proto"] = [" TCP ", " UDP "]
    snapshot = df.copy(deep=True)
    _ = schema.normalize(df)
    _ = schema.features(df)
    _ = schema.labels(df)
    pd.testing.assert_frame_equal(df, snapshot)
