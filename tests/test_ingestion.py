import io
import os
import subprocess
import sys
from pathlib import Path

import pandas as pd
import pytest

from threat_detection import schema
from threat_detection.ingestion import load_csv, read_raw_bytes, validate_csv_text
from threat_detection.simulate import generate
from threat_detection.train import train

VALID_ROW = "0.25,10,8,1200,900,tcp,-,fin\n"
VALID_HEADER = "dur,spkts,dpkts,sbytes,dbytes,proto,service,state\n"
VALID_CSV = VALID_HEADER + VALID_ROW


class _NonSeekableUpload:
    """Minimal Streamlit UploadedFile-compatible non-seekable binary stream."""

    def __init__(self, payload: bytes):
        self._buf = payload
        self._pos = 0
        self.closed = False

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            raise AssertionError("Unrestricted read() was called on bounded stream")
        chunk = self._buf[self._pos : self._pos + size]
        self._pos += len(chunk)
        return chunk


class _OversizedTrapStream:
    """Stream that fails if an unbounded read or oversized chunk read is attempted."""

    def __init__(self, total_bytes: int, max_allowed_chunk: int):
        self.total_bytes = total_bytes
        self.max_allowed_chunk = max_allowed_chunk
        self.pos = 0
        self.read_calls: list[int] = []

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0 or size > self.max_allowed_chunk:
            raise AssertionError(f"Unexpected read size {size}")
        self.read_calls.append(size)
        remaining = max(0, self.total_bytes - self.pos)
        take = min(size, remaining)
        self.pos += take
        return b"a" * take


def test_load_csv_path_and_str(tmp_path):
    csv_path = tmp_path / "sample.csv"
    csv_path.write_text(VALID_CSV, encoding="utf-8")
    df_path = load_csv(csv_path, required_columns=schema.FEATURES)
    df_str = load_csv(str(csv_path), required_columns=schema.FEATURES)
    pd.testing.assert_frame_equal(df_path, df_str)
    assert len(df_path) == 1
    assert df_path.loc[0, "service"] == "-"


def test_load_csv_bytesio_stringio_and_stream_contract():
    bio = io.BytesIO(VALID_CSV.encode("utf-8"))
    df_b = load_csv(bio, required_columns=schema.FEATURES)
    assert not bio.closed
    assert bio.tell() == len(VALID_CSV.encode("utf-8"))

    # Start reading from mid-stream after an ignored prefix line
    prefixed = "IGNORED_PREFIX\n" + VALID_CSV
    sio = io.StringIO(prefixed)
    sio.readline()
    df_s = load_csv(sio, required_columns=schema.FEATURES)
    assert not sio.closed
    pd.testing.assert_frame_equal(df_b, df_s)


def test_load_csv_non_seekable_streamlit_upload_and_unknown_categories():
    payload = (
        VALID_HEADER
        + "0.5,3,2,300,150,custom_proto,-,custom_state\n"
    ).encode("utf-8")
    upload = _NonSeekableUpload(payload)
    df = load_csv(upload, required_columns=schema.FEATURES)
    assert len(df) == 1
    assert df.loc[0, "proto"] == "custom_proto"
    assert df.loc[0, "service"] == "-"


def test_utf8_bom_lf_crlf_and_quoted_multiline():
    bom_crlf = (
        "\ufeffdur,spkts,dpkts,sbytes,dbytes,proto,service,state,note\r\n"
        '0.5,2,1,100,50,tcp,-,"fin","hello, world"\r\n'
        '1.0,4,2,200,100,udp,dns,"con","line1\nline2"\r\n'
    ).encode("utf-8")
    df = load_csv(io.BytesIO(bom_crlf), required_columns=schema.FEATURES)
    assert len(df) == 2
    assert df.loc[0, "note"] == "hello, world"
    assert df.loc[1, "note"] == "line1\nline2"


@pytest.mark.parametrize(
    "bad_bytes",
    [
        b"\xff\xfe\x00\x00invalid",
        b"dur,proto\n0.5,tc\x00p\n",
        b"",
        b"   \r\n  \n",
        b"dur,spkts,dpkts,sbytes,dbytes,proto,service,state\n",
    ],
)
def test_reject_invalid_encoding_nul_empty_and_header_only(bad_bytes):
    with pytest.raises(ValueError):
        load_csv(io.BytesIO(bad_bytes))


@pytest.mark.parametrize(
    "bad_csv",
    [
        "dur,proto,proto\n0.1,tcp,udp\n",
        "dur,Proto,proto\n0.1,tcp,udp\n",
        "dur, proto ,proto\n0.1,tcp,udp\n",
        "dur,,spkts\n0.1,1,2\n",
        "dur,spkts,dpkts\n0.1,2\n",
        "dur,spkts\n0.1,2,3\n",
        'dur,proto\n0.1,"unclosed\n',
        'dur,proto\n0.1,"bad"quote"\n',
        "dur,spkts\n0.1,2\n\n0.2,3\n",
        "dur,spkts\n0.1,2\n\n",
    ],
)
def test_reject_duplicate_headers_malformed_rows_quoting_and_blank_records(bad_csv):
    with pytest.raises(ValueError):
        load_csv(io.StringIO(bad_csv))


def test_missing_required_columns():
    csv_text = "dur,spkts,dpkts\n0.1,1,2\n"
    with pytest.raises(ValueError, match="Missing required columns"):
        load_csv(io.StringIO(csv_text), required_columns=schema.FEATURES)


def test_byte_and_row_limit_boundaries():
    exact_bytes = VALID_CSV.encode("utf-8")
    df_exact = load_csv(io.BytesIO(exact_bytes), max_bytes=len(exact_bytes), max_rows=1)
    assert len(df_exact) == 1

    with pytest.raises(ValueError, match="bytes"):
        load_csv(io.BytesIO(exact_bytes), max_bytes=len(exact_bytes) - 1)

    two_rows = VALID_CSV + VALID_ROW
    assert len(load_csv(io.StringIO(two_rows), max_rows=2)) == 2
    with pytest.raises(ValueError, match="rows"):
        load_csv(io.StringIO(two_rows), max_rows=1)


def test_text_stream_byte_limit_uses_utf8_bytes():
    # Multi-byte UTF-8 characters (é is 2 UTF-8 bytes)
    text = "dur,proto\n0.5," + ("é" * 20) + "\n"
    utf8_len = len(text.encode("utf-8"))
    assert len(text) < utf8_len
    assert len(load_csv(io.StringIO(text), max_bytes=utf8_len)) == 1
    with pytest.raises(ValueError, match="UTF-8 bytes"):
        load_csv(io.StringIO(text), max_bytes=utf8_len - 1)


def test_bounded_read_does_not_exhaust_oversized_stream():
    # 10 MB virtual stream with max_bytes=128 should stop after reading <= 129 bytes
    stream = _OversizedTrapStream(total_bytes=10 * 1024 * 1024, max_allowed_chunk=129)
    with pytest.raises(ValueError, match="bytes"):
        read_raw_bytes(stream, max_bytes=128)
    assert stream.pos <= 129
    assert len(stream.read_calls) >= 1


def test_validated_row_count_matches_parsed_dataframe():
    text = VALID_HEADER + (VALID_ROW * 5)
    norm_hdr = validate_csv_text(text, max_rows=5)
    df = load_csv(io.StringIO(text), max_rows=5)
    assert list(df.columns) == norm_hdr
    assert len(df) == 5


def test_simulated_parsed_row_count_mismatch_rejected_rev035(monkeypatch):
    import pandas as pd

    orig_read_csv = pd.read_csv

    def _truncated_read_csv(*args, **kwargs):
        full = orig_read_csv(*args, **kwargs)
        return full.iloc[:-1].copy()

    monkeypatch.setattr(pd, "read_csv", _truncated_read_csv)
    text = VALID_HEADER + (VALID_ROW * 3)
    with pytest.raises(ValueError, match="does not match validated record count"):
        load_csv(io.StringIO(text))


def test_leading_zero_category_id_and_literal_tokens_preserved_rev033():
    from threat_detection.schema import features, labels

    csv_text = (
        " DUR , spkts , dpkts , sbytes , dbytes , Proto , service , STATE , flow_id , id , episode , timestamp , label \n"
        "0.5,2,1,100,50,001,002,003,0007,0099,0042,2025-01-01T00:00:00Z,1\n"
    )
    frame = load_csv(io.StringIO(csv_text))
    assert frame.loc[0, "flow_id"] == "0007"
    assert frame.loc[0, "id"] == "0099"
    assert frame.loc[0, "episode"] == "0042"
    x = features(frame)
    y = labels(frame)
    assert x.loc[0, "proto"] == "001"
    assert x.loc[0, "service"] == "002"
    assert x.loc[0, "state"] == "003"
    assert y.iloc[0] == 1

    # Literal categorical strings remain preserved and lowercased/trimmed without coercion to NA or booleans
    csv_cats = (
        "dur,spkts,dpkts,sbytes,dbytes,proto,service,state\n"
        "0.1,1,1,10,10,-,na,NA\n"
        "0.2,1,1,10,10,001,none,null\n"
        "0.3,1,1,10,10,true,false,TRUE\n"
    )
    xc = features(load_csv(io.StringIO(csv_cats)))
    assert xc["proto"].tolist() == ["-", "001", "true"]
    assert xc["service"].tolist() == ["na", "none", "false"]
    assert xc["state"].tolist() == ["na", "null", "true"]


def test_cli_uses_shared_loader_and_allows_over_50k_rows(tmp_path):
    # 1. Duplicate-header CSV is rejected by train CLI before Pandas renames columns
    bad_csv = tmp_path / "dup.csv"
    bad_csv.write_text(
        "dur,spkts,dpkts,sbytes,dbytes,proto,service,state,proto,episode,label\n"
        "0.2,2,1,100,50,tcp,-,fin,udp,ep1,0\n",
        encoding="utf-8",
    )
    proc = subprocess.run(
        [sys.executable, "-m", "threat_detection.train", "--mode", "synthetic", "--train", str(bad_csv), "--model-dir", str(tmp_path / "m"), "--report-dir", str(tmp_path / "r")],
        capture_output=True,
        text=True,
    )
    assert proc.returncode != 0
    assert "Duplicate column names" in proc.stderr

    # 2. Detect CLI works on > 50,000 rows (proving dashboard row limit is not imposed on CLI)
    syn_df = generate(seed=42, episodes=30, rows_per_episode=20)
    train(syn_df, "synthetic", model_dir=tmp_path / "models", report_dir=tmp_path / "reports", trees=10)
    large_csv = tmp_path / "large_50005.csv"
    header = "dur,spkts,dpkts,sbytes,dbytes,proto,service,state\n"
    large_csv.write_text(header + ("0.25,5,4,500,400,tcp,http,fin\n" * 50_005), encoding="utf-8")
    out_csv = tmp_path / "preds.csv"
    proc2 = subprocess.run(
        [sys.executable, "-m", "threat_detection.detect", "--mode", "synthetic", "--input", str(large_csv), "--model-dir", str(tmp_path / "models"), "--out", str(out_csv)],
        capture_output=True,
        text=True,
    )
    assert proc2.returncode == 0, proc2.stderr
    assert "50005 records" in proc2.stdout


def test_app_bundled_sample_integration_and_malformed_rejection(tmp_path):
    """Exercise AppTest on TASK 008 dashboard bundled sample loading, legacy_v1 isolated scoring, and malformed rejection."""
    from streamlit.testing.v1 import AppTest

    repo_root = Path(__file__).resolve().parents[1]
    app_src = (repo_root / "app.py").read_text(encoding="utf-8")
    dash_src = (repo_root / "threat_detection" / "dashboard.py").read_text(encoding="utf-8")
    assert "pd.read_csv" not in app_src
    assert "load_csv(" in dash_src and "pd.read_csv" not in dash_src
    assert "MAX_UPLOAD_BYTES=10*1024*1024" in dash_src.replace(" ", "")
    assert "MAX_UPLOAD_ROWS=50_000" in dash_src.replace(" ", "")

    # Copy isolated app workspace with a trained legacy synthetic model so AppTest exercises bundled sample loading
    syn_df = generate(seed=42, episodes=30, rows_per_episode=20)
    train(syn_df, "synthetic", model_dir=tmp_path / "models", report_dir=tmp_path / "reports", trees=10)
    (tmp_path / "app.py").write_text(app_src, encoding="utf-8")
    (tmp_path / "data" / "sample").mkdir(parents=True)
    demo_bytes = (repo_root / "data" / "sample" / "demo_flows.csv").read_bytes()
    (tmp_path / "data" / "sample" / "demo_flows.csv").write_bytes(demo_bytes)

    orig_cwd = os.getcwd()
    try:
        os.chdir(tmp_path)
        at = AppTest.from_file(tmp_path / "app.py", default_timeout=30).run()
        assert not at.exception
        at.sidebar.selectbox(key="selected_profile").set_value("legacy_v1").run()
        at.sidebar.radio(key="selected_section").set_value("Analyze Traffic").run()
        at.button(key="run_analyze_traffic_btn").click().run(timeout=30)
        assert not at.exception
        at.sidebar.radio(key="selected_section").set_value("Security Overview").run()
        metrics = dict((m.label, m.value) for m in at.metric)
        assert metrics["Total Flows"] == "200"

        # Verify malformed sample CSV in the shared loader path produces a clean dashboard error
        (tmp_path / "data" / "sample" / "demo_flows.csv").write_text(
            "dur,spkts,dpkts,sbytes,dbytes,proto,service,state,proto\n"
            "0.2,2,1,100,50,tcp,-,fin,udp\n",
            encoding="utf-8",
        )
        at_bad = AppTest.from_file(tmp_path / "app.py", default_timeout=30).run()
        assert not at_bad.exception
        assert any("Duplicate column names" in e.value for e in [*at_bad.error, *at_bad.sidebar.error])
    finally:
        os.chdir(orig_cwd)


def test_rev047_load_csv_selected_columns_projects_cleanly_while_validating_all_columns():
    csv_text = (
        "id,DUR,Proto,extra_unselected,label\n"
        "1,0.5,TCP,foo,0\n"
        "2,1.5,udp,bar,1\n"
    )
    projected = load_csv(io.StringIO(csv_text), selected_columns=["proto", "dur", "label"])
    assert list(projected.columns) == ["proto", "dur", "label"]
    assert len(projected) == 2
    assert projected["dur"].tolist() == ["0.5", "1.5"]

    # Duplicate header in an UNSELECTED column must still be rejected
    dup_unselected = (
        "id,dur,proto,unused,unused,label\n"
        "1,0.5,tcp,a,b,0\n"
    )
    with pytest.raises(ValueError, match="Duplicate column names"):
        load_csv(io.StringIO(dup_unselected), selected_columns=["dur", "proto", "label"])

    # Malformed column count in an UNSELECTED row must still be rejected
    bad_row_unselected = (
        "id,dur,proto,extra,label\n"
        "1,0.5,tcp,a,0\n"
        "2,1.5,udp,b\n"
    )
    with pytest.raises(ValueError, match="expected 5 columns, got 4"):
        load_csv(io.StringIO(bad_row_unselected), selected_columns=["dur", "label"])


def test_rev005_train_protects_historical_reports_and_app_discovers_legacy_reports(tmp_path):
    from threat_detection.train import _REPO_ROOT

    syn_df = generate(seed=42, episodes=30, rows_per_episode=20)
    with pytest.raises(ValueError, match="protected"):
        train(syn_df, "synthetic", model_dir=tmp_path / "m", report_dir=_REPO_ROOT / "reports", trees=10)
    with pytest.raises(ValueError, match="protected"):
        train(
            syn_df,
            "synthetic",
            model_dir=tmp_path / "m",
            report_dir=_REPO_ROOT / "outputs" / "review",
            trees=10,
        )
    # Bypass via model_dir targeting protected folders also blocked (REV-049)
    with pytest.raises(ValueError, match="protected"):
        train(syn_df, "synthetic", model_dir=_REPO_ROOT / "reports", report_dir=tmp_path / "r", trees=10)
    with pytest.raises(ValueError, match="protected"):
        train(
            syn_df,
            "synthetic",
            model_dir=_REPO_ROOT / "outputs" / "experiments" / "synthetic",
            report_dir=tmp_path / "r",
            trees=10,
        )

    from streamlit.testing.v1 import AppTest

    repo_root = Path(__file__).resolve().parent.parent
    app_src = (repo_root / "app.py").read_text(encoding="utf-8")
    train(
        syn_df,
        "synthetic",
        model_dir=tmp_path / "models",
        report_dir=tmp_path / "outputs" / "experiments" / "legacy",
        trees=10,
    )
    (tmp_path / "app.py").write_text(app_src, encoding="utf-8")
    (tmp_path / "data" / "sample").mkdir(parents=True)
    (tmp_path / "data" / "sample" / "demo_flows.csv").write_bytes(
        (repo_root / "data" / "sample" / "demo_flows.csv").read_bytes()
    )
    orig_cwd = os.getcwd()
    try:
        os.chdir(tmp_path)
        at = AppTest.from_file(tmp_path / "app.py", default_timeout=30).run()
        assert not at.exception
        # Held-out evaluation tab should read the run-matched legacy report without mismatched-run warning
        assert not any("another model run" in w.value for w in at.warning)
    finally:
        os.chdir(orig_cwd)
