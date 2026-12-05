import hashlib
import json
from pathlib import Path
import numpy as np
import pandas as pd
import pytest

from threat_detection.data_quality import (
    audit_categorical_columns,
    audit_dataset,
    audit_duplicates_and_conflicts,
    audit_numeric_columns,
    deterministic_error_bound,
    deterministic_error_bound_for_features,
    inspect_unsw_quality_report,
    verify_project_interpreter,
    verify_unsw_acquisition,
)


def _valid_labeled_df() -> pd.DataFrame:
    return pd.DataFrame([
        {"dur": 0.5, "spkts": 2, "dpkts": 1, "sbytes": 100, "dbytes": 50, "proto": "tcp", "service": "-", "state": "fin", "label": 0},
        {"dur": 1.0, "spkts": 4, "dpkts": 2, "sbytes": 400, "dbytes": 200, "proto": "udp", "service": "dns", "state": "con", "label": 1},
    ])


def test_numeric_audit_separates_missing_parse_failure_non_finite_negative_and_fractional():
    df = pd.DataFrame({
        "dur": [0.5, np.nan, "bad_num", float("inf"), -0.2, "  "],
        "spkts": [2, np.nan, "abc", "-inf", -1.5, 2.5],
        "dpkts": [1, 1, 1, "nan", 1, 1],
        "sbytes": [100, 100, 100, 100, 100, 100],
        "dbytes": [50, 50, 50, 50, 50, 50],
    })
    res = audit_numeric_columns(df)

    # dur is continuous and must be excluded from fractional_counts
    assert "dur" not in res["fractional_counts"]
    assert res["fractional_counts_excluded"] == ["dur"]

    assert res["missing_values"]["dur"] == 1
    assert res["whitespace_only_values"]["dur"] == 1
    assert res["numerical_parsing_failures"]["dur"] == 1
    assert res["non_finite_numeric"]["dur"] == 1
    assert res["negative_numeric"]["dur"] == 1

    # spkts: nan (missing), 'abc' (parse failure), '-inf' (non-finite), -1.5 (negative AND fractional), 2.5 (fractional)
    assert res["missing_values"]["spkts"] == 1
    assert res["numerical_parsing_failures"]["spkts"] == 1
    assert res["non_finite_numeric"]["spkts"] == 1
    assert res["negative_numeric"]["spkts"] == 1
    assert res["fractional_counts"]["spkts"] == 2  # finite-only: -1.5 and 2.5; inf/nan excluded

    # dpkts: literal 'nan' classified as non-finite, not missing or fractional
    assert res["non_finite_numeric"]["dpkts"] == 1
    assert res["fractional_counts"]["dpkts"] == 0


def test_overflow_underflow_precision_and_unsupported_type_diagnostics_rev030_034_036():
    df = pd.DataFrame({
        "dur": ["1e309", "-1e309", "inf", "NaN", "abc", "-1e-400", "1e-400"],
        "spkts": ["9007199254740992.5", "9007199254740992", "10.00000000000000001", 2 + 3j, pd.Timestamp("2020-01-01"), True, "1e-400"],
        "dpkts": [1, 1, 1, 1, 1, 1, 1],
        "sbytes": [100, 100, 100, 100, 100, 100, 100],
        "dbytes": [50, 50, 50, 50, 50, 50, 50],
    })
    res = audit_numeric_columns(df)
    assert res["numeric_overflow"]["dur"] == 2
    assert res["non_finite_numeric"]["dur"] == 2
    assert res["numerical_parsing_failures"]["dur"] == 1
    assert res["negative_numeric"]["dur"] == 2  # -1e309 (overflow neg) & -1e-400 (underflow neg)
    assert res["numeric_underflow"]["dur"] == 2

    assert res["fractional_counts"]["spkts"] == 3  # 9007199254740992.5, 10.0000...1, 1e-400
    assert res["out_of_range_counts"]["spkts"] == 2  # 9007199254740992.5, 9007199254740992
    assert res["unsupported_type_values"]["spkts"] == 3  # 2+3j, Timestamp, True
    assert res["numeric_underflow"]["spkts"] == 1  # 1e-400


def test_categorical_audit_counts():
    df = pd.DataFrame({
        "proto": ["tcp", None, "  "],
        "service": ["-", "http", "s" * 65],
        "state": ["fin", "con", "int"],
    })
    cat = audit_categorical_columns(df)
    assert cat["missing_values"]["proto"] == 1
    assert cat["whitespace_only_values"]["proto"] == 1
    assert cat["empty_categorical"]["proto"] == 2
    assert cat["overlong_categorical"]["service"] == 1


def test_duplicate_definitions_and_explicit_id_exclusion():
    # Row 0 & 1: identical across all columns except id -> NOT complete-row duplicate, YES ID-excluded duplicate
    # Row 2: exact complete duplicate of Row 1
    # Row 3: differs only in timestamp -> NOT ID-excluded duplicate, YES metadata-excluded duplicate & repeated feature combo
    base = {"dur": 0.5, "spkts": 2, "dpkts": 1, "sbytes": 100, "dbytes": 50, "proto": "tcp", "service": "-", "state": "fin", "label": 0}
    df = pd.DataFrame([
        {**base, "id": 1, "timestamp": "2025-01-01T00:00:00Z"},
        {**base, "id": 2, "timestamp": "2025-01-01T00:00:00Z"},
        {**base, "id": 2, "timestamp": "2025-01-01T00:00:00Z"},
        {**base, "id": 3, "timestamp": "2025-01-01T00:05:00Z"},
    ])
    res = audit_duplicates_and_conflicts(df, id_columns=("id", "flow_id"))
    assert res["excluded_id_columns"] == ["id"]
    assert res["complete_row_duplicates"] == 1
    assert res["repeated_record_content_excluding_ids"] == 2
    assert res["repeated_record_content_excluding_metadata"] == 3
    assert res["unique_normalized_feature_combinations"] == 1
    assert res["excess_repeated_feature_rows"] == 3
    assert res["feature_groups_appearing_more_than_once"] == 1


def test_deterministic_error_bound_hand_calculable_fixture():
    # Group 1 (tcp): 3 label=0, 2 label=1 -> min(3, 2) = 2 unavoidable errors, 5 rows affected
    # Group 2 (udp): 1 label=0, 4 label=1 -> min(1, 4) = 1 unavoidable error, 5 rows affected
    # Group 3 (icmp): 2 label=0, 0 label=1 -> min(2, 0) = 0 errors
    g1 = {"dur": 0.5, "spkts": 2, "dpkts": 1, "sbytes": 100, "dbytes": 50, "proto": "tcp", "service": "-", "state": "fin"}
    g2 = {"dur": 1.0, "spkts": 4, "dpkts": 2, "sbytes": 400, "dbytes": 200, "proto": "udp", "service": "dns", "state": "con"}
    g3 = {"dur": 2.0, "spkts": 1, "dpkts": 0, "sbytes": 60, "dbytes": 0, "proto": "icmp", "service": "-", "state": "int"}
    rows = (
        [{**g1, "label": 0}] * 3
        + [{**g1, "label": 1}] * 2
        + [{**g2, "label": 0}] * 1
        + [{**g2, "label": 1}] * 4
        + [{**g3, "label": 0}] * 2
    )
    df = pd.DataFrame(rows)
    b = deterministic_error_bound(df)
    assert b["rows_analyzed"] == 12
    assert b["unique_feature_groups"] == 3
    assert b["conflicting_groups"] == 2
    assert b["rows_affected"] == 10
    assert b["minimum_unavoidable_errors"] == 3
    assert b["minimum_error_fraction"] == pytest.approx(3 / 12)
    assert b["empirical_max_deterministic_accuracy"] == pytest.approx(9 / 12)

    # Default audit_dataset omits deterministic error bound unless explicitly requested (REV-032)
    default_audit = audit_dataset(df, require_labels=True)
    assert default_audit["deterministic_error_bound"]["status"] == "NOT REQUESTED"
    assert "minimum_unavoidable_errors" not in default_audit["deterministic_error_bound"]

    optin_audit = audit_dataset(df, require_labels=True, include_error_bound=True)
    assert optin_audit["deterministic_error_bound"]["status"] == "VALID"
    assert optin_audit["deterministic_error_bound"]["minimum_unavoidable_errors"] == 3


def test_unlabeled_missing_feature_and_invalid_label_audits():
    valid = _valid_labeled_df()
    # 1. Unlabeled (even with include_error_bound=True remains NOT APPLICABLE)
    unlabeled_res = audit_dataset(valid.drop(columns=["label"]), require_labels=False, include_error_bound=True)
    assert unlabeled_res["validation_status"] == "PASS"
    assert unlabeled_res["label_audit"]["status"] == "NOT APPLICABLE"
    assert unlabeled_res["deterministic_error_bound"]["status"] == "NOT APPLICABLE"
    assert unlabeled_res["duplicates_and_conflicts"]["conflict_status"] == "NOT APPLICABLE"

    # 2. Missing feature
    missing_feat_res = audit_dataset(valid.drop(columns=["proto"]), require_labels=True, include_error_bound=True)
    assert missing_feat_res["validation_status"] == "FAIL"
    assert missing_feat_res["missing_required_columns"] == ["proto"]
    assert missing_feat_res["duplicates_and_conflicts"]["conflict_status"] == "UNAVAILABLE_INVALID_FEATURES"
    assert missing_feat_res["deterministic_error_bound"]["status"] == "UNAVAILABLE_INVALID_OR_UNLABELED_DATA"

    # 3. Invalid high-precision label rejected consistently with schema.labels()
    bad_lbl = valid.copy()
    bad_lbl["label"] = bad_lbl["label"].astype(object)
    bad_lbl.loc[0, "label"] = "1.00000000000000001"
    bad_lbl_res = audit_dataset(bad_lbl, require_labels=True, include_error_bound=True)
    assert bad_lbl_res["validation_status"] == "FAIL"
    assert bad_lbl_res["label_audit"]["status"] == "FAIL"
    assert bad_lbl_res["duplicates_and_conflicts"]["conflict_status"] == "UNAVAILABLE_INVALID_LABELS"
    assert bad_lbl_res["deterministic_error_bound"]["status"] == "UNAVAILABLE_INVALID_OR_UNLABELED_DATA"


def test_verify_unsw_acquisition_graceful_failure_modes_and_valid_fixture_rev038(tmp_path: Path):
    # Create valid synthetic UNSW-shaped CSV fixtures under isolated tmp_path
    raw_dir = tmp_path / "data" / "raw"
    raw_dir.mkdir(parents=True)
    stale_dir = tmp_path / "reports" / "data_quality"
    stale_dir.mkdir(parents=True)
    (stale_dir / "unsw_quality.json").write_text('{"historical": true}', encoding="utf-8")

    tr_csv = raw_dir / "UNSW_NB15_training-set.csv"
    te_csv = raw_dir / "UNSW_NB15_testing-set.csv"
    tr_content = (
        "id,dur,spkts,dpkts,sbytes,dbytes,proto,service,state,label\n"
        "1,0.5,2,1,100,50,tcp,http,fin,0\n"
        "2,1.0,4,2,400,200,udp,dns,con,1\n"
    ).encode("utf-8-sig")
    te_content = (
        "id,dur,spkts,dpkts,sbytes,dbytes,proto,service,state,label\n"
        "1,0.2,1,1,60,60,tcp,-,int,0\n"
    ).encode("utf-8-sig")
    tr_csv.write_bytes(tr_content)
    te_csv.write_bytes(te_content)

    manifest_rel = "data/raw/unsw_acquisition_manifest.json"
    manifest_file = tmp_path / manifest_rel

    def _base_manifest() -> dict:
        return {
            "actual_mirror_source": "https://huggingface.co/datasets/Mireu-Lab/UNSW-NB15/tree/main",
            "source_revision": "test-rev",
            "provenance_statement": "Test fixture manifest.",
            "files": {
                "training": {
                    "local_mapped_filename": "data/raw/UNSW_NB15_training-set.csv",
                    "expected_sha256": hashlib.sha256(tr_content).hexdigest().upper(),
                    "recorded_size_bytes": len(tr_content),
                    "expected_rows": 2,
                    "expected_columns": 10,
                },
                "testing": {
                    "local_mapped_filename": "data/raw/UNSW_NB15_testing-set.csv",
                    "expected_sha256": hashlib.sha256(te_content).hexdigest().upper(),
                    "recorded_size_bytes": len(te_content),
                    "expected_rows": 1,
                    "expected_columns": 10,
                },
            },
        }

    # 1. Missing manifest -> graceful failure + stale artifact disclosure
    res_missing = verify_unsw_acquisition(tmp_path, manifest_rel)
    assert res_missing["available"] is False
    assert "Missing acquisition manifest" in res_missing["reason"]
    assert "reports/data_quality/unsw_quality.json" in res_missing["stale_prior_artifacts"]
    assert res_missing["stale_notice"] is not None

    # 2. Malformed JSON -> graceful failure
    manifest_file.write_text("{bad json", encoding="utf-8")
    res_bad_json = verify_unsw_acquisition(tmp_path, manifest_rel)
    assert res_bad_json["available"] is False
    assert "Malformed acquisition manifest JSON" in res_bad_json["reason"]

    # 3. Missing expected checksum key -> graceful failure
    bad_m = _base_manifest()
    del bad_m["files"]["training"]["expected_sha256"]
    manifest_file.write_text(json.dumps(bad_m), encoding="utf-8")
    res_missing_sha = verify_unsw_acquisition(tmp_path, manifest_rel)
    assert res_missing_sha["available"] is False
    assert "expected_sha256" in res_missing_sha["reason"]

    # 4. Incorrect expected checksum -> graceful failure
    bad_sha_m = _base_manifest()
    bad_sha_m["files"]["testing"]["expected_sha256"] = "0" * 64
    manifest_file.write_text(json.dumps(bad_sha_m), encoding="utf-8")
    res_wrong_sha = verify_unsw_acquisition(tmp_path, manifest_rel)
    assert res_wrong_sha["available"] is False
    assert "SHA-256 mismatch" in res_wrong_sha["reason"]

    # 5. Row count mismatch -> graceful failure
    bad_rows_m = _base_manifest()
    bad_rows_m["files"]["training"]["expected_rows"] = 999
    manifest_file.write_text(json.dumps(bad_rows_m), encoding="utf-8")
    res_bad_rows = verify_unsw_acquisition(tmp_path, manifest_rel)
    assert res_bad_rows["available"] is False
    assert "Row-count mismatch" in res_bad_rows["reason"]

    # 6. Valid manifest with matching files -> success
    manifest_file.write_text(json.dumps(_base_manifest()), encoding="utf-8")
    res_ok = verify_unsw_acquisition(tmp_path, manifest_rel)
    assert res_ok["available"] is True
    assert res_ok["files"]["training"]["sha256_match"] is True
    assert res_ok["files"]["testing"]["actual_rows"] == 1


def test_verify_unsw_acquisition_nul_traversal_and_oserror_rev044(tmp_path: Path, monkeypatch):
    raw_dir = tmp_path / "data" / "raw"
    raw_dir.mkdir(parents=True)
    tr_bytes = b"id,dur,spkts,dpkts,sbytes,dbytes,proto,service,state,label\n1,0.5,2,1,100,50,tcp,http,fin,0\n"
    (raw_dir / "UNSW_NB15_training-set.csv").write_bytes(tr_bytes)
    (raw_dir / "UNSW_NB15_testing-set.csv").write_bytes(tr_bytes)
    manifest_rel = "data/raw/unsw_acquisition_manifest.json"
    mfile = tmp_path / manifest_rel

    def _mk_manifest(tr_path_val: str) -> dict:
        return {
            "actual_mirror_source": "https://huggingface.co/datasets/Mireu-Lab/UNSW-NB15/tree/main",
            "source_revision": "test-rev",
            "provenance_statement": "Test fixture provenance.",
            "files": {
                "training": {
                    "local_mapped_filename": tr_path_val,
                    "expected_sha256": hashlib.sha256(tr_bytes).hexdigest().upper(),
                    "recorded_size_bytes": len(tr_bytes),
                    "expected_rows": 1,
                    "expected_columns": 10,
                },
                "testing": {
                    "local_mapped_filename": "data/raw/UNSW_NB15_testing-set.csv",
                    "expected_sha256": hashlib.sha256(tr_bytes).hexdigest().upper(),
                    "recorded_size_bytes": len(tr_bytes),
                    "expected_rows": 1,
                    "expected_columns": 10,
                },
            },
        }

    # 1. Embedded NUL in local_mapped_filename and manifest path
    mfile.write_text(json.dumps(_mk_manifest("data/raw/bad\x00file.csv")), encoding="utf-8")
    res_nul = verify_unsw_acquisition(tmp_path, manifest_rel)
    assert res_nul["available"] is False
    assert "Invalid path" in res_nul["reason"]

    res_nul_m = verify_unsw_acquisition(tmp_path, "data/raw/bad\x00manifest.json")
    assert res_nul_m["available"] is False
    assert "Invalid path" in res_nul_m["reason"]

    # 2. Traversal outside project root
    mfile.write_text(json.dumps(_mk_manifest("../../outside.csv")), encoding="utf-8")
    res_trav = verify_unsw_acquisition(tmp_path, manifest_rel)
    assert res_trav["available"] is False
    assert "escapes project root" in res_trav["reason"]

    # 3. Simulated OSError reading CSV
    mfile.write_text(json.dumps(_mk_manifest("data/raw/UNSW_NB15_training-set.csv")), encoding="utf-8")
    orig_stat = Path.stat

    def _boom_stat(self, *args, **kwargs):
        if self.name == "UNSW_NB15_training-set.csv":
            raise PermissionError("Simulated permission denial")
        return orig_stat(self, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", _boom_stat)
    res_perm = verify_unsw_acquisition(tmp_path, manifest_rel)
    assert res_perm["available"] is False
    assert "PermissionError" in res_perm["reason"]


def test_audit_dataset_rejects_positive_dur_underflow_rev043():
    df = _valid_labeled_df()
    df["dur"] = df["dur"].astype(object)
    df.loc[0, "dur"] = "1e-400"
    res = audit_dataset(df, require_labels=True)
    assert res["validation_status"] == "FAIL"
    assert res["numeric_audit"]["numeric_underflow"]["dur"] == 1


def test_portable_interpreter_check_rev045(tmp_path: Path):
    proj = tmp_path / "proj"
    (proj / ".venv").mkdir(parents=True)
    win_ok = verify_project_interpreter(
        proj,
        executable=proj / ".venv" / "Scripts" / "python.exe",
        prefix=proj / ".venv",
        base_prefix=Path("C:/Python313"),
        platform_name="win32",
    )
    assert win_ok["verified"] is True
    assert win_ok["actual_interpreter_rel"] == ".venv/Scripts/python.exe"

    # Simulated POSIX symlinked .venv/bin/python: executable inside .venv & prefix == .venv
    linux_ok = verify_project_interpreter(
        proj,
        executable=proj / ".venv" / "bin" / "python",
        prefix=proj / ".venv",
        base_prefix=tmp_path / "usr_python",
        platform_name="linux",
    )
    assert linux_ok["verified"] is True
    assert linux_ok["actual_interpreter_rel"] == ".venv/bin/python"

    # Reject global interpreter even if symlink target matched
    global_bad = verify_project_interpreter(
        proj,
        executable=tmp_path / "usr_python" / "bin" / "python",
        prefix=tmp_path / "usr_python",
        base_prefix=tmp_path / "usr_python",
        platform_name="linux",
    )
    assert global_bad["verified"] is False


def test_inspect_unsw_quality_report_lifecycle_rev046(tmp_path: Path):
    raw_dir = tmp_path / "data" / "raw"
    dq_dir = tmp_path / "reports" / "data_quality"
    raw_dir.mkdir(parents=True)
    dq_dir.mkdir(parents=True)
    tr_bytes = b"id,dur,spkts,dpkts,sbytes,dbytes,proto,service,state,label\n1,0.5,2,1,100,50,tcp,http,fin,0\n"
    te_bytes = b"id,dur,spkts,dpkts,sbytes,dbytes,proto,service,state,label\n1,0.2,1,1,60,60,tcp,-,int,0\n"
    (raw_dir / "UNSW_NB15_training-set.csv").write_bytes(tr_bytes)
    (raw_dir / "UNSW_NB15_testing-set.csv").write_bytes(te_bytes)

    manifest = {
        "actual_mirror_source": "https://huggingface.co/datasets/Mireu-Lab/UNSW-NB15/tree/main",
        "source_revision": "rev1",
        "provenance_statement": "stmt",
        "files": {
            "training": {
                "local_mapped_filename": "data/raw/UNSW_NB15_training-set.csv",
                "expected_sha256": hashlib.sha256(tr_bytes).hexdigest().upper(),
                "recorded_size_bytes": len(tr_bytes),
                "expected_rows": 1,
                "expected_columns": 10,
            },
            "testing": {
                "local_mapped_filename": "data/raw/UNSW_NB15_testing-set.csv",
                "expected_sha256": hashlib.sha256(te_bytes).hexdigest().upper(),
                "recorded_size_bytes": len(te_bytes),
                "expected_rows": 1,
                "expected_columns": 10,
            },
        },
    }
    (raw_dir / "unsw_acquisition_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

    # 1. MISSING
    assert inspect_unsw_quality_report(tmp_path)["status"] == "MISSING"

    # 2. MALFORMED
    rpath = dq_dir / "unsw_quality.json"
    rpath.write_text("{bad", encoding="utf-8")
    assert inspect_unsw_quality_report(tmp_path)["status"] == "MALFORMED"

    # 3. INVALID_STRUCTURE
    rpath.write_text('{"only_one_key": 1}', encoding="utf-8")
    assert inspect_unsw_quality_report(tmp_path)["status"] == "INVALID_STRUCTURE"

    # 4. STALE (wrong file hash or wrong test bound status)
    stale_rep = {
        "file_hashes": {
            "data/raw/UNSW_NB15_training-set.csv": "0" * 64,
            "data/raw/UNSW_NB15_testing-set.csv": "0" * 64,
        },
        "training_partition_structural_integrity": {},
        "testing_partition_structural_integrity": {"deterministic_error_bound": {"status": "NOT REQUESTED"}},
        "development_only_empirical_error_bound": {},
    }
    rpath.write_text(json.dumps(stale_rep), encoding="utf-8")
    assert inspect_unsw_quality_report(tmp_path)["status"] == "STALE"

    # 5. CURRENT
    stale_rep["file_hashes"] = {
        "data/raw/UNSW_NB15_training-set.csv": manifest["files"]["training"]["expected_sha256"],
        "data/raw/UNSW_NB15_testing-set.csv": manifest["files"]["testing"]["expected_sha256"],
    }
    rpath.write_text(json.dumps(stale_rep), encoding="utf-8")
    assert inspect_unsw_quality_report(tmp_path)["status"] == "CURRENT"

    # 6. UNVERIFIED_PUBLIC_DATA when manifest becomes invalid/missing
    (raw_dir / "unsw_acquisition_manifest.json").unlink()
    assert inspect_unsw_quality_report(tmp_path)["status"] == "UNVERIFIED_PUBLIC_DATA"


def test_audit_dataset_does_not_mutate_input():
    df = pd.DataFrame([
        {"  DUR ": 0.5, "spkts": 2, "dpkts": 1, "sbytes": 100, "dbytes": 50, "Proto": " TCP ", "service": "-", "state": "FIN", "label": 0}
    ])
    snapshot = df.copy(deep=True)
    _ = audit_dataset(df, include_error_bound=True)
    pd.testing.assert_frame_equal(df, snapshot)


def test_deterministic_error_bound_for_features_index_duplicate_and_temp_collision_guards():
    df = pd.DataFrame(
        {"a": [1, 1, 2], "_is_zero": [0, 0, 1], "_is_one": [1, 0, 0]},
        index=[10, 20, 30],
    )
    # Matching Series index succeeds and avoids collision with '_is_zero' / '_is_one' feature names
    y_ok = pd.Series([0, 1, 0], index=[10, 20, 30])
    res = deterministic_error_bound_for_features(df, y_ok, representation_label="collision_test")
    assert res["rows_analyzed"] == 3
    assert res["feature_count"] == 3

    # Mismatched Series index must raise ValueError instead of silent misaligning
    y_bad_idx = pd.Series([0, 1, 0], index=[0, 1, 2])
    with pytest.raises(ValueError, match="index must match"):
        deterministic_error_bound_for_features(df, y_bad_idx)

    # Duplicate columns or duplicate feature_columns rejected cleanly
    with pytest.raises(ValueError, match="duplicates"):
        deterministic_error_bound_for_features(df, y_ok, feature_columns=["a", "a"])


def test_inspect_unsw_quality_report_handles_nested_malformed_types_and_nul_paths(tmp_path):
    # NUL byte path does not raise OSError/ValueError
    nul_res = inspect_unsw_quality_report(tmp_path, report_relpath="bad\x00.json")
    assert nul_res["status"] == "MISSING"
    assert nul_res["is_current"] is False

    rep_dir = tmp_path / "reports" / "data_quality"
    rep_dir.mkdir(parents=True)
    rpath = rep_dir / "unsw_quality.json"
    # List / invalid nested type inside required sections must yield INVALID_STRUCTURE, never AttributeError
    rpath.write_text(
        json.dumps(
            {
                "file_hashes": [],
                "training_partition_structural_integrity": {},
                "testing_partition_structural_integrity": {"deterministic_error_bound": ["bad"]},
                "development_only_empirical_error_bound": {},
            }
        ),
        encoding="utf-8",
    )
    bad_nested = inspect_unsw_quality_report(tmp_path)
    assert bad_nested["status"] == "INVALID_STRUCTURE"
    assert bad_nested["is_current"] is False
