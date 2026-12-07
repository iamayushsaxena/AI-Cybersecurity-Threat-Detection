"""Clean-clone, isolation, bootstrap, and security tests for Streamlit Cloud Public Demonstration Mode (TASK 009C)."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import sys
import tomllib

import joblib
import pytest
from streamlit.testing.v1 import AppTest

from threat_detection.cloud_demo import (
    DEMO_BOOTSTRAP_MANIFEST_NAME,
    PUBLIC_DEMO_INPUT_SOURCES,
    _load_existing_bootstrap_if_valid,
    ensure_cloud_demo_model,
    is_public_demo_mode,
    load_verified_cloud_demo_model,
    resolve_writable_cloud_demo_dirs,
    verify_cloud_demo_artifact_intact,
)
from threat_detection.dashboard import (
    build_export_payloads,
    load_and_validate_input_source,
    load_verified_historical_evaluation_bundle,
)
from threat_detection.model_registry import (
    EVALUATED_V2_PROFILE,
    LEGACY_V1_PROFILE,
    load_operational_model,
    resolve_model_profile,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_cloud_config_and_mode_detection(monkeypatch: pytest.MonkeyPatch) -> None:
    cfg_path = REPO_ROOT / '.streamlit' / 'config.toml'
    cfg = tomllib.loads(cfg_path.read_text(encoding='utf-8'))
    assert cfg['server']['headless'] is True
    assert 'address' not in cfg['server']
    assert int(cfg['server']['maxUploadSize']) == 10
    assert cfg['browser']['gatherUsageStats'] is False

    monkeypatch.delenv('SOC_PUBLIC_DEMO_MODE', raising=False)
    assert is_public_demo_mode() is True
    monkeypatch.setenv('SOC_PUBLIC_DEMO_MODE', '0')
    assert is_public_demo_mode() is False
    monkeypatch.setenv('SOC_PUBLIC_DEMO_MODE', '1')
    assert is_public_demo_mode() is True

    # Missing frozen manifest must classify as missing artifact rather than integrity failure
    import app as dashboard_app

    badge, reason = dashboard_app._classify_unavailable_reason(
        "Frozen primary manifest missing for 'synthetic': task005_primary.json",
        'FileNotFoundError',
    )
    assert reason == 'missing' and 'Not Installed' in badge

    readme_txt = (REPO_ROOT / 'README.md').read_text(encoding='utf-8')
    assert 'https://static.streamlit.io/badges/streamlit_badge_black_white.svg' in readme_txt
    assert readme_txt.count('https://ayush-saxena-ai-cybersecurity-threat-detection.streamlit.app/') >= 2
    assert 'The public demonstration uses a locally generated synthetic baseline model.' in readme_txt
    assert 'The full local application supports the evaluated V2 models and UNSW-NB15 research workflow.' in readme_txt
    assert '\u2014' not in readme_txt and '\u2013' not in readme_txt


def test_cloud_demo_bootstrap_idempotent_isolated_and_tamper_safe(tmp_path: Path) -> None:
    clean_root = tmp_path / 'clean_cloud'
    clean_root.mkdir(parents=True)
    demo_dir = clean_root / 'data' / 'sample'
    demo_dir.mkdir(parents=True)
    (demo_dir / 'demo_flows.csv').write_text(
        (REPO_ROOT / 'data' / 'sample' / 'demo_flows.csv').read_text(encoding='utf-8'),
        encoding='utf-8',
    )

    # First initialization with zero existing .joblib artifacts
    init_res = ensure_cloud_demo_model(project_root=clean_root)
    assert init_res['status'] == 'INITIALIZED'
    assert init_res['descriptor']['model_profile'] == LEGACY_V1_PROFILE
    assert init_res['descriptor']['feature_version'] == 'baseline_v1'
    assert init_res['bootstrap_manifest']['synthetic_rows'] == 9000
    assert not (clean_root / 'models' / 'synthetic.joblib').exists()

    mdir = Path(init_res['model_dir'])
    rdir = Path(init_res['report_dir'])
    assert (mdir / 'synthetic.joblib').is_file()
    assert (mdir / DEMO_BOOTSTRAP_MANIFEST_NAME).is_file()
    assert (rdir / 'synthetic_metrics.json').is_file()

    # Second call reuses verified cached artifact without retraining
    cached_res = ensure_cloud_demo_model(project_root=clean_root)
    assert cached_res['status'] == 'CACHED_READY'
    assert cached_res['descriptor']['run_id'] == init_res['descriptor']['run_id']
    assert cached_res['descriptor']['artifact_sha256'] == init_res['descriptor']['artifact_sha256']

    # Corrupted manifest triggers clean deterministic rebuild rather than silent misuse
    (mdir / DEMO_BOOTSTRAP_MANIFEST_NAME).write_text('{"bootstrap_origin": "bad"}', encoding='utf-8')
    rebuilt = ensure_cloud_demo_model(project_root=clean_root)
    assert rebuilt['status'] == 'INITIALIZED'
    assert rebuilt['descriptor']['run_id'] == init_res['descriptor']['run_id']
    assert rebuilt['descriptor']['threshold'] == pytest.approx(init_res['descriptor']['threshold'])

    # Verified legacy evaluation bundle reads live isolated report matching run_id only
    bundle, _ = load_operational_model('synthetic', LEGACY_V1_PROFILE, project_root=clean_root, model_dir=mdir)
    eval_res = load_verified_historical_evaluation_bundle(
        'synthetic',
        LEGACY_V1_PROFILE,
        project_root=clean_root,
        loaded_bundle=bundle,
        legacy_report_dir=rdir,
    )
    assert eval_res['status'] == 'VERIFIED_LEGACY'
    assert eval_res['report']['run_id'] == bundle['run_id']

    # Missing/corrupt evaluated_v2 still fails loudly with zero fallback to cloud demo legacy_v1
    with pytest.raises(FileNotFoundError):
        resolve_model_profile('synthetic', EVALUATED_V2_PROFILE, project_root=clean_root)

    # Confirm explicit dirs work and fallback resolver picks non-protected dir
    exp_m, exp_r, kind = resolve_writable_cloud_demo_dirs(clean_root)
    assert kind == 'workspace_cache'
    assert exp_m.parent == exp_r.parent


def test_cloud_demo_pre_deserialization_security_checks_and_symlink_rejection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clean_root = tmp_path / 'sec_cloud'
    clean_root.mkdir(parents=True)
    init_res = ensure_cloud_demo_model(project_root=clean_root, seed=42, trees=40)
    assert init_res['status'] == 'INITIALIZED'

    mdir = Path(init_res['model_dir'])
    rdir = Path(init_res['report_dir'])
    art_path = mdir / 'synthetic.joblib'
    man_path = mdir / DEMO_BOOTSTRAP_MANIFEST_NAME
    rep_path = rdir / 'synthetic_metrics.json'

    orig_art = art_path.read_bytes()
    orig_man = man_path.read_text(encoding='utf-8')
    orig_rep = rep_path.read_text(encoding='utf-8')

    def _restore() -> None:
        art_path.write_bytes(orig_art)
        man_path.write_text(orig_man, encoding='utf-8')
        rep_path.write_text(orig_rep, encoding='utf-8')

    # Wrap joblib.load with a counter to prove invalid caches are rejected BEFORE deserialization
    load_calls = 0
    real_joblib_load = joblib.load

    def _spy_joblib_load(*args, **kwargs):
        nonlocal load_calls
        load_calls += 1
        return real_joblib_load(*args, **kwargs)

    monkeypatch.setattr('threat_detection.cloud_demo.joblib.load', _spy_joblib_load)

    # Valid cache hits joblib.load once (on captured verified bytes) and succeeds
    assert _load_existing_bootstrap_if_valid(clean_root, mdir, rdir, seed=42, trees=40)['status'] == 'CACHED_READY'
    assert load_calls == 1

    # 1. Modified artifact bytes (same byte length, different SHA-256) -> rejected BEFORE joblib.load
    tampered = bytearray(orig_art)
    tampered[-1] ^= 0xFF
    art_path.write_bytes(bytes(tampered))
    load_calls = 0
    assert _load_existing_bootstrap_if_valid(clean_root, mdir, rdir, seed=42, trees=40) is None
    assert load_calls == 0
    _restore()

    # 2. Incorrect artifact checksum in manifest -> rejected BEFORE joblib.load
    man_bad_sha = json.loads(orig_man)
    man_bad_sha['artifact_sha256'] = '0' * 64
    man_path.write_text(json.dumps(man_bad_sha), encoding='utf-8')
    load_calls = 0
    assert _load_existing_bootstrap_if_valid(clean_root, mdir, rdir, seed=42, trees=40) is None
    assert load_calls == 0
    _restore()

    # 3. Incorrect artifact size in manifest -> rejected BEFORE joblib.load
    man_bad_sz = json.loads(orig_man)
    man_bad_sz['artifact_size_bytes'] = len(orig_art) + 17
    man_path.write_text(json.dumps(man_bad_sz), encoding='utf-8')
    load_calls = 0
    assert _load_existing_bootstrap_if_valid(clean_root, mdir, rdir, seed=42, trees=40) is None
    assert load_calls == 0
    _restore()

    # 4. Missing or malformed manifest -> rejected BEFORE joblib.load
    man_path.unlink()
    load_calls = 0
    assert _load_existing_bootstrap_if_valid(clean_root, mdir, rdir, seed=42, trees=40) is None
    assert load_calls == 0

    man_path.write_text('{not-json', encoding='utf-8')
    assert _load_existing_bootstrap_if_valid(clean_root, mdir, rdir, seed=42, trees=40) is None
    assert load_calls == 0

    man_path.write_text('["not-an-object"]', encoding='utf-8')
    assert _load_existing_bootstrap_if_valid(clean_root, mdir, rdir, seed=42, trees=40) is None
    assert load_calls == 0
    _restore()

    # 5. Seed mismatch and tree configuration mismatch -> rejected BEFORE joblib.load
    assert _load_existing_bootstrap_if_valid(clean_root, mdir, rdir, seed=99, trees=40) is None
    assert _load_existing_bootstrap_if_valid(clean_root, mdir, rdir, seed=42, trees=80) is None
    assert load_calls == 0

    # 6. Dependency version mismatches (sklearn, numpy, pandas, joblib) -> rejected BEFORE joblib.load
    for dep_key in ('sklearn_version', 'numpy_version', 'pandas_version', 'joblib_version'):
        man_dep = json.loads(orig_man)
        man_dep[dep_key] = '0.0.0-mismatch'
        man_path.write_text(json.dumps(man_dep), encoding='utf-8')
        assert _load_existing_bootstrap_if_valid(clean_root, mdir, rdir, seed=42, trees=40) is None
        assert load_calls == 0
        _restore()

    # 7. Identity/profile/feature/run_id mismatch in manifest -> rejected BEFORE joblib.load
    for field, bad_val in (
        ('model_profile', 'evaluated_v2'),
        ('feature_version', 'engineered_v2'),
        ('run_id', 'wrong_run_id'),
        ('bootstrap_origin', 'untrusted_download'),
    ):
        man_id = json.loads(orig_man)
        man_id[field] = bad_val
        man_path.write_text(json.dumps(man_id), encoding='utf-8')
        assert _load_existing_bootstrap_if_valid(clean_root, mdir, rdir, seed=42, trees=40) is None
        assert load_calls == 0
        _restore()

    # 8. Safe rebuild on corrupted cache recovers cleanly via ensure_cloud_demo_model
    tampered_bytes = bytearray(orig_art)
    tampered_bytes[0] ^= 0xFF
    art_path.write_bytes(bytes(tampered_bytes))
    rebuilt = ensure_cloud_demo_model(project_root=clean_root, seed=42, trees=40)
    assert rebuilt['status'] == 'INITIALIZED'
    assert 'bundle' in rebuilt and rebuilt['bundle']['artifact_sha256'] == rebuilt['descriptor']['artifact_sha256']
    assert hashlib.sha256(art_path.read_bytes()).hexdigest().upper() == rebuilt['descriptor']['artifact_sha256']
    assert not (clean_root / 'models' / 'synthetic.joblib').exists()

    # 8b. Forged valid Joblib + recomputed manifest checksum MUST STILL be rejected against pinned identity
    forged_dir = tmp_path / 'forged_alt'
    forged_res = ensure_cloud_demo_model(project_root=clean_root, seed=77, trees=40, model_dir=forged_dir / 'm', report_dir=forged_dir / 'r')
    forged_art_bytes = Path(forged_res['descriptor']['resolved_artifact_path']).read_bytes()
    forged_man_txt = (Path(forged_res['model_dir']) / DEMO_BOOTSTRAP_MANIFEST_NAME).read_text(encoding='utf-8')
    art_path.write_bytes(forged_art_bytes)
    man_path.write_text(forged_man_txt, encoding='utf-8')
    load_calls = 0
    with pytest.raises(ValueError, match='failed verification'):
        load_verified_cloud_demo_model(
            expected_sha256=rebuilt['descriptor']['artifact_sha256'],
            expected_size_bytes=rebuilt['descriptor']['artifact_size_bytes'],
            expected_run_id=rebuilt['descriptor']['run_id'],
            project_root=clean_root,
            model_dir=mdir,
            report_dir=rdir,
            seed=42,
            trees=40,
        )
    assert load_calls == 0
    # Restore intact rebuilt bytes & manifest for remaining checks
    art_path.write_bytes(Path(rebuilt['descriptor']['resolved_artifact_path']).read_bytes() if art_path.read_bytes() != forged_art_bytes else orig_art)
    ensure_cloud_demo_model(project_root=clean_root, seed=42, trees=40, force_retrain=True)

    # Refresh orig snapshot after rebuild before symlink tests
    orig_art = art_path.read_bytes()
    orig_man = man_path.read_text(encoding='utf-8')
    orig_rep = rep_path.read_text(encoding='utf-8')

    # 9. Symlink / reparse point redirection on cached artifact or model_dir is refused BEFORE loading
    evil_target = tmp_path / 'external_untrusted.joblib'
    evil_target.write_bytes(orig_art)
    sym_mdir = tmp_path / 'sym_models'
    sym_rdir = tmp_path / 'sym_reports'
    sym_mdir.mkdir()
    sym_rdir.mkdir()
    sym_art = sym_mdir / 'synthetic.joblib'
    linked = False
    try:
        sym_art.symlink_to(evil_target)
        linked = True
    except OSError:
        if sys.platform == 'win32':
            # Windows without Developer Mode may forbid file symlinks; test directory junction fallback safely
            import subprocess

            j_dir = tmp_path / 'junction_models'
            res_j = subprocess.run(['cmd', '/c', 'mklink', '/J', str(j_dir), str(mdir)], capture_output=True, text=True)
            if res_j.returncode == 0:
                linked = True
                load_calls = 0
                with pytest.raises(ValueError, match='symlink|reparse'):
                    _load_existing_bootstrap_if_valid(clean_root, j_dir, sym_rdir, seed=42, trees=40)
                assert load_calls == 0
    if linked and sym_art.is_symlink():
        (sym_mdir / DEMO_BOOTSTRAP_MANIFEST_NAME).write_text(orig_man, encoding='utf-8')
        (sym_rdir / 'synthetic_metrics.json').write_text(orig_rep, encoding='utf-8')
        load_calls = 0
        with pytest.raises(ValueError, match='symlink|reparse'):
            _load_existing_bootstrap_if_valid(clean_root, sym_mdir, sym_rdir, seed=42, trees=40)
        assert load_calls == 0



def test_cloud_demo_artificial_inputs_and_missing_model_handling(tmp_path: Path) -> None:
    df_mixed, meta_mixed = load_and_validate_input_source('artificial_mixed_sample', project_root=REPO_ROOT)
    assert len(df_mixed) == 10
    assert meta_mixed['source_label'] == 'data/sample/uat/uat_valid_mixed_flows.csv'

    # Tampered legacy artifact in isolated model dir rejects load cleanly
    bad_dir = tmp_path / 'bad_models'
    bad_dir.mkdir()
    (bad_dir / 'synthetic.joblib').write_bytes(b'corrupted_artifact_bytes')
    desc = resolve_model_profile('synthetic', LEGACY_V1_PROFILE, project_root=REPO_ROOT, model_dir=bad_dir)
    with pytest.raises(Exception):
        load_operational_model('synthetic', LEGACY_V1_PROFILE, project_root=REPO_ROOT, model_dir=bad_dir)
    assert desc['model_profile'] == LEGACY_V1_PROFILE


def test_cloud_demo_apptest_multi_visitor_isolation_and_full_flow(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv('SOC_PUBLIC_DEMO_MODE', raising=False)
    det_dir = REPO_ROOT / 'outputs' / 'detection' / 'synthetic'
    before_batches = {p.name for p in det_dir.iterdir()} if det_dir.is_dir() else set()

    # Visitor Session A: starts directly with synthetic legacy_v1 Cloud Demo Baseline ready
    visitor_a = AppTest.from_file(str(REPO_ROOT / 'app.py'), default_timeout=45).run()
    assert not visitor_a.exception
    assert visitor_a.session_state['selected_domain'] == 'synthetic'
    assert visitor_a.session_state['selected_profile'] == LEGACY_V1_PROFILE
    assert list(visitor_a.sidebar.radio(key='input_source_mode').options) == list(PUBLIC_DEMO_INPUT_SOURCES.keys())
    assert 'Upload CSV' not in visitor_a.sidebar.radio(key='input_source_mode').options
    assert any(
        'Public Demonstration Mode' in f"{getattr(info.proto, 'title', '')}\n{getattr(info, 'value', '')}"
        for info in visitor_a.info
    )

    # Visitor A analyzes Bundled Sample (200 flows)
    visitor_a.sidebar.radio(key='selected_section').set_value('Analyze Traffic').run()
    assert not visitor_a.exception
    assert visitor_a.button(key='run_analyze_traffic_btn').disabled is False
    visitor_a.button(key='run_analyze_traffic_btn').click().run(timeout=30)
    assert not visitor_a.exception

    active_a = visitor_a.session_state['active_analysis']
    assert active_a is not None
    assert active_a['summary']['total_records'] == 200
    assert active_a['persisted'] is False
    assert active_a['descriptor']['model_profile'] == LEGACY_V1_PROFILE
    assert active_a['descriptor']['feature_version'] == 'baseline_v1'

    # Shared disk save & reopen MUST be absent in Public Demonstration Mode
    btn_keys_a = {b.key for b in visitor_a.button}
    assert 'save_batch_to_disk_btn' not in btn_keys_a
    assert 'reopen_saved_batch_btn' not in btn_keys_a

    # Safe downloads verify cleanly (formula-escaped CSV and strict finite JSON)
    dl_a = build_export_payloads(active_a)
    assert json.loads(dl_a['batch_summary_json'].decode('utf-8'))['batch_id'] == active_a['batch_id']

    # Security Overview KPIs + Alert Queue + Detail Inspector + Session-Only Triage
    visitor_a.sidebar.radio(key='selected_section').set_value('Security Overview').run()
    assert not visitor_a.exception
    assert [m.label for m in visitor_a.metric] == [
        'Total Flows',
        'Suspicious Alerts',
        'Alert Rate',
        'Benign Flows',
        'High Priority',
        'Medium Priority',
    ]
    assert visitor_a.metric[0].value == '200'

    if active_a['summary']['suspicious_predictions'] > 0:
        visitor_a.sidebar.radio(key='selected_section').set_value('Alert Queue').run()
        assert not visitor_a.exception
        assert 'Classifier Score' in {m.label for m in visitor_a.metric}

        visitor_a.sidebar.radio(key='selected_section').set_value('Analyst Triage').run()
        assert not visitor_a.exception
        assert any('Session-Isolated Triage Mode' in info.value for info in visitor_a.info)
        submit_btns = [b for b in visitor_a.button if 'Submit Triage Decision' in b.label]
        assert len(submit_btns) == 1
        submit_btns[0].click().run()
        assert not visitor_a.exception
        assert len(visitor_a.session_state['active_analysis']['triage_history']) == 1

    # Model Evaluation for active cloud demo model displays live bootstrapped report with structured KPIs & burden projection
    visitor_a.sidebar.radio(key='selected_section').set_value('Model Evaluation').run()
    assert not visitor_a.exception
    assert any('Cloud Demonstration Baseline Metrics' in info.value for info in visitor_a.info)
    assert any('Baseline Evaluation Scope' in info.value for info in visitor_a.info)

    live_rep = json.loads((REPO_ROOT / 'outputs/cloud_demo/reports/synthetic_metrics.json').read_text(encoding='utf-8'))
    live_test = live_rep['test']
    eval_metrics = {m.label: m.value for m in visitor_a.metric}
    assert eval_metrics['Average Precision'] == f"{float(live_test['average_precision']):.4f}"
    assert eval_metrics['ROC-AUC'] == f"{float(live_test['roc_auc']):.4f}"
    assert eval_metrics['Precision'] == f"{float(live_test['precision']):.4f}"
    assert eval_metrics['Recall'] == f"{float(live_test['recall']):.4f}"
    assert eval_metrics['False Positive Rate'] == f"{float(live_test['false_positive_rate']) * 100:.2f}%"
    assert eval_metrics['Accuracy'] == f"{float(live_test['accuracy']):.4f}"
    assert eval_metrics['F1 Score'] == f"{float(live_test['f1']):.4f}"
    assert eval_metrics['F2 Score'] == f"{float(live_test['f2']):.4f}"
    assert eval_metrics['TP / FN'] == f"{int(live_test['tp']):,} / {int(live_test['fn']):,}"
    assert eval_metrics['TN / FP'] == f"{int(live_test['tn']):,} / {int(live_test['fp']):,}"
    assert eval_metrics['Assumed Recall / FPR'] == f"{float(live_test['recall']):.3f} / {float(live_test['false_positive_rate']) * 100:.2f}%"
    assert 'Expected True Alerts' in eval_metrics
    assert 'Expected False Alerts' in eval_metrics
    assert 'Hypothetical Alert Precision' in eval_metrics

    eval_raw_exps = [e for e in visitor_a.expander if e.label == 'View Raw JSON / Developer Details']
    assert len(eval_raw_exps) == 1
    assert eval_raw_exps[0].proto.expanded is False
    assert len(eval_raw_exps[0].json) == 1
    assert len(visitor_a.json) == 1

    # Switching Visitor A to excluded Evaluated V2 renders informational notice (NOT red error) and keeps no silent fallback
    visitor_a.sidebar.selectbox(key='selected_profile').set_value(EVALUATED_V2_PROFILE).run()
    assert not visitor_a.exception
    assert any('Model Not Available in Public Demonstration' in i.value for i in visitor_a.sidebar.info)
    assert len(visitor_a.sidebar.error) == 0
    assert any('intentionally excluded from public cloud hosting' in i.value for i in visitor_a.info)

    visitor_a.sidebar.radio(key='selected_section').set_value('System Information').run()
    assert not visitor_a.exception
    sys_json_text = '\n'.join(j.value for j in visitor_a.json)
    assert '"public_cloud_demo"' in sys_json_text
    assert 'C:\\Users\\' not in sys_json_text and '/home/' not in sys_json_text

    # Visitor Session B starts completely isolated with zero access to Visitor A's batch or triage
    visitor_b = AppTest.from_file(str(REPO_ROOT / 'app.py'), default_timeout=45).run()
    assert not visitor_b.exception
    assert visitor_b.session_state['active_analysis'] is None
    visitor_b.sidebar.radio(key='input_source_mode').set_value('Artificial Mixed Sample').run()
    visitor_b.sidebar.radio(key='selected_section').set_value('Analyze Traffic').run()
    visitor_b.button(key='run_analyze_traffic_btn').click().run(timeout=30)
    assert not visitor_b.exception
    active_b = visitor_b.session_state['active_analysis']
    assert active_b is not None
    assert active_b['summary']['total_records'] == 10
    assert active_b['batch_id'] != active_a['batch_id']
    assert active_b['triage_history'] == []

    # Verify ZERO shared disk batches were created under outputs/detection/synthetic/
    after_batches = {p.name for p in det_dir.iterdir()} if det_dir.is_dir() else set()
    assert after_batches == before_batches


def test_cloud_demo_rejects_post_bootstrap_artifact_tampering_before_inference(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Confirm dashboard inference reuses verified memory bundle, refuses post-bootstrap disk tampering, and never invokes generic load_operational_model."""
    monkeypatch.delenv('SOC_PUBLIC_DEMO_MODE', raising=False)

    # Clear cached bootstrap so first AppTest run populates cleanly, then verify zero calls to generic legacy loader
    import app as dashboard_app

    op_load_calls = 0

    def _forbidden_generic_loader(*args, **kwargs):
        nonlocal op_load_calls
        op_load_calls += 1
        raise AssertionError('Generic load_operational_model must NOT be called in Public Demonstration Mode')

    monkeypatch.setattr(dashboard_app, 'load_operational_model', _forbidden_generic_loader)

    boot = ensure_cloud_demo_model(project_root=REPO_ROOT)
    desc = boot['descriptor']
    art_path = Path(desc['resolved_artifact_path'])
    orig_bytes = art_path.read_bytes()

    visitor = AppTest.from_file(str(REPO_ROOT / 'app.py'), default_timeout=45).run()
    assert not visitor.exception
    assert op_load_calls == 0

    try:
        # Modify cached synthetic.joblib AFTER successful bootstrap and BEFORE dashboard inference
        tampered = bytearray(orig_bytes)
        tampered[-1] ^= 0xFF
        art_path.write_bytes(bytes(tampered))

        with pytest.raises(ValueError, match='checksum mismatch after bootstrap'):
            verify_cloud_demo_artifact_intact(desc, project_root=REPO_ROOT)

        visitor.sidebar.radio(key='selected_section').set_value('Analyze Traffic').run()
        assert not visitor.exception
        visitor.button(key='run_analyze_traffic_btn').click().run(timeout=30)
        assert not visitor.exception
        assert visitor.session_state['active_analysis'] is None
        assert any('Traffic analysis failed safely' in err.value for err in visitor.error)
        assert op_load_calls == 0
    finally:
        # Restore exact verified bytes so workspace cloud cache remains clean
        art_path.write_bytes(orig_bytes)

    # With restored artifact, inference succeeds cleanly using verified bundle without generic loader
    visitor.button(key='run_analyze_traffic_btn').click().run(timeout=30)
    assert not visitor.exception
    assert visitor.session_state['active_analysis'] is not None
    assert visitor.session_state['active_analysis']['summary']['total_records'] == 200
    assert visitor.session_state['active_analysis']['descriptor']['artifact_sha256'] == desc['artifact_sha256']
    assert op_load_calls == 0


def test_task009d_public_demo_terminology_exclusions_and_real_error_distinction(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Confirm TASK 009D cloud presentation: zero TASK/REV strings, soft info on excluded models, st.error on real failures."""
    import re
    import streamlit as st
    from threat_detection.dashboard import DASHBOARD_SECTIONS

    monkeypatch.delenv('SOC_PUBLIC_DEMO_MODE', raising=False)
    at = AppTest.from_file(str(REPO_ROOT / 'app.py'), default_timeout=45).run()
    assert not at.exception

    # 1. Verify improved Public Demonstration Mode banner, accurate artifact-location wording, and zero internal TASK/REV labels across all 6 sections
    internal_pat = re.compile(r'\b(TASK\s*[-_]?\s*\d+|REV\s*[-_]?\s*\d+)', re.IGNORECASE)
    inaccurate_location_pat = re.compile(
        r'(kept|preserved|reserved)\s+in\s+the\s+main\s+(?:research\s+)?repository'
        r'|(?:artifacts|binaries|models|datasets)\s+in\s+the\s+main\s+(?:research\s+)?repository',
        re.IGNORECASE,
    )
    for sec in DASHBOARD_SECTIONS:
        at.sidebar.radio(key='selected_section').set_value(sec).run()
        assert not at.exception
        rendered = (
            [el.value for el in at.markdown]
            + [el.value for el in at.caption]
            + [f"{getattr(el.proto, 'title', '')}\n{el.value}" for el in at.info]
            + [f"{getattr(el.proto, 'title', '')}\n{el.value}" for el in at.warning]
            + [f"{getattr(el.proto, 'title', '')}\n{el.value}" for el in at.error]
            + [el.value for el in at.success]
            + [el.value for el in at.subheader]
            + [el.value for el in at.sidebar.markdown]
            + [f"{getattr(el.proto, 'title', '')}\n{el.value}" for el in at.sidebar.info]
            + [el.value for el in at.sidebar.error]
            + [el.value for el in at.sidebar.caption]
        )
        combined = '\n'.join(str(x) for x in rendered)
        assert not internal_pat.search(combined), f'Internal reference leaked in cloud section {sec}: {internal_pat.search(combined)}'
        assert not inaccurate_location_pat.search(combined), f'Inaccurate repository artifact wording in cloud section {sec}: {inaccurate_location_pat.search(combined)}'
        assert any(
            getattr(info.proto, 'title', '') == 'Public Demonstration Mode'
            and 'reproducible synthetic baseline' in info.value
            and 'maintained separately in the local research environment' in info.value
            for info in at.info
        )

    # 2. All 3 intentionally excluded domain/profile combinations show st.info (NOT st.error), disable Analyze, include docs link, and avoid inaccurate wording
    for dom, prof in (
        ('synthetic', EVALUATED_V2_PROFILE),
        ('unsw', EVALUATED_V2_PROFILE),
        ('unsw', LEGACY_V1_PROFILE),
    ):
        at.sidebar.radio(key='selected_section').set_value('Analyze Traffic').run()
        at.sidebar.selectbox(key='selected_domain').set_value(dom).run()
        at.sidebar.selectbox(key='selected_profile').set_value(prof).run()
        assert not at.exception
        assert len(at.sidebar.error) == 0
        assert len(at.error) == 0
        assert any('Model Not Available in Public Demonstration' in i.value for i in at.sidebar.info)
        assert any('Legacy V1 — Cloud Demo Baseline' in i.value for i in at.info)
        assert any('github.com/iamayushsaxena/AI-Cybersecurity-Threat-Detection' in i.value for i in at.info)
        assert any('maintained separately in the local research environment' in i.value for i in at.info)
        assert not any(inaccurate_location_pat.search(i.value) for i in list(at.info) + list(at.sidebar.info))
        assert at.button(key='run_analyze_traffic_btn').disabled is True

        at.sidebar.radio(key='selected_section').set_value('Model Evaluation').run()
        assert not at.exception
        assert len(at.error) == 0
        assert len(at.warning) == 0
        assert any('intentionally excluded from public cloud hosting' in i.value for i in at.info)
        assert any('maintained separately in the local research environment' in i.value for i in at.info)
        assert not any(inaccurate_location_pat.search(i.value) for i in at.info)

    # 3. Genuine integrity/bootstrap error on synthetic Legacy V1 STILL surfaces prominent st.error (not soft info)
    import threat_detection.cloud_demo as cloud_mod

    st.cache_resource.clear()
    monkeypatch.setattr(
        cloud_mod,
        'ensure_cloud_demo_model',
        lambda **kwargs: (_ for _ in ()).throw(ValueError('Simulated checksum integrity mismatch')),
    )
    try:
        broken = AppTest.from_file(str(REPO_ROOT / 'app.py'), default_timeout=45).run()
        assert not broken.exception
        broken.sidebar.radio(key='selected_section').set_value('Analyze Traffic').run()
        assert len(broken.sidebar.error) >= 1
        assert len(broken.error) >= 1
        assert broken.button(key='run_analyze_traffic_btn').disabled is True
    finally:
        st.cache_resource.clear()
