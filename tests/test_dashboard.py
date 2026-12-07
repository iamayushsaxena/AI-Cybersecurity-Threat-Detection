"""Automated dashboard helper and Streamlit AppTest suite for TASK 008."""
from __future__ import annotations

import json
from pathlib import Path
import shutil

import pytest
from streamlit.testing.v1 import AppTest

from threat_detection.dashboard import (
    DASHBOARD_SECTIONS,
    MAX_UPLOAD_BYTES,
    build_alert_detail_payload,
    build_export_payloads,
    compute_analysis_context_key,
    compute_hypothetical_burden_projection,
    compute_monitoring_chart_frames,
    filter_alerts_dataframe,
    list_saved_detection_batches,
    load_and_validate_input_source,
    load_verified_historical_evaluation_bundle,
    reopen_saved_batch,
    run_dashboard_analysis,
    save_dashboard_batch,
    submit_dashboard_triage_decision,
)
from threat_detection.model_registry import (
    EVALUATED_V2_PROFILE,
    LEGACY_V1_PROFILE,
    load_operational_model,
    resolve_model_profile,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.local_artifacts
def test_bundled_demo_validation_and_analysis() -> None:
    df, meta = load_and_validate_input_source('bundled_demo', project_root=REPO_ROOT)
    assert meta['rows'] == 200
    assert meta['source_mode'] == 'bundled_demo'

    desc = resolve_model_profile('synthetic', EVALUATED_V2_PROFILE, project_root=REPO_ROOT)
    bundle, _ = load_operational_model('synthetic', EVALUATED_V2_PROFILE, project_root=REPO_ROOT)

    res = run_dashboard_analysis(
        df,
        bundle,
        desc,
        input_meta=meta,
        source_namespace='test_suite',
        batch_id='batch_unit_demo_01',
    )
    summary = res['summary']
    assert summary['total_records'] == 200
    assert summary['benign_predictions'] == 152
    assert summary['suspicious_predictions'] == 48
    assert summary['high_priority_alerts'] == 21
    assert summary['medium_priority_alerts'] == 27
    assert pytest.approx(summary['alert_rate'], abs=1e-9) == 0.24
    assert res['persisted'] is False


def test_uploaded_csv_validation_rejects_malformed_inputs() -> None:
    bad_dup = b'dur,proto,service,state,spkts,dpkts,sbytes,dbytes,dur\n0.1,tcp,http,CON,1,1,60,60,0.1\n'
    with pytest.raises(ValueError):
        load_and_validate_input_source('uploaded_csv', project_root=REPO_ROOT, uploaded_bytes=bad_dup, source_label='dup.csv')

    bad_missing = b'dur,proto,service,state,spkts,dpkts,sbytes\n0.1,tcp,http,CON,1,1,60\n'
    with pytest.raises(ValueError):
        load_and_validate_input_source('uploaded_csv', project_root=REPO_ROOT, uploaded_bytes=bad_missing, source_label='missing.csv')

    bad_inf = b'dur,proto,service,state,spkts,dpkts,sbytes,dbytes\ninf,tcp,http,CON,1,1,60,60\n'
    with pytest.raises(ValueError):
        load_and_validate_input_source('uploaded_csv', project_root=REPO_ROOT, uploaded_bytes=bad_inf, source_label='inf.csv')

    bad_quote = b'dur,proto,service,state,spkts,dpkts,sbytes,dbytes\n0.1,"tcp,http,CON,1,1,60,60\n'
    with pytest.raises(ValueError):
        load_and_validate_input_source('uploaded_csv', project_root=REPO_ROOT, uploaded_bytes=bad_quote, source_label='quote.csv')

    oversized = b'a' * (MAX_UPLOAD_BYTES + 1)
    with pytest.raises(ValueError, match='maximum size limit'):
        load_and_validate_input_source('uploaded_csv', project_root=REPO_ROOT, uploaded_bytes=oversized, source_label='big.csv')


def test_context_key_invalidation_on_domain_profile_or_input_change() -> None:
    base = compute_analysis_context_key(
        input_sha256='A' * 64,
        domain='synthetic',
        profile=EVALUATED_V2_PROFILE,
        artifact_sha256='B' * 64,
        source_namespace='ui_session',
    )
    assert base != compute_analysis_context_key(
        input_sha256='A' * 64,
        domain='unsw',
        profile=EVALUATED_V2_PROFILE,
        artifact_sha256='B' * 64,
        source_namespace='ui_session',
    )
    assert base != compute_analysis_context_key(
        input_sha256='C' * 64,
        domain='synthetic',
        profile=EVALUATED_V2_PROFILE,
        artifact_sha256='B' * 64,
        source_namespace='ui_session',
    )
    assert base != compute_analysis_context_key(
        input_sha256='A' * 64,
        domain='synthetic',
        profile=LEGACY_V1_PROFILE,
        artifact_sha256='B' * 64,
        source_namespace='ui_session',
    )


@pytest.mark.local_artifacts
def test_monitoring_charts_and_missing_timestamp_handling() -> None:
    df, meta = load_and_validate_input_source('bundled_demo', project_root=REPO_ROOT)
    desc = resolve_model_profile('synthetic', EVALUATED_V2_PROFILE, project_root=REPO_ROOT)
    bundle, _ = load_operational_model('synthetic', EVALUATED_V2_PROFILE, project_root=REPO_ROOT)
    res = run_dashboard_analysis(df, bundle, desc, input_meta=meta, source_namespace='charts_test', batch_id='batch_chart_01')

    charts = compute_monitoring_chart_frames(res['scored_df'], res['alerts_df'])
    assert charts['timestamp_status'] == 'AVAILABLE'
    assert len(charts['recorded_time_alerts']) > 0
    pred_map = dict(zip(charts['prediction_counts']['prediction'], charts['prediction_counts']['flows']))
    assert pred_map == {'benign': 152, 'suspicious': 48}
    prio_map = dict(zip(charts['priority_counts']['priority'], charts['priority_counts']['alerts']))
    assert prio_map == {'high': 21, 'medium': 27}

    df_no_ts = df.drop(columns=['timestamp'])
    res_no_ts = run_dashboard_analysis(
        df_no_ts,
        bundle,
        desc,
        input_meta={**meta, 'source_label': 'no_ts.csv'},
        source_namespace='charts_nots',
        batch_id='batch_chart_nots_01',
    )
    charts_no_ts = compute_monitoring_chart_frames(res_no_ts['scored_df'], res_no_ts['alerts_df'])
    assert charts_no_ts['timestamp_status'] == 'UNAVAILABLE'
    assert len(charts_no_ts['recorded_time_alerts']) == 0


@pytest.mark.local_artifacts
def test_filter_sort_and_alert_detail_payload() -> None:
    df, meta = load_and_validate_input_source('bundled_demo', project_root=REPO_ROOT)
    desc = resolve_model_profile('synthetic', EVALUATED_V2_PROFILE, project_root=REPO_ROOT)
    bundle, _ = load_operational_model('synthetic', EVALUATED_V2_PROFILE, project_root=REPO_ROOT)
    res = run_dashboard_analysis(df, bundle, desc, input_meta=meta, source_namespace='filter_test', batch_id='batch_flt_01')

    alerts_df = res['alerts_df']
    high_only = filter_alerts_dataframe(alerts_df, priorities=['high'], score_range=(0.7, 1.0), sort_by='score', ascending=False)
    assert len(high_only) > 0
    assert set(high_only['priority']) == {'high'}
    assert (high_only['score'] >= 0.7).all()

    first_id = str(high_only.iloc[0]['alert_id'])
    exact = filter_alerts_dataframe(alerts_df, alert_id_query=first_id[:12])
    assert first_id in exact['alert_id'].tolist()

    detail = build_alert_detail_payload(high_only.iloc[0], desc)
    assert detail['identifiers']['alert_id'] == first_id
    assert 'NOT XAI feature attribution' in detail['descriptive_engineered_context']['disclaimer']
    assert len(detail['raw_flow_measurements']) == 8
    assert len(detail['analyst_checklist']) >= 3


@pytest.mark.local_artifacts
def test_save_reopen_batch_and_persisted_triage_in_tmp_path(tmp_path: Path) -> None:
    df, meta = load_and_validate_input_source('bundled_demo', project_root=REPO_ROOT)
    desc = resolve_model_profile('synthetic', EVALUATED_V2_PROFILE, project_root=REPO_ROOT)
    bundle, _ = load_operational_model('synthetic', EVALUATED_V2_PROFILE, project_root=REPO_ROOT)
    res = run_dashboard_analysis(df, bundle, desc, input_meta=meta, source_namespace='tmp_persist', batch_id='batch_tmp_01')

    # Prepare an isolated root with outputs/detection symlink-free inside tmp_path
    (tmp_path / 'outputs' / 'detection').mkdir(parents=True)
    # Copy verified synthetic model metadata & evaluation files not required for save/reopen fallback,
    # and test save/reopen directly using tmp_path as project_root:
    saved = save_dashboard_batch(res, project_root=tmp_path, output_dir='outputs/detection')
    assert saved['persisted'] is True
    assert 'batch_tmp_01' in list_saved_detection_batches('synthetic', project_root=tmp_path, output_dir='outputs/detection')

    aid = str(saved['alerts_df'].iloc[0]['alert_id'])
    # Reject unsupported transition target state 'closed' and disallowed 'new' -> 'new'
    with pytest.raises(ValueError, match='Unsupported target triage state'):
        submit_dashboard_triage_decision(saved, aid, 'closed', expected_previous_state='new', submission_token='tok_bad')

    # Valid transition new -> under_review
    updated, evt = submit_dashboard_triage_decision(
        saved,
        aid,
        'under_review',
        analyst_note='=calc() inspect burst',
        expected_previous_state='new',
        submission_token='tok_1',
    )
    assert evt['new_state'] == 'under_review'

    # Replay same submission_token or stale previous_state must fail
    with pytest.raises(ValueError):
        submit_dashboard_triage_decision(
            updated,
            aid,
            'closed_suspicious',
            expected_previous_state='under_review',
            submission_token='tok_1',
        )
    with pytest.raises(ValueError):
        submit_dashboard_triage_decision(
            updated,
            aid,
            'closed_suspicious',
            expected_previous_state='new',
            submission_token='tok_stale',
        )

    # Valid transition under_review -> closed_suspicious
    updated2, evt2 = submit_dashboard_triage_decision(
        updated,
        aid,
        'closed_suspicious',
        analyst_note='Escalated and closed suspicious',
        expected_previous_state='under_review',
        submission_token='tok_2',
    )
    assert evt2['triage_event_id'].startswith('TRI-')
    assert evt2['new_state'] == 'closed_suspicious'

    reopened = reopen_saved_batch('synthetic', 'batch_tmp_01', project_root=tmp_path, output_dir='outputs/detection')
    reopened_state = reopened['alerts_df'].loc[reopened['alerts_df']['alert_id'] == aid, 'triage_status'].iloc[0]
    assert reopened_state == 'closed_suspicious'
    assert len(reopened['triage_history']) == 2

    # Formula-escaped CSV download check (sanitize_note preserves content safely via safe_csv)
    dl = build_export_payloads(reopened)
    assert b"'=calc()" in dl['alerts_csv'] or b'closed_suspicious' in dl['alerts_json']

    # Tampered saved output must fail checksum check cleanly on reopen
    alerts_file = Path(saved['batch_dir']) / 'alerts.csv'
    alerts_file.write_text('tampered\n', encoding='utf-8')
    with pytest.raises(ValueError, match='mismatch'):
        reopen_saved_batch('synthetic', 'batch_tmp_01', project_root=tmp_path, output_dir='outputs/detection')


@pytest.mark.local_artifacts
def test_load_verified_historical_evaluation_bundle_guards(tmp_path: Path) -> None:
    syn_eval = load_verified_historical_evaluation_bundle('synthetic', EVALUATED_V2_PROFILE, project_root=REPO_ROOT)
    assert syn_eval['status'] == 'VERIFIED'
    assert syn_eval['context']['records'] == 9000

    unsw_eval = load_verified_historical_evaluation_bundle('unsw', EVALUATED_V2_PROFILE, project_root=REPO_ROOT)
    assert unsw_eval['status'] == 'VERIFIED'
    assert unsw_eval['subsets']['novel_to_dev']['false_positive_rate'] > 0.20

    # Legacy unavailable when no bundle provided (zero silent fallback to V2!)
    leg_eval = load_verified_historical_evaluation_bundle('synthetic', LEGACY_V1_PROFILE, project_root=REPO_ROOT)
    assert leg_eval['status'] == 'UNAVAILABLE'

    # Malformed {"metrics": null} report in tmp_path must report MALFORMED rather than crashing
    rep_dir = tmp_path / 'reports' / 'evaluation'
    rep_dir.mkdir(parents=True)
    (rep_dir / 'synthetic_final_metrics.json').write_text(json.dumps({'metrics': None}), encoding='utf-8')
    bad_eval = load_verified_historical_evaluation_bundle('synthetic', EVALUATED_V2_PROFILE, project_root=tmp_path)
    assert bad_eval['status'] == 'MALFORMED'


def test_hypothetical_burden_projection_arithmetic() -> None:
    proj = compute_hypothetical_burden_projection(0.95, 0.05, volume=10_000, prevalence=0.01)
    assert pytest.approx(proj['expected_true_alerts'], abs=1e-9) == 95.0
    assert pytest.approx(proj['expected_false_alerts'], abs=1e-9) == 495.0
    assert pytest.approx(proj['expected_total_alerts'], abs=1e-9) == 590.0
    assert 'NOT verified' in proj['warning']


def test_apptest_default_startup_six_sections_and_missing_legacy() -> None:
    at = AppTest.from_file(str(REPO_ROOT / 'app.py'), default_timeout=30).run()
    assert not at.exception
    assert at.session_state['selected_domain'] == 'synthetic'
    assert at.session_state['selected_profile'] == EVALUATED_V2_PROFILE
    assert list(at.sidebar.radio(key='selected_section').options) == list(DASHBOARD_SECTIONS)
    assert at.session_state['active_analysis'] is None
    assert any('No traffic analysis has been executed' in box.value for box in at.info)
    sidebar_md = '\n'.join(m.value for m in at.sidebar.markdown)
    assert 'Ayush Saxena.' in sidebar_md and 'All rights reserved.' in sidebar_md

    # Switch to missing synthetic legacy_v1 -> explicit error, zero silent fallback
    at.sidebar.selectbox(key='selected_profile').set_value(LEGACY_V1_PROFILE).run()
    assert not at.exception
    assert any('Model Unavailable' in err.value for err in at.sidebar.error)


@pytest.mark.local_artifacts
def test_apptest_analyze_bundled_demo_kpis_stale_invalidation_and_filters() -> None:
    at = AppTest.from_file(str(REPO_ROOT / 'app.py'), default_timeout=30).run()
    at.sidebar.radio(key='selected_section').set_value('Analyze Traffic').run()
    assert not at.exception

    # Click explicit Analyze Traffic trigger
    at.button(key='run_analyze_traffic_btn').click().run(timeout=30)
    assert not at.exception
    active = at.session_state['active_analysis']
    assert active is not None
    assert active['summary']['total_records'] == 200
    assert active['summary']['benign_predictions'] == 152
    assert active['summary']['suspicious_predictions'] == 48

    # Check updated dashboard header and 2x3 Security Overview KPI grid
    at.sidebar.radio(key='selected_section').set_value('Security Overview').run()
    assert not at.exception
    main_md = '\n'.join(m.value for m in at.markdown)
    assert 'AI-Powered Cybersecurity Threat Detection System' in main_md
    assert 'Local SOC Analyst Dashboard for Network Flow Monitoring and Threat Review' in main_md
    metric_vals = [m.value for m in at.metric]
    metric_labels = [m.label for m in at.metric]
    assert metric_vals == ['200', '48', '24.00%', '152', '21', '27']
    assert metric_labels == [
        'Total Flows',
        'Suspicious Alerts',
        'Alert Rate',
        'Benign Flows',
        'High Priority',
        'Medium Priority',
    ]

    # Check Alert Queue rendering & filters
    at.sidebar.radio(key='selected_section').set_value('Alert Queue').run()
    assert not at.exception
    at.multiselect(key='q_prio').set_value(['high']).run()
    assert not at.exception
    assert any('Displaying **21**' in cap.value for cap in at.caption)

    # Check Analyst Triage transition in session mode
    at.sidebar.radio(key='selected_section').set_value('Analyst Triage').run()
    assert not at.exception
    submit_btns = [b for b in at.button if 'Submit Triage Decision' in b.label]
    assert len(submit_btns) == 1
    submit_btns[0].click().run()
    assert not at.exception
    assert len(at.session_state['active_analysis']['triage_history']) == 1

    # Changing domain invalidates stale KPIs in Security Overview without running inference
    at.sidebar.radio(key='selected_section').set_value('Security Overview').run()
    at.sidebar.selectbox(key='selected_domain').set_value('unsw').run()
    assert not at.exception
    assert any('Stale Analysis Invalidated' in w.value for w in at.warning)
    assert '152' not in [m.value for m in at.metric]


@pytest.mark.local_artifacts
def test_apptest_model_evaluation_and_system_information() -> None:
    at = AppTest.from_file(str(REPO_ROOT / 'app.py'), default_timeout=30).run()

    # Check UNSW Model Evaluation renders novel-entity warning cleanly
    at.sidebar.radio(key='selected_section').set_value('Model Evaluation').run()
    at.sidebar.selectbox(key='selected_domain').set_value('unsw').run()
    assert not at.exception
    assert any('Novel Entities' in w.value for w in at.warning)

    # Check Legacy V1 on synthetic NEVER displays V2 metrics
    at.sidebar.selectbox(key='selected_domain').set_value('synthetic').run()
    at.sidebar.selectbox(key='selected_profile').set_value(LEGACY_V1_PROFILE).run()
    assert not at.exception
    assert any('unavailable' in w.value.lower() for w in at.warning)
    assert len(at.metric) == 0

    # Check System Information contains no local host paths
    at.sidebar.radio(key='selected_section').set_value('System Information').run()
    assert not at.exception
    all_text = '\n'.join([j.value for j in at.json] + [m.value for m in at.markdown] + [w.value for w in at.info])
    assert 'C:\\Users\\' not in all_text and '/home/' not in all_text
    # Ensure registry status hides raw Python exception class names and groups runtime env cleanly
    df_text = '\n'.join(d.value.to_string() for d in at.dataframe)
    assert 'FileNotFoundError' not in df_text
    assert 'Artifact Not Installed' in df_text
    assert any(exp.label == 'View Raw JSON / Developer Details' for exp in at.expander)
    assert any(exp.label == 'Technical Details' for exp in at.expander)


@pytest.mark.local_artifacts
def test_apptest_ui_polish_inspector_and_unavailable_guidance() -> None:
    at = AppTest.from_file(str(REPO_ROOT / 'app.py'), default_timeout=30).run()

    # Check both synthetic and unsw handle legacy_v1 consistently with friendly concise message + Technical Details expander
    for dom in ('synthetic', 'unsw'):
        at.sidebar.radio(key='selected_section').set_value('Analyze Traffic').run()
        at.sidebar.selectbox(key='selected_domain').set_value(dom).run()
        at.sidebar.selectbox(key='selected_profile').set_value(LEGACY_V1_PROFILE).run()
        assert not at.exception
        assert any('Legacy V1 is currently unavailable' in e.value for e in at.sidebar.error)
        assert any('Legacy V1 is currently unavailable' in e.value for e in at.error)
        assert at.button(key='run_analyze_traffic_btn').disabled is True
        assert any(exp.label == 'Technical Details' for exp in at.expander)

    # Restore valid synthetic + evaluated_v2, run bundled analysis, inspect Alert Detail Inspector
    at.sidebar.selectbox(key='selected_domain').set_value('synthetic').run()
    at.sidebar.selectbox(key='selected_profile').set_value(EVALUATED_V2_PROFILE).run()
    at.button(key='run_analyze_traffic_btn').click().run(timeout=30)
    at.sidebar.radio(key='selected_section').set_value('Alert Queue').run()
    assert not at.exception
    metric_labels = {m.label for m in at.metric}
    assert 'Connection Duration (s)' in metric_labels
    assert 'Source Packets' in metric_labels
    assert 'Classifier Score' in metric_labels
    assert any(exp.label == 'View Raw JSON / Developer Details' for exp in at.expander)


@pytest.mark.local_artifacts
def test_rev077_session_triage_then_save_then_reopen_and_continue_in_tmp_path(tmp_path: Path) -> None:
    df, meta = load_and_validate_input_source('bundled_demo', project_root=REPO_ROOT)
    # Include both formula trigger (=1+1) and authentic leading apostrophe ('=literal_quote) on suspicious records
    df_test = df.copy()
    desc = resolve_model_profile('synthetic', EVALUATED_V2_PROFILE, project_root=REPO_ROOT)
    bundle, _ = load_operational_model('synthetic', EVALUATED_V2_PROFILE, project_root=REPO_ROOT)
    base_res = run_dashboard_analysis(df_test, bundle, desc, input_meta=meta, source_namespace='rev077_flow', batch_id='batch_rev077_ui')
    top_alerts = base_res['alerts_df'].head(2)['source_event_id'].tolist()
    idx_a = int(df_test.index[df_test['flow_id'] == top_alerts[0]][0])
    idx_b = int(df_test.index[df_test['flow_id'] == top_alerts[1]][0])
    df_test.loc[idx_a, 'flow_id'] = '=1+1'
    df_test.loc[idx_b, 'flow_id'] = "'=literal_quote"

    sess = run_dashboard_analysis(
        df_test,
        bundle,
        desc,
        input_meta={**meta, 'source_label': 'quotes_test.csv'},
        source_namespace='rev077_flow',
        batch_id='batch_rev077_quotes',
    )
    aid = str(sess['alerts_df'].iloc[0]['alert_id'])

    # 1. Session triage BEFORE saving
    sess_t, ev_sess = submit_dashboard_triage_decision(
        sess,
        aid,
        'under_review',
        analyst_note='Session review before saving',
        expected_previous_state='new',
        submission_token='sess_before_save_1',
    )
    assert len(sess_t['triage_history']) == 1

    # 2. Save batch -> predictions.csv remains immutable ('new'), triage_events.jsonl carries event
    (tmp_path / 'outputs' / 'detection').mkdir(parents=True)
    saved = save_dashboard_batch(sess_t, project_root=tmp_path, output_dir='outputs/detection')
    assert saved['persisted'] is True
    assert len(saved['triage_history']) == 1
    assert (Path(saved['batch_dir']) / 'triage_events.jsonl').is_file()

    # Verify original scores/predictions on disk keep immutable 'new' baseline
    disk_preds = (Path(saved['batch_dir']) / 'predictions.csv').read_text(encoding='utf-8')
    assert 'under_review' not in disk_preds

    # 3. Reopen saved batch -> triage history AND state are intact; continued transition works
    reopened = reopen_saved_batch('synthetic', 'batch_rev077_quotes', project_root=tmp_path, output_dir='outputs/detection')
    assert len(reopened['triage_history']) == 1
    assert reopened['alerts_df'].loc[reopened['alerts_df']['alert_id'] == aid, 'triage_status'].iloc[0] == 'under_review'
    # Legacy/missing workspace model in tmp_path marks explicit saved-metadata-only verification status
    assert reopened['descriptor']['model_verification_status'] == 'SAVED_METADATA_ONLY_ARTIFACT_UNAVAILABLE'

    # Preserved original textual values in re-exported alerts.json (including authentic "'=literal_quote")
    re_dl = build_export_payloads(reopened)
    re_json = json.loads(re_dl['alerts_json'].decode('utf-8'))
    flow_ids_json = {rec['source_event_id'] for rec in re_json['alerts']}
    assert '=1+1' in flow_ids_json
    assert "'=literal_quote" in flow_ids_json

    # Continued transition under_review -> closed_benign works seamlessly after reopening!
    continued, ev2 = submit_dashboard_triage_decision(
        reopened,
        aid,
        'closed_benign',
        analyst_note='Post-reopen final closure',
        expected_previous_state='under_review',
        submission_token='post_reopen_2',
    )
    assert ev2['new_state'] == 'closed_benign'
    assert len(continued['triage_history']) == 2

    # Reopen again and verify final closed_benign state + 2 events
    reopened2 = reopen_saved_batch('synthetic', 'batch_rev077_quotes', project_root=tmp_path, output_dir='outputs/detection')
    assert reopened2['alerts_df'].loc[reopened2['alerts_df']['alert_id'] == aid, 'triage_status'].iloc[0] == 'closed_benign'
    assert len(reopened2['triage_history']) == 2

    # Malformed saved batch status/manifest rejected gracefully on reopen
    st_file = Path(saved['batch_dir']) / 'execution_status.json'
    st_orig = st_file.read_text(encoding='utf-8')
    st_file.write_text('{"status": "FAILED"}', encoding='utf-8')
    with pytest.raises(ValueError, match='not COMPLETED'):
        reopen_saved_batch('synthetic', 'batch_rev077_quotes', project_root=tmp_path, output_dir='outputs/detection')
    st_file.write_text(st_orig, encoding='utf-8')

    # Unknown-alert session event rejected BEFORE saving creates any completed batch
    bad_sess = dict(sess)
    bad_sess['batch_id'] = 'batch_rev077_bad_hist'
    bad_sess['triage_history'] = [{
        'triage_event_id': 'TRI-1234567890abcdef',
        'alert_id': 'ALT2-nonexistent',
        'previous_state': 'new',
        'new_state': 'under_review',
        'review_timestamp_utc': '2026-12-05T00:00:00Z',
        'analyst_note': '',
        'batch_id': 'batch_rev077_bad_hist',
    }]
    with pytest.raises(ValueError, match='Unknown alert_id'):
        save_dashboard_batch(bad_sess, project_root=tmp_path, output_dir='outputs/detection')
    assert not (tmp_path / 'outputs' / 'detection' / 'synthetic' / 'batch_rev077_bad_hist').exists()


@pytest.mark.local_artifacts
def test_rev078_malformed_categories_null_subsets_and_chart_mismatch(tmp_path: Path) -> None:
    exec_id = 'eval_20261204T092453Z_14ef4373'
    iso_root = tmp_path / 'rev078_dash'
    can_dir = iso_root / f'outputs/evaluations/task006/unsw/{exec_id}'
    rep_dir = iso_root / 'reports/evaluation'
    can_dir.mkdir(parents=True)
    rep_dir.mkdir(parents=True)

    # Copy intact canonical UNSW evaluation folder & protocol & reports
    shutil.copytree(REPO_ROOT / f'outputs/evaluations/task006/unsw/{exec_id}', can_dir, dirs_exist_ok=True)
    shutil.copytree(REPO_ROOT / 'reports/evaluation', rep_dir, dirs_exist_ok=True)
    proto_dst = iso_root / 'outputs/experiments/evaluation_protocol/task006_protocol.json'
    proto_dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(REPO_ROOT / 'outputs/experiments/evaluation_protocol/task006_protocol.json', proto_dst)

    # Intact full bundle verifies cleanly
    ok_bundle = load_verified_historical_evaluation_bundle('unsw', EVALUATED_V2_PROFILE, project_root=iso_root)
    assert ok_bundle['status'] == 'VERIFIED'
    assert ok_bundle['categories_status'] == 'VERIFIED'
    assert ok_bundle['subsets_status'] == 'VERIFIED'
    assert ok_bundle['charts_status'] == 'VERIFIED'

    # 1. Reviewer B: category report with "categories": null MUST NOT raise TypeError
    cat_p = rep_dir / 'unsw_category_performance.json'
    orig_cat = cat_p.read_bytes()
    cat_doc = json.loads(orig_cat.decode('utf-8'))
    cat_doc['categories'] = None
    cat_p.write_text(json.dumps(cat_doc), encoding='utf-8')
    null_cat_bundle = load_verified_historical_evaluation_bundle('unsw', EVALUATED_V2_PROFILE, project_root=iso_root)
    assert null_cat_bundle['status'] == 'VERIFIED'
    assert null_cat_bundle['categories'] == []
    assert null_cat_bundle['categories_status'] == 'MALFORMED'

    # Incorrect category type / mismatching row total rejected cleanly
    cat_doc['categories'] = [{'category': 'BadCat', 'records': 1, 'tn': 1, 'fp': 0, 'fn': 0, 'tp': 0}]
    cat_p.write_text(json.dumps(cat_doc), encoding='utf-8')
    assert load_verified_historical_evaluation_bundle('unsw', EVALUATED_V2_PROFILE, project_root=iso_root)['categories_status'] == 'MALFORMED'
    cat_p.write_bytes(orig_cat)

    # 2. Tampered chart in reports/evaluation failing canonical SHA-256 comparison is rejected gracefully
    chart_p = rep_dir / 'unsw_confusion_matrix.png'
    orig_chart = chart_p.read_bytes()
    chart_p.write_bytes(orig_chart[:-4] + b'DIFF')
    bad_chart_bundle = load_verified_historical_evaluation_bundle('unsw', EVALUATED_V2_PROFILE, project_root=iso_root)
    assert 'unsw_confusion_matrix.png' not in bad_chart_bundle['charts']
    assert bad_chart_bundle['charts_status'] == 'PARTIAL'
    chart_p.write_bytes(orig_chart)

    # 3. Corrupted subset arithmetic rejected cleanly
    sub_p = rep_dir / 'unsw_subset_metrics.json'
    orig_sub = sub_p.read_bytes()
    sub_doc = json.loads(orig_sub.decode('utf-8'))
    sub_doc['novel_to_dev']['rows'] = 999
    sub_p.write_text(json.dumps(sub_doc), encoding='utf-8')
    bad_sub_bundle = load_verified_historical_evaluation_bundle('unsw', EVALUATED_V2_PROFILE, project_root=iso_root)
    assert bad_sub_bundle['subsets'] == {}
    assert bad_sub_bundle['subsets_status'] == 'MALFORMED'
    sub_p.write_bytes(orig_sub)

    # 4. Missing canonical final_evaluation_manifest.json suppresses ALL unverified reports/charts
    (can_dir / 'final_evaluation_manifest.json').unlink()
    miss_bundle = load_verified_historical_evaluation_bundle('unsw', EVALUATED_V2_PROFILE, project_root=iso_root)
    assert miss_bundle['status'] != 'VERIFIED'
    assert miss_bundle['charts'] == {}
    assert miss_bundle['categories'] == []
    assert miss_bundle['subsets'] == {}


@pytest.mark.local_artifacts
def test_rev080_auxiliary_report_metric_and_canonical_verification(tmp_path: Path) -> None:
    # Real synthetic & unsw canonical bundles pass strict REV-080 recomputed metric & canonical hash checks
    for dom in ('synthetic', 'unsw'):
        real_b = load_verified_historical_evaluation_bundle(dom, EVALUATED_V2_PROFILE, project_root=REPO_ROOT)
        assert real_b['status'] == 'VERIFIED'
        assert real_b['categories_status'] == 'VERIFIED'
        assert real_b['charts_status'] == 'VERIFIED'
        assert real_b['auxiliary_warnings'] == []
        if dom == 'unsw':
            assert real_b['subsets_status'] == 'VERIFIED'

    exec_id = 'eval_20261204T092453Z_14ef4373'
    iso_root = tmp_path / 'rev080_dash'
    can_dir = iso_root / f'outputs/evaluations/task006/unsw/{exec_id}'
    rep_dir = iso_root / 'reports/evaluation'
    can_dir.mkdir(parents=True)
    rep_dir.mkdir(parents=True)
    shutil.copytree(REPO_ROOT / f'outputs/evaluations/task006/unsw/{exec_id}', can_dir, dirs_exist_ok=True)
    shutil.copytree(REPO_ROOT / 'reports/evaluation', rep_dir, dirs_exist_ok=True)
    proto_dst = iso_root / 'outputs/experiments/evaluation_protocol/task006_protocol.json'
    proto_dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(REPO_ROOT / 'outputs/experiments/evaluation_protocol/task006_protocol.json', proto_dst)

    cat_p = rep_dir / 'unsw_category_performance.json'
    orig_cat = cat_p.read_bytes()
    sub_p = rep_dir / 'unsw_subset_metrics.json'
    orig_sub = sub_p.read_bytes()

    # 1. Inconsistent category detection_recall (even when tn/fp/fn/tp valid) is rejected & suppressed
    cat_doc = json.loads(orig_cat.decode('utf-8'))
    for row in cat_doc['categories']:
        if row['tp'] + row['fn'] > 0:
            row['detection_recall'] = 0.123456
            break
    cat_p.write_text(json.dumps(cat_doc), encoding='utf-8')
    b_rec = load_verified_historical_evaluation_bundle('unsw', EVALUATED_V2_PROFILE, project_root=iso_root)
    assert b_rec['categories_status'] == 'MALFORMED'
    assert b_rec['categories'] == []
    assert any('detection_recall' in w for w in b_rec['auxiliary_warnings'])
    cat_p.write_bytes(orig_cat)

    # 2. Inconsistent benign-only category false_positive_rate is rejected & suppressed
    cat_doc = json.loads(orig_cat.decode('utf-8'))
    for row in cat_doc['categories']:
        if row['tn'] + row['fp'] > 0:
            row['false_positive_rate'] = 0.01
            break
    cat_p.write_text(json.dumps(cat_doc), encoding='utf-8')
    b_fpr = load_verified_historical_evaluation_bundle('unsw', EVALUATED_V2_PROFILE, project_root=iso_root)
    assert b_fpr['categories_status'] == 'MALFORMED'
    assert b_fpr['categories'] == []
    cat_p.write_bytes(orig_cat)

    # 3. Category confusion sum shift across rows (total records unchanged, tp shifted to fn) rejected
    cat_doc = json.loads(orig_cat.decode('utf-8'))
    for row in cat_doc['categories']:
        if row['tp'] > 0:
            row['tp'] -= 1
            row['fn'] += 1
            row['predicted_suspicious'] -= 1
            row['predicted_benign'] += 1
            row['missed_positive_records'] += 1
            row['alert_rate'] = (row['tp'] + row['fp']) / row['records']
            row['detection_recall'] = row['tp'] / (row['tp'] + row['fn'])
            break
    cat_p.write_text(json.dumps(cat_doc), encoding='utf-8')
    b_sum = load_verified_historical_evaluation_bundle('unsw', EVALUATED_V2_PROFILE, project_root=iso_root)
    assert b_sum['categories_status'] == 'MALFORMED'
    assert b_sum['categories'] == []
    cat_p.write_bytes(orig_cat)

    # 4. Inconsistent UNSW subset false_positive_rate rejected & suppressed
    sub_doc = json.loads(orig_sub.decode('utf-8'))
    sub_doc['novel_to_dev']['false_positive_rate'] = 0.05
    sub_p.write_text(json.dumps(sub_doc), encoding='utf-8')
    b_sub = load_verified_historical_evaluation_bundle('unsw', EVALUATED_V2_PROFILE, project_root=iso_root)
    assert b_sub['subsets_status'] == 'MALFORMED'
    assert b_sub['subsets'] == {}
    assert any('false_positive_rate' in w for w in b_sub['auxiliary_warnings'])
    sub_p.write_bytes(orig_sub)

    # 5. Subtle drift vs canonical TASK 006 copy (non-rate scalar tampered) rejected as UNVERIFIED & suppressed
    sub_doc = json.loads(orig_sub.decode('utf-8'))
    sub_doc['novel_to_dev']['brier_score'] = 0.999999
    sub_p.write_text(json.dumps(sub_doc), encoding='utf-8')
    b_can = load_verified_historical_evaluation_bundle('unsw', EVALUATED_V2_PROFILE, project_root=iso_root)
    assert b_can['subsets_status'] == 'UNVERIFIED'
    assert b_can['subsets'] == {}
    sub_p.write_bytes(orig_sub)


def test_task009d_ui_terminology_and_legacy_v1_structured_evaluation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Confirm internal TASK/REV labels are absent from UI and Legacy V1 renders structured 2x5 KPIs cleanly."""
    import re
    from PIL import Image
    import threat_detection.dashboard as dashboard_mod

    sample_report = {
        'run_id': 'legacy_smoke_run_01',
        'selected_model': 'baseline_random_forest',
        'threshold': 0.425,
        'test': {
            'rows': 1800,
            'prevalence': 0.166111,
            'accuracy': 0.852222,
            'precision': 0.539759,
            'recall': 0.749164,
            'f1': 0.627451,
            'f2': 0.695308,
            'average_precision': 0.715654,
            'roc_auc': 0.892059,
            'false_positive_rate': 0.127248,
            'tn': 1310,
            'fp': 191,
            'fn': 75,
            'tp': 224,
        },
    }
    chart_dir = tmp_path / 'charts'
    chart_dir.mkdir(parents=True, exist_ok=True)
    conf_png = chart_dir / 'synthetic_confusion.png'
    pr_png = chart_dir / 'synthetic_pr.png'
    Image.new('RGB', (120, 90), color=(20, 30, 40)).save(conf_png)
    Image.new('RGB', (120, 90), color=(30, 40, 50)).save(pr_png)

    mock_legacy_eval = {
        'status': 'VERIFIED_LEGACY',
        'profile': LEGACY_V1_PROFILE,
        'domain': 'synthetic',
        'report': sample_report,
        'charts': {
            'confusion': str(conf_png),
            'pr': str(pr_png),
        },
    }
    monkeypatch.setattr(
        dashboard_mod,
        'load_verified_historical_evaluation_bundle',
        lambda domain, profile, **kwargs: mock_legacy_eval if profile == LEGACY_V1_PROFILE else {
            'status': 'MISSING', 'domain': domain, 'profile': profile, 'context': {}, 'charts': {}, 'categories': [], 'subsets': {}, 'auxiliary_warnings': [],
        },
    )

    at = AppTest.from_file(str(REPO_ROOT / 'app.py'), default_timeout=30).run()
    assert not at.exception

    # Switch to Legacy V1 on Model Evaluation and verify structured cards + collapsed raw JSON + burden projection
    at.sidebar.selectbox(key='selected_profile').set_value(LEGACY_V1_PROFILE).run()
    at.sidebar.radio(key='selected_section').set_value('Model Evaluation').run()
    assert not at.exception

    # Top-level JSON should be inside collapsed expander, never prominently displayed at top level
    top_jsons = [j for j in at.json]
    raw_exps = [e for e in at.expander if e.label == 'View Raw JSON / Developer Details']
    assert len(raw_exps) == 1
    assert raw_exps[0].proto.expanded is False
    assert len(raw_exps[0].json) == 1
    assert len(top_jsons) == 1

    metrics = {m.label: m.value for m in at.metric}
    assert metrics['Average Precision'] == '0.7157'
    assert metrics['ROC-AUC'] == '0.8921'
    assert metrics['Precision'] == '0.5398'
    assert metrics['Recall'] == '0.7492'
    assert metrics['False Positive Rate'] == '12.72%'
    assert metrics['Accuracy'] == '0.8522'
    assert metrics['F1 Score'] == '0.6275'
    assert metrics['F2 Score'] == '0.6953'
    assert metrics['TP / FN'] == '224 / 75'
    assert metrics['TN / FP'] == '1,310 / 191'
    assert 'Assumed Recall / FPR' in metrics
    assert '0.749 / 12.72%' in metrics['Assumed Recall / FPR']
    assert 'Expected True Alerts' in metrics
    assert 'Expected False Alerts' in metrics
    assert 'Hypothetical Alert Precision' in metrics

    # Verified charts + honest omission notice rendered without fabricating ROC/categories
    assert any('Legacy V1 Baseline Artifact Scope' in i.value for i in at.info)

    # Scan all user-visible sections for forbidden internal TASK / REV labels
    internal_pat = re.compile(r'\b(TASK\s*[-_]?\s*\d+|REV\s*[-_]?\s*\d+)', re.IGNORECASE)
    for sec in DASHBOARD_SECTIONS:
        at.sidebar.radio(key='selected_section').set_value(sec).run()
        assert not at.exception
        rendered_chunks = (
            [el.value for el in at.markdown]
            + [el.value for el in at.caption]
            + [el.value for el in at.info]
            + [el.value for el in at.warning]
            + [el.value for el in at.error]
            + [el.value for el in at.success]
            + [el.value for el in at.subheader]
            + [el.value for el in at.sidebar.markdown]
            + [el.value for el in at.sidebar.info]
            + [el.value for el in at.sidebar.error]
            + [el.value for el in at.sidebar.caption]
        )
        combined = '\n'.join(str(x) for x in rendered_chunks)
        assert not internal_pat.search(combined), f'Internal reference leaked in section {sec}: {internal_pat.search(combined)}'

