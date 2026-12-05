"""Unit tests for local analyst triage state machine and append-only JSONL history."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pandas as pd
import pytest

from threat_detection.triage import (
    MAX_ANALYST_NOTE_LENGTH,
    apply_triage_decision,
    get_latest_triage_states,
    load_triage_history,
    persist_triage_history,
    reset_immutable_triage_baseline,
    synchronize_dataframe_triage_states,
    validate_triage_history_events,
)


def _sample_scored_batch() -> pd.DataFrame:
    return pd.DataFrame([
        {
            'alert_id': 'ALT2-' + 'a' * 32,
            'observation_id': 'OBS2-' + '1' * 24,
            'observed_timestamp': '2026-01-01T00:00:00Z',
            'score': 0.85,
            'threshold': 0.40,
            'prediction': 'suspicious',
            'priority': 'high',
            'triage_status': 'new',
        },
        {
            'alert_id': '',
            'observation_id': 'OBS2-' + '2' * 24,
            'observed_timestamp': '2026-01-01T00:00:01Z',
            'score': 0.12,
            'threshold': 0.40,
            'prediction': 'benign',
            'priority': 'none',
            'triage_status': 'not_applicable',
        },
    ])


def test_triage_lifecycle_transitions_history_and_prediction_immutability(tmp_path):
    df = _sample_scored_batch()
    log_path = tmp_path / 'batch_01' / 'triage_events.jsonl'
    aid = df.loc[0, 'alert_id']

    # Valid transitions: new -> under_review -> closed_benign -> under_review -> closed_suspicious
    d1, e1 = apply_triage_decision(df, aid, 'under_review', analyst_note='Investigating spike', triage_log_path=log_path, allowed_root=tmp_path, batch_id='batch_01')
    assert e1['previous_state'] == 'new'
    assert e1['new_state'] == 'under_review'
    assert d1.loc[0, 'triage_status'] == 'under_review'

    d2, e2 = apply_triage_decision(d1, aid, 'closed_benign', analyst_note='Confirmed backup transfer', triage_log_path=log_path, allowed_root=tmp_path, batch_id='batch_01')
    assert d2.loc[0, 'triage_status'] == 'closed_benign'

    d3, _ = apply_triage_decision(d2, aid, 'under_review', analyst_note='Reopened on correlated log', triage_log_path=log_path, allowed_root=tmp_path, batch_id='batch_01')
    d4, _ = apply_triage_decision(d3, aid, 'closed_suspicious', analyst_note='Escalated to lab lead', triage_log_path=log_path, allowed_root=tmp_path, batch_id='batch_01')
    assert d4.loc[0, 'triage_status'] == 'closed_suspicious'

    # Predictions, scores, thresholds, alert_id, and observed_timestamp MUST stay untouched
    for col in ('alert_id', 'observation_id', 'observed_timestamp', 'score', 'threshold', 'prediction', 'priority'):
        assert df[col].tolist() == d4[col].tolist()

    # Prior events preserved in append-only JSONL
    history = load_triage_history(log_path, allowed_root=tmp_path)
    assert len(history) == 4
    assert [ev['new_state'] for ev in history] == ['under_review', 'closed_benign', 'under_review', 'closed_suspicious']
    assert get_latest_triage_states(history)[aid] == 'closed_suspicious'


def test_triage_rejects_invalid_transitions_unknown_ids_oversized_notes_and_escapes(tmp_path):
    df = _sample_scored_batch()
    log_path = tmp_path / 'batch_01' / 'triage_events.jsonl'
    aid = df.loc[0, 'alert_id']

    # Invalid direct self-transition or closed -> closed jump
    with pytest.raises(ValueError, match='already in triage state'):
        apply_triage_decision(df, aid, 'new')
    closed_df, _ = apply_triage_decision(df, aid, 'closed_benign')
    with pytest.raises(ValueError, match='Invalid triage state transition'):
        apply_triage_decision(closed_df, aid, 'closed_suspicious')

    # Unknown alert ID and non-alert rejection
    with pytest.raises(ValueError, match='Unknown alert_id'):
        apply_triage_decision(df, 'ALT2-unknown', 'under_review')
    with pytest.raises(ValueError, match='Unknown or empty alert_id'):
        apply_triage_decision(df, '', 'under_review')

    # Oversized note & NUL bytes rejected
    with pytest.raises(ValueError, match='maximum allowed length'):
        apply_triage_decision(df, aid, 'under_review', analyst_note='x' * (MAX_ANALYST_NOTE_LENGTH + 1))
    with pytest.raises(ValueError, match='NUL'):
        apply_triage_decision(df, aid, 'under_review', analyst_note='bad\x00note')

    # Path escape outside allowed_root rejected
    outside = tmp_path.parent / 'escape_triage.jsonl'
    with pytest.raises(ValueError, match='escapes approved directory'):
        apply_triage_decision(df, aid, 'under_review', triage_log_path=outside, allowed_root=tmp_path)


def test_rev072_authoritative_persisted_state_duplicate_indices_and_reruns(tmp_path):
    df = _sample_scored_batch()
    log_path = tmp_path / 'batch_01' / 'triage_events.jsonl'
    aid = df.loc[0, 'alert_id']

    # 1. Persistent triage requires explicit allowed_root
    with pytest.raises(ValueError, match='allowed_root'):
        apply_triage_decision(df, aid, 'under_review', triage_log_path=log_path, allowed_root=None)

    # 2. First decision persists new -> closed_benign
    d1, _ = apply_triage_decision(
        df, aid, 'closed_benign',
        analyst_note='False alarm',
        triage_log_path=log_path,
        allowed_root=tmp_path,
        batch_id='batch_01',
        submission_token='sub_001',
    )
    assert d1.loc[0, 'triage_status'] == 'closed_benign'

    # 3. Calling again with original stale `df` ('new') MUST fail against persisted 'closed_benign'
    with pytest.raises(ValueError, match='Stale triage state'):
        apply_triage_decision(
            df, aid, 'closed_suspicious',
            analyst_note='Conflicting stale overwrite',
            triage_log_path=log_path,
            allowed_root=tmp_path,
            batch_id='batch_01',
        )

    # 4. Duplicate submission token rejected even when caller state matches
    with pytest.raises(ValueError, match='Duplicate triage submission'):
        apply_triage_decision(
            d1, aid, 'under_review',
            triage_log_path=log_path,
            allowed_root=tmp_path,
            batch_id='batch_01',
            submission_token='sub_001',
        )

    # 5. History still contains only the first valid event
    hist = load_triage_history(log_path, allowed_root=tmp_path, expected_batch_id='batch_01')
    assert len(hist) == 1

    # 6. Duplicate DataFrame indices must NOT update unrelated rows sharing the same index label
    dup_idx_df = _sample_scored_batch().copy()
    dup_idx_df.index = pd.Index([0, 0])
    dup_log = tmp_path / 'batch_dup' / 'triage_events.jsonl'
    upd_dup, _ = apply_triage_decision(
        dup_idx_df, aid, 'under_review',
        triage_log_path=dup_log,
        allowed_root=tmp_path,
        batch_id='batch_dup',
    )
    assert upd_dup.iloc[0]['triage_status'] == 'under_review'
    assert upd_dup.iloc[1]['triage_status'] == 'not_applicable'

    # 7. Malformed JSONL & inconsistent persisted chain rejected
    bad_log = tmp_path / 'batch_bad' / 'triage_events.jsonl'
    bad_log.parent.mkdir(parents=True)
    bad_log.write_text('{"bad json\n', encoding='utf-8')
    with pytest.raises(ValueError, match='Malformed JSON'):
        load_triage_history(bad_log, allowed_root=tmp_path)

    bad_chain_log = tmp_path / 'batch_chain' / 'triage_events.jsonl'
    bad_chain_log.parent.mkdir(parents=True)
    bad_chain_log.write_text(
        '{"triage_event_id":"TRI-11111111","alert_id":"' + aid + '","previous_state":"under_review","new_state":"closed_benign","review_timestamp_utc":"2026-01-01T00:00:00Z","analyst_note":""}\n',
        encoding='utf-8',
    )
    with pytest.raises(ValueError, match='Inconsistent triage chain'):
        load_triage_history(bad_chain_log, allowed_root=tmp_path)


def test_rev077_session_to_persistent_triage_concurrency_and_validation(tmp_path):
    df = _sample_scored_batch()
    aid = df.loc[0, 'alert_id']

    # 1. Session-only triage (triage_log_path=None) -> validate & persist to disk cleanly
    sess_df, ev1 = apply_triage_decision(
        df,
        aid,
        'under_review',
        analyst_note='Session initial review',
        batch_id='batch_rev077_01',
        submission_token='sess_tok_1',
    )
    baseline = reset_immutable_triage_baseline(sess_df)
    assert baseline.loc[0, 'triage_status'] == 'new'
    assert df['score'].tolist() == baseline['score'].tolist()

    log_path = tmp_path / 'batch_rev077_01' / 'triage_events.jsonl'
    persisted = persist_triage_history(
        log_path,
        [ev1],
        allowed_root=tmp_path,
        expected_batch_id='batch_rev077_01',
        valid_alert_ids={aid},
    )
    assert len(persisted) == 1

    # Reconstructing state solely from history works cleanly regardless of baked baseline 'new'
    loaded = load_triage_history(
        log_path,
        allowed_root=tmp_path,
        expected_batch_id='batch_rev077_01',
        valid_alert_ids={aid},
    )
    synced = synchronize_dataframe_triage_states(baseline, loaded)
    assert synced.loc[0, 'triage_status'] == 'under_review'

    # Subsequent persistent transition under_review -> closed_benign succeeds cleanly
    d2, ev2 = apply_triage_decision(
        synced,
        aid,
        'closed_benign',
        analyst_note='Follow-up verified benign',
        triage_log_path=log_path,
        allowed_root=tmp_path,
        batch_id='batch_rev077_01',
        expected_previous_state='under_review',
        submission_token='sess_tok_2',
    )
    assert d2.loc[0, 'triage_status'] == 'closed_benign'
    assert ev2['previous_state'] == 'under_review'

    # 2. Reject unknown alert_id, duplicate submission_token, mismatched batch_id, and broken chains in history validation
    with pytest.raises(ValueError, match='Unknown alert_id'):
        validate_triage_history_events([ev1], expected_batch_id='batch_rev077_01', valid_alert_ids={'ALT2-other'})
    with pytest.raises(ValueError, match='batch_id mismatch'):
        validate_triage_history_events([ev1], expected_batch_id='wrong_batch', valid_alert_ids={aid})
    bad_dup_tok = dict(ev2, triage_event_id='TRI-deadbeef12345678', submission_token='sess_tok_1')
    with pytest.raises(ValueError, match='Duplicate submission_token'):
        validate_triage_history_events([ev1, bad_dup_tok], expected_batch_id='batch_rev077_01', valid_alert_ids={aid})

    # 3. Single-user concurrency guard: two parallel submissions starting from stale 'new' cannot overwrite each other
    race_log = tmp_path / 'batch_race' / 'triage_events.jsonl'
    race_df = _sample_scored_batch()

    def _submit(target_state: str, tok: str) -> str:
        apply_triage_decision(
            race_df,
            aid,
            target_state,
            triage_log_path=race_log,
            allowed_root=tmp_path,
            batch_id='batch_race',
            expected_previous_state='new',
            submission_token=tok,
        )
        return target_state

    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(_submit, 'under_review', 'race_tok_1')
        f2 = pool.submit(_submit, 'closed_benign', 'race_tok_2')
        outcomes = []
        errors = []
        for fut in (f1, f2):
            try:
                outcomes.append(fut.result())
            except (ValueError, RuntimeError) as exc:
                errors.append(str(exc))

    assert len(outcomes) == 1
    assert len(errors) == 1
    assert len(load_triage_history(race_log, allowed_root=tmp_path, expected_batch_id='batch_race')) == 1
