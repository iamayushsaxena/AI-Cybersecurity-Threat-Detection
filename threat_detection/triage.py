"""Lightweight single-user local analyst triage workflow and authoritative batch-local JSONL history (REV-072)."""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import stat
import threading
import time
from typing import Any, Iterator, Sequence
import uuid

import pandas as pd

TRIAGE_ALERT_STATES = ('new', 'under_review', 'closed_benign', 'closed_suspicious')
NON_ALERT_TRIAGE_STATE = 'not_applicable'
MAX_ANALYST_NOTE_LENGTH = 500
MAX_SUBMISSION_TOKEN_LENGTH = 128

ALLOWED_TRIAGE_TRANSITIONS: dict[str, frozenset[str]] = {
    'new': frozenset({'under_review', 'closed_benign', 'closed_suspicious'}),
    'under_review': frozenset({'new', 'closed_benign', 'closed_suspicious'}),
    'closed_benign': frozenset({'under_review'}),
    'closed_suspicious': frozenset({'under_review'}),
    'not_applicable': frozenset(),
}

TRIAGE_SCOPE_NOTE = (
    'Single-user batch-local lab triage log only; NOT a tamper-proof production audit trail and '
    'does NOT alter classifier predictions, scores, thresholds, or confirmed incident truth. '
    'Decisions remain scoped to the saved batch and do not propagate across separate batches. '
    'Session-only triage transitions live in memory until the batch is saved to disk, at which '
    'point the validated event chain is written atomically to triage_events.jsonl.'
)

_PROCESS_LOCKS_GUARD = threading.Lock()
_PROCESS_LOCKS: dict[str, threading.Lock] = {}


def _get_process_lock(canonical_log: Path) -> threading.Lock:
    key = str(canonical_log)
    with _PROCESS_LOCKS_GUARD:
        lock = _PROCESS_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _PROCESS_LOCKS[key] = lock
        return lock


@contextmanager
def _triage_file_lock(safe_log: Path, *, timeout_seconds: float = 2.5) -> Iterator[None]:
    """Serialize persistent local triage read-validate-write cycles across threads and local sessions."""
    canonical = Path(os.path.realpath(safe_log)).resolve()
    proc_lock = _get_process_lock(canonical)
    if not proc_lock.acquire(timeout=timeout_seconds):
        raise RuntimeError(
            'Concurrent local triage conflict detected in current process; reload batch and retry.'
        )
    lock_file = canonical.with_name(f'.{canonical.name}.lock')
    fd: int | None = None
    try:
        canonical.parent.mkdir(parents=True, exist_ok=True)
        deadline = time.monotonic() + timeout_seconds
        while True:
            try:
                if _is_reparse_or_symlink(lock_file):
                    raise ValueError(f'Refusing symlink/reparse triage lock path: {lock_file}')
                fd = os.open(lock_file, os.O_CREAT | os.O_EXCL | os.O_RDWR)
                os.write(fd, f'{os.getpid()}:{threading.get_ident()}\n'.encode('ascii', errors='ignore'))
                break
            except FileExistsError:
                if time.monotonic() >= deadline:
                    raise RuntimeError(
                        'Concurrent persistent triage lock conflict across local sessions; reload batch before retrying.'
                    )
                time.sleep(0.02)
        yield
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
            try:
                lock_file.unlink()
            except OSError:
                pass
        proc_lock.release()


def _is_reparse_or_symlink(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
        if path.exists():
            st = os.lstat(path)
            reparse_flag = getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0)
            if reparse_flag and (getattr(st, 'st_file_attributes', 0) & reparse_flag):
                return True
    except OSError:
        return False
    return False


def _validate_triage_note(note: Any) -> str:
    if note is None:
        return ''
    if not isinstance(note, str):
        raise ValueError('analyst_note must be a string')
    if '\x00' in note:
        raise ValueError('analyst_note cannot contain NUL bytes')
    cleaned = ' '.join(note.replace('\r', ' ').replace('\n', ' ').split())
    if len(cleaned) > MAX_ANALYST_NOTE_LENGTH:
        raise ValueError(
            f'analyst_note exceeds maximum allowed length of {MAX_ANALYST_NOTE_LENGTH} characters ({len(cleaned)})'
        )
    return cleaned


def _validate_triage_log_path(log_path: str | Path, allowed_root: str | Path | None = None) -> Path:
    if '\x00' in str(log_path):
        raise ValueError('triage_log_path contains invalid NUL byte')
    if allowed_root is None:
        raise ValueError('Persistent triage requires an explicit approved local allowed_root directory')
    if '\x00' in str(allowed_root):
        raise ValueError('allowed_root contains invalid NUL byte')

    root_cand = Path(allowed_root)
    if '..' in root_cand.parts:
        raise ValueError('Path traversal rejected in allowed_root')
    root_probe = root_cand if root_cand.is_absolute() else (Path.cwd() / root_cand)
    for anc in (root_probe, *root_probe.parents):
        if _is_reparse_or_symlink(anc):
            raise ValueError(f'Refusing symlink/reparse component in allowed_root: {anc}')
    root_res = Path(os.path.realpath(root_probe)).resolve()

    cand = Path(log_path)
    if '..' in cand.parts:
        raise ValueError('Path traversal rejected in triage_log_path')
    probe = cand if cand.is_absolute() else (root_res / cand)
    for anc in (probe, *probe.parents):
        if _is_reparse_or_symlink(anc):
            raise ValueError(f'Refusing symlink/reparse path component in triage_log_path: {anc}')
    resolved = Path(os.path.realpath(probe)).resolve()
    if root_res not in resolved.parents:
        raise ValueError(f'triage_log_path escapes approved directory {root_res}: {resolved}')
    return resolved


def validate_triage_transition(previous_state: str, new_state: str) -> None:
    if previous_state == NON_ALERT_TRIAGE_STATE:
        raise ValueError('Cannot triage non-alert observations (status="not_applicable")')
    if previous_state not in ALLOWED_TRIAGE_TRANSITIONS:
        raise ValueError(f'Invalid current triage state {previous_state!r}')
    if new_state not in TRIAGE_ALERT_STATES:
        raise ValueError(
            f'Unsupported target triage state {new_state!r}; expected one of {TRIAGE_ALERT_STATES}'
        )
    if new_state == previous_state:
        raise ValueError(f'Alert is already in triage state {new_state!r}')
    allowed_targets = ALLOWED_TRIAGE_TRANSITIONS[previous_state]
    if new_state not in allowed_targets:
        raise ValueError(
            f'Invalid triage state transition {previous_state!r} -> {new_state!r}; '
            f'allowed: {sorted(allowed_targets)}'
        )


def _validate_persisted_event(
    item: Any,
    idx: int,
    running_states: dict[str, str],
    seen_event_ids: set[str],
    seen_tokens: set[str],
    expected_batch_id: str | None = None,
    valid_alert_ids: set[str] | frozenset[str] | None = None,
    require_batch_id: bool = False,
) -> dict[str, Any]:
    if not isinstance(item, dict):
        raise ValueError(f'Malformed triage event at line {idx + 1}: expected JSON object')
    eid = item.get('triage_event_id')
    if not isinstance(eid, str) or not eid.startswith('TRI-') or len(eid) < 8 or eid in seen_event_ids:
        raise ValueError(f'Invalid or duplicate triage_event_id at line {idx + 1}')
    seen_event_ids.add(eid)

    aid = item.get('alert_id')
    if not isinstance(aid, str) or not aid.strip():
        raise ValueError(f'Invalid alert_id in triage history at line {idx + 1}')
    if valid_alert_ids is not None and aid not in valid_alert_ids:
        raise ValueError(f'Unknown alert_id {aid!r} in triage history at line {idx + 1}')

    prev_s = item.get('previous_state')
    new_s = item.get('new_state')
    if not isinstance(prev_s, str) or not isinstance(new_s, str):
        raise ValueError(f'Missing state strings in triage history at line {idx + 1}')

    expected_prev = running_states.get(aid, 'new')
    if prev_s != expected_prev:
        raise ValueError(
            f'Inconsistent triage chain for {aid!r} at line {idx + 1}: '
            f'expected previous_state {expected_prev!r}, found {prev_s!r}'
        )
    validate_triage_transition(prev_s, new_s)

    ts = item.get('review_timestamp_utc')
    if not isinstance(ts, str) or not ts.strip():
        raise ValueError(f'Invalid review_timestamp_utc in triage history at line {idx + 1}')
    try:
        datetime.fromisoformat(ts.replace('Z', '+00:00'))
    except ValueError as exc:
        raise ValueError(f'Malformed review_timestamp_utc at line {idx + 1}: {exc}') from exc

    _validate_triage_note(item.get('analyst_note', ''))

    tok = item.get('submission_token')
    if tok is not None:
        if not isinstance(tok, str) or not tok.strip() or len(tok) > MAX_SUBMISSION_TOKEN_LENGTH:
            raise ValueError(f'Malformed submission_token at line {idx + 1}')
        clean_tok = tok.strip()
        if clean_tok in seen_tokens:
            raise ValueError(f'Duplicate submission_token in triage history at line {idx + 1}: {clean_tok!r}')
        seen_tokens.add(clean_tok)

    ev_batch = item.get('batch_id')
    if expected_batch_id is not None:
        if require_batch_id and not isinstance(ev_batch, str):
            raise ValueError(f'Missing batch_id in triage event at line {idx + 1}')
        if ev_batch is not None and ev_batch != expected_batch_id:
            raise ValueError(
                f'Triage event batch_id mismatch at line {idx + 1}: {ev_batch!r} != {expected_batch_id!r}'
            )

    running_states[aid] = new_s
    return dict(item)


def _atomic_write_jsonl(target: Path, lines: list[str]) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target.with_name(f'.tmp_{target.name}_{os.getpid()}_{uuid.uuid4().hex[:8]}')
    try:
        tmp_path.write_text(''.join(lines), encoding='utf-8')
        os.replace(tmp_path, target)
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def validate_triage_history_events(
    events: Sequence[Any],
    *,
    expected_batch_id: str | None = None,
    valid_alert_ids: set[str] | frozenset[str] | None = None,
    require_batch_id: bool = True,
) -> list[dict[str, Any]]:
    """Strictly validate an ordered list of triage events against batch identity and known alert IDs."""
    if not isinstance(events, Sequence) or isinstance(events, (str, bytes)):
        raise ValueError('Triage history must be an ordered sequence of event dictionaries')
    validated: list[dict[str, Any]] = []
    running_states: dict[str, str] = {}
    seen_event_ids: set[str] = set()
    seen_tokens: set[str] = set()
    for idx, item in enumerate(events):
        validated.append(
            _validate_persisted_event(
                item,
                idx,
                running_states,
                seen_event_ids,
                seen_tokens,
                expected_batch_id=expected_batch_id,
                valid_alert_ids=valid_alert_ids,
                require_batch_id=require_batch_id,
            )
        )
    return validated


def persist_triage_history(
    triage_log_path: str | Path,
    events: Sequence[dict[str, Any]],
    *,
    allowed_root: str | Path | None = None,
    expected_batch_id: str | None = None,
    valid_alert_ids: set[str] | frozenset[str] | None = None,
) -> list[dict[str, Any]]:
    """Atomically validate and persist an initial triage event chain to a new batch JSONL log."""
    safe_log = _validate_triage_log_path(triage_log_path, allowed_root=allowed_root)
    validated = validate_triage_history_events(
        list(events),
        expected_batch_id=expected_batch_id,
        valid_alert_ids=valid_alert_ids,
        require_batch_id=(expected_batch_id is not None),
    )
    if not validated:
        return []
    with _triage_file_lock(safe_log):
        if safe_log.exists() and safe_log.stat().st_size > 0:
            raise FileExistsError(f'Refusing to overwrite non-empty triage log: {safe_log}')
        lines = [json.dumps(ev, sort_keys=True, allow_nan=False) + '\n' for ev in validated]
        _atomic_write_jsonl(safe_log, lines)
    return validated


def reset_immutable_triage_baseline(scored_records: pd.DataFrame) -> pd.DataFrame:
    """Return a clean copy resetting mutable analyst triage state without touching predictions/scores."""
    if not isinstance(scored_records, pd.DataFrame):
        raise ValueError('scored_records must be a DataFrame')
    out = scored_records.copy()
    if len(out) == 0:
        if 'last_review_timestamp_utc' not in out.columns:
            out['last_review_timestamp_utc'] = pd.Series([], dtype=str)
        return out
    is_susp = out['prediction'].astype(str).to_numpy() == 'suspicious'
    out['triage_status'] = pd.Series(
        ['new' if flag else NON_ALERT_TRIAGE_STATE for flag in is_susp],
        index=out.index,
        dtype=object,
    )
    out['last_review_timestamp_utc'] = ''
    return out


def load_triage_history(
    triage_log_path: str | Path,
    *,
    allowed_root: str | Path | None = None,
    expected_batch_id: str | None = None,
    valid_alert_ids: set[str] | frozenset[str] | None = None,
) -> list[dict[str, Any]]:
    """Load and validate append-only batch-local JSONL triage history sequentially."""
    safe_log = _validate_triage_log_path(triage_log_path, allowed_root=allowed_root)
    if not safe_log.is_file():
        return []
    raw_items: list[Any] = []
    for idx, raw_line in enumerate(safe_log.read_text(encoding='utf-8').splitlines()):
        if not raw_line.strip():
            continue
        try:
            raw_items.append(json.loads(raw_line))
        except json.JSONDecodeError as exc:
            raise ValueError(f'Malformed JSON in triage history at line {idx + 1}: {exc}') from exc
    return validate_triage_history_events(
        raw_items,
        expected_batch_id=expected_batch_id,
        valid_alert_ids=valid_alert_ids,
        require_batch_id=False,
    )


def get_latest_triage_states(events: list[dict[str, Any]]) -> dict[str, str]:
    """Reconstruct authoritative latest triage state per alert_id from validated triage events."""
    states: dict[str, str] = {}
    for ev in events:
        aid = ev.get('alert_id')
        st = ev.get('new_state')
        if isinstance(aid, str) and aid and isinstance(st, str) and st in TRIAGE_ALERT_STATES:
            states[aid] = st
    return states


def synchronize_dataframe_triage_states(
    scored_records: pd.DataFrame,
    events: list[dict[str, Any]],
) -> pd.DataFrame:
    """Reconstruct authoritative triage states cleanly from validated history, ignoring baked CSV defaults."""
    out = reset_immutable_triage_baseline(scored_records)
    latest = get_latest_triage_states(events)
    if not latest or len(out) == 0:
        return out
    last_ts: dict[str, str] = {}
    for ev in events:
        last_ts[str(ev['alert_id'])] = str(ev['review_timestamp_utc'])
    status_col_idx = out.columns.get_loc('triage_status')
    ts_col_idx = out.columns.get_loc('last_review_timestamp_utc')
    for pos, aid in enumerate(out['alert_id'].astype(str).tolist()):
        if aid in latest:
            out.iloc[pos, status_col_idx] = latest[aid]
            out.iloc[pos, ts_col_idx] = last_ts[aid]
    return out


def apply_triage_decision(
    scored_records: pd.DataFrame,
    alert_id: str,
    new_state: str,
    *,
    analyst_note: str = '',
    triage_log_path: str | Path | None = None,
    allowed_root: str | Path | None = None,
    batch_id: str | None = None,
    expected_previous_state: str | None = None,
    submission_token: str | None = None,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Record a validated local analyst triage transition anchored against authoritative persisted state (REV-072)."""
    if not isinstance(scored_records, pd.DataFrame):
        raise ValueError('scored_records must be a DataFrame')
    if 'alert_id' not in scored_records.columns or 'triage_status' not in scored_records.columns:
        raise ValueError('scored_records must contain alert_id and triage_status columns')
    if not isinstance(alert_id, str) or not alert_id.strip():
        raise ValueError('Unknown or empty alert_id')

    target_id = alert_id.strip()
    aid_list = scored_records['alert_id'].astype(str).tolist()
    pos_matches = [pos for pos, val in enumerate(aid_list) if val == target_id]
    if not pos_matches:
        raise ValueError(f'Unknown alert_id {target_id!r}')
    if len(pos_matches) > 1:
        raise RuntimeError(f'Duplicate alert_id {target_id!r} detected in batch; refusing ambiguous triage')

    pos = pos_matches[0]
    if str(scored_records['prediction'].iloc[pos]) != 'suspicious':
        raise ValueError(f'Record for {target_id!r} is not a suspicious alert')

    caller_state = expected_previous_state if expected_previous_state is not None else str(scored_records['triage_status'].iloc[pos])
    clean_note = _validate_triage_note(analyst_note)

    clean_token: str | None = None
    if submission_token is not None:
        if not isinstance(submission_token, str) or not submission_token.strip() or len(submission_token) > MAX_SUBMISSION_TOKEN_LENGTH:
            raise ValueError('submission_token must be a non-empty string within 128 characters')
        clean_token = submission_token.strip()

    valid_alert_ids = {
        str(val)
        for is_flag, val in zip(
            scored_records['prediction'].astype(str).tolist(),
            aid_list,
        )
        if is_flag == 'suspicious' and str(val)
    }

    safe_log: Path | None = None
    if triage_log_path is not None:
        safe_log = _validate_triage_log_path(triage_log_path, allowed_root=allowed_root)

    review_ts = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')

    if safe_log is not None:
        with _triage_file_lock(safe_log):
            existing_events = load_triage_history(
                safe_log,
                allowed_root=allowed_root,
                expected_batch_id=batch_id,
                valid_alert_ids=valid_alert_ids,
            )
            if clean_token is not None:
                if any(ev.get('submission_token') == clean_token for ev in existing_events):
                    raise ValueError(f'Duplicate triage submission rejected for token {clean_token!r}')
            latest_states = get_latest_triage_states(existing_events)
            authoritative_prev = latest_states.get(target_id, 'new')
            if caller_state != authoritative_prev:
                raise ValueError(
                    f'Stale triage state for {target_id!r}: caller expected {caller_state!r}, '
                    f'persisted authoritative state is {authoritative_prev!r}'
                )
            validate_triage_transition(authoritative_prev, new_state)
            event: dict[str, Any] = {
                'triage_event_id': f'TRI-{uuid.uuid4().hex[:16]}',
                'alert_id': target_id,
                'previous_state': authoritative_prev,
                'new_state': new_state,
                'review_timestamp_utc': review_ts,
                'analyst_note': clean_note,
                'batch_id': batch_id,
                'scope_note': TRIAGE_SCOPE_NOTE,
            }
            if clean_token is not None:
                event['submission_token'] = clean_token
            all_events = [*existing_events, event]
            prior_lines = [
                json.dumps(ev, sort_keys=True, allow_nan=False) + '\n'
                for ev in all_events
            ]
            _atomic_write_jsonl(safe_log, prior_lines)
            updated = synchronize_dataframe_triage_states(scored_records, all_events)
            return updated, event

    authoritative_prev = caller_state
    validate_triage_transition(authoritative_prev, new_state)
    event = {
        'triage_event_id': f'TRI-{uuid.uuid4().hex[:16]}',
        'alert_id': target_id,
        'previous_state': authoritative_prev,
        'new_state': new_state,
        'review_timestamp_utc': review_ts,
        'analyst_note': clean_note,
        'batch_id': batch_id,
        'scope_note': TRIAGE_SCOPE_NOTE,
    }
    if clean_token is not None:
        event['submission_token'] = clean_token

    updated = scored_records.copy()
    if 'last_review_timestamp_utc' not in updated.columns:
        updated['last_review_timestamp_utc'] = ''
    status_col_idx = updated.columns.get_loc('triage_status')
    ts_col_idx = updated.columns.get_loc('last_review_timestamp_utc')
    updated.iloc[pos, status_col_idx] = new_state
    updated.iloc[pos, ts_col_idx] = review_ts
    return updated, event
