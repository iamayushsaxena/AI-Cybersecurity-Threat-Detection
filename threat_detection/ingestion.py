"""Shared, strict CSV ingestion with bounded reads, UTF-8/BOM support, and pre-Pandas header validation."""
from __future__ import annotations

from dataclasses import dataclass
import csv
import io
from pathlib import Path
from typing import IO, Sequence

import pandas as pd

from .schema import normalize

_CHUNK_SIZE = 65_536


def _validate_positive_limit(value: int | None, name: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f'{name} must be a positive integer')
    return value


def _read_binary_stream_bounded(stream: IO[bytes], max_bytes: int | None) -> bytes:
    """Read sequentially from current stream position without assuming seekability or closing stream."""
    chunks: list[bytes] = []
    total = 0
    while True:
        to_read = _CHUNK_SIZE if max_bytes is None else min(_CHUNK_SIZE, max_bytes + 1 - total)
        chunk = stream.read(to_read)
        if chunk is None or len(chunk) == 0:
            break
        if not isinstance(chunk, (bytes, bytearray)):
            raise ValueError('Binary stream returned non-bytes data')
        total += len(chunk)
        if max_bytes is not None and total > max_bytes:
            raise ValueError(f'CSV input exceeds maximum allowed {max_bytes} bytes')
        chunks.append(bytes(chunk))
    return b''.join(chunks)


def _read_text_stream_bounded(stream: IO[str], max_bytes: int | None) -> bytes:
    """Read text stream sequentially from current position, enforcing max_bytes in encoded UTF-8 bytes."""
    chunks: list[bytes] = []
    total = 0
    while True:
        # Bounded character read: worst-case UTF-8 is 4 bytes/char, so bound safely when max_bytes is set.
        to_read = _CHUNK_SIZE if max_bytes is None else max(1, min(_CHUNK_SIZE, max_bytes + 1 - total))
        chunk = stream.read(to_read)
        if chunk is None or len(chunk) == 0:
            break
        if not isinstance(chunk, str):
            raise ValueError('Text stream returned non-string data')
        encoded = chunk.encode('utf-8')
        total += len(encoded)
        if max_bytes is not None and total > max_bytes:
            raise ValueError(f'CSV input exceeds maximum allowed {max_bytes} UTF-8 bytes')
        chunks.append(encoded)
    return b''.join(chunks)


def read_raw_bytes(
    source: str | Path | IO[bytes] | IO[str],
    max_bytes: int | None = None,
) -> bytes:
    """Read raw UTF-8/CSV bytes once from a path or caller-owned stream.

    Stream-position contract:
    - Filesystem paths (`str` or `Path`) are opened and closed internally.
    - File-like objects (`BytesIO`, `StringIO`, open streams, Streamlit `UploadedFile`)
      are read sequentially from their current position without calling `seek()` and are
      never closed by this function.
    - When `max_bytes` is provided, bounded chunked reads halt immediately once the limit
      is exceeded rather than loading an unbounded payload into memory.
    """
    limit = _validate_positive_limit(max_bytes, 'max_bytes')

    if isinstance(source, (str, Path)):
        path = Path(source)
        if not path.is_file():
            raise ValueError(f'CSV file not found: {path.name}')
        if limit is not None and path.stat().st_size > limit:
            raise ValueError(f'CSV input exceeds maximum allowed {limit} bytes')
        with path.open('rb') as fh:
            return _read_binary_stream_bounded(fh, limit)

    if not hasattr(source, 'read'):
        raise ValueError('Unsupported CSV source; expected file path or readable file-like object')

    # Probe with bounded read to handle binary streams, text streams, and UploadedFile uniformly.
    probe_size = _CHUNK_SIZE if limit is None else min(_CHUNK_SIZE, limit + 1)
    first = source.read(probe_size)
    if first is None or len(first) == 0:
        return b''

    if isinstance(first, (bytes, bytearray)):
        first_bytes = bytes(first)
        if limit is not None and len(first_bytes) > limit:
            raise ValueError(f'CSV input exceeds maximum allowed {limit} bytes')
        remaining = limit - len(first_bytes) if limit is not None else None
        if remaining == 0:
            # Verify no trailing byte exists beyond exact limit
            extra = source.read(1)
            if extra:
                raise ValueError(f'CSV input exceeds maximum allowed {limit} bytes')
            return first_bytes
        rest = _read_binary_stream_bounded(source, remaining)
        return first_bytes + rest

    if isinstance(first, str):
        first_bytes = first.encode('utf-8')
        if limit is not None and len(first_bytes) > limit:
            raise ValueError(f'CSV input exceeds maximum allowed {limit} UTF-8 bytes')
        remaining = limit - len(first_bytes) if limit is not None else None
        if remaining == 0:
            extra = source.read(1)
            if extra:
                raise ValueError(f'CSV input exceeds maximum allowed {limit} UTF-8 bytes')
            return first_bytes
        rest = _read_text_stream_bounded(source, remaining)
        return first_bytes + rest

    raise ValueError('Unsupported stream return type; expected bytes or str')


def _decode_csv_bytes(raw_bytes: bytes) -> str:
    if not raw_bytes:
        raise ValueError('CSV input is empty')
    if b'\x00' in raw_bytes:
        raise ValueError('CSV input contains embedded NUL bytes')
    try:
        text = raw_bytes.decode('utf-8-sig')
    except UnicodeDecodeError as exc:
        raise ValueError('CSV input is not valid UTF-8') from exc
    if not text.strip():
        raise ValueError('CSV input contains only whitespace')
    return text


@dataclass(frozen=True)
class _CsvValidationResult:
    """Internal structural validation summary verified against parsed Pandas frames."""

    raw_header: list[str]
    norm_header: list[str]
    column_count: int
    row_count: int


def _validate_csv_text_details(
    text: str,
    max_rows: int | None = None,
) -> _CsvValidationResult:
    """Strictly validate CSV headers and rows before Pandas parsing, returning column and row counts.

    Blank-record policy:
    - A single standard trailing newline (LF or CRLF) at EOF is valid and ignored.
    - Empty lines within the CSV or extra trailing blank lines produce empty `csv.reader`
      records and are explicitly rejected so validation and Pandas row counts match exactly.
    """
    if not isinstance(text, str):
        raise ValueError('CSV text must be a string')
    row_limit = _validate_positive_limit(max_rows, 'max_rows')
    if '\x00' in text:
        raise ValueError('CSV input contains embedded NUL characters')
    if text.startswith('\ufeff'):
        text = text[1:]
    if not text.strip():
        raise ValueError('CSV input is empty or whitespace-only')

    reader = csv.reader(io.StringIO(text, newline=''), strict=True)
    try:
        raw_header = next(reader)
    except StopIteration as exc:
        raise ValueError('CSV input is empty') from exc
    except csv.Error as exc:
        raise ValueError(f'Malformed CSV header: {exc}') from exc

    if not raw_header or all(col.strip() == '' for col in raw_header):
        raise ValueError('CSV header row is empty')

    for idx, col in enumerate(raw_header):
        if col.strip() == '':
            raise ValueError(f'Empty header name at column index {idx}')

    if len(set(raw_header)) != len(raw_header):
        seen: set[str] = set()
        dups = sorted({col for col in raw_header if col in seen or seen.add(col)})
        raise ValueError(f'Duplicate column names in CSV header: {dups}')

    norm_header = [col.strip().lower() for col in raw_header]
    if len(set(norm_header)) != len(norm_header):
        seen_n: set[str] = set()
        dups_n = sorted({col for col in norm_header if col in seen_n or seen_n.add(col)})
        raise ValueError(f'Duplicate column names after normalization: {dups_n}')

    expected_cols = len(raw_header)
    data_rows = 0
    try:
        for record_num, row in enumerate(reader, start=1):
            if len(row) == 0:
                raise ValueError(f'Blank record encountered at CSV data record {record_num}')
            if len(row) != expected_cols:
                raise ValueError(
                    f'CSV data record {record_num}: expected {expected_cols} columns, got {len(row)}'
                )
            data_rows += 1
            if row_limit is not None and data_rows > row_limit:
                raise ValueError(f'CSV input exceeds maximum allowed {row_limit} data rows')
    except csv.Error as exc:
        raise ValueError(f'Malformed CSV quoting or structure: {exc}') from exc

    if data_rows == 0:
        raise ValueError('CSV input contains headers only and no data rows')

    return _CsvValidationResult(
        raw_header=raw_header,
        norm_header=norm_header,
        column_count=expected_cols,
        row_count=data_rows,
    )


def validate_csv_text(
    text: str,
    max_rows: int | None = None,
) -> list[str]:
    """Strictly validate CSV headers and structure before Pandas parsing; return normalized headers."""
    return _validate_csv_text_details(text, max_rows=max_rows).norm_header


def load_csv(
    source: str | Path | IO[bytes] | IO[str],
    *,
    max_bytes: int | None = None,
    max_rows: int | None = None,
    required_columns: Sequence[str] | None = None,
    selected_columns: Sequence[str] | None = None,
) -> pd.DataFrame:
    """Load and validate a CSV from a single captured buffer, preserving raw textual tokens.

    Token-preservation policy (`REV-033`):
    - Parses with `dtype=str` and `keep_default_na=False` so leading-zero categories and
      identifiers (`'001'`, `'0007'`), literal strings (`'-'`, `'na'`, `'none'`, `'null'`,
      `'true'`, `'false'`), and precision-sensitive numeric/label tokens (`'1.00000000000000001'`,
      `'9007199254740992.5'`) survive Pandas parsing intact until explicit validation.
    - Uses `skip_blank_lines=False` together with `_validate_csv_text_details()` and verifies
      that both parsed column names/count and parsed row count match pre-Pandas validation.

    Column-projection policy (`REV-047`):
    - Always validates the complete CSV header (all columns, including duplicates) and every
      data row first. When `selected_columns` is provided, reads only the selected columns via
      Pandas `usecols` (case-insensitive / trimmed against normalized headers) and reorders the
      resulting DataFrame to match `selected_columns` order without altering token preservation.
    """
    raw_bytes = read_raw_bytes(source, max_bytes=max_bytes)
    text = _decode_csv_bytes(raw_bytes)
    validation = _validate_csv_text_details(text, max_rows=max_rows)

    if required_columns is not None:
        req_norm = [str(col).strip().lower() for col in required_columns]
        missing = sorted(set(req_norm) - set(validation.norm_header))
        if missing:
            raise ValueError(f'Missing required columns: {missing}')

    sel_norm: list[str] | None = None
    usecols_raw: list[str] | None = None
    if selected_columns is not None:
        if isinstance(selected_columns, (str, bytes)):
            raise ValueError('selected_columns must be a sequence of column names, not a string')
        sel_norm_raw = [str(col).strip().lower() for col in selected_columns]
        if not sel_norm_raw or any(col == '' for col in sel_norm_raw):
            raise ValueError('selected_columns must be a non-empty sequence of non-blank column names')
        sel_norm = list(dict.fromkeys(sel_norm_raw))
        missing_sel = sorted(set(sel_norm) - set(validation.norm_header))
        if missing_sel:
            raise ValueError(f'Missing selected columns: {missing_sel}')
        norm_to_raw = dict(zip(validation.norm_header, validation.raw_header))
        usecols_raw = [norm_to_raw[col] for col in sel_norm]

    # Strip BOM if text originally had one before passing to StringIO for Pandas
    clean_text = text[1:] if text.startswith('\ufeff') else text
    frame = pd.read_csv(
        io.StringIO(clean_text, newline=''),
        dtype=str,
        keep_default_na=False,
        skip_blank_lines=False,
        usecols=usecols_raw,
    )
    frame = normalize(frame)
    if sel_norm is not None:
        if set(frame.columns) != set(sel_norm) or len(frame.columns) != len(sel_norm):
            raise ValueError('Parsed selected CSV columns do not match validated selection')
        frame = frame[sel_norm]
        if list(frame.columns) != sel_norm:
            raise ValueError('Parsed selected CSV column ordering does not match requested selection')
    elif len(frame.columns) != validation.column_count or list(frame.columns) != validation.norm_header:
        raise ValueError('Parsed CSV columns do not match validated header')
    if len(frame) != validation.row_count:
        raise ValueError(
            f'Parsed CSV row count ({len(frame)}) does not match validated record count ({validation.row_count})'
        )
    return frame
