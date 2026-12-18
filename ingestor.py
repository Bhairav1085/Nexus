from __future__ import annotations

import atexit
import base64
import csv
import hashlib
import json
import math
import re
import shutil
import sqlite3
import tempfile
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

from schemas import ArtifactRecord
from forensic_seal import compute_sha256, ist_now_iso, utc_now_iso

IST = timezone(timedelta(hours=5, minutes=30))
CHUNK_SIZE = 1024 * 1024
SUPPORTED_TYPES = {"csv", "json", "jsonl", "text", "log", "sqlite"}
BINARY_SUFFIXES = {
    ".exe", ".dll", ".so", ".dylib", ".bin", ".class", ".jar", ".apk", ".zip",
    ".gz", ".bz2", ".xz", ".7z", ".rar", ".tar", ".png", ".jpg", ".jpeg", ".gif",
    ".bmp", ".webp", ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".mp3", ".mp4", ".avi", ".mov", ".wav", ".wasm",
}


class IntakeError(Exception):
    def __init__(self, code: str, message: Optional[str] = None):
        self.code = code
        self.message = message or code
        super().__init__(f"{self.code}: {self.message}")


class UnsupportedFormatError(IntakeError):
    def __init__(self, path: Any, detail: str = "unsupported source format"):
        super().__init__("UNSUPPORTED_FORMAT", f"{path}: {detail}")
        self.path = str(path)


class IntegrityFault(IntakeError):
    def __init__(self, source_digest: str, copy_digest: str):
        super().__init__("INTEGRITY_FAULT", "working copy digest does not match source digest")
        self.source_digest = source_digest
        self.copy_digest = copy_digest


@dataclass
class IntakeResult:
    case_id: str
    source_path: str
    source_ref: str
    detected_type: str
    source_digest: str
    working_copy: Optional[str]
    working_copy_digest: Optional[str]
    parsed_count: int
    quarantined_count: int
    recovered_count: int
    intake_warnings: List[str]
    acquired_at_utc: str
    acquired_at_ist: str
    records: List[Any] = field(default_factory=list)
    quarantined: List[Dict[str, Any]] = field(default_factory=list)
    state: str = "ACQUIRED"
    examiner_id: Optional[str] = None

    @property
    def warnings(self) -> List[str]:
        return self.intake_warnings

    @property
    def record_count(self) -> int:
        return len(self.records)

    @property
    def counts(self) -> Dict[str, int]:
        return {
            "parsed": self.parsed_count,
            "quarantined": self.quarantined_count,
            "recovered": self.recovered_count,
            "total": len(self.records),
        }

    @property
    def source_type(self) -> str:
        return self.detected_type

    @property
    def working_copy_ref(self) -> Optional[str]:
        return self.working_copy

    @property
    def source_sha256(self) -> str:
        return self.source_digest


def _format_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _format_ist(dt: datetime) -> str:
    return dt.astimezone(IST).isoformat(timespec="microseconds")


def _parse_raw_timestamp(
    value: Any,
    source_type: Optional[str] = None,
    now: Optional[datetime] = None,
) -> Tuple[Optional[datetime], Optional[str], bool, List[str]]:
    if value is None or (isinstance(value, str) and not value.strip()):
        return None, None, False, []
    flags: List[str] = []
    anomaly = False
    dt: Optional[datetime] = None
    raw_text = value if isinstance(value, str) else str(value)
    numeric: Optional[float] = None
    if isinstance(value, bool):
        numeric = None
    elif isinstance(value, (int, float)):
        numeric = float(value)
    elif isinstance(value, str) and re.fullmatch(r"[+-]?\d+(?:\.\d+)?", value.strip()):
        try:
            numeric = float(Decimal(value.strip()))
        except (InvalidOperation, ValueError):
            numeric = None
    if numeric is not None:
        if numeric == 0:
            dt = datetime(1970, 1, 1, tzinfo=timezone.utc)
            anomaly = True
        else:
            try:
                magnitude = abs(numeric)
                if magnitude >= 1e17:
                    seconds = numeric / 1e9
                elif magnitude >= 1e16:
                    seconds = numeric / 1e6 - 11644473600.0
                elif magnitude >= 1e14:
                    seconds = numeric / 1e6
                elif magnitude >= 1e11:
                    seconds = numeric / 1e3
                else:
                    seconds = numeric
                dt = datetime.fromtimestamp(seconds, tz=timezone.utc)
            except (OverflowError, OSError, ValueError):
                dt = None
                anomaly = True
    elif isinstance(value, str):
        text = value.strip()
        candidate = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
        try:
            dt = datetime.fromisoformat(candidate)
        except ValueError:
            dt = None
        if dt is None:
            for fmt in (
                "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M:%S.%f",
                "%Y/%m/%d %H:%M:%S", "%Y/%m/%d %H:%M:%S.%f",
                "%d-%m-%Y %H:%M:%S", "%d/%m/%Y %H:%M:%S", "%Y-%m-%d", "%Y/%m/%d",
                "%a, %d %b %Y %H:%M:%S %z", "%a %b %d %H:%M:%S %Y",
            ):
                try:
                    dt = datetime.strptime(text, fmt)
                    break
                except ValueError:
                    continue
        if dt is not None:
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            else:
                dt = dt.astimezone(timezone.utc)
    if dt is None:
        anomaly = True
    else:
        reference = now or datetime.now(timezone.utc)
        if dt.year < 1990 or dt.year < 1970 or dt > reference + timedelta(days=366):
            anomaly = True
    if anomaly:
        flags.append("TIME_ANOMALY")
    return (dt.astimezone(timezone.utc) if dt is not None else None), raw_text, anomaly, flags


def _json_safe(value: Any) -> Any:
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else str(value)
    if isinstance(value, bytes):
        return "base64:" + base64.b64encode(value).decode("ascii")
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, Decimal):
        return str(value)
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_json_safe(v) for v in value]
    return str(value)


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str)


def _normalize_key(key: Any) -> str:
    text = str(key).strip().lower()
    for char in (" ", "-", ".", "/", "\\"):
        text = text.replace(char, "_")
    while "__" in text:
        text = text.replace("__", "_")
    return text.strip("_")


def _pick(normalized: Dict[str, Any], aliases: Sequence[str]) -> Any:
    for alias in aliases:
        if alias in normalized:
            value = normalized[alias]
            if value is not None and value != "":
                return value
    return None


def _optional_str(value: Any, strip: bool = True) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, bytes):
        text = value.decode("utf-8", errors="replace")
    elif isinstance(value, str):
        text = value
    else:
        text = str(value)
    text = text.strip() if strip else text
    return text if text != "" else None


TIMESTAMP_ALIASES = (
    "timestamp", "ts", "time", "visit_time", "last_visit_time", "datetime", "date",
    "created_at", "accessed_at", "event_time", "occurred_at", "time_utc",
    "timestamp_utc", "visit_date", "when",
)
URL_ALIASES = (
    "url", "uri", "link", "href", "visited_url", "page_url", "target_url",
    "request_url", "full_url", "website",
)
REFERRER_ALIASES = (
    "referrer", "referer", "referrer_url", "referer_url", "from_url", "source_url",
    "origin_url", "previous_url",
)
TITLE_ALIASES = ("title", "page_title", "name", "subject")
VISIT_TYPE_ALIASES = (
    "visit_type", "transition_type", "transition", "visit", "event_type", "action", "type",
)

def _build_record(
    raw: Dict[str, Any],
    *,
    ordinal: int,
    row_number: Optional[int],
    source_type: str,
    source_path: str,
    source_ref: str,
    source_digest: str,
    case_id: str,
    acquired_utc: str,
    acquired_ist: str,
    size_bytes: int = 0,
    table: Optional[str] = None,
    recovered: bool = False,
) -> ArtifactRecord:
    raw_safe = _json_safe(raw)
    normalized: Dict[str, Any] = {}
    for key, value in raw.items():
        normalized.setdefault(_normalize_key(key), value)
    raw_ts_value = _pick(normalized, TIMESTAMP_ALIASES)
    dt, raw_ts_text, anomaly, flags = _parse_raw_timestamp(raw_ts_value, source_type)
    ts_utc = _format_utc(dt) if dt is not None else None
    ts_ist = _format_ist(dt) if dt is not None else None
    url_value = _pick(normalized, URL_ALIASES)
    referrer_value = _pick(normalized, REFERRER_ALIASES)
    title_value = _pick(normalized, TITLE_ALIASES)
    visit_type_value = _pick(normalized, VISIT_TYPE_ALIASES)
    flags = list(flags)
    if recovered:
        flags.append("RECOVERED_PARTIAL")
    identity = {
        "source_digest": source_digest,
        "source_type": source_type,
        "table": table,
        "ordinal": ordinal,
        "row_number": row_number,
        "raw": raw_safe,
    }
    record_id = "rec_" + hashlib.sha256(_canonical_json(identity).encode("utf-8")).hexdigest()[:24]
    metadata: Dict[str, Any] = {
        "case_id": case_id,
        "source_ref": source_ref,
        "source_type": source_type,
        "source_digest": source_digest,
        "record_index": ordinal,
        "row_number": row_number,
        "table": table,
        "raw_timestamp": raw_ts_text,
        "timestamp_utc": ts_utc,
        "timestamp_ist": ts_ist,
        "url": _optional_str(url_value),
        "referrer": _optional_str(referrer_value),
        "title": _optional_str(title_value, strip=False),
        "visit_type": _optional_str(visit_type_value),
        "flags": flags,
        "time_anomaly": bool(anomaly),
        "recovered_partial": bool(recovered),
        "raw": raw_safe,
    }
    return ArtifactRecord(
        record_id=record_id,
        source_path=source_path,
        artifact_type=source_type,
        sha256=source_digest,
        ingested_at_utc=acquired_utc,
        ingested_at_ist=acquired_ist,
        size_bytes=max(0, int(size_bytes or 0)),
        metadata=metadata,
    )


def _read_head(path: Path, size: int = 4096) -> bytes:
    with open(path, "rb") as handle:
        return handle.read(size)


def _declared_alias(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    key = str(value).strip().lower().replace("-", "_").replace(" ", "_")
    return {
        "csv": "csv", "tsv": "csv", "csv_export": "csv",
        "json": "json", "jsonl": "jsonl", "ndjson": "jsonl", "json_lines": "jsonl",
        "text": "text", "txt": "text", "plain_text": "text", "plaintext": "text",
        "log": "log", "logs": "log",
        "sqlite": "sqlite", "sqlite3": "sqlite", "db": "sqlite",
        "sqlite_database": "sqlite", "browser_history": "sqlite",
        "chrome_history": "sqlite", "firefox_history": "sqlite",
    }.get(key)


def detect_source_type(path: Any, declared_type: Optional[str] = None) -> str:
    source = Path(path)
    if not source.exists():
        raise FileNotFoundError(str(source))
    if not source.is_file():
        raise IntakeError("INTAKE_FAILED", f"not a regular file: {source}")
    head = _read_head(source)
    if head.startswith(b"SQLite format 3\x00"):
        return "sqlite"
    declared = _declared_alias(declared_type)
    suffix = source.suffix.lower()
    suffix_map = {
        ".csv": "csv", ".tsv": "csv", ".json": "json", ".jsonl": "jsonl",
        ".ndjson": "jsonl", ".log": "log", ".txt": "text", ".text": "text",
        ".sqlite": "sqlite", ".sqlite3": "sqlite", ".db": "sqlite",
    }
    if suffix in BINARY_SUFFIXES:
        raise UnsupportedFormatError(source)
    stripped = head.lstrip(b"\xef\xbb\xbf \t\r\n")
    if stripped[:1] in (b"{", b"["):
        try:
            with open(source, "r", encoding="utf-8-sig", errors="strict") as handle:
                json.load(handle)
            return "json"
        except Exception:
            pass
        if b"\x00" not in head:
            try:
                with open(source, "r", encoding="utf-8-sig", errors="replace") as handle:
                    lines = [line.strip() for line in handle if line.strip()]
                if lines:
                    for line in lines[:5]:
                        json.loads(line)
                    return "jsonl"
            except Exception:
                pass
    if declared in SUPPORTED_TYPES:
        if declared == "sqlite" and b"\x00" in head and not head.startswith(b"SQLite format 3\x00"):
            return "sqlite"
        return declared
    if suffix in suffix_map:
        return suffix_map[suffix]
    if suffix in BINARY_SUFFIXES:
        raise UnsupportedFormatError(source)
    if b"\x00" in head:
        raise UnsupportedFormatError(source)
    sample = head.decode("utf-8", errors="replace")
    first_line = sample.lstrip("\ufeff").splitlines()[0] if sample.strip() else ""
    if first_line.count(",") >= 1 and len(first_line.split(",")) >= 2:
        return "csv"
    return "log" if suffix == ".log" else "text"


def _prepare_work_dir(work_dir: Optional[Any], case_id: str) -> Path:
    if work_dir is not None:
        dest = Path(work_dir) / case_id
        dest.mkdir(parents=True, exist_ok=True)
        return dest
    dest = Path(tempfile.mkdtemp(prefix=f"nettrace-{case_id}-"))
    atexit.register(lambda path=str(dest): shutil.rmtree(path, ignore_errors=True))
    return dest


def _copy_source(source: Path, work_dir: Optional[Any], case_id: str) -> Path:
    dest_dir = _prepare_work_dir(work_dir, case_id)
    target = dest_dir / source.name
    if source.resolve() == target.resolve():
        raise IntakeError("INTAKE_FAILED", "working copy path equals source path")
    shutil.copyfile(source, target)
    return target


def _copy_sqlite_bundle(source: Path, target: Path) -> List[Path]:
    copied = [target]
    for suffix in ("-wal", "-shm", "-journal"):
        sidecar = Path(str(source) + suffix)
        if sidecar.exists() and sidecar.is_file():
            side_target = Path(str(target) + suffix)
            shutil.copyfile(sidecar, side_target)
            copied.append(side_target)
    return copied


def _quarantine_entry(source_ref: str, row_number: Optional[int], reason: str, raw: Any) -> Dict[str, Any]:
    payload = {
        "source_ref": source_ref,
        "row_number": row_number,
        "reason": reason,
        "raw": _json_safe(raw),
    }
    payload["quarantine_id"] = "q_" + hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()[:20]
    return payload


def _csv_delimiter(first_line: str) -> str:
    candidates = [",", "\t", ";", "|"]
    counts = {sep: first_line.count(sep) for sep in candidates}
    best = max(candidates, key=lambda sep: counts[sep])
    return best if counts[best] > 0 else ","


def _clean_headers(raw_headers: Sequence[Any]) -> List[str]:
    seen: Dict[str, int] = {}
    headers: List[str] = []
    for index, raw in enumerate(raw_headers):
        name = str(raw).replace("\ufeff", "").strip() or f"column_{index + 1}"
        if name in seen:
            seen[name] += 1
            name = f"{name}_{seen[name]}"
        else:
            seen[name] = 1
        headers.append(name)
    return headers


def _build_args(source_path: str, source_ref: str, source_digest: str, case_id: str,
                source_type: str, acquired_utc: str, acquired_ist: str,
                size_bytes: int) -> Dict[str, Any]:
    return {
        "source_path": source_path,
        "source_ref": source_ref,
        "source_digest": source_digest,
        "case_id": case_id,
        "source_type": source_type,
        "acquired_utc": acquired_utc,
        "acquired_ist": acquired_ist,
        "size_bytes": size_bytes,
    }


def _parse_csv(copy_path: Path, args: Dict[str, Any], max_ratio: float,
               warnings: List[str], quarantined: List[Dict[str, Any]]) -> List[Any]:
    records: List[Any] = []
    with open(copy_path, "r", encoding="utf-8-sig", errors="replace", newline="") as handle:
        first_line = handle.readline()
        handle.seek(0)
        reader = csv.reader(handle, delimiter=_csv_delimiter(first_line))
        try:
            raw_header = next(reader)
        except StopIteration:
            warnings.append("EMPTY_SOURCE")
            return records
        headers = _clean_headers(raw_header)
        ordinal = 0
        total_rows = 0
        for row_number, row in enumerate(reader, start=2):
            if not row or all(cell == "" for cell in row):
                continue
            total_rows += 1
            if len(row) != len(headers):
                quarantined.append(_quarantine_entry(args["source_ref"], row_number, "COLUMN_COUNT_MISMATCH", row))
                continue
            raw = {headers[i]: row[i] for i in range(len(headers))}
            ordinal += 1
            records.append(_build_record(raw, ordinal=ordinal, row_number=row_number, **args))
        if total_rows and len(quarantined) / total_rows > max_ratio:
            warnings.append("PARSE_FAILURE_RATIO_EXCEEDED")
    return records


def _iter_json_objects(obj: Any) -> Iterator[Any]:
    if isinstance(obj, list):
        yield from obj
        return
    if isinstance(obj, dict):
        for key in ("records", "events", "items", "rows", "data", "history", "results", "entries"):
            value = obj.get(key)
            if isinstance(value, list):
                yield from value
                return
        yield obj
        return
    yield {"value": obj}


def _coerce_json_raw(item: Any) -> Dict[str, Any]:
    return item if isinstance(item, dict) else {"value": item}


def _parse_json(copy_path: Path, args: Dict[str, Any], warnings: List[str],
                quarantined: List[Dict[str, Any]]) -> List[Any]:
    records: List[Any] = []
    try:
        with open(copy_path, "r", encoding="utf-8-sig", errors="replace") as handle:
            payload = json.load(handle)
    except Exception as exc:
        quarantined.append(_quarantine_entry(args["source_ref"], None, f"JSON_PARSE_ERROR: {exc}", None))
        warnings.append("JSON_PARSE_ERROR")
        return records
    for ordinal, item in enumerate(_iter_json_objects(payload), start=1):
        records.append(_build_record(_coerce_json_raw(item), ordinal=ordinal, row_number=ordinal, **args))
    return records


def _parse_jsonl(copy_path: Path, args: Dict[str, Any], warnings: List[str],
                 quarantined: List[Dict[str, Any]]) -> List[Any]:
    records: List[Any] = []
    ordinal = 0
    with open(copy_path, "r", encoding="utf-8-sig", errors="replace") as handle:
        for line_number, line in enumerate(handle, start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                item = json.loads(stripped)
            except Exception as exc:
                quarantined.append(_quarantine_entry(args["source_ref"], line_number, f"JSONL_DECODE_ERROR: {exc}", stripped))
                continue
            ordinal += 1
            records.append(_build_record(_coerce_json_raw(item), ordinal=ordinal, row_number=line_number, **args))
    if quarantined:
        warnings.append("JSONL_MALFORMED_LINES")
    return records


_LINE_TS_RE = re.compile(r"^\[?(\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\]?")
_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
_KV_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_ .-]*)=")


def _parse_text_line(line: str) -> Dict[str, Any]:
    raw: Dict[str, Any] = {"line": line, "text": line}
    match = _LINE_TS_RE.match(line.strip())
    if match:
        raw["timestamp"] = match.group(1)
    url_match = _URL_RE.search(line)
    if url_match:
        raw["url"] = url_match.group(0).rstrip(".,;)]}")
    for kv in _KV_RE.finditer(line):
        key = kv.group(1).strip()
        remainder = line[kv.end():]
        if remainder.startswith(("\"", "'")):
            quote = remainder[0]
            end = remainder.find(quote, 1)
            value = remainder[1:end] if end != -1 else remainder[1:]
        else:
            value = remainder.split(None, 1)[0] if remainder else ""
        if key and value and key not in raw:
            raw[key] = value.strip("\"'")
    return raw


def _parse_text(copy_path: Path, args: Dict[str, Any]) -> List[Any]:
    records: List[Any] = []
    ordinal = 0
    with open(copy_path, "r", encoding="utf-8-sig", errors="replace") as handle:
        for line_number, line in enumerate(handle, start=1):
            line = line.rstrip("\r\n")
            if not line.strip():
                continue
            ordinal += 1
            raw = _parse_text_line(line)
            records.append(_build_record(raw, ordinal=ordinal, row_number=line_number, **args))
    return records


def _quote_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _parse_browser_history(conn: sqlite3.Connection, table_lookup: Dict[str, str],
                           records: List[Any], ordinal: int,
                           args: Dict[str, Any]) -> Tuple[int, set]:
    if "urls" not in table_lookup or "visits" not in table_lookup:
        return ordinal, set()
    urls = _quote_ident(table_lookup["urls"])
    visits = _quote_ident(table_lookup["visits"])
    query = (
        f"SELECT u.url AS url, u.title AS title, v.visit_time AS visit_time, "
        f"v.transition AS visit_type, fu.url AS referrer "
        f"FROM {visits} AS v LEFT JOIN {urls} AS u ON v.url = u.id "
        f"LEFT JOIN {visits} AS fv ON v.from_visit = fv.id "
        f"LEFT JOIN {urls} AS fu ON fv.url = fu.id ORDER BY v.id"
    )
    try:
        cursor = conn.execute(query)
        columns = [str(d[0]) for d in cursor.description]
    except Exception:
        return ordinal, set()
    while True:
        batch = cursor.fetchmany(500)
        if not batch:
            break
        for row in batch:
            raw = {columns[i]: row[i] for i in range(len(columns))}
            raw["_table"] = "visits"
            ordinal += 1
            records.append(_build_record(raw, ordinal=ordinal, row_number=ordinal, table="visits", **args))
    return ordinal, {"urls", "visits"}


def _salvage_sqlite(copy_path: Path) -> List[Dict[str, Any]]:
    found: List[str] = []
    seen = set()
    previous = ""
    with open(copy_path, "rb") as handle:
        while True:
            chunk = handle.read(CHUNK_SIZE)
            if not chunk:
                break
            text = previous + chunk.decode("latin-1", errors="ignore")
            for match in _URL_RE.findall(text):
                candidate = match.rstrip(".,;)]}\"'")
                if candidate not in seen:
                    seen.add(candidate)
                    found.append(candidate)
                    if len(found) >= 5000:
                        return [{"url": url, "salvaged": True} for url in found]
            previous = text[-4096:]
    return [{"url": url, "salvaged": True} for url in found]


def _parse_sqlite(copy_path: Path, args: Dict[str, Any], warnings: List[str],
                  quarantined: List[Dict[str, Any]]) -> Tuple[List[Any], List[Any]]:
    records: List[Any] = []
    recovered: List[Any] = []
    try:
        uri = copy_path.resolve().as_uri() + "?mode=ro"
        conn = sqlite3.connect(uri, uri=True)
        conn.execute("PRAGMA query_only = ON")
    except Exception as exc:
        salvaged = _salvage_sqlite(copy_path)
        if not salvaged:
            warnings.append(f"SQLITE_OPEN_FAILED: {exc}")
            warnings.append("INTAKE_FAILED")
            return records, recovered
        warnings.append("SQLITE_CORRUPT_SALVAGE")
        for ordinal, raw in enumerate(salvaged, start=1):
            record = _build_record(raw, ordinal=ordinal, row_number=ordinal,
                                   table="salvaged", recovered=True, **args)
            recovered.append(record)
        records.extend(recovered)
        return records, recovered
    try:
        try:
            entries = conn.execute(
                "SELECT name, type FROM sqlite_master "
                "WHERE type IN ('table','view') AND name NOT LIKE 'sqlite_%' "
                "ORDER BY type ASC, name ASC"
            ).fetchall()
        except sqlite3.DatabaseError as exc:
            warnings.append(f"SQLITE_SCHEMA_ERROR: {exc}")
            entries = []
        tables = [(str(name), str(kind)) for name, kind in entries]
        table_lookup = {name.lower(): name for name, _ in tables}
        ordinal = 0
        ordinal, handled = _parse_browser_history(conn, table_lookup, records, ordinal, args)
        any_error = False
        for table, kind in tables:
            if table.lower() in handled:
                continue
            quoted = _quote_ident(table)
            cursor = None
            if kind == "table":
                try:
                    cursor = conn.execute(f"SELECT * FROM {quoted} ORDER BY rowid")
                except sqlite3.DatabaseError:
                    cursor = None
            if cursor is None:
                try:
                    cursor = conn.execute(f"SELECT * FROM {quoted}")
                except sqlite3.DatabaseError as exc:
                    any_error = True
                    warnings.append(f"SQLITE_TABLE_ERROR:{table}:{exc}")
                    continue
            columns = [str(d[0]) for d in cursor.description]
            while True:
                batch = cursor.fetchmany(500)
                if not batch:
                    break
                for row in batch:
                    raw = {columns[i]: row[i] for i in range(len(columns))}
                    raw["_table"] = table
                    ordinal += 1
                    records.append(_build_record(raw, ordinal=ordinal, row_number=ordinal, table=table, **args))
        if any_error:
            warnings.append("SQLITE_PARTIAL_READ")
        if not records and not warnings:
            warnings.append("SQLITE_NO_RECORDS")
    finally:
        try:
            conn.close()
        except Exception:
            pass
    return records, recovered


def ingest(
    path: Any,
    source_type: Optional[str] = None,
    case_id: Optional[str] = None,
    examiner_id: Optional[str] = None,
    work_dir: Optional[Any] = None,
    max_parse_failure_ratio: float = 0.5,
    declared_type: Optional[str] = None,
) -> IntakeResult:
    source = Path(path)
    declared = declared_type if declared_type is not None else source_type
    try:
        detected = detect_source_type(source, declared)
    except UnsupportedFormatError:
        return IntakeResult(
            case_id=case_id or "CASE-REJECTED",
            source_path=str(source),
            source_ref=str(source),
            detected_type="unsupported",
            source_digest="",
            working_copy=None,
            working_copy_digest=None,
            parsed_count=0,
            quarantined_count=0,
            recovered_count=0,
            intake_warnings=["UNSUPPORTED_FORMAT"],
            acquired_at_utc=utc_now_iso(),
            acquired_at_ist=ist_now_iso(),
            state="REJECTED",
            examiner_id=examiner_id,
        )
    source_digest = compute_sha256(source)
    source_size = source.stat().st_size
    resolved_case = case_id or ("CASE-" + source_digest[:12].upper())
    copy_path = _copy_source(source, work_dir, resolved_case)
    if detected == "sqlite":
        _copy_sqlite_bundle(source, copy_path)
    copy_digest = compute_sha256(copy_path)
    if copy_digest != source_digest:
        raise IntegrityFault(source_digest, copy_digest)
    acquired_utc = utc_now_iso()
    acquired_ist = ist_now_iso()
    warnings: List[str] = []
    quarantined: List[Dict[str, Any]] = []
    args = _build_args(
        str(source), str(source), source_digest, resolved_case,
        detected, acquired_utc, acquired_ist, source_size,
    )
    recovered: List[Any] = []
    if detected == "csv":
        records = _parse_csv(copy_path, args, max_parse_failure_ratio, warnings, quarantined)
    elif detected == "json":
        records = _parse_json(copy_path, args, warnings, quarantined)
    elif detected == "jsonl":
        records = _parse_jsonl(copy_path, args, warnings, quarantined)
    elif detected in ("text", "log"):
        records = _parse_text(copy_path, args)
    else:
        records, recovered = _parse_sqlite(copy_path, args, warnings, quarantined)
    state = "INTAKE_FAILED" if "INTAKE_FAILED" in warnings else "ACQUIRED"
    return IntakeResult(
        case_id=resolved_case,
        source_path=str(source),
        source_ref=str(source),
        detected_type=detected,
        source_digest=source_digest,
        working_copy=str(copy_path),
        working_copy_digest=copy_digest,
        parsed_count=len(records) - len(recovered),
        quarantined_count=len(quarantined),
        recovered_count=len(recovered),
        intake_warnings=warnings,
        acquired_at_utc=acquired_utc,
        acquired_at_ist=acquired_ist,
        records=records,
        quarantined=quarantined,
        state=state,
        examiner_id=examiner_id,
    )


ingest_file = ingest


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="nettrace-smoke-") as tmp:
        root = Path(tmp)
        csv_source = root / "synthetic_history.csv"
        csv_source.write_text(
            "timestamp,url,referrer,title,visit_type\n"
            "2024-01-15T10:00:00Z,https://example.test/a,,Example A,link\n"
            "1705312800,https://example.test/b,https://example.test/a,Example B,link\n"
            "2024-01-15T10:02:00Z,https://example.test/broken,only,three,columns,extra\n",
            encoding="utf-8",
        )
        sqlite_source = root / "synthetic_history.sqlite"
        db = sqlite3.connect(str(sqlite_source))
        db.execute("CREATE TABLE history (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_time INTEGER, referrer TEXT, visit_type TEXT)")
        db.execute(
            "INSERT INTO history (url, title, visit_time, referrer, visit_type) VALUES (?, ?, ?, ?, ?)",
            ("https://example.test/c", "Example C", 1705312800000, "https://example.test/a", "link"),
        )
        db.execute(
            "INSERT INTO history (url, title, visit_time, referrer, visit_type) VALUES (?, ?, ?, ?, ?)",
            ("https://example.test/d", "Example D", "2024-01-15T10:05:00Z", "https://example.test/c", "download"),
        )
        db.commit()
        db.close()
        work = root / "work"
        csv_result = ingest(csv_source, source_type="csv", work_dir=work)
        sqlite_result = ingest(sqlite_source, source_type="sqlite", work_dir=work)
        print(f"CSV normalized records: {csv_result.parsed_count} (quarantined: {csv_result.quarantined_count}, recovered: {csv_result.recovered_count})")
        print(f"SQLite normalized records: {sqlite_result.parsed_count} (quarantined: {sqlite_result.quarantined_count}, recovered: {sqlite_result.recovered_count})")



