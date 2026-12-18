from __future__ import annotations

import json
import os
import re
import shutil
import sqlite3
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import AliasChoices, BaseModel, ConfigDict, Field, ValidationError, field_validator
from starlette.datastructures import UploadFile as StarletteUploadFile

import agents
import forensic_seal
import ingestor
import ioc_extractor
from schemas import ArtifactRecord, CaseSeal, IOCBundle, TriageVerdict

DEFAULT_REPORTS_DIR = "reports"
DEFAULT_CACHE_DB = "nettrace_cache.db"
UPLOAD_CHUNK_SIZE = 1024 * 1024

_SYSTEM_METADATA_KEYS = frozenset(
    {
        "case_id", "source_ref", "source_type", "source_digest", "record_index",
        "row_number", "table", "raw_timestamp", "timestamp_utc", "timestamp_ist",
        "flags", "time_anomaly", "recovered_partial",
    }
)

_PATH_FIELD_ALIASES = ("path", "file_path", "local_path", "source_path", "artifact_path")
_UPLOAD_FIELD_NAMES = {"file", "artifact", "upload"}
_CASE_ID_PATTERN = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9-])?")


class HealthResponse(BaseModel):
    status: str
    offline: bool
    offline_mode: bool
    ready: bool
    modules: Dict[str, bool]
    module_readiness: Dict[str, bool]
    service: str = "NetTrace-AI"
    version: str = "1.0.0"


class TriageOptions(BaseModel):
    model_config = ConfigDict(extra="ignore", str_strip_whitespace=True)

    case_id: Optional[str] = None
    examiner_id: Optional[str] = None
    source_type: Optional[str] = None
    declared_type: Optional[str] = None
    max_parse_failure_ratio: float = Field(default=0.5, ge=0.0, le=1.0)
    seal: bool = True
    enable_ollama: bool = False
    ollama_url: Optional[str] = None
    model: str = Field(default="qwen3.5:4b", min_length=1)

    @field_validator("case_id")
    @classmethod
    def _validate_case_id(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        text = value.strip()
        if not text:
            return None
        if not _is_safe_case_id(text):
            raise ValueError("case_id contains unsafe characters")
        return text


class TriagePathRequest(TriageOptions):
    path: str = Field(
        min_length=1,
        validation_alias=AliasChoices(*_PATH_FIELD_ALIASES),
    )


class IntakeSummary(BaseModel):
    case_id: str
    detected_type: str
    state: str
    source_digest: str
    parsed_count: int
    quarantined_count: int
    recovered_count: int
    intake_warnings: List[str]
    acquired_at_utc: str
    acquired_at_ist: str


class RecordTriageResult(BaseModel):
    record: ArtifactRecord
    iocs: IOCBundle
    verdict: TriageVerdict


class TimelineEvent(BaseModel):
    event_id: str
    record_id: str
    timestamp_utc: Optional[str] = None
    timestamp_ist: Optional[str] = None
    raw_timestamp: Optional[str] = None
    timestamp_source: str = "device_log"
    sort_status: str
    time_anomaly: bool = False
    missing_timestamp: bool = False
    verdict: str
    cached: bool = False
    confidence: float
    artifact_type: str
    url: Optional[str] = None
    title: Optional[str] = None
    visit_type: Optional[str] = None
    flags: List[str] = Field(default_factory=list)
    verdict_reason: str = ""


class TriageResponse(BaseModel):
    case_id: str
    status: str
    offline: bool = True
    intake: IntakeSummary
    results: List[RecordTriageResult]
    verdict_counts: Dict[str, int]
    timeline: List[TimelineEvent] = Field(default_factory=list)
    sealed: bool = False
    seal: Optional[CaseSeal] = None
    custody_summary_path: Optional[str] = None


def _is_safe_case_id(value: str) -> bool:
    if not value or len(value) > 128 or value in {".", ".."}:
        return False
    if ".." in value or "\x00" in value:
        return False
    if "/" in value or "\\" in value:
        return False
    return _CASE_ID_PATTERN.fullmatch(value) is not None


def _reports_dir() -> Path:
    return Path(os.environ.get("NETTRACE_REPORTS_DIR", DEFAULT_REPORTS_DIR)).expanduser()


def _cache_db_path() -> Path:
    return Path(os.environ.get("NETTRACE_CACHE_DB", DEFAULT_CACHE_DB)).expanduser()


def _validation_error(exc: ValidationError) -> HTTPException:
    try:
        detail = json.loads(exc.json())
    except (TypeError, ValueError):
        detail = str(exc)
    return HTTPException(status_code=422, detail=detail)


def _sqlite_ready() -> bool:
    try:
        connection = sqlite3.connect(":memory:")
        try:
            connection.execute("SELECT 1").fetchone()
        finally:
            connection.close()
        return True
    except Exception:
        return False


def _module_readiness() -> Dict[str, bool]:
    return {
        "ingestor": callable(getattr(ingestor, "ingest", None)),
        "ioc_extractor": callable(getattr(ioc_extractor, "extract_iocs", None)),
        "agents": callable(getattr(agents, "triage_record", None)),
        "forensic_seal": (
            callable(getattr(forensic_seal, "build_case_seal", None))
            and callable(getattr(forensic_seal, "write_custody_summary", None))
        ),
        "sqlite_cache": _sqlite_ready(),
    }


def _resolve_local_path(raw_path: str) -> Path:
    if not raw_path or "\x00" in raw_path:
        raise HTTPException(status_code=400, detail="invalid local path")
    try:
        path = Path(raw_path).expanduser()
        exists = path.exists()
        is_file = path.is_file()
    except (OSError, ValueError):
        raise HTTPException(status_code=400, detail="invalid local path")
    if not exists:
        raise HTTPException(status_code=404, detail="local artifact not found")
    if not is_file:
        raise HTTPException(status_code=400, detail="local artifact is not a regular file")
    return path


def _safe_upload_name(filename: Optional[str]) -> str:
    name = Path(filename or "upload.txt").name
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("._")
    return cleaned or "upload.txt"


def _flatten_metadata(value: Any, prefix: str = "") -> List[str]:
    if isinstance(value, dict):
        parts: List[str] = []
        for key in sorted(value, key=lambda item: str(item)):
            child = f"{prefix}.{key}" if prefix else str(key)
            parts.extend(_flatten_metadata(value[key], child))
        return parts
    if isinstance(value, (list, tuple, set)):
        items = sorted(value, key=lambda item: str(item)) if isinstance(value, set) else value
        parts = []
        for item in items:
            parts.extend(_flatten_metadata(item, prefix))
        return parts
    if value is None:
        return []
    text = str(value).strip()
    if not text:
        return []
    return [f"{prefix}: {text}" if prefix else text]


def _record_ioc_text(record: ArtifactRecord) -> str:
    parts: List[str] = []
    metadata = record.metadata or {}
    for key in sorted(metadata, key=lambda item: str(item)):
        if str(key).lower() in _SYSTEM_METADATA_KEYS:
            continue
        parts.extend(_flatten_metadata(metadata[key], str(key)))
    return "\n".join(parts)


def _effective_ollama_url(options: TriageOptions) -> Optional[str]:
    candidate = options.ollama_url
    if not candidate and options.enable_ollama:
        candidate = agents.DEFAULT_OLLAMA_URL
    if not candidate:
        return None
    try:
        if agents._ollama_endpoint(candidate) is None:
            return None
    except Exception:
        return None
    return candidate


def _intake_summary(intake: ingestor.IntakeResult) -> IntakeSummary:
    return IntakeSummary(
        case_id=intake.case_id,
        detected_type=intake.detected_type,
        state=intake.state,
        source_digest=intake.source_digest,
        parsed_count=intake.parsed_count,
        quarantined_count=intake.quarantined_count,
        recovered_count=intake.recovered_count,
        intake_warnings=list(intake.intake_warnings),
        acquired_at_utc=intake.acquired_at_utc,
        acquired_at_ist=intake.acquired_at_ist,
    )


def _optional_metadata_text(value: Any) -> Optional[str]:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _parse_timeline_datetime(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _build_timeline(results: List[RecordTriageResult]) -> List[TimelineEvent]:
    ordered: List[tuple[datetime, int, TimelineEvent]] = []
    unordered: List[TimelineEvent] = []
    for index, item in enumerate(results):
        record = item.record
        verdict = item.verdict
        metadata = record.metadata or {}
        raw_ts_utc = _optional_metadata_text(metadata.get("timestamp_utc"))
        raw_ts_ist = _optional_metadata_text(metadata.get("timestamp_ist"))
        raw_timestamp = _optional_metadata_text(metadata.get("raw_timestamp"))
        flags_value = metadata.get("flags")
        flags = (
            [str(flag) for flag in flags_value]
            if isinstance(flags_value, (list, tuple, set))
            else []
        )
        parsed = _parse_timeline_datetime(raw_ts_utc)
        missing = parsed is None
        anomaly = bool(metadata.get("time_anomaly")) or any(
            flag.upper() == "TIME_ANOMALY" for flag in flags
        )
        if missing:
            sort_status = "UNORDERED / NO_TS"
        elif anomaly:
            sort_status = "UNORDERED / TIME_ANOMALY"
        else:
            sort_status = "ORDERED"
        event = TimelineEvent(
            event_id=record.record_id,
            record_id=record.record_id,
            timestamp_utc=raw_ts_utc if parsed is not None else None,
            timestamp_ist=raw_ts_ist if parsed is not None else None,
            raw_timestamp=raw_timestamp,
            sort_status=sort_status,
            time_anomaly=anomaly,
            missing_timestamp=missing,
            verdict=verdict.verdict,
            cached=verdict.cached,
            confidence=verdict.confidence,
            artifact_type=record.artifact_type,
            url=_optional_metadata_text(metadata.get("url")),
            title=_optional_metadata_text(metadata.get("title")),
            visit_type=_optional_metadata_text(metadata.get("visit_type")),
            flags=flags,
            verdict_reason=verdict.reason,
        )
        if sort_status == "ORDERED" and parsed is not None:
            ordered.append((parsed, index, event))
        else:
            unordered.append(event)
    ordered.sort(key=lambda entry: (entry[0], entry[1]))
    return [entry[2] for entry in ordered] + unordered


def _run_triage(source_path: Path, options: TriageOptions) -> TriageResponse:
    try:
        with tempfile.TemporaryDirectory(prefix="nettrace-api-work-") as work_dir:
            intake = ingestor.ingest(
                source_path,
                source_type=options.source_type,
                case_id=options.case_id,
                examiner_id=options.examiner_id,
                work_dir=work_dir,
                max_parse_failure_ratio=options.max_parse_failure_ratio,
                declared_type=options.declared_type,
            )
    except ingestor.IntakeError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except OSError as exc:
        raise HTTPException(status_code=400, detail=f"intake failed: {exc}")

    if intake.state == "REJECTED":
        raise HTTPException(
            status_code=400,
            detail={
                "code": "UNSUPPORTED_FORMAT",
                "detected_type": intake.detected_type,
                "warnings": list(intake.intake_warnings),
            },
        )

    ollama_url = _effective_ollama_url(options)
    cache_db = _cache_db_path()
    results: List[RecordTriageResult] = []
    for record in intake.records:
        iocs = ioc_extractor.extract_iocs(_record_ioc_text(record))
        verdict = agents.triage_record(
            record,
            iocs,
            db_path=cache_db,
            ollama_url=ollama_url,
            model=options.model,
        )
        results.append(RecordTriageResult(record=record, iocs=iocs, verdict=verdict))

    verdict_counts = {"GREEN": 0, "YELLOW": 0, "RED": 0}
    for item in results:
        verdict_counts[item.verdict.verdict] = verdict_counts.get(item.verdict.verdict, 0) + 1

    timeline = _build_timeline(results)
    intake_summary = _intake_summary(intake)
    status = "INTAKE_FAILED" if intake.state == "INTAKE_FAILED" else "COMPLETED"
    output_payload = {
        "case_id": intake.case_id,
        "status": status,
        "offline": True,
        "intake": intake_summary.model_dump(mode="json"),
        "results": [item.model_dump(mode="json") for item in results],
        "verdict_counts": verdict_counts,
    }

    seal: Optional[CaseSeal] = None
    custody_summary_path: Optional[str] = None
    if options.seal:
        try:
            seal = forensic_seal.build_case_seal(
                case_id=intake.case_id,
                input_path=source_path,
                output_payload=output_payload,
            )
            summary_path = forensic_seal.write_custody_summary(seal, _reports_dir())
            custody_summary_path = str(summary_path)
        except OSError as exc:
            raise HTTPException(status_code=500, detail=f"custody seal failed: {exc}")

    return TriageResponse(
        case_id=intake.case_id,
        status=status,
        offline=True,
        intake=intake_summary,
        results=results,
        verdict_counts=verdict_counts,
        timeline=timeline,
        sealed=seal is not None,
        seal=seal,
        custody_summary_path=custody_summary_path,
    )


async def _form_options_and_file(request: Request) -> tuple[Optional[StarletteUploadFile], Dict[str, str]]:
    try:
        form = await request.form()
    except Exception:
        raise HTTPException(status_code=400, detail="invalid form body")
    upload: Optional[StarletteUploadFile] = None
    fields: Dict[str, str] = {}
    for key, value in form.multi_items():
        if isinstance(value, StarletteUploadFile) or (
            hasattr(value, "filename") and hasattr(value, "file")
        ):
            if upload is None or key in _UPLOAD_FIELD_NAMES:
                upload = value
            continue
        if isinstance(value, str):
            fields[key] = value
    return upload, fields


def _form_path(fields: Dict[str, str]) -> Optional[str]:
    for key in _PATH_FIELD_ALIASES:
        value = fields.get(key)
        if value:
            return value
    return None


app = FastAPI(
    title="NetTrace-AI Offline API",
    version="1.0.0",
    description="Offline forensic intake, IOC extraction, triage, and custody sealing.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1:8080",
        "http://localhost:8080",
    ],
    allow_origin_regex=r"^https?://(127\.0\.0\.1|localhost|\[::1\])(:\d+)?$",
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Accept", "Content-Type"],
)


@app.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    modules = _module_readiness()
    ready = all(modules.values())
    return HealthResponse(
        status="ok" if ready else "degraded",
        offline=True,
        offline_mode=True,
        ready=ready,
        modules=modules,
        module_readiness=dict(modules),
    )


@app.post("/triage", response_model=TriageResponse)
async def triage(request: Request) -> TriageResponse:
    content_type = request.headers.get("content-type", "").lower()
    if content_type.startswith("multipart/form-data") or content_type.startswith(
        "application/x-www-form-urlencoded"
    ):
        upload, fields = await _form_options_and_file(request)
        if upload is None:
            form_path = _form_path(fields)
            if not form_path:
                raise HTTPException(status_code=400, detail="uploaded artifact is required")
            try:
                options = TriagePathRequest.model_validate(fields)
            except ValidationError as exc:
                raise _validation_error(exc)
            return _run_triage(_resolve_local_path(options.path), options)

        try:
            options = TriageOptions.model_validate(fields)
        except ValidationError as exc:
            raise _validation_error(exc)
        try:
            with tempfile.TemporaryDirectory(prefix="nettrace-api-upload-") as upload_dir:
                target = Path(upload_dir) / _safe_upload_name(upload.filename)
                try:
                    upload.file.seek(0)
                except Exception:
                    pass
                with target.open("wb") as handle:
                    shutil.copyfileobj(upload.file, handle, length=UPLOAD_CHUNK_SIZE)
                return _run_triage(target, options)
        except OSError as exc:
            raise HTTPException(status_code=400, detail=f"upload failed: {exc}")
        finally:
            try:
                await upload.close()
            except Exception:
                pass

    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="request body must be JSON or multipart")
    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="JSON body must be an object")
    try:
        payload = TriagePathRequest.model_validate(body)
    except ValidationError as exc:
        raise _validation_error(exc)
    return _run_triage(_resolve_local_path(payload.path), payload)


@app.get("/seals/{case_id}", response_model=CaseSeal)
def get_seal(case_id: str) -> CaseSeal:
    if not _is_safe_case_id(case_id):
        raise HTTPException(status_code=400, detail="invalid case_id")
    reports_root = _reports_dir().resolve()
    candidate = (reports_root / f"{case_id}_custody_summary.json").resolve()
    try:
        candidate.relative_to(reports_root)
    except ValueError:
        raise HTTPException(status_code=400, detail="invalid case_id")
    if not candidate.is_file():
        raise HTTPException(status_code=404, detail="custody summary not found")
    try:
        payload = json.loads(candidate.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="custody summary not found")
    except (OSError, ValueError):
        raise HTTPException(status_code=500, detail="custody summary is unreadable")
    try:
        return CaseSeal.model_validate(payload)
    except ValidationError as exc:
        raise HTTPException(status_code=500, detail="custody summary is invalid") from exc


if __name__ == "__main__":
    import hashlib

    from fastapi.testclient import TestClient

    with tempfile.TemporaryDirectory(prefix="nettrace-api-smoke-") as temp_dir:
        root = Path(temp_dir)
        fixture = root / "synthetic_history.csv"
        fixture_bytes = (
            "timestamp,url,referrer,title,visit_type\n"
            "2024-01-15T10:00:00Z,https://evil.tk/login,https://example.com,Login,link\n"
            "2024-01-15T10:01:00Z,https://demo-project.firebaseio.com/users.json,,Firebase,link\n"
        ).encode("utf-8")
        fixture.write_bytes(fixture_bytes)
        reports_dir = root / "reports"
        cache_db = root / "nettrace_cache.db"

        previous_reports = os.environ.get("NETTRACE_REPORTS_DIR")
        previous_cache = os.environ.get("NETTRACE_CACHE_DB")
        os.environ["NETTRACE_REPORTS_DIR"] = str(reports_dir)
        os.environ["NETTRACE_CACHE_DB"] = str(cache_db)
        try:
            client = TestClient(app)

            cors_response = client.options(
                "/triage",
                headers={
                    "Origin": "http://127.0.0.1:8080",
                    "Access-Control-Request-Method": "POST",
                    "Access-Control-Request-Headers": "content-type",
                },
            )
            assert cors_response.status_code == 200
            assert cors_response.headers.get("access-control-allow-origin") == "http://127.0.0.1:8080"

            health_response = client.get("/health")
            assert health_response.status_code == 200
            health_payload = health_response.json()
            assert health_payload["status"] == "ok"
            assert health_payload["offline"] is True
            assert health_payload["ready"] is True
            assert all(health_payload["modules"].values())

            digest_before = hashlib.sha256(fixture.read_bytes()).hexdigest()
            triage_response = client.post(
                "/triage",
                json={"path": str(fixture), "case_id": "CASE-API-SMOKE-1", "seal": True},
            )
            assert triage_response.status_code == 200, triage_response.text
            triage_payload = triage_response.json()
            assert triage_payload["case_id"] == "CASE-API-SMOKE-1"
            assert triage_payload["results"]
            assert triage_payload["verdict_counts"]["RED"] >= 1
            assert isinstance(triage_payload.get("timeline"), list)
            assert len(triage_payload["timeline"]) == len(triage_payload["results"])
            assert all(event["sort_status"] == "ORDERED" for event in triage_payload["timeline"])
            assert triage_payload["sealed"] is True
            assert triage_payload["seal"]["case_id"] == "CASE-API-SMOKE-1"
            assert hashlib.sha256(fixture.read_bytes()).hexdigest() == digest_before

            seal_response = client.get("/seals/CASE-API-SMOKE-1")
            assert seal_response.status_code == 200
            seal_payload = seal_response.json()
            assert seal_payload["case_id"] == "CASE-API-SMOKE-1"
            assert seal_payload["input_sha256"] == digest_before
            assert (reports_dir / "CASE-API-SMOKE-1_custody_summary.json").is_file()

            upload_response = client.post(
                "/triage",
                files={"file": ("synthetic_history.csv", fixture_bytes, "text/csv")},
                data={"case_id": "CASE-API-SMOKE-2", "seal": "true"},
            )
            assert upload_response.status_code == 200, upload_response.text
            upload_payload = upload_response.json()
            assert upload_payload["case_id"] == "CASE-API-SMOKE-2"
            assert upload_payload["results"]
            assert client.get("/seals/CASE-API-SMOKE-2").status_code == 200

            traversal_response = client.get("/seals/..%2F..%2Fsecret")
            assert traversal_response.status_code in (400, 404)

            print("API smoke passed")
            print(f"Health: {health_payload['status']} offline={health_payload['offline']}")
            print(
                "Local triage: "
                f"{triage_payload['status']} records={len(triage_payload['results'])} "
                f"verdicts={triage_payload['verdict_counts']}"
            )
            print(f"Seal retrieval: {seal_payload['case_id']} status=SEALED")
            print(f"Upload triage: {upload_payload['status']} sealed={upload_payload['sealed']}")
        finally:
            if previous_reports is None:
                os.environ.pop("NETTRACE_REPORTS_DIR", None)
            else:
                os.environ["NETTRACE_REPORTS_DIR"] = previous_reports
            if previous_cache is None:
                os.environ.pop("NETTRACE_CACHE_DB", None)
            else:
                os.environ["NETTRACE_CACHE_DB"] = previous_cache
