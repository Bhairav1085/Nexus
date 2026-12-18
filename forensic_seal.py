from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Union

from schemas import CaseSeal

CHUNK_SIZE = 1024 * 1024
IST = timezone(timedelta(hours=5, minutes=30))


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def ist_now_iso() -> str:
    return datetime.now(IST).isoformat(timespec="seconds")


def compute_sha256(path: Union[str, os.PathLike[str]]) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def verify_sha256(path: Union[str, os.PathLike[str]], expected_digest: str) -> bool:
    expected = str(expected_digest).strip().lower()
    if len(expected) != 64 or any(ch not in "0123456789abcdef" for ch in expected):
        return False
    try:
        actual = compute_sha256(path)
    except OSError:
        return False
    return hmac.compare_digest(actual, expected)


def _hash_output_payload(output_payload: Any) -> str:
    if isinstance(output_payload, (bytes, bytearray, memoryview)):
        return hashlib.sha256(bytes(output_payload)).hexdigest()
    if isinstance(output_payload, str):
        return hashlib.sha256(output_payload.encode("utf-8")).hexdigest()
    if isinstance(output_payload, os.PathLike):
        payload_path = Path(output_payload)
        if payload_path.is_file():
            return compute_sha256(payload_path)
        return hashlib.sha256(str(payload_path).encode("utf-8")).hexdigest()
    if isinstance(output_payload, (dict, list, tuple)):
        canonical = json.dumps(
            output_payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            default=str,
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return hashlib.sha256(str(output_payload).encode("utf-8")).hexdigest()


def build_case_seal(
    case_id: str,
    input_path: Union[str, os.PathLike[str]],
    output_payload: Any,
    custody_status: str = "SEALED_READ_ONLY",
) -> CaseSeal:
    return CaseSeal(
        case_id=case_id,
        input_sha256=compute_sha256(input_path),
        output_sha256=_hash_output_payload(output_payload),
        sealed_at_utc=utc_now_iso(),
        sealed_at_ist=ist_now_iso(),
        custody_status=custody_status,
    )


def _safe_filename(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", str(value)).strip("._")
    return cleaned or "case"


def write_custody_summary(
    seal: Union[CaseSeal, dict[str, Any]],
    output_dir: Union[str, os.PathLike[str]] = "reports",
) -> Path:
    if isinstance(seal, CaseSeal):
        payload = seal.model_dump(mode="json")
    elif hasattr(seal, "model_dump"):
        payload = seal.model_dump(mode="json")
    else:
        payload = CaseSeal(**dict(seal)).model_dump(mode="json")
    destination_dir = Path(output_dir)
    destination_dir.mkdir(parents=True, exist_ok=True)
    destination = destination_dir / f"{_safe_filename(payload['case_id'])}_custody_summary.json"
    serialized = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False, default=str) + "\n"
    destination.write_text(serialized, encoding="utf-8")
    return destination


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="nettrace-seal-smoke-") as temp_dir:
        root = Path(temp_dir)
        fixture = root / "synthetic_fixture.csv"
        fixture.write_text(
            "timestamp,url,title\n"
            "2024-01-15T10:00:00Z,https://example.test/a,Example A\n",
            encoding="utf-8",
        )
        first_digest = compute_sha256(fixture)
        second_digest = compute_sha256(fixture)
        assert first_digest == second_digest
        assert verify_sha256(fixture, first_digest)

        modified = root / "synthetic_fixture_modified.csv"
        modified.write_bytes(fixture.read_bytes() + b"\n")
        assert not verify_sha256(modified, first_digest)

        seal = build_case_seal(
            "SMOKE-CASE-001",
            fixture,
            {"status": "draft", "record_count": 1},
        )
        summary_path = write_custody_summary(seal, root / "reports")
        assert summary_path.exists()

        print("Section 63(4) BSA Custody Summary")
        print(f"Case ID: {seal.case_id}")
        print(f"Input SHA-256: {seal.input_sha256}")
        print(f"Output SHA-256: {seal.output_sha256}")
        print(f"Sealed at UTC: {seal.sealed_at_utc}")
        print(f"Sealed at IST: {seal.sealed_at_ist}")
        print(f"Custody status: {seal.custody_status}")
        print(f"Custody summary JSON: {summary_path}")
        print(f"BSA note: {seal.section_63_bsa_note}")
