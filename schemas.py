from __future__ import annotations

from typing import Any, Dict, List, Literal

from pydantic import BaseModel, Field

VerdictLevel = Literal["GREEN", "YELLOW", "RED"]

SECTION_63_BSA_NOTE = (
    "Offline SHA-256 chain-of-custody record for Section 63(4) BSA purposes. "
    "This draft is generated from local, read-only evidence hashes; it requires "
    "human signatories and does not by itself constitute a legal certificate."
)


class ArtifactRecord(BaseModel):
    record_id: str
    source_path: str
    artifact_type: str
    sha256: str
    ingested_at_utc: str
    ingested_at_ist: str
    size_bytes: int = Field(ge=0)
    metadata: Dict[str, Any] = Field(default_factory=dict)


class IOCBundle(BaseModel):
    ips: List[str] = Field(default_factory=list)
    domains: List[str] = Field(default_factory=list)
    urls: List[str] = Field(default_factory=list)
    telegram_tokens: List[str] = Field(default_factory=list)
    telegram_chats: List[str] = Field(default_factory=list)
    firebase_urls: List[str] = Field(default_factory=list)
    apk_packages: List[str] = Field(default_factory=list)
    hashes: List[str] = Field(default_factory=list)
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)


class TriageVerdict(BaseModel):
    record_id: str
    verdict: VerdictLevel
    confidence: float = Field(ge=0.0, le=1.0)
    reason: str
    cached: bool = False
    model_used: str = "rule-cache"


class CaseSeal(BaseModel):
    case_id: str
    input_sha256: str
    output_sha256: str
    sealed_at_utc: str
    sealed_at_ist: str
    custody_status: str = "SEALED_READ_ONLY"
    section_63_bsa_note: str = SECTION_63_BSA_NOTE
