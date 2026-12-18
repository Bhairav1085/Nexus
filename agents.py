from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import sqlite3
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import urlsplit, urlunsplit

from schemas import ArtifactRecord, IOCBundle, TriageVerdict, VerdictLevel

RULES_VERSION = "nettrace-agents-rules-v1"
DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"
OLLAMA_TIMEOUT_SECONDS = 3.0
MAX_OLLAMA_RESPONSE_BYTES = 1_000_000

_RULE_VERDICTS: Tuple[VerdictLevel, ...] = ("GREEN", "YELLOW", "RED")

_KNOWN_MALICIOUS_HASHES = frozenset(
    {
        "44d88612fea8a8f36de82e1278abb02f",
        "3395856ce81f2b7382dee72602f798b642f14140",
        "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
    }
)

_KNOWN_MALICIOUS_DOMAINS = frozenset(
    {
        "malware.test",
        "phishing.test",
        "c2.test",
        "evil.test",
        "bad.example.test",
        "malware.example",
        "evil.example",
        "phishing.example",
    }
)

_KNOWN_MALICIOUS_IPS: frozenset[str] = frozenset()

_SUSPICIOUS_TLDS = frozenset(
    {
        "tk", "ml", "ga", "cf", "gq", "top", "club", "xyz", "buzz", "click",
        "work", "support", "live", "icu", "cam", "rest", "monster", "zip", "mov",
        "country", "stream", "download", "racing", "win", "bid", "loan", "review",
        "party", "trade", "science", "gdn", "wang", "men", "date", "faith",
        "cricket", "accountant", "realtor", "ren", "kim", "ink", "link", "online",
        "site", "website", "space", "pw", "cc", "su",
    }
)

_SUSPICIOUS_DOMAIN_TOKENS = frozenset(
    {
        "malware", "malicious", "phishing", "phish", "ransomware", "stealer",
        "botnet", "keylogger", "keylog", "trojan", "worm", "exploit", "payload",
        "c2", "command", "control", "dropper", "backdoor", "spyware", "adware",
        "scam", "fraud", "credential", "evil",
    }
)

_ANOMALY_KEY_MARKERS = (
    "anomaly", "tamper", "quarantine", "recovered", "limited", "suspicious",
    "malicious", "mismatch", "integrity", "error", "warning", "failed", "corrupt",
)

_ANOMALY_VALUE_MARKERS = (
    "ANOMALY", "TAMPER", "QUARANTINE", "RECOVERED", "LIMITED", "SUSPICIOUS",
    "MALICIOUS", "MISMATCH", "INTEGRITY", "ERROR", "WARNING", "FAILED", "CORRUPT",
)

_BOOLEAN_ANOMALY_KEYS = frozenset(
    {
        "time_anomaly", "recovered_partial", "quarantined", "tampered", "corrupted",
        "extraction_limited", "anomaly", "suspicious", "malicious", "hash_mismatch",
        "integrity_failure",
    }
)

_STATUS_KEYS = frozenset(
    {
        "status", "state", "result", "verdict", "reason", "note", "notes", "warning",
        "warnings", "error", "errors", "message",
    }
)

_CACHE_SCHEMA = """
CREATE TABLE IF NOT EXISTS verdict_cache (
    cache_key TEXT NOT NULL,
    context_fingerprint TEXT NOT NULL,
    artifact_sha256 TEXT NOT NULL,
    ioc_json TEXT NOT NULL,
    rules_version TEXT NOT NULL,
    verdict TEXT NOT NULL,
    confidence REAL NOT NULL,
    reason TEXT NOT NULL,
    model_used TEXT NOT NULL,
    created_at_utc TEXT NOT NULL,
    PRIMARY KEY (cache_key, context_fingerprint)
)
"""

_MEMORY_CONNECTION: Optional[sqlite3.Connection] = None


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _clamp_confidence(value: float) -> float:
    return round(max(0.0, min(1.0, float(value))), 3)


def _valid_verdict(value: str) -> Optional[str]:
    text = str(value).strip().upper()
    if text in _RULE_VERDICTS:
        return text
    return None


def _sorted_values(values: Iterable[Any]) -> List[str]:
    return sorted({str(value).strip() for value in values if str(value).strip()})


def _summarize(values: Iterable[str], limit: int = 3) -> str:
    items = list(values)
    text = ", ".join(items[:limit])
    if len(items) > limit:
        text += f" (+{len(items) - limit} more)"
    return text


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() not in {
            "", "0", "false", "no", "none", "null", "clean", "ok", "pass", "green", "valid",
        }
    return bool(value)


def _as_items(value: Any) -> List[Any]:
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return [value]


def _flag_text(value: Any) -> str:
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, (bool, int, float)):
        return str(value)
    return ""


def _metadata_anomaly_flags(metadata: Dict[str, Any]) -> List[str]:
    flags: Set[str] = set()
    for raw_key, value in metadata.items():
        key = str(raw_key).lower()
        if key in _BOOLEAN_ANOMALY_KEYS:
            if _truthy(value):
                text = _flag_text(value)
                flags.add(text.upper() if text and not isinstance(value, bool) else key.upper())
            continue
        if key == "flags" or key.endswith("_flags"):
            for item in _as_items(value):
                text = _flag_text(item)
                if text:
                    flags.add(text.upper())
            continue
        if any(marker in key for marker in _ANOMALY_KEY_MARKERS):
            if _truthy(value):
                text = _flag_text(value)
                flags.add(key.upper() + (f":{text.upper()}" if text else ""))
            continue
        if key in _STATUS_KEYS:
            for item in _as_items(value):
                text = _flag_text(item).upper()
                if text and any(marker in text for marker in _ANOMALY_VALUE_MARKERS):
                    flags.add(text)
    return sorted(flags)


def _is_suspicious_hash(value: str) -> bool:
    text = value.strip().lower()
    if len(text) < 8:
        return False
    return len(set(text)) == 1


def _is_malicious_domain(domain: str) -> bool:
    text = str(domain).strip().strip(".").lower()
    if not text:
        return False
    if text in _KNOWN_MALICIOUS_DOMAINS:
        return True
    labels = text.split(".")
    if labels and labels[-1] in _SUSPICIOUS_TLDS:
        return True
    for label in labels[:-1]:
        for token in re.split(r"[^a-z0-9]+", label):
            if token in _SUSPICIOUS_DOMAIN_TOKENS:
                return True
    return False


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(str(value).strip())
        return True
    except ValueError:
        return False


def _url_host(url: str) -> str:
    try:
        return (urlsplit(str(url)).hostname or "").lower()
    except ValueError:
        return ""


def _rule_triage(record: ArtifactRecord, iocs: IOCBundle) -> TriageVerdict:
    anomalies = _metadata_anomaly_flags(record.metadata)
    red_reasons: List[str] = []
    yellow_reasons: List[str] = []

    def add_red(reason: str) -> None:
        if reason and reason not in red_reasons:
            red_reasons.append(reason)

    def add_yellow(reason: str) -> None:
        if reason and reason not in yellow_reasons:
            yellow_reasons.append(reason)

    high_signal = (
        ("telegram_tokens", "telegram bot token"),
        ("telegram_chats", "telegram chat identifier"),
        ("firebase_urls", "firebase endpoint"),
        ("apk_packages", "apk package"),
    )
    for field, label in high_signal:
        values = _sorted_values(getattr(iocs, field))
        if values:
            add_red(f"{label}(s): {_summarize(values)}")

    hashes = _sorted_values(iocs.hashes)
    if hashes:
        known_bad = [item for item in hashes if item.lower() in _KNOWN_MALICIOUS_HASHES]
        suspicious = [
            item
            for item in hashes
            if item.lower() not in _KNOWN_MALICIOUS_HASHES and _is_suspicious_hash(item)
        ]
        remaining = [
            item
            for item in hashes
            if item.lower() not in _KNOWN_MALICIOUS_HASHES and not _is_suspicious_hash(item)
        ]
        if known_bad:
            add_red(f"known malicious hash(es): {_summarize(known_bad)}")
        if suspicious:
            add_red(f"suspicious hash pattern(s): {_summarize(suspicious)}")
        if remaining:
            add_yellow(f"unrecognized hash(es): {_summarize(remaining)}")

    domains = _sorted_values(iocs.domains)
    if domains:
        bad_domains = [item for item in domains if _is_malicious_domain(item)]
        other_domains = [item for item in domains if item not in bad_domains]
        if bad_domains:
            add_red(f"malicious/suspicious domain(s): {_summarize(bad_domains)}")
        if other_domains:
            add_yellow(f"unrecognized domain(s): {_summarize(other_domains)}")

    ips = _sorted_values(iocs.ips)
    if ips:
        bad_ips = [item for item in ips if item.lower() in _KNOWN_MALICIOUS_IPS]
        other_ips = [item for item in ips if item not in bad_ips]
        if bad_ips:
            add_red(f"known malicious IP(s): {_summarize(bad_ips)}")
        if other_ips:
            add_yellow(f"unrecognized IP(s): {_summarize(other_ips)}")

    urls = _sorted_values(iocs.urls)
    if urls:
        bad_urls: List[str] = []
        other_urls: List[str] = []
        for item in urls:
            host = _url_host(item)
            if host and (
                _is_malicious_domain(host)
                or host.lower() in _KNOWN_MALICIOUS_IPS
                or _is_ip_literal(host)
            ):
                bad_urls.append(item)
            else:
                other_urls.append(item)
        if bad_urls:
            add_red(f"suspicious URL(s): {_summarize(bad_urls)}")
        if other_urls:
            add_yellow(f"unrecognized URL(s): {_summarize(other_urls)}")

    if anomalies:
        add_yellow(f"metadata anomaly flag(s): {_summarize(anomalies, limit=5)}")

    if red_reasons:
        confidence = _clamp_confidence(
            min(0.99, max(0.9, iocs.confidence) + min(0.08, 0.02 * (len(red_reasons) - 1)))
        )
        return TriageVerdict(
            record_id=record.record_id,
            verdict="RED",
            confidence=confidence,
            reason="RED: " + "; ".join(red_reasons),
            cached=False,
            model_used="rule-cache",
        )
    if yellow_reasons:
        confidence = _clamp_confidence(
            min(
                0.85,
                0.5
                + 0.25 * _clamp_confidence(iocs.confidence)
                + min(0.12, 0.02 * len(yellow_reasons))
                + (0.05 if anomalies else 0.0),
            )
        )
        return TriageVerdict(
            record_id=record.record_id,
            verdict="YELLOW",
            confidence=confidence,
            reason="YELLOW: " + "; ".join(yellow_reasons),
            cached=False,
            model_used="rule-cache",
        )
    return TriageVerdict(
        record_id=record.record_id,
        verdict="GREEN",
        confidence=0.95,
        reason="GREEN: no indicators and no anomaly metadata flags",
        cached=False,
        model_used="rule-cache",
    )


def _cache_identity(record: ArtifactRecord, iocs: IOCBundle) -> Tuple[str, str, str, str]:
    artifact_hash = str(record.sha256 or "").strip().lower()
    ioc_json = _canonical_json(iocs.model_dump(mode="json"))
    material = _canonical_json([artifact_hash, ioc_json, RULES_VERSION])
    cache_key = hashlib.sha256(material.encode("utf-8")).hexdigest()
    context = _canonical_json(_metadata_anomaly_flags(record.metadata))
    context_fingerprint = hashlib.sha256(context.encode("utf-8")).hexdigest()
    return cache_key, context_fingerprint, artifact_hash, ioc_json


def _get_connection(db_path: str | Path) -> Tuple[sqlite3.Connection, bool]:
    text = str(db_path) if db_path is not None else "nettrace_cache.db"
    if text == ":memory:":
        global _MEMORY_CONNECTION
        if _MEMORY_CONNECTION is None:
            _MEMORY_CONNECTION = sqlite3.connect(":memory:", check_same_thread=False)
            _MEMORY_CONNECTION.execute(_CACHE_SCHEMA)
            _MEMORY_CONNECTION.commit()
        return _MEMORY_CONNECTION, False
    path = Path(text).expanduser()
    if str(path.parent) and not path.parent.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(str(path), timeout=5.0)
    connection.execute("PRAGMA busy_timeout = 5000")
    connection.execute(_CACHE_SCHEMA)
    connection.commit()
    return connection, True


def _cache_lookup(
    db_path: str | Path,
    cache_key: str,
    context_fingerprint: str,
) -> Optional[Tuple[str, float, str, str]]:
    try:
        connection, should_close = _get_connection(db_path)
    except (OSError, sqlite3.Error):
        return None
    try:
        row = connection.execute(
            "SELECT verdict, confidence, reason, model_used FROM verdict_cache "
            "WHERE cache_key = ? AND context_fingerprint = ?",
            (cache_key, context_fingerprint),
        ).fetchone()
    except sqlite3.Error:
        row = None
    finally:
        if should_close:
            connection.close()
    if not row:
        return None
    verdict = _valid_verdict(str(row[0]))
    if verdict is None:
        return None
    try:
        confidence = _clamp_confidence(float(row[1]))
    except (TypeError, ValueError):
        return None
    reason = str(row[2] or "")
    model_used = str(row[3] or "rule-cache")
    return verdict, confidence, reason, model_used


def _cache_store(
    db_path: str | Path,
    cache_key: str,
    context_fingerprint: str,
    artifact_hash: str,
    ioc_json: str,
    verdict: TriageVerdict,
) -> None:
    try:
        connection, should_close = _get_connection(db_path)
    except (OSError, sqlite3.Error):
        return
    try:
        connection.execute(
            "INSERT OR REPLACE INTO verdict_cache "
            "(cache_key, context_fingerprint, artifact_sha256, ioc_json, rules_version, "
            "verdict, confidence, reason, model_used, created_at_utc) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                cache_key,
                context_fingerprint,
                artifact_hash,
                ioc_json,
                RULES_VERSION,
                verdict.verdict,
                verdict.confidence,
                verdict.reason,
                verdict.model_used,
                datetime.now(timezone.utc).isoformat(timespec="seconds"),
            ),
        )
        connection.commit()
    except sqlite3.Error:
        try:
            connection.rollback()
        except sqlite3.Error:
            pass
    finally:
        if should_close:
            connection.close()


def _is_loopback_host(host: str) -> bool:
    if not host:
        return False
    text = host.strip().lower()
    if text == "localhost":
        return True
    try:
        return ipaddress.ip_address(text).is_loopback
    except ValueError:
        return False


def _ollama_endpoint(ollama_url: str | None) -> Optional[str]:
    if not ollama_url:
        return None
    text = str(ollama_url).strip()
    if not text:
        return None
    try:
        parts = urlsplit(text)
        if parts.scheme not in {"http", "https"}:
            return None
        if not _is_loopback_host(parts.hostname or ""):
            return None
        if parts.port is not None and not (0 < parts.port <= 65535):
            return None
        path = parts.path.rstrip("/")
        base = urlunsplit((parts.scheme, parts.netloc, path, "", ""))
        if path.endswith("/api/generate") or path.endswith("/api/chat"):
            return base
        return base + "/api/generate"
    except ValueError:
        return None


def _ollama_prompt(record: ArtifactRecord, iocs: IOCBundle) -> str:
    payload = {
        "artifact_type": record.artifact_type,
        "sha256": record.sha256,
        "size_bytes": record.size_bytes,
        "anomaly_flags": _metadata_anomaly_flags(record.metadata),
        "iocs": iocs.model_dump(mode="json"),
    }
    evidence = _canonical_json(payload)
    if len(evidence) > 8000:
        evidence = evidence[:8000]
    return (
        "You are an offline forensic triage assistant. Decide GREEN, YELLOW, or RED. "
        "RED for high-signal indicators such as Telegram tokens or chats, Firebase "
        "endpoints, APK packages, known-bad hashes, or suspicious domains or IPs. "
        "GREEN only when there are no indicators and no anomaly flags. Otherwise YELLOW. "
        "Return only JSON with keys verdict, confidence, and reason. Evidence: "
        + evidence
    )


def _parse_ollama_payload(payload: Any) -> Optional[Dict[str, Any]]:
    candidate = payload
    if isinstance(payload, dict):
        if "response" in payload:
            candidate = payload["response"]
        elif isinstance(payload.get("message"), dict):
            candidate = payload["message"].get("content")
    if isinstance(candidate, str):
        try:
            candidate = json.loads(candidate)
        except (TypeError, ValueError):
            return None
    if not isinstance(candidate, dict):
        return None
    verdict = _valid_verdict(str(candidate.get("verdict", "")))
    if verdict is None:
        return None
    try:
        confidence = float(candidate.get("confidence", 0.5))
    except (TypeError, ValueError):
        confidence = 0.5
    if 1.0 < confidence <= 100.0:
        confidence = confidence / 100.0
    confidence = _clamp_confidence(confidence)
    reason = candidate.get("reason") or candidate.get("explanation") or ""
    reason = " ".join(str(reason).split())[:500]
    return {"verdict": verdict, "confidence": confidence, "reason": reason}


def _call_ollama(
    endpoint: Optional[str],
    model: str,
    record: ArtifactRecord,
    iocs: IOCBundle,
) -> Optional[Dict[str, Any]]:
    if not endpoint:
        return None
    try:
        request_payload = {
            "model": model,
            "prompt": _ollama_prompt(record, iocs),
            "stream": False,
            "format": "json",
            "options": {"temperature": 0},
        }
        request = urllib.request.Request(
            endpoint,
            data=_canonical_json(request_payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(request, timeout=OLLAMA_TIMEOUT_SECONDS) as response:
            raw = response.read(MAX_OLLAMA_RESPONSE_BYTES + 1)
        if not raw or len(raw) > MAX_OLLAMA_RESPONSE_BYTES:
            return None
        payload = json.loads(raw.decode("utf-8", errors="replace"))
        return _parse_ollama_payload(payload)
    except Exception:
        return None


def _apply_ollama(rule: TriageVerdict, proposal: Dict[str, Any], model: str) -> TriageVerdict:
    model_verdict = str(proposal["verdict"])
    model_confidence = _clamp_confidence(float(proposal["confidence"]))
    model_reason = str(proposal.get("reason") or "").strip()
    model_label = f"ollama:{model}"
    if model_verdict == "RED":
        confidence = _clamp_confidence(max(0.9, rule.confidence, model_confidence))
        reason = f"{rule.reason}; ollama escalation: RED"
        if model_reason:
            reason += f" ({model_reason})"
        return TriageVerdict(
            record_id=rule.record_id,
            verdict="RED",
            confidence=confidence,
            reason=reason,
            cached=False,
            model_used=model_label,
        )
    if model_verdict == "YELLOW":
        confidence = _clamp_confidence(max(rule.confidence, model_confidence))
        reason = f"{rule.reason}; ollama escalation: YELLOW"
        if model_reason:
            reason += f" ({model_reason})"
        return TriageVerdict(
            record_id=rule.record_id,
            verdict="YELLOW",
            confidence=confidence,
            reason=reason,
            cached=False,
            model_used=model_label,
        )
    return TriageVerdict(
        record_id=rule.record_id,
        verdict="YELLOW",
        confidence=rule.confidence,
        reason=f"{rule.reason}; ollama suggested GREEN but YELLOW retained (no downgrade)",
        cached=False,
        model_used=model_label,
    )


def triage_record(
    record: ArtifactRecord,
    iocs: IOCBundle,
    db_path: str | Path = "nettrace_cache.db",
    ollama_url: str | None = None,
    model: str = "qwen3.5:4b",
) -> TriageVerdict:
    cache_key, context_fingerprint, artifact_hash, ioc_json = _cache_identity(record, iocs)
    cached = _cache_lookup(db_path, cache_key, context_fingerprint)
    if cached is not None:
        verdict, confidence, reason, model_used = cached
        return TriageVerdict(
            record_id=record.record_id,
            verdict=verdict,
            confidence=confidence,
            reason=reason,
            cached=True,
            model_used=model_used,
        )

    result = _rule_triage(record, iocs)
    if result.verdict == "YELLOW" and ollama_url:
        endpoint = _ollama_endpoint(ollama_url)
        proposal = _call_ollama(endpoint, model, record, iocs)
        if proposal is None:
            result = TriageVerdict(
                record_id=result.record_id,
                verdict=result.verdict,
                confidence=result.confidence,
                reason=f"{result.reason}; ollama escalation unavailable, deterministic fallback applied",
                cached=False,
                model_used="rule-fallback",
            )
        else:
            result = _apply_ollama(result, proposal, model)

    _cache_store(db_path, cache_key, context_fingerprint, artifact_hash, ioc_json, result)
    return result


if __name__ == "__main__":
    import tempfile

    with tempfile.TemporaryDirectory() as temp_dir:
        db_path = Path(temp_dir) / "nettrace_cache.db"
        base = {
            "source_path": "evidence.csv",
            "artifact_type": "csv",
            "sha256": "a" * 64,
            "ingested_at_utc": "2026-01-01T00:00:00+00:00",
            "ingested_at_ist": "2026-01-01T05:30:00+05:30",
            "size_bytes": 123,
        }

        red_record = ArtifactRecord(record_id="rec_red", metadata={}, **base)
        red_iocs = IOCBundle(
            telegram_tokens=["123456789:AAH_abcdefghijklmnopqrstuvwxyz012345"],
            confidence=0.95,
        )
        red_first = triage_record(red_record, red_iocs, db_path=db_path)
        red_cached = triage_record(red_record, red_iocs, db_path=db_path)
        assert red_first.verdict == "RED" and red_first.cached is False
        assert red_cached.verdict == "RED" and red_cached.cached is True

        green_record = ArtifactRecord(
            record_id="rec_green",
            metadata={},
            **{**base, "sha256": "b" * 64},
        )
        green_iocs = IOCBundle()
        green_first = triage_record(green_record, green_iocs, db_path=db_path)
        green_cached = triage_record(green_record, green_iocs, db_path=db_path)
        assert green_first.verdict == "GREEN" and green_first.cached is False
        assert green_cached.verdict == "GREEN" and green_cached.cached is True

        yellow_record = ArtifactRecord(
            record_id="rec_yellow",
            metadata={"flags": ["TIME_ANOMALY"]},
            **{**base, "sha256": "c" * 64},
        )
        yellow_iocs = IOCBundle(domains=["example.com"], confidence=0.5)
        yellow_fallback = triage_record(
            yellow_record,
            yellow_iocs,
            db_path=db_path,
            ollama_url="http://127.0.0.1:9",
            model="qwen3.5:4b",
        )
        assert yellow_fallback.verdict == "YELLOW"
        assert yellow_fallback.cached is False
        assert yellow_fallback.model_used == "rule-fallback"
        assert "fallback" in yellow_fallback.reason

        print("RED rule hit:", red_first.verdict, "| cache hit:", red_cached.cached)
        print("GREEN clean hit:", green_first.verdict, "| cache hit:", green_cached.cached)
        print("Ollama-offline fallback:", yellow_fallback.verdict, yellow_fallback.model_used)
