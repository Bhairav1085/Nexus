NetTrace-AI Backend Workflow Design
Offline, read-only digital forensics and cybercrime triage engine: Python, FastAPI, SQLite, local Ollama (qwen2.5:3b for runtime triage), Section 63(4) BSA SHA-256 evidence sealing.
0. Global Invariants
• Offline guarantee: No outbound network calls at any stage. Ollama is reachable only on the loopback interface. Any component that attempts a non-loopback connection is a defect, and the case fails closed.
• Read-only guarantee: Source evidence is never opened in a writable mode. All work happens on a case-scoped working copy plus derived stores.
• Model roles: qwen2.5:3b serves runtime triage only. qwen2.5-coder:3b is a developer-time tool and is never invoked by the runtime pipeline.
• Idempotency key: Every case is identified by the evidence digest plus the pipeline version. Re-submitting the same evidence returns the existing case. It never creates a duplicate.
• Determinism before AI: Rules, cache and allowlists always run before the LLM. The LLM sees only the residue.
• Human authority: The system produces a draft dossier with hashes. The legal Section 63(4) certificate still needs human signatories (the person in charge of the device and the expert). The system never presents itself as the certifying party.
1. Artifact Intake & Read-Only Isolation
Inputs: CSV exports, browser-history SQLite files, plain-text or structured logs, and optionally downloaded packages (APK, archives).
Steps
1.  The API receives an intake request carrying a file reference, an examiner ID, a case label and a declared source type. The caller never uploads into a path that overwrites existing evidence.
2.  Create a case record in state RECEIVED.
3.  Open the source file in read-only mode with no write, lock-escalation or journal-creation permission.
4.  Type detection uses file signature and structure. The declared type is only a hint.
5.  Produce a working copy in a case-scoped quarantine directory. All parsing runs against this copy and never against the original.
6.  For SQLite history files, the copy must include any sidecar write-ahead or journal files so that uncommitted history is not silently lost. The copy is opened in immutable, read-only mode.
Decision branches
• IF the file type is unsupported, THEN state REJECTED with reason UNSUPPORTED_FORMAT. Nothing is hashed or parsed.
• IF the source is locked by another process (for example a live browser), THEN retry a bounded number of times with backoff, then fall back to a block-level read-only copy. If that also fails, state INTAKE_FAILED with reason SOURCE_LOCKED and a prompt for the examiner to close the browser or supply a disk image. The system never kills processes or forces unlocks.
• IF the SQLite file is corrupt or truncated, THEN attempt a salvage read of recoverable pages on the copy only. Mark every recovered record RECOVERED_PARTIAL and lower its evidentiary confidence. Record the corruption in the custody log. If nothing is recoverable, state INTAKE_FAILED.
• IF a CSV has malformed rows, THEN accept valid rows and divert bad rows to a quarantine ledger with row numbers and reasons. The malformed count is reported, and the case proceeds only if the parse-failure ratio is below a configured ceiling.
• IF the file exceeds the laptop size ceiling, THEN use streaming ingestion in fixed-size chunks. Memory use stays bounded regardless of file size.
• ON FAILURE at any point: the source is untouched by construction, the working copy is discarded, and the failure is logged with a timestamp.
Output contract (IntakeResult): case ID, source path reference, detected type, record count (parsed / quarantined / recovered), working-copy reference, intake warnings.
2. Cryptographic Sealing & Chain-of-Custody State
Steps
1.  Compute the SHA-256 digest of the original source bytes in streaming fashion, before any parsing. This is the Source Digest.
2.  Compute a second digest of the working copy. IF the two differ, THEN state INTEGRITY_FAULT and abort, because the copy step corrupted evidence.
3.  Capture the timestamp in UTC as canonical, together with the IST rendering (UTC+5:30). Both are stored. The source of time is the local system clock, and the clock offset is recorded as a caveat because there is no network time authority offline.
4.  Write the first custody entry: examiner, action ACQUIRED, Source Digest, UTC and IST timestamps, tool version, host identifier.
5.  Each subsequent custody entry includes the hash of the previous entry, forming an append-only chain.
6.  Persist the seal in a dedicated custody store. Only append operations are exposed. No update or delete path exists in the API.
Custody state machine
RECEIVED → ACQUIRED → SEALED → PROCESSING → ANALYZED → REPORT_DRAFTED → REPORT_SEALED → EXPORTED
Side states: REJECTED, INTAKE_FAILED, INTEGRITY_FAULT, TAMPER_SUSPECTED, ARCHIVED.
Tamper detection
• Before every stage that re-reads evidence, and again at report time, re-hash the working copy and compare it against the stored Source Digest.
• IF they match, THEN log a VERIFIED custody event and continue.
• ELSE state TAMPER_SUSPECTED. Halt all pipeline stages for that case, preserve both digests, and require explicit examiner acknowledgment. The pipeline never auto-resumes or auto-repairs.
• IF the custody chain itself fails verification (a broken link), THEN state INTEGRITY_FAULT with the first broken entry identified.
Idempotency: Re-submitting bytes with an identical Source Digest returns the existing case and logs a DUPLICATE_SUBMISSION event. It does not re-seal.
3. Normalization & Tier-1 Cache Filtering
Steps
1.  Schema mapping: map each source’s fields onto one canonical event record: event ID, source reference, raw timestamp, normalized UTC timestamp, URL, referrer, title, visit type, source type. The original raw values are kept alongside the normalized ones.
2.  Timestamp alignment: convert each source’s native epoch convention to UTC. Browser formats use different epochs and units, so the epoch is determined per source type. Flag any timestamp that is implausible (far future, before the browser’s existence, zero) as TIME_ANOMALY and keep it out of timeline ordering, but never drop it.
3.  Domain normalization: lowercase hosts, strip default ports and credentials, decode internationalized and percent-encoded hosts, extract the registrable domain, and flag lookalike or homograph forms for the triage stage. Preserve the original URL.
4.  Deduplication: collapse records that share the same normalized URL, timestamp bucket and visit context into a single event with an occurrence count. Keep the source references of every merged record so nothing loses provenance.
5.  Tier-1 cache evaluation against the local SQLite knowledge store, in this strict order:
    1.  Known-IOC match → verdict RED immediately, source CACHE_IOC, with no LLM involved.
    2.  Allowlist match (trusted domains and exact-path exceptions) → verdict GREEN immediately, source CACHE_ALLOW, bypassing the LLM entirely.
    3.  Previously triaged verdict cache → reuse the stored verdict if it is within its freshness window and was produced by the same rule or model version.
    4.  Otherwise → mark UNKNOWN and queue for Tier-2.
Precedence rule: IOC beats allowlist. A known-bad record that also sits under an allowlisted domain (for example a malicious path on a trusted host) is never bypassed. Allowlist entries are domain-level by default, and path-level exceptions are explicit.
Failure and fallback
• IF the knowledge store is unavailable or corrupt, THEN run in degraded mode: no GREEN bypass is allowed. Every record is routed to Tier-2, and the case carries a CACHE_DEGRADED warning. The system fails toward scrutiny, never toward silent clearance.
• IF normalization fails for one record, THEN quarantine that record with the reason and continue.
Guardrail: Process in fixed-size batches streamed from disk. Never hold the full event set in memory. Report the cache hit ratio. This is the principal latency control, since every GREEN or RED hit saves an LLM call.
Output contract: normalized event set with per-record verdict (or UNKNOWN), verdict source and dedup count.
4. Tier-2 Local AI Triage Orchestration
Pre-flight
1.  Verify the Ollama endpoint is loopback-only and that qwen2.5:3b is present locally.
2.  IF the model is unavailable, THEN go to the fallback path below. The pipeline never attempts to download a model.
Steps
1.  Batch assembly: group UNKNOWN records into small batches bounded by a maximum record count and a maximum token budget, so the context window stays safe on a 3B model. Prioritize records with higher heuristic suspicion (lookalike flags, rare TLDs, executable or package downloads, IP-literal hosts) first.
2.  Input minimization: send only the fields needed for judgment (normalized URL, title, visit type, heuristic flags). Strip personal content such as form data and search query bodies where not essential.
3.  Prompt contract: the model is instructed to return one structured result per input record ID, containing a verdict (GREEN, YELLOW or RED), a short reason and a category from a closed list. The temperature is low and the output format is fixed.
4.  Strict schema validation of every response: valid structure, every submitted record ID present, no extra IDs, and verdict values from the allowed set.
5.  Decision branches
    ◦ IF valid, THEN accept the verdicts.
    ◦ IF malformed, partial or off-schema, THEN retry once with a stricter repair prompt containing only the failed records.
    ◦ IF a second failure occurs, THEN split the batch into smaller batches (down to single records) and retry each.
    ◦ IF a single record still fails, THEN assign deterministic fallback YELLOW with source FALLBACK_UNVERIFIED. This is never GREEN.
    ◦ IF a call times out, THEN retry with backoff within a bounded attempt count, then fall to the same split-and-fallback path.
    ◦ IF the model returns an unknown verdict or an out-of-range value, THEN treat it as malformed.
6.  Verdict assignment rules
    ◦ Heuristic red flags (known-bad patterns) may escalate a model verdict upward but never downgrade it.
    ◦ IF the model returns GREEN for a record carrying a strong heuristic flag, THEN promote it to YELLOW for human review.
    ◦ The LLM may produce GREEN only for records with no hard flags. GREEN from the LLM is stored as AI_GREEN and is not promoted to the allowlist automatically. Allowlist growth requires an explicit examiner action.
7.  Persist verdicts and their source to the verdict cache with model and prompt version, so reruns are idempotent and avoid duplicate inference.
Circuit breaker: after a configured number of consecutive Ollama failures, open the breaker. All remaining unknowns become YELLOW / FALLBACK_UNVERIFIED, the case gets an AI_UNAVAILABLE warning, and the pipeline continues so that timeline and report stages still complete.
Guardrails: one in-flight inference at a time on a low-spec laptop, a hard per-call timeout, a total stage time budget and a memory ceiling. When the budget is hit, the remaining records fall back to YELLOW and the case is marked TRIAGE_PARTIAL.
Output contract: verdict per record, verdict source (CACHE_IOC, CACHE_ALLOW, CACHE_PRIOR, AI, FALLBACK_UNVERIFIED), reason, category and model version.
5. IOC & Attribution Extraction Pipeline
Routing rule: Only RED and YELLOW items, plus any text dump or package the examiner attached, enter this stage. GREEN records are never processed here.
Route A: flagged URLs and history records
1.  Extract indicators that are present in the record itself (hosts, IPs, embedded identifiers in the URL, paths, parameters).
2.  No live fetching of the URL occurs, because the system is offline. Analysis is on stored data only.
Route B: text dumps and logs
1.  Scan in streaming chunks for candidate indicators: domains, IPs, URLs, Telegram handles and bot identifiers, invite links, Firebase project endpoints, cryptocurrency wallet strings, email addresses and hash values.
2.  Candidates are validated structurally, normalized and deduplicated.
Route C: downloaded artifacts (APKs, packages, archives)
1.  Compute the artifact’s own SHA-256 (and any additional hashes) and record it as a custody-linked sub-artifact of the case.
2.  Handle strictly as inert data. No execution, installation or dynamic analysis ever occurs.
3.  Unpack archives in a sandboxed directory with limits on depth, entry count, total uncompressed size and path traversal, to defend against decompression bombs and malicious paths.
4.  Extract static indicators from manifest metadata, embedded configuration and string content. These cover C2 hosts, Telegram bot tokens and chat identifiers, Firebase database and storage endpoints, and package identity.
5.  IF the package is encrypted, obfuscated or unparseable, THEN record the artifact hash and metadata only, mark EXTRACTION_LIMITED, and add an examiner note. The stage does not fail.
Optional AI assist: For ambiguous text, the same batching, schema validation and fallback rules as Tier-2 apply. The model may classify a candidate or suggest relationships, but structural extraction is deterministic first, and the model cannot invent indicators that are absent from the source text. Any AI-proposed indicator not found verbatim in the source is discarded.
Confidence scoring (per indicator, 0–100 banded to LOW / MEDIUM / HIGH) is derived from these factors:
• Extraction method: direct structural match scores higher than AI inference.
• Number of independent sources or records in which it appears.
• Contextual corroboration, such as a C2-like host appearing alongside a Telegram bot token in the same artifact.
• Match against the known-IOC store.
• Source quality, with RECOVERED_PARTIAL evidence scoring lower.
• Validity checks, with placeholder or sample values scoring lower.
Attribution handling: Telegram identifiers, wallets and similar items are recorded as leads for further legal process, not as proof of identity. The report states this limitation explicitly.
Cache feedback: High-confidence indicators may be proposed to the known-IOC store as PENDING_REVIEW. They become active only on examiner confirmation, to prevent poisoning the Tier-1 fast path.
Output contract: indicator list with type, value, confidence band, evidence references (record or artifact IDs), extraction method and flags.
6. Attack Timeline Reconstruction
Steps
1.  Ordering: sort all events by normalized UTC timestamp, with a stable tiebreak on source order. Events with TIME_ANOMALY are placed in a separate “unplaced” lane and do not distort the ordering.
2.  Link building between events:
    ◦ Referrer links (an event’s referrer matching a prior event’s URL).
    ◦ Redirect chains, using transition types and tightly spaced timestamps.
    ◦ Download links: a download record tied to the page that initiated it, and to the artifact hash from Stage 5.
    ◦ Shared indicator links: events connected through a common IOC.
3.  Chain assembly: group linked events into chains, where each chain has an entry event, intermediate hops and a terminal event.
4.  Multi-hop attack-chain flagging
    ◦ IF a chain has three or more hops and contains at least one RED or YELLOW event plus a terminal action (such as a package download, credential-entry page or messaging-platform handoff), THEN flag it MULTI_HOP_ATTACK_CHAIN.
    ◦ IF a chain ends in a downloaded artifact with extracted C2 or Telegram indicators, THEN raise its severity and link it to those indicators.
    ◦ IF a chain has gaps (missing referrers, cleared history), THEN mark the link INFERRED (temporal proximity only) rather than OBSERVED, and reduce its confidence.
5.  Each chain carries a summary (generated deterministically, with optional AI phrasing under the same validation rules), a severity and a confidence.
Failure and fallback: IF timestamps are too unreliable (high anomaly ratio), THEN flag TIMELINE_LOW_RELIABILITY, and the report presents the order as approximate. IF link building exceeds the time or memory budget, THEN reduce to referrer-only links and note the limitation.
Output contract: ordered event list, link list (type, observed or inferred), chain list (members, severity, confidence, flags).
7. Report Sealing & API Contract Flow
7.1 Dossier assembly
The dossier payload contains these sections, in order:
1.  Case metadata: case ID, examiner, tool and model versions, pipeline version.
2.  Evidence description: source type, Source Digest, original and working-copy verification results, UTC and IST acquisition times.
3.  Full custody chain with chain-link verification result.
4.  Processing summary: counts at each stage, cache hit ratio, fallback counts and all warnings (CACHE_DEGRADED, AI_UNAVAILABLE, TRIAGE_PARTIAL, TIMELINE_LOW_RELIABILITY, recovered or quarantined records).
5.  Findings: verdict tables by tier with sources, the indicator set with confidence bands, timeline and flagged chains.
6.  Limitations and methodology statement, including that AI output is advisory, attribution items are leads, and the analysis was offline and static only.
7.  A Section 63(4) BSA certificate template section, prefilled with the hash, device and process details, and left with blank fields for the signatories.
7.2 Sealing
1.  Serialize the dossier in a canonical, fixed-ordering form so that identical content always produces identical bytes.
2.  Compute the SHA-256 of that output. This is the Report Digest.
3.  Re-verify the Source Digest immediately before sealing. IF it fails, THEN TAMPER_SUSPECTED and no seal is issued.
4.  Append the REPORT_SEALED custody entry containing the Report Digest and both timestamps (UTC and IST).
5.  Persist the sealed report and mark it immutable. A later change requires a new report version with its own digest and a custody link to the prior version. The old version is never overwritten.
7.3 Idempotency
Regenerating a report for an unchanged case and an unchanged pipeline version returns the same Report Digest. Any change to inputs, cache contents used or verdicts produces a new versioned report.
7.4 API stage lifecycle
Stage	Entry state	Success state	Error states
Intake	RECEIVED	ACQUIRED	REJECTED, INTAKE_FAILED
Seal	ACQUIRED	SEALED	INTEGRITY_FAULT
Normalize + Tier-1	SEALED	PROCESSING (normalized)	NORMALIZE_PARTIAL, CACHE_DEGRADED (warning)
Tier-2 triage	PROCESSING	triage complete	TRIAGE_PARTIAL, AI_UNAVAILABLE (warnings, non-fatal)
IOC extraction	PROCESSING	indicators ready	EXTRACTION_LIMITED (warning)
Timeline	PROCESSING	ANALYZED	TIMELINE_LOW_RELIABILITY (warning)
Report	ANALYZED	REPORT_SEALED	TAMPER_SUSPECTED, REPORT_FAILED
Export	REPORT_SEALED	EXPORTED	EXPORT_FAILED (report remains sealed)
API behavior
• Long-running stages are asynchronous. The submit call returns a case ID and a status resource immediately. Clients poll or subscribe to progress events (stage, percent, warnings).
• Every response carries the case state, the current stage, warnings and a machine-readable error code with a human-readable reason.
• Fatal states (REJECTED, INTEGRITY_FAULT, TAMPER_SUSPECTED) halt the pipeline. Warning states never halt it, but they always appear in the final dossier.
• Stage calls are idempotent. Re-invoking a completed stage returns the stored result. Re-invoking a failed stage resumes from the last checkpoint rather than restarting.
• Each stage writes a checkpoint, so a crash or laptop sleep resumes safely.
• Examiner-only actions (acknowledging tamper alerts, confirming IOCs, promoting allowlist entries) require an explicit authenticated call and each produces a custody entry.
7.5 Gated future hook: host blocking
A disabled-by-default extension point may accept confirmed RED indicators for a future enforcement module. It requires an explicit feature flag, examiner confirmation and a custody entry. In the current scope it performs no OS-level action and only records “enforcement requested, not executed”.
Module Responsibility Handoff Summary
Module	Responsibility	Receives	Hands off
API Orchestrator	Case lifecycle, stage sequencing, status and error reporting, checkpoints, idempotency	Client requests	Stage triggers, case state
Intake Isolator	Read-only open, copy, type detection, salvage and quarantine	File reference	Working copy, IntakeResult
Sealing & Custody Service	Source Digest, timestamps, hash-chained custody log, tamper checks, state machine	Working copy, stage events	Seal record, verification results
Normalizer	Canonical schema, UTC alignment, domain normalization, dedup	Parsed records	Canonical events
Tier-1 Cache Engine	IOC and allowlist fast path, verdict cache, degraded mode	Canonical events	Verdicts and the UNKNOWN queue
Triage Orchestrator	Batching, prompting, schema validation, retry and split, circuit breaker, fallbacks	UNKNOWN queue	AI or fallback verdicts
IOC Extractor	Static extraction from URLs, text and packages, confidence scoring, pending-IOC proposals	RED and YELLOW items, attachments	Indicator set
Timeline Correlator	Ordering, link building, chain assembly, multi-hop flagging	Events, verdicts, indicators	Timeline and chains
Report Builder & Sealer	Dossier assembly, canonical serialization, Report Digest, immutable persistence	All prior outputs	Sealed dossier and export artifact
Persistence Layer (SQLite)	Case state, custody store (append-only), knowledge store, verdict cache	All modules	Durable, versioned state
Offline, Memory and Latency Guardrails
• Offline: Loopback-only network policy, no model or intelligence downloads, and no URL fetching. A violation attempt fails the case closed.
• Memory: Streaming reads and fixed-size batches at every stage. Only one model in memory and one inference in flight at a time. Bounded unpacking limits for archives. Per-stage memory ceilings that trigger a graceful reduction (smaller batches, referrer-only links) rather than a crash.
• Latency: Tier-1 absorbs the bulk of traffic. Tier-2 handles only unknowns, ordered by suspicion, within a total time budget. The circuit breaker and the YELLOW fallback keep the pipeline moving when the model is slow or unavailable.
• Fail-toward-scrutiny principle: Every degraded path produces YELLOW or an explicit warning, never a silent GREEN.
• Resumability: Checkpointed stages allow resume after interruption without reprocessing sealed or completed work.