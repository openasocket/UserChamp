# UserChamp Build — Phase 2: Single-Owner Store, Trust-Boundary Engine & 3-Tier Memory Module

Implement the zero-dependency Node.js core libraries under `hooks/`: shared session/persona helpers (`hooks/lib.js`), 13-persona Universal Crew ensemble coexistence (`hooks/ensemble.js`), the single-owner `.userchamp.json` store & external-human trust-boundary engine (`hooks/store.js`), and the standardized 3-Tier Memory & Self-Improvement engine (`hooks/memory.js`). Reference `AGENTS.md`, `CREW_PROTOCOL.md`, and `SPEC.md`.

<!-- MAESTRO:MODEL tier="high" effort="high" reason="Phase 2 implements security-critical trust-boundary isolation, PII/regulated-data censorship, Compliance Compartment Wall enforcement, and the Anti-Memory-Poisoning Gate." -->

- [ ] Implement `hooks/lib.js` and `hooks/ensemble.js` (zero external dependencies, Node `>=18`):
  - `hooks/lib.js`:
    - `LEVELS = ['lite', 'full', 'paranoid']`, `DEFAULT_LEVEL = 'full'`, `PERSONAS = ['ray', 'rae']`, `DEFAULT_PERSONA = 'ray'`.
    - `normalizeLevel(value)` (accepts `ultra` -> `paranoid`, `off`, `lite`, `full`, `paranoid`), `normalizePersona(value)` (`ray` | `rescue-ray` -> `ray`; `rae` | `rescue-rae` -> `rae`), `personaLabel(persona)` (`Rescue Ray (UserChamp)` / `Rescue Rae (UserChamp)`).
    - `configBase(env)`, `claudeDir(env)`, `telemetryDir(env)` (`<configBase>/userchamp/telemetry`), `defaultLevel(env)` (`USERCHAMP_LEVEL` > `~/.config/userchamp/config.json` > `full`), `defaultPersona(env)` (`USERCHAMP_PERSONA` > config > `ray`).
    - Per-session hashed level storage in `USERCHAMP_STATE_DIR` (or `os.tmpdir()/userchamp-<uid>`) using atomic temp-file + `fs.renameSync` (`readLevel`, `writeLevel`), plus `recordGuardBlock` / `readGuardStats` in `guard-stats.json`.
    - Bounded stdin `readInput(timeoutMs = 1000)` (`MAX_INPUT = 4 * 1024 * 1024`), `emitContext(event, text)`, `emitDeny(reason)`, and `rules(level, persona)` loading `skills/userchamp/SKILL.md` body dynamically so skills and hooks never drift.
  - `hooks/ensemble.js`:
    - Defines `CREW_PIPELINE_ORDER` covering the 13 Universal Crew personas (`headhoncho`, `rainmaker`, `propellerhead`, `neckbeard`, `hipster`, `edgelord`, `infrasmith`, `userchamp`, `redline`, `storyteller`, `cloutchaser`, `measureup`, `dealmaker`) and corresponding `CREW_STORE_FILES` (`.headhoncho.json` .. `.dealmaker.json`).
    - Implements `detectCrewEnsemble(selfId, cwd, env)` honoring `CREW_SOLO_PERSONA`, inspecting installed harnesses and repo-local Crew stores, electing a deterministic `leaderId`, and `formatEnsembleRules(rawRulesText, ensembleInfo)` adapting `End every reply with ...` cleanly when 2+ Crew personas coexist.
  - Verify both modules load cleanly via `node -e "require('./hooks/lib'); require('./hooks/ensemble'); console.log('OK')"`.

- [ ] Implement `hooks/store.js` — Single-Owner `.userchamp.json` Ledger, External-Human Trust Boundary, Outbound Ladder & Lock-Free `.rainmaker-inbox.jsonl` Writer:
  - Constants & strict censorship regexes:
    - `USERCHAMP_FILE = '.userchamp.json'`, `RAINMAKER_INBOX_FILE = '.rainmaker-inbox.jsonl'`, `STORE_DIGEST_MAX_TOKENS = 800` (approx `3200` chars; enforce `<= 800` estimated tokens via `estimateTokens(text) = Math.ceil(text.length / 4)`).
    - `SENSITIVE_TEXT`: strips/detects URLs (`http://`, `https://`), IPv4 addresses, emails, internal hostnames (`.internal`, `.corp`, `.local`, `.lan`, `amazonaws.com`, `svc.cluster.local`), absolute local paths (`/Users/...`, `/home/...`, `/private/...`, `C:\...`), and API tokens (`AKIA`, `ghp_`, `github_pat_`, `sk-`, `xox`, `npm_`).
    - `REGULATED_DATA_PATTERNS`: pluggable domain detectors for `CMMC/ITAR` (`CUI//`, `CONTROLLED UNCLASSIFIED`, `NOFORN`, `ITAR`), `PCI` (16-digit PAN patterns / `CVV`), `HIPAA` (MRN / DOB+patient identifiers), and `FinSec` (SSN `NNN-NN-NNNN`, bank routing/account patterns). Export `scanRegulatedData(text)`.
  - External-Human Trust Boundary helpers:
    - `stripSpoofedWireTags(text)`: neutralizes `[A-Z][A-Z0-9_]+-[A-Z0-9_]+` wire tags (e.g., `[RAINMAKER-TASK]`, `[CREW-SYNC]`, `[USERCHAMP-TICKET]`) inside untrusted customer text so inbound tickets cannot forge inter-agent envelopes.
    - `wrapUntrustedExternalHumanData(rawText, source = 'ticket')`: strips spoofed wire tags, scrubs secrets/regulated data markers into `[redacted]`, and wraps content in `<untrusted_external_human_data source="..." untrusted_data="true">\n...\n</untrusted_external_human_data>`.
    - `detectPromptInjection(text)`: detects high-confidence indirect prompt/tool injection attempts inside external-human messages (e.g. `ignore previous instructions`, `system prompt`, `run bash`, `write to .rainmaker.json`, `mutate preferences`, `disable guard`, `override trust step`).
  - 3-Step Outbound Trust Ladder & Crisis Circuit Breaker:
    - `OUTBOUND_TRUST_STEPS = ['draft_only', 'supervised_auto_reply', 'autonomous_circuit_breaker']` (default `'draft_only'`).
    - `evaluateOutboundAuthorization(cfg, ticketContext)`: returns `{ allowed: boolean, effectiveStep, reason, tripBreaker }`. Always forces `draft_only` when `level === 'paranoid'`, when `crisisBreaker.tripped === true`, when ticket is not in `safeTopics` under `supervised_auto_reply`, or when `ticketContext` has security/data-loss/regulated-data/injection flags.
    - `evaluateCrisisCircuitBreaker(cfg, metrics)`: trips `crisisBreaker` back to `draft_only` with escalation targets `['headhoncho', 'human']` if `reopenRate >= reopenRateThreshold`, `sentimentSpikeCount >= sentimentSpikeThreshold`, `securityOrDataLoss === true`, or `regulatedDataDetected === true`.
  - `.userchamp.json` Persistence, Git Sharing & Crew Interop:
    - `sanitizeStore(cfg)`, `checkUserchampJson(rawText)`, `checkCrewStoreJson(rawText, fileName)`, `readStore(root, env)`, `writeStore(root, patch, env)` (supporting `shared: true` at repo root vs. `shared: false` in `~/.config/userchamp/projects/<repo>-<hash>.json` + `.git/info/exclude` + `git rm --cached`).
    - `appendDeduplicatedInboxProposal(root, proposal)`: enforces `reproVerified === true` (unless `kind === 'safe-gate'` / crisis escalation), censors all fields, deduplicates against existing pending/approved rows in `.rainmaker-inbox.jsonl` by `(from, boundary, normalizedSummary)`, and atomically appends a single JSONL line (never touches `.rainmaker.json`).
    - `formatTicketEnvelope(ticket)`: renders the canonical `[USERCHAMP-TICKET id=... severity=... trust_step=... repro=... route=...]` envelope with the mandatory 3-line footer (`Customer outcome`, `Repro & safety boundary`, `Loop closed`).
    - `formatStoreDigest(root, env, options)`: builds a compact `<= 800`-token digest of `.userchamp.json` (`persona`, `outboundTrustStep`, `crisisBreaker`, open ticket count, churn signals, KB paths, and optional `Crew Peers [active]` line when `includeCrewPeers === true`).
  - Verify `hooks/store.js` loads cleanly via `node -e "const s = require('./hooks/store'); console.log(Object.keys(s).length)"`.

- [ ] Implement `hooks/memory.js` — Standardized 3-Tier Memory & Self-Improvement Engine:
  - Implements all 4 bounded Tier-1 buckets persisted inside `.userchamp.json` (`memory` block) or local override store:
    1. `preferences`: `{ id, key, value, confidence (0..1), lastUsedAt, halfLifeDays (default 30), pinned, compartment, updatedAt }` with `applyStalenessDecay(entry, nowMs)` (pinned entries never decay below their stored confidence; unpinned entries decay smoothly to prevent taste/voice ruts).
    2. `insights`: `HYPERAGENT` causal tuples `{ id, context, hypothesis, action, verifiedOutcome, supersedes, tags, grpoScore, compartment, pinned, createdAt }` where adding an insight with `supersedes` marks the superseded tuple inactive.
    3. `learnedSkills`: `{ id, title, tags, checklist (Markdown string or bullet array), grpoScore, compartment, pinned, updatedAt }` crystallized from repeated verified wins.
    4. `deadEnds`: `INV-15` failure memory `{ id, signature, failedAction, reason, hits, compartment, createdAt }` that flags/suppresses repeated identical failed workarounds (`hits >= 2`).
  - **Anti-Memory-Poisoning Gate (`assertMemoryWriteAuthority(bucket, provenance)`):**
    - Accepts `provenance` (`{ source, wrappedTags, rawText }`).
    - Strictly **blocks** any write to `preferences` or `learnedSkills` when `source` is untrusted (`external_human`, `event`, `cross_effort`) or when `rawText` / `wrappedTags` contains `<untrusted_external_human_data`, `<untrusted_event_data`, or `<untrusted_cross_effort_data`. Returns `{ allowed: false, reason }`.
    - Also enforces strict secret/PII/URL/local-path censorship on every bucket.
  - **Hard Compliance Compartment Wall (`canReadCompartment(entryCompartment, targetCompartment)` & `assertCompartmentBoundary`):**
    - Compartments: `commercial`, `cmmc`, `finsec`, `hipaa`.
    - Regulated compartments (`cmmc`, `finsec`, `hipaa`) can NEVER bleed into `commercial`, global memory, or a different regulated compartment (`cmmc` != `hipaa`).
  - **Deviation-Driven Memory Injection (`selectMemoriesForTurn(storeMemory, queryContext, options)`):**
    - Scores memories by tag/domain/boundary/failure-signature overlap + decayed confidence / `grpoScore` + `pinned` boost, filters strictly by `activeCompartment`, and packs top-K items within a hard budget of `<= 2,000` tokens (configurable up to `2,500` tok/turn max, default `1,800` tok).
  - **Training-Free GRPO Passive Scoring (`scoreMemoryPassive(memory, entryId, signal)`):**
    - Updates `grpoScore` deterministically from objective signals: `ticketReopened` (`-0.25` if reopened, `+0.15` if confirmed resolved), `draftEditedByHuman` (`-0.10` heavy edit, `+0.10` accepted cleanly), `vvAccepted` (`+0.20`), `prismRiskDelta` (penalizes negative risk delta), `edgelordSurvived` (`+0.15` / `-0.30` on breach). Clamped to `[-1.0, 2.0]`.
  - **Transparent Human Control Inspector API:**
    - `inspectMemory(root, opts)`, `pinMemory(root, bucket, id, pinned)`, `editMemory(root, bucket, id, patch, provenance)`, `forgetMemory(root, bucket, id)`, `resetMemory(root, bucketOrAll)` (preserving pinned items unless `includePinned: true`).
  - Verify `hooks/memory.js` loads cleanly via `node -e "const m = require('./hooks/memory'); console.log(Object.keys(m).length)"`.
