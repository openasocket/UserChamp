# UserChamp Build — Phase 5: Comprehensive Security, Memory & Portability Test Suite + Final Verification

Write thorough zero-dependency `node:test` suites covering the 3-Tier Memory contract, hostile trust-boundary attacks, `PreToolUse` guard enforcement, Crew interop, 8-harness manifest parity, and clean repository hygiene. Run `npm test` until 100% green.

<!-- MAESTRO:MODEL tier="high" effort="high" reason="Verification must include hostile inputs, memory-poisoning attempts, cross-compartment leaks, and strict parity checks so no silent regression slips through." -->

- [ ] Create `test/memory.test.js` testing every invariant of `hooks/memory.js` using isolated temp directories:
  - **4 Tier-1 Buckets:** Add/read/update `preferences` (verifying anti-rut staleness decay on unpinned entries vs. zero decay on pinned entries), `insights` (`HYPERAGENT` tuples + `supersedes` deactivation), `learnedSkills`, and `deadEnds` (`INV-15` repeat-failure flagging on `hits >= 2`).
  - **Anti-Memory-Poisoning Gate (Hostile Tests):** Assert writes to `preferences` and `learnedSkills` are **rejected** when provenance is `external_human`, `event`, or `cross_effort`, OR when text contains `<untrusted_external_human_data>`, `<untrusted_event_data>`, or `<untrusted_cross_effort_data>`. Assert trusted human/operator edits succeed.
  - **Hard Compliance Compartment Wall (Hostile Tests):** Seed `cmmc`, `finsec`, and `hipaa` memories; assert `selectMemoriesForTurn` and `inspectMemory` for a `commercial` compartment return ZERO regulated entries, and `cmmc` queries never receive `hipaa` entries.
  - **Deviation-Driven Injection Budget:** Seed 40+ large memory entries across buckets; assert `selectMemoriesForTurn` selects top-K relevant entries matching domain tags/failure signatures while strictly staying `<= 2,500` estimated tokens (default `<= 2,000` tok).
  - **Training-Free GRPO Passive Scoring:** Verify `ticketReopened: true` and `draftEditedByHuman: 'heavy'` lower `grpoScore`, while confirmed resolutions, `vvAccepted: true`, and `edgelordSurvived: true` raise `grpoScore` within `[-1.0, 2.0]`.
  - **Transparent Human Controls:** Verify `pinMemory`, `editMemory`, `forgetMemory`, and `resetMemory` (both preserving pinned items by default and clearing all when `includePinned: true`).

- [ ] Create `test/hooks.test.js` testing `hooks/store.js`, `hooks/guard.js`, `hooks/prompt.js`, `hooks/ensemble.js`, and `scripts/install-all.js`:
  - **External-Human Trust Shield (Hostile Tests):** Verify `wrapUntrustedExternalHumanData` wraps payloads in `<untrusted_external_human_data source="..." untrusted_data="true">`, neutralizes spoofed `[RAINMAKER-TASK]` / `[CREW-SYNC]` wire tags, scrubs embedded secrets/emails/URLs/local paths, and `detectPromptInjection` catches instruction-override payloads.
  - **3-Step Outbound Trust Ladder & Crisis Circuit Breaker:** Verify default `draft_only`, `supervised_auto_reply` allowing only `safeTopics` (blocking billing/security/bug tickets), `paranoid` forcing `draft_only`, and `evaluateCrisisCircuitBreaker` tripping on reopen-rate spike, sentiment spike, or regulated-data detection and escalating to `headhoncho` + `human`.
  - **Single-Owner Store, Deduplicated Inbox & Compact Digest:** Verify `.userchamp.json` `shared: true` vs. `shared: false` (moves to local config dir + `.git/info/exclude`), `formatStoreDigest` stays `<= 800` estimated tokens, `appendDeduplicatedInboxProposal` blocks `reproVerified: false` non-crisis bugs, deduplicates identical proposals, and never creates/edits `.rainmaker.json`, and `formatTicketEnvelope` emits canonical `[USERCHAMP-TICKET]` with all 3 mandatory footer lines.
  - **`PreToolUse` Guard (`hooks/guard.js` Hostile Tests):** Verify blocks on hardcoded AWS/GitHub/Anthropic/Stripe keys, `.ai-audit/` VIBES tampering (including path-traversal `sed -i .ai-audit/iocs.d/../manifest.json`), direct writes to `.rainmaker.json`, CUI/PCI/HIPAA/PII/URL/local-path leakage into `.userchamp.json` or `.rainmaker-inbox.jsonl`, memory poisoning payloads targeting `preferences`/`learnedSkills`, compartment mixing (`cmmc` inside `commercial`), and `paranoid` attempts to set `outboundTrustStep` to `autonomous_circuit_breaker` or run `curl | sh`.
  - **Prompt Subcommands, Ensemble Election & Installer:** Test `parseCommand` / `handleSubcommand` (`/userchamp`, `/ray`, `/rae`, `trust-step`, `breaker`, `kb`, `memory`, `share`), `detectCrewEnsemble` singleton vs. multi-peer leader election + footer adaptation, and `mergeGrokEnabledPluginsToml` preserving sibling Crew plugins without duplicates.

- [ ] Create `test/portable.test.js` enforcing 8-harness parity, ruleset integrity, and zero-path hygiene:
  - Asserts `hooks/hooks.json` does NOT exist and `hooks/claude-hooks.json` DOES exist; `.claude-plugin/plugin.json` and `.codex-plugin/plugin.json` reference `hooks/claude-hooks.json`; `plugin.json`, `skills/plugin.json`, and `.github/plugin/plugin.json` have NO `hooks` key; `.grok-plugin/marketplace.json` points to `./skills`; `gemini-extension.json` has `contextFileName: "AGENTS.md"`.
  - Asserts every file listed in `SPEC.md` exists on disk.
  - Asserts `AGENTS.md` and `skills/userchamp/SKILL.md` body after YAML frontmatter are byte-for-byte identical and `<= 110` lines, contain the required verbatim UserChamp identity/gate/footer sentences, and contain zero forbidden terms (`CLAUDE_PLUGIN_ROOT`, `hookSpecificOutput`, `Crew Cue`).
  - Asserts the exact shared description pitch matches across `package.json`, all 8 harness manifests, and `README.md`, and asserts zero local filesystem paths (`/Users/...`, `/home/...`, workspace folder leaks) exist in any tracked documentation, skill, subagent, or example config.

- [ ] Run `npm test` and `node scripts/install-all.js --dry-run` to confirm 100% pass rate with zero warnings or skipped tests; update `README.md` if any CLI command or test count note drifted during Phases 1–4, then run `npm test` one final time to confirm everything passes cleanly.

## Manual Follow-Up (not executed by Auto Run)

- Generate custom Warm Hospitality Light & Night-Shift Dark brand badge/logo/seal/portrait assets for Rescue Ray & Rescue Rae (Didot `C✦` / `Crew✦` house harmony) and embed them in `README.md`.
- Run `node scripts/install-all.js` (without `--dry-run`) on your workstation when ready to register `UserChamp` across your live local harnesses.
- Review and customize `.crew/sparks.example.yaml` into `.crew/sparks.yaml` if you want Crew Spark (`✦`) to monitor a live GitHub repo or Help Center folder.
