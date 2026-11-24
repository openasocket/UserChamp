# UserChamp Build — Phase 3: Lifecycle Hooks & `PreToolUse` Adversarial Trust-Boundary Guard

Wire up the four zero-dependency lifecycle hooks (`hooks/guard.js`, `hooks/prompt.js`, `hooks/session-start.js`, `hooks/subagent-start.js`) and `hooks/claude-hooks.json` so UserChamp enforces all three gates, external-human safety, read-only `.ai-audit/` & `.crew.json` boundaries, single-owner store protection, unified `$CREW_CONFIG_DIR` anti-memory-poisoning, and Compliance Compartment isolation at tool-execution time.

<!-- MAESTRO:MODEL tier="high" effort="high" reason="PreToolUse guard logic and interactive command routing sit directly on trust boundaries and must fail closed without breaking legitimate workflows." -->

- [x] Implement `hooks/guard.js` (`PreToolUse` shield for `Write|Edit|MultiEdit|NotebookEdit|Bash`):
  - Active at `full` and `paranoid` levels; bypassed cleanly at `lite`/`off` or `USERCHAMP_GUARD=0`.
  - Blocks hardcoded secrets (`SECRETS` list matching RainMaker/NeckBeard + generic literal credentials in `paranoid` mode).
  - **Read-Only VIBES `.ai-audit/` & `.crew.json` Write-Protection:**
    - Blocks direct `Write`/`Edit`/`MultiEdit`/`NotebookEdit` or destructive `Bash` commands (`rm`, `mv`, `cp`, `truncate`, `dd`, `shred`, `tee`, `sed -i`, shell redirects) targeting immutable `.ai-audit/` provenance artifacts (`manifest.json`, `annotations.jsonl`, `audit.db`, `.session_state.json`, `blobs/`, `attestations/`, `incidents/`, `evidence/`, `wal/`) after POSIX path normalization (catching traversal like `.ai-audit/iocs.d/../manifest.json`).
    - Blocks direct `Write`/`Edit`/`MultiEdit`/`NotebookEdit` or destructive `Bash` commands mutating or deleting `.crew.json` (Executive policy owned by Crew / `HeadHoncho`, read-only to UserChamp).
  - **Single-Owner Store Enforcement (All 13 Crew Personas):**
    - Blocks direct `Write`/`Edit`/`MultiEdit` to `.rainmaker.json` (instructing the agent to append deduplicated `< 4096B` LF-only proposals to `.rainmaker-inbox.jsonl` instead) and blocks direct non-owner mutations to any of the other 11 sibling single-owner Crew stores (`.headhoncho.json`, `.propellerhead.json`, `.neckbeard.json`, `.hipster.json`, `.edgelord.json`, `.infrasmith.json`, `.storyteller.json`, `.cloutchaser.json`, `.redline.json`, `.measureup.json`, `.dealmaker.json`).
    - Enforces `USERCHAMP_ROLE=worker` protection against unauthorized edits to `.userchamp.json`.
  - **Universal Censorship, Regulated Data & Inbox Line-Framing Gate:**
    - On writes/edits to `.userchamp.json`, `.rainmaker-inbox.jsonl`, or `$CREW_CONFIG_DIR` memory files, runs `checkCrewStoreJson` AND `scanRegulatedData` (`CMMC`/`ITAR`, Luhn-verified `PCI`, `HIPAA`, `FinSec` patterns) and denies if any secret, URL, IP, email, internal hostname, local path, or regulated data marking is present.
    - On writes/edits to `.rainmaker-inbox.jsonl`, enforces LF-only (zero `\r`) and `< 4096` UTF-8 bytes per JSONL line (`INBOX_MAX_LINE_BYTES`).
  - **Anti-Memory-Poisoning Gate (`Memory Write Authority`):**
    - Blocks any write/edit targeting `$CREW_CONFIG_DIR/memory/agents/userchamp/{preferences.jsonl,learned-skills/...}`, `enclaves/*/memory/agents/userchamp/{preferences.jsonl,learned-skills/...}`, or `.userchamp.json` when the payload or `USERCHAMP_UNTRUSTED_CONTEXT=1` attempts to mutate `preferences` or `learned-skills` while carrying `<untrusted_external_human_data>`, `<untrusted_event_data>`, or `<untrusted_cross_effort_data>` markers.
  - **Hard Compliance Compartment Wall:**
    - Blocks writes targeting non-enclave `$CREW_CONFIG_DIR/memory/` or a `commercial` `.userchamp.json` that carry regulated compartment classifications (`cmmc`, `finsec`, `hipaa`) or regulated markings.
  - **`paranoid` Mode Escalations:**
    - Blocks setting `outboundTrustStep` to anything other than `draft_only` in `.userchamp.json`, blocks unsafe shell/code patterns (`curl|sh`, TLS bypasses, `chmod 777`, `--no-verify`), and blocks filing `.rainmaker-inbox.jsonl` non-crisis bug proposals with `"reproVerified": false`.
  - Export `{ check, findSecret, findVibesTamper, findCrewConfigTamper, payload }` for direct unit testing, and wire `require.main === module` to `readInput`, `recordGuardBlock`, and `emitDeny`.
  - _Completed:_ Implemented zero-dependency `hooks/guard.js` enforcing hardcoded secret blocking, POSIX-normalized read-only `.ai-audit/` VIBES & `.crew.json` write protection, single-owner store enforcement across all 12 sibling Crew stores + `USERCHAMP_ROLE=worker`, universal censorship & regulated-data (`CMMC`/`Luhn PCI`/`HIPAA`/`FinSec`) + `< 4096B` LF-only `.rainmaker-inbox.jsonl` framing, Anti-Memory-Poisoning Gate, Hard Compliance Compartment Wall, and `paranoid` escalations (`GUARD_ALL_PASS`, `GUARD_CLI_DENY_OK 1`).

- [x] Implement `hooks/prompt.js` (`UserPromptSubmit` interactive command parser & handler):
  - Recognizes `/userchamp`, `/ray`, `/rae`, `/rescue`, `$userchamp`, `@userchamp`, `/userchamp-memory`, `/userchamp-triage`, `/userchamp-kb`, `/userchamp-churn`, `/userchamp-ticket`, and `"stop userchamp"` / `"userchamp off"`.
  - Supports all subcommands:
    - Levels: `lite`, `full`, `paranoid` (`ultra`), `off`
    - Persona toggle: `persona [ray|rae]` and direct `/ray`, `/rae`
    - Outbound Trust Ladder: `trust-step [draft_only|supervised_auto_reply|autonomous_circuit_breaker]` (displays current step or updates `.userchamp.json`; refuses non-`draft_only` when level is `paranoid` or when `crisisBreaker.tripped === true`)
    - Crisis Circuit Breaker: `breaker [status|trip <reason>|reset]` (tripping immediately forces `outboundTrustStep: 'draft_only'`, logs escalation to `headhoncho` + `human`, and surfaces a `[CREW-PUSHBACK severity=hard-block]` summary)
    - Living KB paths: `kb [path1; path2]` (views or registers repo-relative Help Center/FAQ paths, rejecting absolute or `..` paths)
    - Compliance Compartment: `compartment [commercial|cmmc|finsec|hipaa]` (can tighten from `commercial` to a regulated enclave; never leaks enclave memories into `commercial`)
    - Unified 3-Tier Memory Inspector (reachable via BOTH `/userchamp memory ...` AND `/userchamp-memory ...`): `inspect`, `pin <bucket> <id>`, `unpin <bucket> <id>`, `edit <bucket> <id> <new summary/text>`, `forget <bucket> <id>`, `reset [bucket]` — operating on `$CREW_CONFIG_DIR` (`~/.config/crew`) with `trustTier: 'verified_human'` provenance
    - Crew & Sharing: `crew` (summarizes active 13-persona Crew Universe peer stores), `share [on|off]` (toggles Git sharing of `.userchamp.json` vs. `<configBase>/userchamp/projects/` + `.git/info/exclude`).
  - Export `{ parseCommand, handleSubcommand }` for unit tests.
  - _Completed:_ Implemented zero-dependency `hooks/prompt.js` supporting `/userchamp`, `/ray`, `/rae`, `/rescue`, `$userchamp`, `@userchamp`, `/userchamp-{memory,triage,kb,churn,ticket}`, and off phrases, with level/persona switching, `trust-step` enforcement (refusing non-`draft_only` in `paranoid` mode or when breaker is tripped), `breaker status|trip|reset` (emitting `[CREW-PUSHBACK severity=hard-block]` on trip), repo-relative `kb` validation, `compartment` tightening & isolation, unified `$CREW_CONFIG_DIR` `memory inspect|pin|unpin|edit|forget|reset`, `crew`, and `share on|off` (`PROMPT_ALL_PASS`, `PROMPT_CLI_OK`).

- [ ] Implement `hooks/session-start.js`, `hooks/subagent-start.js`, and `hooks/claude-hooks.json`:
  - `hooks/session-start.js`: Reads session level (`readLevel`), loads persona & compartment/enclave from `.userchamp.json` or `defaultPersona()`, runs `detectCrewEnsemble('userchamp', cwd, process.env)`, formats rules via `formatEnsembleRules`, appends the compact `<= 800`-token `formatStoreDigest` (never dumping raw `.userchamp.json`; gating `Crew Peers [active]` to `ensembleInfo.isEnsembleLeader`), injects Deviation-Driven top-K memories from `$CREW_CONFIG_DIR` via `selectMemoriesForTurn` (`<= 2,000` tok default, hard cap `<= 2,500` tok), and notes Crew Spark status (`detectSparkConfig(cwd)` — `.crew/sparks.yaml` primary, optional `.maestro/cue.yaml` read-fallback).
  - `hooks/subagent-start.js`: Respects `USERCHAMP_SUBAGENTS=0`; passes active UserChamp ruleset (`formatEnsembleRules`), outbound trust step, Crisis Circuit Breaker state, Compliance Compartment/enclave, compact `<= 800`-token store digest, and Deviation-Driven top-K memories (`<= 2,000` tok) to spawned child subagents so workers never violate the external-human trust boundary, read-only `.ai-audit/`/`.crew.json` locks, or memory poisoning rules.
  - `hooks/claude-hooks.json`: Registers `SessionStart`, `SubagentStart`, `UserPromptSubmit`, and `PreToolUse` (`Write|Edit|MultiEdit|NotebookEdit|Bash`) invoking the 4 scripts via `node "${CLAUDE_PLUGIN_ROOT}/hooks/<script>.js"` with `timeout: 10`.
  - Verify all hook scripts parse cleanly and exit 0 on empty `{}` JSON stdin (`echo '{}' | node hooks/session-start.js && echo '{}' | node hooks/guard.js && echo '{}' | node hooks/prompt.js && echo '{}' | node hooks/subagent-start.js`).
