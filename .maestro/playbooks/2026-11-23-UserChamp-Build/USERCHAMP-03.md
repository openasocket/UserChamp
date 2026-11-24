# UserChamp Build — Phase 3: Lifecycle Hooks & `PreToolUse` Adversarial Trust-Boundary Guard

Wire up the four zero-dependency lifecycle hooks (`hooks/guard.js`, `hooks/prompt.js`, `hooks/session-start.js`, `hooks/subagent-start.js`) and `hooks/claude-hooks.json` so UserChamp enforces all three gates, external-human safety, anti-memory-poisoning, Compliance Compartment isolation, and single-owner boundaries at tool-execution time.

<!-- MAESTRO:MODEL tier="high" effort="high" reason="PreToolUse guard logic and interactive command routing sit directly on trust boundaries and must fail closed without breaking legitimate workflows." -->

- [ ] Implement `hooks/guard.js` (`PreToolUse` shield for `Write|Edit|MultiEdit|NotebookEdit|Bash`):
  - Active at `full` and `paranoid` levels; bypassed cleanly at `lite`/`off` or `USERCHAMP_GUARD=0`.
  - Blocks hardcoded secrets (`SECRETS` list matching RainMaker/NeckBeard + generic literal credentials in `paranoid` mode).
  - Blocks direct tampering with immutable VIBES `.ai-audit/` provenance artifacts (`manifest.json`, `annotations.jsonl`, `audit.db`, `.session_state.json`, `blobs/`, `attestations/`, `incidents/`, `evidence/`, `wal/`) via file tools or destructive `Bash` commands (`rm`, `mv`, `cp`, `truncate`, `sed -i`, redirects) after POSIX path normalization.
  - **Single-Owner Boundary Enforcement:** Blocks direct `Write`/`Edit`/`MultiEdit` to `.rainmaker.json` when `USERCHAMP_ROLE=support` or by default inside UserChamp sessions, instructing the agent to append deduplicated proposals to `.rainmaker-inbox.jsonl` instead. Also enforces `USERCHAMP_ROLE=worker` protection against unauthorized edits to `.userchamp.json`.
  - **Universal Censorship & Regulated Data Gate on Crew Stores:** On writes/edits to `.userchamp.json`, `.rainmaker-inbox.jsonl`, or sibling Crew JSON stores, runs `checkCrewStoreJson` AND `scanRegulatedData` (`CMMC`/`ITAR`, `PCI`, `HIPAA`, `FinSec` patterns) and denies if any secret, URL, IP, email, internal hostname, local path, or regulated data marking is present.
  - **Anti-Memory-Poisoning Gate:** Blocks any write/edit to `.userchamp.json` or memory files when the payload or `USERCHAMP_UNTRUSTED_CONTEXT=1` attempts to mutate `preferences` or `learnedSkills` while carrying `<untrusted_external_human_data>`, `<untrusted_event_data>`, or `<untrusted_cross_effort_data>` markers.
  - **Compliance Compartment Wall:** Blocks writes to `.userchamp.json` that mix regulated compartment markers (`cmmc`/`finsec`/`hipaa`) into a `commercial` compartment store.
  - **`paranoid` Mode Escalations:** Blocks setting `outboundTrustStep` to anything other than `draft_only` in `.userchamp.json`, blocks unsafe shell patterns (`curl|sh`, TLS bypasses, `chmod 777`, `--no-verify`), and blocks filing `.rainmaker-inbox.jsonl` bug proposals with `"reproVerified": false`.
  - Export `{ check, findSecret, findVibesTamper, payload }` for direct unit testing, and wire `require.main === module` to `readInput`, `recordGuardBlock`, and `emitDeny`.

- [ ] Implement `hooks/prompt.js` (`UserPromptSubmit` interactive command parser & handler):
  - Recognizes `/userchamp`, `/ray`, `/rae`, `/rescue`, `$userchamp`, `@userchamp`, and `"stop userchamp"` / `"userchamp off"`.
  - Supports subcommands:
    - Levels: `lite`, `full`, `paranoid` (`ultra`), `off`
    - Persona toggle: `persona [ray|rae]` and direct `/ray`, `/rae`
    - Outbound Trust Ladder: `trust-step [draft_only|supervised_auto_reply|autonomous_circuit_breaker]` (displays current step or updates `.userchamp.json`; refuses non-`draft_only` when level is `paranoid`)
    - Crisis Circuit Breaker: `breaker [status|trip <reason>|reset]` (tripping immediately forces `outboundTrustStep: 'draft_only'` and logs escalation to `headhoncho` + `human`)
    - Living KB paths: `kb [path1; path2]` (views or registers repo-relative Help Center/FAQ paths, rejecting absolute or `..` paths)
    - Compliance Compartment: `compartment [commercial|cmmc|finsec|hipaa]` (can tighten from `commercial` to regulated; never silently leaks regulated memories on downgrade)
    - 3-Tier Memory Inspector: `memory [inspect|pin <bucket> <id>|unpin <bucket> <id>|forget <bucket> <id>|reset [bucket]]`
    - Crew & Sharing: `crew` (summarizes active Crew Universe peer stores), `share [on|off]` (toggles Git sharing of `.userchamp.json` vs. `~/.config/userchamp/projects/` + `.git/info/exclude`).
  - Export `{ parseCommand, handleSubcommand }` for unit tests.

- [ ] Implement `hooks/session-start.js`, `hooks/subagent-start.js`, and `hooks/claude-hooks.json`:
  - `hooks/session-start.js`: Reads session level (`readLevel`), loads persona from `.userchamp.json` or `defaultPersona()`, runs `detectCrewEnsemble('userchamp', cwd, process.env)`, formats rules via `formatEnsembleRules`, appends the compact `<= 800`-token `formatStoreDigest` (gating `Crew Peers [active]` to `ensembleInfo.isEnsembleLeader`), injects Deviation-Driven top-K memories via `selectMemoriesForTurn` (`<= 2,000` tok), and notes whether `.crew/sparks.yaml` is present for Crew Spark (`✦`) automation.
  - `hooks/subagent-start.js`: Respects `USERCHAMP_SUBAGENTS=0`; passes active UserChamp ruleset, outbound trust step, Crisis Circuit Breaker state, Compliance Compartment, and compact digest to spawned child subagents so workers never violate the external-human trust boundary or memory poisoning rules.
  - `hooks/claude-hooks.json`: Registers `SessionStart`, `SubagentStart`, `UserPromptSubmit`, and `PreToolUse` (`Write|Edit|MultiEdit|NotebookEdit|Bash`) invoking the 4 scripts via `node "${CLAUDE_PLUGIN_ROOT}/hooks/<script>.js"` with `timeout: 10`.
  - Verify all hook scripts parse cleanly and exit 0 on empty `{}` JSON stdin (`echo '{}' | node hooks/session-start.js`, `echo '{}' | node hooks/guard.js`, `echo '{}' | node hooks/prompt.js`, `echo '{}' | node hooks/subagent-start.js`).
