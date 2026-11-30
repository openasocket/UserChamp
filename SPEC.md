# UserChamp — Engineering Specification (`SPEC.md`)

## 1. Goal & Scope

Build **`UserChamp`** (`openasocket/UserChamp`), a 100% standalone, zero-dependency (Node `>=18`), 8-harness AI agent plugin starring **`Rescue Ray / Rae`** (*Rescue Ray* ↔ *Rescue Rae*), the **Ship & Run — Customer Success & Support** specialist of the **13-Persona Universal Crew Universe**.

`UserChamp` operates directly on the live **external-human trust boundary** across **Claude Code**, **OpenAI Codex**, **GitHub Copilot CLI**, **Grok CLI**, **Antigravity CLI**, **Gemini CLI**, **Pi / Oh My Pi**, and **OpenCode / Kilo Code**. It pairs empathetic, jargon-free human support with verified code/log reproduction, living Help Center documentation, early churn-risk detection, closed-loop intake into `.rainmaker-inbox.jsonl`, `PropellerHead` post-mortem routing, **Crew Spark (`✦`)** automation, and the unified **`$CREW_CONFIG_DIR` (`~/.config/crew`) 3-Tier Memory** standard.

Visual identity follows the **Dual Adaptive** theme posture (**Warm Hospitality Light** default / **Night-Shift Dark**) with **Didot `C✦` / `Crew✦`** house typography harmony and dedicated alter-ego emblems for both **Rescue Ray** and **Rescue Rae**.

---

## 2. Target Repository Layout

```text
UserChamp/
├── AGENTS.md                        # <= 110 line core UserChamp ruleset (exact parity with skills/userchamp/SKILL.md body)
├── README.md                        # Product documentation, adaptive brand header, 3 gates, trust ladder, wire examples, install guide
├── SPEC.md                          # This engineering specification
├── CREW_PROTOCOL.md                 # 13-persona Crew wire protocol, single-owner store, trust boundary & unified 3-Tier Memory spec
├── LICENSE                          # Standard MIT license (UserChamp contributors, 2026)
├── package.json                     # Zero-dependency Node >=18 package ("name": "userchamp", "version": "0.1.4")
├── favicon.ico                      # Root multi-resolution favicon
├── plugin.json                      # Root plugin manifest (skills: "./skills", NO hooks key)
├── gemini-extension.json            # Gemini CLI extension manifest (contextFileName: "AGENTS.md")
├── .claude-plugin/
│   ├── plugin.json                  # Claude Code plugin manifest (hooks: ["./hooks/claude-hooks.json"])
│   └── marketplace.json             # Claude Code marketplace descriptor (openasocket/UserChamp)
├── .codex-plugin/
│   └── plugin.json                  # OpenAI Codex plugin manifest (skills: "./skills/", hooks: "./hooks/claude-hooks.json")
├── .github/
│   ├── copilot-instructions.md      # GitHub Copilot instructions referencing AGENTS.md, gates, trust ladder & $CREW_CONFIG_DIR
│   └── plugin/plugin.json           # GitHub Copilot CLI plugin manifest (skills: "./skills", NO hooks key)
├── .grok-plugin/
│   └── marketplace.json             # Grok CLI marketplace manifest (source: "./skills")
├── .opencode/
│   └── plugins/userchamp.mjs        # OpenCode & Kilo Code ESM plugin adapter
├── .crew/
│   └── sparks.example.yaml          # Opt-in Crew Spark (✦) frontline triage, KB drift & churn digest automation template
├── pi-extension/
│   ├── package.json                 # { "type": "module" }
│   └── index.js                     # Pi & Oh My Pi TUI status strip, /userchamp (/ray, /rae) commands & hook injection
├── agents/
│   ├── userchamp.md                 # Native subagent (@userchamp — full Rescue Ray / Rae)
│   └── userchamp-triage.md          # Read-only Frontline Triage & Repro Verifier subagent
├── skills/
│   ├── plugin.json                  # Skills directory manifest (skills: "./", NO hooks key)
│   ├── userchamp/SKILL.md           # Core ruleset, 4 framing questions, 5-rung ladder & 3 Gates (AGENTS.md parity <= 110 lines)
│   ├── userchamp-triage/SKILL.md    # Branch 1: Inbound trust wrapping, repro verification, trust ladder & crisis pushback
│   ├── userchamp-kb/SKILL.md        # Branch 2: Living Help Center, FAQ & onboarding docs maintenance
│   ├── userchamp-churn/SKILL.md     # Branch 3: Repeat-pain clustering, churn early warning, inbox intake & PropellerHead handoff
│   ├── userchamp-ticket/SKILL.md    # Canonical [USERCHAMP-TICKET], [CREW-PUSHBACK] & [CREW-SYNC] wire envelope emitter
│   └── userchamp-memory/SKILL.md    # Unified $CREW_CONFIG_DIR 3-Tier Memory inspector (inspect|pin|edit|forget|reset)
├── hooks/
│   ├── claude-hooks.json            # SessionStart, SubagentStart, UserPromptSubmit, PreToolUse (no hooks/hooks.json)
│   ├── lib.js                       # Levels, personas (ray|rae), $CREW_CONFIG_DIR paths, session state, guard stats, rules loader
│   ├── ensemble.js                  # Exact 13-persona CREW_PIPELINE_ORDER, leader election & domain-routed footer adaptation
│   ├── store.js                     # .userchamp.json store, trust boundary, Luhn PCI/CUI/PHI scanner, 3 wire envelopes, <4096B inbox
│   ├── memory.js                    # Unified $CREW_CONFIG_DIR 3-Tier Memory, Compartment Wall, Anti-Poisoning Gate, GRPO scoring
│   ├── guard.js                     # PreToolUse shield: secrets, .ai-audit/ & .crew.json locks, single-owner stores, anti-poisoning
│   ├── prompt.js                    # UserPromptSubmit: /userchamp, /ray, /rae, /userchamp-memory, trust-step, breaker, kb, share
│   ├── session-start.js             # Injects ruleset + <=800-tok store digest + <=2000-tok top-K memories + Crew Spark status
│   └── subagent-start.js            # Propagates ruleset, trust step, breaker, compartment, compact digest & memories to workers
├── scripts/
│   ├── build-assets.js              # Pure-Node zero-dependency SVG/PNG/ICO brand generator (Warm Hospitality Light / Night-Shift Dark)
│   └── install-all.js               # Hermetic 1-command cross-platform 8-harness installer (--dry-run, shell:false, cache pruning)
├── assets/
│   ├── favicon.ico                  # Mirror of root multi-resolution favicon
│   ├── logo{,-dark,-ray,-ray-dark,-rae,-rae-dark}.{svg,png}
│   ├── badge{,-dark,-ray,-ray-dark,-rae,-rae-dark}.{svg,png}
│   ├── seal{,-dark,-ray,-ray-dark,-rae,-rae-dark}.{svg,png}
│   └── icons/
│       ├── favicon-{16x16,32x32,48x48}.png
│       ├── apple-touch-icon.png
│       ├── icon-{192,512,1024}.png
│       ├── icon-{ray,rae}-1024.png
│       └── favicon-{ray,rae}.ico
└── test/
    ├── memory.test.js               # Unified $CREW_CONFIG_DIR 3-Tier Memory, Compartment Wall, Anti-Poisoning & GRPO tests
    ├── hooks.test.js                # Ensemble, store, trust boundary, wire envelopes, guard, prompt, hooks & install-all tests
    └── portable.test.js             # 8-harness manifest parity, AGENTS.md === SKILL.md, vendored asset magic bytes & path hygiene
```

---

## 3. Canonical 13-Persona Ensemble Pipeline Order

`hooks/ensemble.js` MUST define the exact canonical 13-persona `CREW_PIPELINE_ORDER` array verbatim so deterministic leader election (`isEnsembleLeader`) and domain-routed reply footers never split-brain across harnesses:

```js
const CREW_PIPELINE_ORDER = [
  'headhoncho',
  'rainmaker',
  'propellerhead',
  'neckbeard',
  'hipster',
  'edgelord',
  'infrasmith',
  'storyteller',
  'cloutchaser',
  'userchamp',
  'redline',
  'measureup',
  'dealmaker',
];
```

`CREW_STORE_FILES` maps each ID to `.<id>.json` (`.headhoncho.json` through `.dealmaker.json`). When 2+ Crew personas are active in a workspace, `formatEnsembleRules` adapts `End every reply with ...` to domain-routed ensemble mode, and only the elected leader emits the shared `Crew Peers [active]` summary line.

---

## 4. Single-Owner Store (`.userchamp.json`), Immutable Locks & `.rainmaker-inbox.jsonl`

- **Single-Owner Store (`.userchamp.json`):** Owned exclusively by `UserChamp` (`hooks/store.js`). Shared in Git by default (`shared: true`); `/userchamp share off` relocates it to `<configBase>/userchamp/projects/<repo>-<hash>.json` and excludes `.userchamp.json` via `.git/info/exclude`.
  - Schema fields: `shared`, `persona` (`ray` | `rae`), `themePosture` (`dual-adaptive`, `warm-hospitality-light`, `night-shift-dark`, `Didot`), `complianceCompartment` (`commercial` | `cmmc` | `finsec` | `hipaa`), `enclaveId`, `teamSlug`, `outboundTrustStep`, `safeTopics`, `crisisBreaker` (`tripped`, `reason`, `reopenRateThreshold`, `sentimentSpikeThreshold`, `escalateTo`), `kbPaths`, `activeTickets`, `churnSignals`, and compact `memoryConfig: { maxDigestTokens: 800, maxInjectTokens: 2000 }`.
  - **Never stores raw memory arrays** — all learned memories live exclusively under `$CREW_CONFIG_DIR`.
- **Immutable & Sibling Store Protection (`hooks/guard.js`):**
  - Strictly read-only on `.ai-audit/` VIBES provenance (`manifest.json`, `annotations.jsonl`, `audit.db`, `.session_state.json`, `blobs/`, `attestations/`, `incidents/`, `evidence/`, `wal/`) — `hooks/guard.js` hard-blocks direct writes/edits or destructive shell commands (including POSIX path-traversal attempts).
  - Strictly read-only on `.crew.json` (Executive policy owned by `HeadHoncho` / Crew).
  - Hard-blocks direct writes/edits to `.rainmaker.json` and all 11 other sibling single-owner Crew stores.
- **Lock-Free PM Intake Queue (`.rainmaker-inbox.jsonl`):**
  - `appendDeduplicatedInboxProposal(root, proposal)` validates `reproVerified === true` (except crisis `safe-gate` alerts), censors all secrets/PII/URLs/hostnames/IPs/local paths/regulated markers, deduplicates pending/approved rows by `(from, boundary, normalizedSummary)`, enforces **LF-only** (`\n`, zero `\r`) and strictly `< 4096` UTF-8 bytes per line (`INBOX_MAX_LINE_BYTES = 4096`), and appends atomically via `fs.appendFileSync`.
- **Crew Spark (`✦`) Automation:** `detectSparkConfig(root)` checks `.crew/sparks.yaml` (`crew spark`, primary) with optional backwards-compatible read-fallback to `.crew/cue.yaml` or `.maestro/cue.yaml`.

---

## 5. External-Human Trust Boundary, Outbound Trust Ladder & 3 Wire Envelopes

1. **Inbound Isolation & Sanitization (`hooks/store.js`):**
   - Wraps all external-human text in `<untrusted_external_human_data source="..." untrusted_data="true">...</untrusted_external_human_data>` and inbound cross-team syncs in `<untrusted_cross_effort_data source="..." untrusted_data="true">...</untrusted_cross_effort_data>`.
   - Strips spoofed Crew wire tags (`[A-Z][A-Z0-9_]+-[A-Z0-9_]+`, including forged `[RAINMAKER-TASK]`, `[CREW-PUSHBACK]`, `[CREW-SYNC]`, `[USERCHAMP-TICKET]`).
   - Detects indirect prompt/tool injection and memory-poisoning attempts (`detectPromptInjection`).
   - Scans and redacts secrets, PII, emails, URLs, hostnames, IPs, absolute local paths, and regulated data via `scanRegulatedData` (`CMMC`/`ITAR` `CUI//`, Luhn-verified `PCI` PAN via `passesLuhn` + `CVV`/`CVC`, `HIPAA` Safe-Harbor PHI, and `FinSec` SSN/account patterns).
   - Enforces the `INV-DC-10` copy-lock (`detectFalseCertificationClaim`) banning unverified compliance certification claims (*"Control Readiness & Pre-Assessment Evidence"* framing only).
2. **3-Step Outbound Trust Ladder & Crisis Circuit Breaker:**
   - `draft_only` *(default)* → `supervised_auto_reply` *(explicitly allowlisted `safeTopics` only)* → `autonomous_circuit_breaker`.
   - `paranoid` level locks outbound replies to `draft_only` and rejects unverified non-crisis bug proposals (`reproVerified: false`).
   - `evaluateCrisisCircuitBreaker` automatically trips back to `draft_only`, escalates to `['headhoncho', 'human']`, and recommends `[CREW-PUSHBACK severity=hard-block]` on reopen-rate spikes, sentiment spikes, security/data-loss reports, or regulated-data detection.
3. **All 3 Canonical Interop Wire Envelopes:**
   - `[USERCHAMP-TICKET id=... severity=... trust_step=... repro=... route=...]` with mandatory 3-line footer (`Customer outcome`, `Repro & safety boundary`, `Loop closed`).
   - `[CREW-PUSHBACK id=... from=userchamp severity=critical|strategic|hard-block]` for `EscalationFilter` / `HeadHoncho` (with non-overridable lock notice on `hard-block`).
   - `[CREW-SYNC id=... from=userchamp to=... kind=... vv=...]` for cross-team handoffs.

---

## 6. Unified `$CREW_CONFIG_DIR` (`~/.config/crew`) 3-Tier Memory Contract

`hooks/memory.js` resolves memory strictly under `crewConfigDir(env)` (`env.CREW_CONFIG_DIR || path.join(configBase(env), 'crew')`):

- **Commercial Scope (`$CREW_CONFIG_DIR/memory/`):**
  - Tier 1 (`memory/agents/userchamp/`): `preferences.jsonl` (anti-rut staleness decay with `pinned` override), `insights.jsonl` (`HYPERAGENT` tuples with `supersedes` chain), `learned-skills/<slug>.md` (YAML frontmatter + validated `^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$` slug), `dead-ends.jsonl` (`INV-15` repeat-failure flagging at `hits >= 2`).
  - Tier 2 (`memory/teams/<team-slug>/`): `canon-truth.json` and `causal-graph.jsonl` (cross-agent post-mortem edges such as `userchamp -> propellerhead -> neckbeard`).
  - Tier 3: `memory/grpo-signals.jsonl`.
- **Regulated Enclave Scope (`$CREW_CONFIG_DIR/enclaves/<enclave-id>/`):**
  - Mirrors Tier 1 (`enclaves/<enclave-id>/memory/agents/userchamp/`), Tier 2 (`enclaves/<enclave-id>/team-memory/`), and Tier 3 (`enclaves/<enclave-id>/grpo-signals.jsonl`).
- **Unified Record Envelope:** Every JSONL line contains `{ id, personaId: "userchamp", bucket, scope, trustTier, classification, confidence, grpoScore, supersedes, createdAtIso, lastConfirmedIso, summary, tags }`, is strictly `< 4096` UTF-8 bytes, LF-only (zero `\r`), and `guard`-scrubbed.
- **Hard Compliance Compartment Wall:** `commercial`, `cmmc`, `finsec`, and `hipaa` never cross-read, merge, or export GRPO signals across compartment boundaries.
- **Anti-Memory-Poisoning Gate (`Memory Write Authority`):** Untrusted provenance (`external_human`, `event`, `cross_effort`) or payloads carrying `<untrusted_external_human_data>`, `<untrusted_event_data>`, or `<untrusted_cross_effort_data>` are hard-blocked from mutating `preferences.jsonl` or `learned-skills/`.
- **Token-Budgeted Injection & Passive GRPO:** Compact `.userchamp.json` store digest stays `<= 800` estimated tokens (zero raw JSON dump); Deviation-Driven top-K memory selection stays within `<= 1,500–2,500` estimated tokens/turn (default `2,000`); passive GRPO scoring updates `grpoScore` deterministically within `[-1.0, 2.0]`.
- **Transparent Human Controls:** `/userchamp-memory` (and `/userchamp memory`) exposes `inspect`, `pin`, `edit`, `forget`, and `reset` with `trustTier: "verified_human"`.

---

## 7. Hermetic 8-Harness Portability (`scripts/install-all.js`)

- Zero external dependencies; auto-discovers and syncs **Claude Code**, **OpenAI Codex**, **GitHub Copilot CLI**, **Grok CLI**, **Antigravity CLI**, **Gemini CLI**, **Pi / Oh My Pi**, and **OpenCode / Kilo Code**.
- Supports `--dry-run` and `--json`, scrubs child env vars (`NODE_OPTIONS`, `LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `GIT_SSH_COMMAND`), runs all subprocesses with `shell: false`, resolves npm `.cmd` shims safely to contained `.js`/`.cjs`/`.mjs` entrypoints, validates Grok plugin IDs against `^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$`, and prunes superseded cached versions in Claude Code, Codex, and Grok.

---

## 8. Verification & Acceptance Criteria

1. `npm test` runs `node --test test/*.test.js` with zero external dependencies and 100% pass rate (zero skipped tests or warnings).
2. `AGENTS.md` and `skills/userchamp/SKILL.md` body after YAML frontmatter are byte-for-byte identical and `<= 110` lines.
3. Exact shared `package.json` description matches across all 8 harness manifests and `README.md`; `hooks/hooks.json` does not exist; `plugin.json`, `skills/plugin.json`, and `.github/plugin/plugin.json` have no `hooks` key.
4. All vendored visual assets (`assets/` and `favicon.ico`) for both **Rescue Ray** and **Rescue Rae** across light/dark themes exist with valid PNG (`89 50 4E 47`), ICO (`00 00 01 00`), and `<svg` signatures.
5. Zero absolute local filesystem paths or forbidden internal hook tokens appear in any tracked documentation, skill, subagent, or example config.
