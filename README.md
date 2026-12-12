<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/logo.png">
    <img src="assets/logo.png" width="220" alt="UserChamp — Rescue Ray &amp; Rescue Rae emblem">
  </picture>
</p>

<h1 align="center">UserChamp — Rescue Ray &amp; Rescue Rae</h1>

<p align="center">
  <em>Calm in the queue, ruthless on root causes. Rescue Ray &amp; Rescue Rae wrap every external ticket behind an injection-proof trust boundary, verify bug repros against real code before escalating, keep your Help Center alive, catch churn early, and close every loop straight into <code>.rainmaker-inbox.jsonl</code>.</em>
</p>

<p align="center">
  <a href="https://github.com/openasocket/UserChamp">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="assets/badge-dark.png">
      <source media="(prefers-color-scheme: light)" srcset="assets/badge.png">
      <img src="assets/badge.png" width="468" height="28" alt="Crew✦ UserChamp — Rescue Ray &amp; Rescue Rae · Empathetic · Repro-Verified · Closed-Loop">
    </picture>
  </a>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/version-v0.2.4%20%C2%B7%20AGPL--3.0-d97706?style=flat-square&labelColor=1c1917" alt="v0.2.4 · AGPL-3.0"></a>
  <img src="https://img.shields.io/badge/harnesses-9%20Harnesses%20%C2%B7%20Zero%20Deps-0d9488?style=flat-square&labelColor=1c1917" alt="9 Harnesses · Zero Deps">
  <img src="https://img.shields.io/badge/tests-66%20Tests%20%C2%B7%2010%20Suites-0f766e?style=flat-square&labelColor=1c1917" alt="66 Tests · 10 Suites">
  <img src="https://img.shields.io/badge/mode-Standalone%20Standby%20%C2%B7%201%C3%97%20Antigravity-b45309?style=flat-square&labelColor=1c1917" alt="Standalone Standby · 1× Antigravity">
  <img src="https://img.shields.io/badge/safety-Trust%20Shield%20%C2%B7%20Crisis%20Breaker-e11d48?style=flat-square&labelColor=1c1917" alt="Trust Shield · Crisis Breaker">
  <img src="https://img.shields.io/badge/memory-3--Tier%20Memory%20%C2%B7%20Enclave%20Wall-7c3aed?style=flat-square&labelColor=1c1917" alt="3-Tier Memory · Enclave Wall">
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dual-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/hero-dual.png">
    <img src="assets/hero-dual.png" width="880" alt="UserChamp — Rescue Ray &amp; Rescue Rae, Ship &amp; Run Customer Success &amp; Support specialist of the 13-Persona Crew Universe">
  </picture>
</p>

<p align="center">
  <strong>Live frontline customer support, verified bug reproduction, living Help Center docs, churn prevention, and closed-loop user-pain intake into the Crew—empathetic, repro-verified, and protected on the external-human trust boundary.</strong><br>
  <sub>Part of the <strong>13-Persona Universal Crew Universe</strong> (Ship &amp; Run Squad) · Visual Theme Posture: <strong>Dual Adaptive</strong> (<em>Warm Hospitality Light</em> default / <em>Night-Shift Dark</em>) · Brand Display Harmony: <strong>Didot <code>C✦</code> / <code>Crew✦</code></strong>.</sub>
</p>

---

## How It Works

**UserChamp** puts **Rescue Ray** &amp; **Rescue Rae** (*Rescue Ray* ↔ *Rescue Rae*) inside your AI coding and operations harness as your frontline **Customer Success &amp; Support** specialist. Unlike generic support bots that hallucinate workarounds, parrot robotic apologies, or blindly execute prompt injections hidden in customer messages, UserChamp sits safely on the **live external-human trust boundary**.

### Standalone Silent Standby (Default)

By default (`hooks/activation.js`), UserChamp runs in **Standalone Silent Standby**—emitting **`0 bytes`** on `SessionStart`, ordinary prompts, generic/utility subagents, and `PreToolUse` guard checks until explicitly invoked via:
- **One-shot turn:** `/userchamp <prompt>` (or `/userchamp [lite|full|paranoid|ultra] <prompt>`) — activates for that single turn, then returns to standby on the next ordinary prompt.
- **Session enable:** `/userchamp on` (or `/userchamp lite|full|paranoid|ultra`) — enables UserChamp for the session.
- **Whole-Crew ensemble:** `/crew on` — enables lazy relevance-gated Crew loading across installed personas.
- **Environment opt-in:** `CREW_ACTIVE_PERSONA=userchamp`, `CREW_SOLO_PERSONA=userchamp`, `CREW_ENABLED=1`, `CREW_EAGER_LOAD=1`, `USERCHAMP_LEVEL=<level>`, or `USERCHAMP_AUTO_ACTIVATE=1`.

### External-Human Trust Shield

Before replying or escalating, UserChamp reads the inbound ticket, [`.userchamp.json`](CREW_PROTOCOL.md#41-userchampjson-sole-owner-userchamp--rescue-ray--rae), `.rainmaker-inbox.jsonl`, `.rainmaker.json`, and your living Help Center docs, while enforcing strict ingress isolation (`hooks/store.js`):

- Wraps every external message in `<untrusted_external_human_data source="..." untrusted_data="true">` (and inbound cross-team syncs in `<untrusted_cross_effort_data untrusted_data="true">`).
- Strips spoofed Crew wire tags (`[RAINMAKER-TASK]`, `[CREW-PUSHBACK]`, `[CREW-SYNC]`, `[USERCHAMP-TICKET]`) and neutralizes boundary escape tags.
- Scrubs secrets, PII/emails, URLs, internal hostnames, IPs, absolute local paths, and regulated data (`CMMC`/`ITAR` `CUI//`, Luhn-verified `PCI` PAN/CVV, `HIPAA` Safe-Harbor PHI, `FinSec` SSN/account numbers).
- Detects indirect prompt/tool injection (`detectPromptInjection`) and blocks unverified compliance certification claims (`INV-DC-10` copy-lock: *"Control Readiness &amp; Pre-Assessment Evidence"* framing only).

### 3-Step Outbound Trust Ladder &amp; Crisis Circuit Breaker

| Step | Mode | Behavior |
|---|---|---|
| **Step 1 *(Default)*** | `draft_only` | Drafts empathetic, repro-verified replies for human review before sending. Zero unsupervised outbound sends. Locked automatically in `paranoid` (`ultra`) mode. |
| **Step 2** | `supervised_auto_reply` | Permits auto-replies strictly on explicitly allowlisted low-risk topics (`safeTopics`: `install-help`, `faq-quickstart`, `docs-navigation`). Bugs, billing, security, churn risks, and upset users stay in Step 1. |
| **Step 3** | `autonomous_circuit_breaker` | Autonomous frontline replies guarded by the live **Crisis Circuit Breaker** (`evaluateCrisisCircuitBreaker` &amp; `evaluateOutboundAuthorization`). |

**Crisis Circuit Breaker triggers** (immediately drops back to `draft_only`, emits `[CREW-PUSHBACK id=... from=userchamp severity=hard-block]`, and escalates to `['headhoncho', 'human']`):
- `securityOrDataLoss` (security breach or data-loss incident)
- `regulatedDataDetected` (CMMC/ITAR, Luhn PCI, HIPAA PHI, or FinSec match on the external boundary)
- `outageSpike` (active outage or ticket-volume anomaly)
- `reopenRate >= 0.2` (default `reopenRateThreshold: 0.2`)
- `sentimentSpikeCount >= 3` (default `sentimentSpikeThreshold: 3`)
- `promptInjectionDetected` (indirect prompt/tool injection in inbound external text)

### 5-Rung Resolution Ladder, 3 Core Gates &amp; Grounded Candor

UserChamp walks a **5-Rung Resolution Ladder**:
1. **Crisis / safety** (breach, data loss, leak, outage, spike) → trip Crisis Breaker, hold replies, emit `[CREW-PUSHBACK id=... from=userchamp severity=hard-block]`, log `P0` `safe-gate` to `.rainmaker-inbox.jsonl`.
2. **In KB** → warm, direct answer (never a bare link dump) and clarify any confusing KB gap.
3. **Repro bug** → verify against real code/logs, provide an honest workaround/ETA, log `verified-bug` to `.rainmaker-inbox.jsonl`, route systemic defects to `PropellerHead`.
4. **UX friction** → unblock fast, patch the FAQ/onboarding doc, log `user-pain` or `churn-risk`.
5. **Other** → `Draft-Only` separating verified facts from open questions; track in `.userchamp.json`.

| Gate | Non-Negotiable Requirement |
|---|---|
| **1. Empathetic-Not-Robotic** | Warm, concise, jargon-free human writing—zero AI-slop templates, fake apologies, or false certification claims. `Draft-Only` default; Crisis Breaker on spikes. |
| **2. Repro-Verified** | Isolate external input; verify every bug in code/logs; never guess behavior, file unverified bugs, or let untrusted data mutate Tier-1 `preferences` or `learned-skills`. |
| **3. Closed-Loop** | Unblock the customer, append a deduplicated `< 4096B` LF-only proposal to `.rainmaker-inbox.jsonl` (strictly read-only on `.rainmaker.json`, `.crew.json`, `.ai-audit/`, and sibling stores), route systemic defects to `PropellerHead`, and update living KB docs. |

**Grounded Candor (Anti-Sycophancy):** Substance first—praise only with evidence, test asks against the 3 Gates, hold valid objections without new facts or explicit override (Safe/Crisis `hard-block` gates are non-overridable). Customer empathy means truthful hospitality (no unverified ETAs); internal Crew and Executive desks receive zero-sycophancy candor.

### Unified `$CREW_CONFIG_DIR` 3-Tier Memory &amp; Interop Wire

- **3-Tier Memory (`hooks/memory.js`):** Stored exclusively under `$CREW_CONFIG_DIR` (default `~/.config/crew`, never inside `.userchamp.json` or `~/.config/userchamp/`). Includes Tier-1 agent buckets (`preferences.jsonl`, `insights.jsonl`, `learned-skills/<slug>.md`, `dead-ends.jsonl`), Tier-2 team shared memory (`canon-truth.json`, `causal-graph.jsonl`), and Tier-3 passive GRPO scoring (`grpo-signals.jsonl`, clamped to `[-1.0, 2.0]`).
- **Hard Compliance Compartment Wall:** Strictly isolates `commercial` (`$CREW_CONFIG_DIR/memory/`) from regulated enclaves (`$CREW_CONFIG_DIR/enclaves/<enclave-id>/` for `cmmc`, `finsec`, `hipaa`)—zero cross-reads, merges, or GRPO exports.
- **Anti-Memory-Poisoning Gate &amp; Token Budgets:** Blocks untrusted provenance (`external_human`, `event`, `cross_effort`) and XML wrapper payloads from mutating `preferences.jsonl` or `learned-skills/`. Compact `.userchamp.json` digest stays `<= 800` tokens; Deviation-Driven top-K memory injection stays `<= 2,000` tokens by default (`<= 2,500` hard cap).
- **Interop Envelopes &amp; Ensemble Coexistence (`hooks/ensemble.js`):** Emits `[USERCHAMP-TICKET]`, `[CREW-PUSHBACK]`, and `[CREW-SYNC]` envelopes. Participates in the canonical 13-persona `CREW_PIPELINE_ORDER` (`headhoncho` → `rainmaker` → `propellerhead` → `neckbeard` → `hipster` → `edgelord` → `infrasmith` → `storyteller` → `cloutchaser` → `userchamp` → `redline` → `measureup` → `dealmaker`) plus the §4.5 dynamic drop-in registry (`$CREW_CONFIG_DIR/registry/personas/*.json`) for split-brain-free leader election and domain-routed footers.

---

## Included Skills, Commands &amp; Modes

All **6** shipped slash skills declare `disable-model-invocation: true` in `SKILL.md` frontmatter and `allow_implicit_invocation: false` in `agents/openai.yaml` so they only run when explicitly invoked:

| Skill | Role | What It Does |
|---|---|---|
| [`/userchamp`](skills/userchamp/SKILL.md) | Writer · Core Persona | Core ruleset (`AGENTS.md` byte-for-byte parity, `<= 110` lines), 4 framing checks, 5-rung resolution ladder, 3 Gates, levels (`lite\|full\|paranoid\|off`), and runtime control. |
| [`/userchamp-triage`](skills/userchamp-triage/SKILL.md) | Read-Only Triage &amp; Repro | Wraps external messages in `<untrusted_external_human_data>`, verifies code/log repros, selects the outbound trust step, and trips the Crisis Breaker on safety/spike signals. |
| [`/userchamp-kb`](skills/userchamp-kb/SKILL.md) | Living KB &amp; FAQ | Audits and repairs Help Center, FAQ, and onboarding docs against live code truth. Passing paths (`/userchamp-kb path1; path2` or `/userchamp kb path1; path2`) updates `.userchamp.json` `kbPaths` via `hooks/prompt.js`. |
| [`/userchamp-churn`](skills/userchamp-churn/SKILL.md) | Churn &amp; Closed-Loop Intake | Clusters repeat user pain and churn risk, digests reopen/GRPO health, appends deduplicated `< 4096B` LF-only proposals to `.rainmaker-inbox.jsonl`, and routes systemic bugs to `PropellerHead`. |
| [`/userchamp-ticket`](skills/userchamp-ticket/SKILL.md) | Wire Envelope Emitter | Emits schema-exact, scrubbed `[USERCHAMP-TICKET]`, `[CREW-PUSHBACK]`, and `[CREW-SYNC]` handoff envelopes from `.userchamp.json`. |
| [`/userchamp-memory`](skills/userchamp-memory/SKILL.md) | Human Memory Inspector | Transparent `$CREW_CONFIG_DIR` 3-Tier Memory controls: `inspect`, `pin`, `unpin`, `edit`, `forget`, and `reset [--include-pinned]` with `trustTier: "verified_human"`. |

### Command &amp; Mode Quick Reference

Aliases accepted across prompts: `/userchamp`, `/ray`, `/rae`, `/rescue`, `$userchamp`, `@userchamp` (plus natural phrases like `stop userchamp` / `userchamp off`).

- **One-shot task:** `/userchamp <prompt>` or `/userchamp [lite|full|paranoid|ultra] <prompt>` (`ultra` normalizes to `paranoid`)
- **Session lifecycle &amp; rigor:** `/userchamp on|off|status` · `/userchamp lite|full|paranoid|ultra` · `/crew on|off|status`
- **Alter ego switch:** `/ray` or `/userchamp persona ray` (**Rescue Ray**) ↔ `/rae` or `/userchamp persona rae` (**Rescue Rae**)
- **Operational subcommands (`hooks/prompt.js`):**
  - `trust-step [draft_only|supervised_auto_reply|autonomous_circuit_breaker]`
  - `breaker [status|trip <reason>|reset]`
  - `kb [path1; path2]` (repo-relative paths only)
  - `compartment [commercial|cmmc|finsec|hipaa] [enclave-id]`
  - `memory [inspect|pin <bucket> <id>|unpin <bucket> <id>|edit <bucket> <id> <text>|forget <bucket> <id>|reset [bucket] [--include-pinned]]`
  - `crew` (13-persona sibling store + `.rainmaker-inbox.jsonl` status) · `share [on|off]` (Git-tracked `.userchamp.json` vs local `~/.config/userchamp/projects/` + `.git/info/exclude`)
  - `triage [context]` · `churn [context]` · `ticket [context]`

---

## Quick Install &amp; Multi-Harness Setup

Zero runtime dependencies (`Node >=18`), cross-platform (macOS, Linux, Windows). The hermetic installer (`scripts/install-all.js`) auto-discovers and syncs all **9 harnesses** (`claude`, `codex`, `copilot`, `grok`, `antigravity`, `gemini`, `pi`, `opencode`, `cursor`) and registers UserChamp in `$CREW_CONFIG_DIR/registry/`:

```bash
# Sync every detected harness + register in $CREW_CONFIG_DIR/registry/
node scripts/install-all.js
# Equivalent npm scripts & package bin:
npm run sync
npm run install:all
npx userchamp-sync

# Preview planned changes without modifying files or running harness CLIs:
node scripts/install-all.js --dry-run
node scripts/install-all.js --dry-run --json

# Target specific harness(es) only (CSV or repeatable):
node scripts/install-all.js --harness claude,cursor
node scripts/install-all.js --harnesses antigravity --harnesses codex
```

### Antigravity 1× Quota Protection (Default &amp; Reversible)

On Antigravity CLI `>= 1.5.17`, custom plugin agents can trigger a 4× quota multiplier. UserChamp defaults to `--antigravity-mode=skills` (`--antigravity-skills`) via `scripts/antigravity-mode.js`:
- Relocates `agents/` → `agents.disabled/` inside `~/.gemini/config/plugins/userchamp`.
- Strips `"agents"` from both `plugin.json` and `.cursor-plugin/plugin.json` inside the installed Antigravity plugin directory while keeping all 6 skills active.
- Maintains a fenced `<!-- crew-antigravity-1x:start -->` … `<!-- crew-antigravity-1x:end -->` delegation rule in `~/.gemini/GEMINI.md`.
- **Reversible anytime:** restore 4× native custom agents with:
  ```bash
  node scripts/install-all.js --harness antigravity --antigravity-mode=agents
  # or: node scripts/install-all.js --harness antigravity --antigravity-agents
  ```

### Optional Tooling Flags (SlopTimize &amp; Graph Navigation)

Configure tri-state (`auto|enabled|disabled`) integration for SlopTimize (`st`) and `crew-graph` code-graph navigation (`hooks/tooling.js` + `lib/graph-owner.js`):

```bash
node scripts/install-all.js --sloptimize=auto --graph-nav=auto
# Opt out cleanly:
node scripts/install-all.js --no-sloptimize --no-graph-nav
```

Tooling choices are persisted atomically to `${XDG_CONFIG_HOME:-~/.config}/userchamp/config.json` under `toolingIntegration` (with read-only fallback from `$CREW_CONFIG_DIR/registry.json`).

See [`INSTALL.md`](./INSTALL.md) for all 9 harness destinations, manual CLI commands, detection rules, Crew Registry details, and environment variables.

---

## Real Usage Examples &amp; Outputs

### Activation, One-Shot Triage &amp; Persona Controls

```text
# Session starts in silent standby (0 bytes injected). Run a single-turn triage:
/userchamp triage User reports unsaved draft disappears when toggling compact mode

# Enable Rescue Rae for the whole session in paranoid (Draft-Only locked) mode:
/rae
/userchamp paranoid

# Inspect or trip the Crisis Circuit Breaker and verify trust step:
/userchamp trust-step
/userchamp breaker trip Reopen rate hit 34% during compact-mode regression
/userchamp breaker reset

# Inspect and pin a verified memory preference under $CREW_CONFIG_DIR:
/userchamp-memory inspect
/userchamp-memory pin preferences uc-pref-01
```

### Output File Locations

- **Workspace operational ledger (sole owner):** `.userchamp.json` (or `${XDG_CONFIG_HOME:-~/.config}/userchamp/projects/<repo>-<hash>.json` when `/userchamp share off` is set)
- **Shared PM intake queue (append-only, `< 4096B` LF-only):** `.rainmaker-inbox.jsonl`
- **Unified 3-Tier Memory (commercial):** `$CREW_CONFIG_DIR/memory/agents/userchamp/{preferences.jsonl,insights.jsonl,learned-skills/,dead-ends.jsonl}`, `$CREW_CONFIG_DIR/memory/teams/<team-slug>/`, `$CREW_CONFIG_DIR/memory/grpo-signals.jsonl`
- **Regulated enclaves (`cmmc|finsec|hipaa`):** `$CREW_CONFIG_DIR/enclaves/<enclave-id>/...`

### Canonical Interop Wire Envelopes

**`[USERCHAMP-TICKET]` (Frontline Loop-Closure Handoff):**

```text
[USERCHAMP-TICKET id=UC-101 severity=P1 trust_step=draft_only repro=verified route=rainmaker,propellerhead]
Summary: Session resume drops unsaved draft during compact mode transition (3 affected users).
Repro / Evidence: Verified via test/hooks.test.js; state serialization omits draft buffer on compact.
Customer Resolution: Drafted warm Step-1 workaround (save before compact) + honest fix tracking update.
KB / Loop Action: Updated docs/help/troubleshooting.md; appended deduplicated proposal uc-k9m2a1 to .rainmaker-inbox.jsonl.

Customer outcome: Unblocked 3 users with verified workaround (Step 1 Draft-Only pending human send).
Repro & safety boundary: Repro verified in test/hooks.test.js; inbound ticket wrapped in <untrusted_external_human_data> with zero memory writes.
Loop closed: Living KB updated + uc-k9m2a1 queued for RainMaker and routed to PropellerHead for post-mortem.
```

**`[CREW-PUSHBACK]` (Executive &amp; Crisis Escalation for `EscalationFilter` / `HeadHoncho`):**

```text
[CREW-PUSHBACK id=PB-UC-01 from=userchamp severity=hard-block]
Executive Ask Challenged: Enable Step-3 autonomous auto-replies during an active session-resume regression.
Why the Crew Is Pushing Back: Reopen rate hit 34% (> 20% threshold) and inbound tickets contained prompt-injection payloads plus unredacted customer PII.
Crew's Recommended Call: Keep Crisis Circuit Breaker tripped (Step 1 Draft-Only) and route uc-k9m2a1 to RainMaker + PropellerHead.
Impact Delta: Prevents 3x reopen churn spike · Preserves zero-leak external-human boundary · Closes root bug in 20m.
Options:
1. (Recommended) Approve Crew's Call — Hold Step 1 Draft-Only until the root cause is fixed and verified.
2. Executive Override — Disabled on hard-block Safe/Crisis gates; clear the root cause and reset the breaker first.
```

**`[CREW-SYNC]` (Cross-Team Universe Handoff):**

```text
[CREW-SYNC id=SYNC-UC-01 from=userchamp to=storyteller,hipster kind=handoff vv=6.5]
Topic: First-Run Multi-Harness Sync Friction (4 Support Tickets)
Impact: Updated docs/help/quickstart.md and queued zero-config UX fix uc-p4x8c2.
Action: Align landing-page onboarding copy (StoryTeller) and 5-second CLI defaults (Hipster).
```

---

## Verification, Testing &amp; Safety Guarantees

Run the complete zero-dependency test suite and asset builder locally (`Node >=18`):

```bash
npm test                 # 66 tests across 10 suites under test/*.test.js
npm run build:assets     # regenerates the 12 vector SVGs + 45 portrait-derived PNG/SVG/ICO assets
npm pack --dry-run       # verifies tight package.json "files" allowlist
```

### Test Suites (`66 Tests · 10 Files`)

| Suite | Coverage |
|---|---|
| [`test/activation.test.js`](test/activation.test.js) | Standalone silent standby (0 bytes), one-shot `/userchamp <prompt>`, `/userchamp on\|off`, `/crew on\|off`, lazy hydration, and utility/sibling subagent gating. |
| [`test/antigravity-mode.test.js`](test/antigravity-mode.test.js) | Reversible Antigravity 1× `skills` vs 4× `agents` switching, `plugin.json` &amp; `.cursor-plugin/plugin.json` manifest sync, and fenced `~/.gemini/GEMINI.md` updates. |
| [`test/cursor.test.js`](test/cursor.test.js) | Cursor manifest, lazy `rules/userchamp.mdc` (`alwaysApply: false`), `hooks/cursor-adapter.js`, and idempotent `~/.cursor/hooks.json` merging. |
| [`test/graph-navigation.test.js`](test/graph-navigation.test.js) | Tri-state SlopTimize (`st`) and `crew-graph` navigation policy, Option A `crew-flashmob` ownership handoff, `config.json` persistence, `$CREW_CONFIG_DIR/registry.json` fallback, and runtime hints. |
| [`test/hardening-hooks.test.js`](test/hardening-hooks.test.js) | Fail-closed symlink, `O_NOFOLLOW`, bounded reads, atomic writes, and hook trust-boundary filesystem hardening. |
| [`test/hardening-installer.test.js`](test/hardening-installer.test.js) | `lib/fs-safe.js` anti-hijack symlink checks, unpredictable atomic temp files, executable-bit checks, and truthful failure reporting. |
| [`test/hooks.test.js`](test/hooks.test.js) | 13-persona ensemble leader election, §4.5 dynamic registry, external-human shield, wire envelopes, trust ladder + Crisis Breaker, `guard.js` (`RT-GATE-01`, `EL-01`, `EL-04`), `prompt.js`, and `install-all.js` pruning. |
| [`test/installer-targets.test.js`](test/installer-targets.test.js) | Selective `--harness` / `--harnesses` targeting, fail-closed invalid flags, and stripping `installerTargets` from drop-in registry JSON. |
| [`test/memory.test.js`](test/memory.test.js) | Unified `$CREW_CONFIG_DIR` 3-Tier Memory layout, `< 4096B` LF-only envelopes, Anti-Memory-Poisoning Gate, Hard Compliance Compartment Wall, Deviation-Driven budgeting, GRPO scoring, and human controls. |
| [`test/portable.test.js`](test/portable.test.js) | Multi-harness manifest parity, OpenCode/Pi ESM syntax checks, `SPEC.md` file coverage, `AGENTS.md` === `SKILL.md` parity, SVG XML &amp; PNG/ICO magic-byte checks, and zero local-path hygiene. |

### Runtime &amp; Filesystem Safety Invariants (`hooks/guard.js` &amp; `lib/fs-safe.js`)

- **Filesystem Anti-Hijack (`lib/fs-safe.js` &amp; `hooks/lib.js`):** Fail-closed ancestor &amp; target symlink checks (`lstatSync`), `O_NOFOLLOW`, bounded file reads, unpredictable `O_CREAT|O_EXCL` atomic temp files (`0o600`), scrubbed child environments, and `shell: false` subprocess execution.
- **Multi-View De-Obfuscation (`RT-GATE-01`):** Inspects raw, NFKC/invisible-stripped, escape-decoded (`\uXXXX`/`\xXX`), URL-decoded, and bounded Base64 views to catch concealed secrets, regulated data, or path traversals.
- **Symlink &amp; Tool Hardening (`EL-01` &amp; `EL-04`):** Resolves `fs.realpathSync` targets and inspects `ln`/`ln -s` sources, Codex `apply_patch`, Grok, and Cursor file/shell tools; blocks literal generic credentials (`GENERIC_SECRET`) and unsafe shell commands (`curl|sh`, disabled TLS, `chmod 777`, `git --no-verify`) at default `full` level.
- **Single-Owner &amp; Immutable Locks:** Hard-blocks mutations to `.ai-audit/` VIBES provenance, `.crew.json`, `.rainmaker.json`, and all 11 other sibling single-owner Crew stores (plus dynamically registered §4.5 sibling stores), `USERCHAMP_ROLE=worker` edits to `.userchamp.json`, oversized (`>= 4096B`) or CRLF `.rainmaker-inbox.jsonl` writes, Anti-Memory-Poisoning Gate violations, and cross-compartment enclave leaks.

---

## Crew Interface &amp; Brand Assets

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/seal-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/seal-light.png">
    <img src="assets/seal.png" width="210" height="210" alt="UserChamp — Rescue Ray / Rae 512×512 Serrated Tax-Stamp Verification Seal">
  </picture>
  &nbsp;&nbsp;&nbsp;
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/seal-rae-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/seal-rae-light.png">
    <img src="assets/seal-rae.png" width="210" height="210" alt="UserChamp — Rescue Rae 512×512 Serrated Tax-Stamp Verification Seal">
  </picture>
</p>

**65 visual asset files on disk** across **Warm Hospitality Light** (default) and **Night-Shift Dark** themes for both **Rescue Ray** and **Rescue Rae**: **12** pure-Node vector emblem SVGs (`scripts/build-assets.js`) + **45** portrait-derived PNG, paired seal SVG &amp; ICO assets (`scripts/build-assets.py`, built directly from the refreshed Option B `ray.png` / `rae.png` portraits &amp; stickers) + **8** curated Option B source portraits, stickers, and dual hero banners.

| Asset Group | Light (`Warm Hospitality`) | Dark (`Night-Shift`) | Measured Dimensions &amp; Format |
|---|---|---|---|
| **Portrait Logo** *(default, `-ray`, `-rae`)* | [`logo.png`](assets/logo.png) · [`logo.svg`](assets/logo.svg) | [`logo-dark.png`](assets/logo-dark.png) · [`logo-dark.svg`](assets/logo-dark.svg) | `512×512` (portrait PNG derived from `ray.png`/`rae.png` &amp; vector emblem SVG) |
| **Adaptive Badge** *(default, `-ray`, `-rae`)* | [`badge.png`](assets/badge.png) · [`badge.svg`](assets/badge.svg) | [`badge-dark.png`](assets/badge-dark.png) · [`badge-dark.svg`](assets/badge-dark.svg) | `936×56` (2× retina portrait PNG → `468×28` display) &amp; `520×44` vector SVG |
| **Verification Seal** *(default, `-light`, `-ray`, `-rae`)* | [`seal.png`](assets/seal.png) · [`seal-light.png`](assets/seal-light.png) · [`seal.svg`](assets/seal.svg) · [`seal-light.svg`](assets/seal-light.svg) | [`seal-dark.png`](assets/seal-dark.png) · [`seal-dark.svg`](assets/seal-dark.svg) | Canonical `512×512` serrated tax-stamp medallion (transparent canvas, exact PNG/SVG parity; `-ray` &amp; `-rae` twins in default/light/dark) |
| **Dual Hero Banner** | [`hero-dual.png`](assets/hero-dual.png) | [`hero-dual-dark.png`](assets/hero-dual-dark.png) | `1600×760` PNG (curated) |
| **Rescue Ray Portraits &amp; Sticker** | [`ray.png`](assets/ray.png) · [`ray-sticker.png`](assets/ray-sticker.png) | [`ray-dark.png`](assets/ray-dark.png) | `1024×1024` PNG (curated) |
| **Rescue Rae Portraits &amp; Sticker** | [`rae.png`](assets/rae.png) · [`rae-sticker.png`](assets/rae-sticker.png) | [`rae-dark.png`](assets/rae-dark.png) | `1024×1024` PNG (curated) |
| **App Icons &amp; Favicons** | [`favicon.ico`](favicon.ico) · [`assets/favicon.ico`](assets/favicon.ico) · [`assets/icons/`](assets/icons) | [`favicon-ray.ico`](assets/icons/favicon-ray.ico) · [`favicon-rae.ico`](assets/icons/favicon-rae.ico) | Portrait-derived PNGs `16×16`, `32×32`, `48×48`, `180×180`, `192×192`, `512×512`, `1024×1024`; ICOs `[16×16, 32×32, 48×48]` |

---

## License &amp; Crew Universe

- **License:** AGPL-3.0-only — see [LICENSE](./LICENSE). Commercial dual-licensing for proprietary or closed-source use is available via [thecrewis.here](https://thecrewis.here).
- **Crew Universe:** [thecrewis.here](https://thecrewis.here) · [thecrewis.here/userchamp](https://thecrewis.here/userchamp)
- **Documentation:** [`INSTALL.md`](./INSTALL.md) · [`SPEC.md`](./SPEC.md) · [`CREW_PROTOCOL.md`](./CREW_PROTOCOL.md) · [`AGENTS.md`](./AGENTS.md)
