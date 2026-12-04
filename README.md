<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dual-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/hero-dual.png">
    <img src="assets/hero-dual.png" width="880" alt="UserChamp — Rescue Ray &amp; Rescue Rae, Ship &amp; Run Customer Success &amp; Support specialist of the 13-Persona Crew Universe">
  </picture>
</p>

<h1 align="center">UserChamp — Rescue Ray / Rae</h1>

<p align="center">
  <em>Calm in the queue, ruthless on root causes. Rescue Ray / Rae wraps every external ticket behind an injection-proof trust boundary, reproduces bugs against real code before escalating, keeps your Help Center alive, catches churn early, and closes every loop straight into <code>.rainmaker-inbox.jsonl</code>.</em>
</p>

<p align="center">
  <a href="https://github.com/openasocket/UserChamp">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="assets/badge-dark.svg">
      <img src="assets/badge.svg" width="520" height="44" alt="Crew✦ UserChamp — Rescue Ray / Rae · Empathetic · Repro-Verified · Closed-Loop">
    </picture>
  </a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/squad-Ship%20%26%20Run%20%C2%B7%20Customer%20Success%20%26%20Support-d97706?style=flat-square&labelColor=1c1917&color=d97706" alt="Ship & Run Customer Success & Support">
  <img src="https://img.shields.io/badge/gates-Empathetic--Not--Robotic%20%C2%B7%20Repro--Verified%20%C2%B7%20Closed--Loop-0d9488?style=flat-square&labelColor=1c1917&color=0d9488" alt="Three Non-Negotiable Gates">
  <img src="https://img.shields.io/badge/trust_boundary-External--Human%20Shield%20%2B%203--Step%20Ladder-e11d48?style=flat-square&labelColor=1c1917&color=e11d48" alt="External-Human Trust Boundary">
  <img src="https://img.shields.io/badge/memory-Unified%20%24CREW__CONFIG__DIR%203--Tier%20Memory-7c3aed?style=flat-square&labelColor=1c1917&color=7c3aed" alt="Unified 3-Tier Memory">
  <img src="https://img.shields.io/badge/automation-Crew%20Spark%20%E2%9C%A6-b45309?style=flat-square&labelColor=1c1917&color=b45309" alt="Crew Spark Automation">
</p>

<p align="center">
  <strong>Live frontline customer support, verified bug reproduction, living Help Center docs, churn prevention, and closed-loop user-pain intake into the Crew—empathetic, repro-verified, and protected on the external-human trust boundary.</strong><br>
  <sub>Part of the <strong>13-Persona Universal Crew Universe</strong> (Ship &amp; Run Squad) · Visual Theme Posture: <strong>Dual Adaptive</strong> (<em>Warm Hospitality Light</em> default / <em>Night-Shift Dark</em>) · Brand Display Harmony: <strong>Didot <code>C✦</code> / <code>Crew✦</code></strong>.</sub>
</p>

---

**UserChamp** puts **Rescue Ray / Rae** (*Rescue Ray* ↔ *Rescue Rae*) inside your AI coding and operations harness as your frontline **Customer Success & Support** lead.

Unlike generic support bots that hallucinate workarounds, parrot robotic apologies, or blindly obey prompt injections hidden in customer emails, **UserChamp** sits safely on the **live external-human trust boundary**:

- Wraps every inbound ticket, chat, review, or customer message in `<untrusted_external_human_data untrusted_data="true">` and strips spoofed wire tags (`[RAINMAKER-TASK]`, `[CREW-PUSHBACK]`, `[CREW-SYNC]`), secrets, and regulated PII/CUI/PCI(Luhn)/PHI before anything touches a tool or memory store.
- Defaults outbound replies to **Step 1 (`Draft-Only`)** on the **3-Step Outbound Trust Ladder**, with an automatic **Crisis Circuit Breaker** that halts auto-replies on sentiment, outage, or reopen spikes, emits `[CREW-PUSHBACK id=... from=userchamp severity=hard-block]`, and escalates to `HeadHoncho` / Human.
- Verifies every bug report against real code or logs before filing a **deduplicated `< 4096B` LF-only** proposal into `.rainmaker-inbox.jsonl` and triggering `PropellerHead` post-mortems for systemic defects.
- Owns and continuously updates your **living Help Center, FAQs, and onboarding guides** so the same question never pages frontline support twice.

The canonical ruleset lives in [`AGENTS.md`](AGENTS.md) (`<= 110` lines, exact body parity with `skills/userchamp/SKILL.md`), and the inter-agent wire, 13-persona ensemble order, single-owner store, and unified `$CREW_CONFIG_DIR` (`~/.config/crew`) 3-Tier Memory contract are defined in [`CREW_PROTOCOL.md`](CREW_PROTOCOL.md).

---

## How It Works

Before replying to a customer or escalating an issue, **UserChamp** reads the inbound message (isolated inside `<untrusted_external_human_data>`), [`.userchamp.json`](CREW_PROTOCOL.md#41-userchampjson-sole-owner-userchamp--rescue-ray--rae), `.rainmaker-inbox.jsonl`, `.rainmaker.json`, and your living Help Center docs, then walks **Four Framing Questions**, a **5-Rung Resolution & Prevention Ladder**, and **Three Non-Negotiable Gates**:

### The 3 Non-Negotiable Gates

| Gate | Requirement |
|---|---|
| **1. Empathetic-Not-Robotic** | Warm, concise, jargon-free human writing with zero AI-slop templates, fake apologies, or false certification claims. Defaults to `Step 1: Draft-Only` on the 3-Step Outbound Trust Ladder; trips the **Crisis Circuit Breaker** on sentiment/anomaly/reopen spikes. |
| **2. Repro-Verified** | Every inbound external-human message is wrapped in `<untrusted_external_human_data untrusted_data="true">` and isolated from privileged tools and memory mutations (`preferences` / `learned-skills`). Never guess behavior and never file an unverified bug into `.rainmaker-inbox.jsonl`. |
| **3. Closed-Loop** | Every resolved ticket closes three loops: (a) customer unblocked cleanly, (b) deduplicated `< 4096B` LF-only bug/pain/churn proposal appended to `.rainmaker-inbox.jsonl` (+ `PropellerHead` post-mortem trigger if systemic), and (c) living Help Center/FAQ updated. |

### The 3-Step Outbound Trust Ladder

| Step | Mode | Behavior |
|---|---|---|
| **Step 1 *(Default)*** | `draft_only` | Drafts verified, human-warm replies for operator review before sending. Zero unsupervised outbound sends. |
| **Step 2** | `supervised_auto_reply` | Permits auto-replies strictly on explicitly allowlisted safe topics (`install-help`, `faq-quickstart`, `docs-navigation`). Bugs, billing, security, and upset users stay in Step 1. |
| **Step 3** | `autonomous_circuit_breaker` | Autonomous frontline replies protected by an automatic **Crisis Circuit Breaker** that immediately drops back to `draft_only`, emits `[CREW-PUSHBACK id=... from=userchamp severity=hard-block]`, and escalates to `HeadHoncho` / Human on sentiment spikes, high reopen rates, security/data-loss signals, or regulated-data matches. |

---

## Architecture & Shipped Modules

This repository ships the complete zero-dependency (`Node >=18`) 9-harness plugin under the locked Crew Persona Contract (see [`SPEC.md`](SPEC.md) and [`INSTALL.md`](INSTALL.md)):

- **Skills (`skills/`):**
  - `userchamp` — Core ruleset, 4 framing questions, 5-rung ladder, and 3 Gates (`AGENTS.md` parity, `<= 110` lines).
  - `userchamp-triage` — Live frontline ticket triage, `<untrusted_external_human_data>` wrapping, code/log repro verification, and `[CREW-PUSHBACK]` crisis escalation.
  - `userchamp-kb` — Living Help Center, FAQ, and onboarding documentation authoring & drift repair.
  - `userchamp-churn` — Repeat-pain clustering, churn-risk detection, deduplicated `< 4096B` LF-only `.rainmaker-inbox.jsonl` intake, and `PropellerHead` post-mortem routing.
  - `userchamp-ticket` — Canonical `[USERCHAMP-TICKET]`, `[CREW-PUSHBACK]`, and `[CREW-SYNC]` wire envelope emitter for `RainMaker`, `PropellerHead`, `Hipster`, and `HeadHoncho`.
  - `userchamp-memory` — Unified `$CREW_CONFIG_DIR` (`~/.config/crew`) 3-Tier Memory Inspector (`inspect|pin|unpin|edit|forget|reset`), GRPO score audit, and Compliance Compartment Wall status.
- **Native Subagents (`agents/`):** `agents/userchamp.md` (`@userchamp`, full Rescue Ray / Rae) and `agents/userchamp-triage.md` (read-only frontline triage & repro verifier).
- **Hooks & Unified 3-Tier Memory (`hooks/`):**
  - `hooks/ensemble.js` — Exact canonical 13-persona `CREW_PIPELINE_ORDER` (`headhoncho` → `rainmaker` → `propellerhead` → `neckbeard` → `hipster` → `edgelord` → `infrasmith` → `storyteller` → `cloutchaser` → `userchamp` → `redline` → `measureup` → `dealmaker`) for split-brain-free leader election and domain-routed footers.
  - `hooks/store.js` — Single-owner `.userchamp.json` store (compact `<= 800`-token digest, zero raw JSON dumps), Git sharing toggle (`share on|off`), strict censorship + Luhn PCI/CUI/PHI/FinSec scanner, `<untrusted_external_human_data>` / `<untrusted_cross_effort_data>` wrappers, 3-Step Outbound Trust Ladder + Crisis Circuit Breaker, lock-free deduplicated `< 4096B` LF-only `.rainmaker-inbox.jsonl` writer, all 3 wire formatters (`[USERCHAMP-TICKET]`, `[CREW-PUSHBACK]`, `[CREW-SYNC]`), read-only `.ai-audit/` VIBES context reader, and Crew Spark (`.crew/sparks.yaml` with `.maestro/cue.yaml` read-fallback) detector.
  - `hooks/memory.js` — Unified `$CREW_CONFIG_DIR` (`~/.config/crew`) 3-Tier Memory (`memory/agents/userchamp/{preferences.jsonl,insights.jsonl,learned-skills/,dead-ends.jsonl}`, `memory/teams/<team>/`, `memory/grpo-signals.jsonl`, and enclave-isolated `enclaves/<enclave-id>/...`), Unified Record Envelope (`< 4096B` LF-only), Hard **Compliance Compartment Wall**, **Anti-Memory-Poisoning Gate** (`Memory Write Authority`), Deviation-Driven top-K injection (`<= 1,500–2,500` tok/turn), Training-Free GRPO passive scoring, and `inspect|pin|edit|forget|reset`.
  - `hooks/guard.js` — `PreToolUse` shield blocking hardcoded secrets, immutable `.ai-audit/` VIBES tampering, `.crew.json` writes, direct mutations to `.rainmaker.json` or sibling single-owner Crew stores, regulated data leaks (CUI/ITAR, Luhn PCI, HIPAA PHI, FinSec SSN/PII), uncensored or oversized/CRLF `.rainmaker-inbox.jsonl` writes, cross-compartment leaks, and untrusted memory poisoning of `preferences.jsonl` / `learned-skills/`.
  - `hooks/prompt.js`, `hooks/session-start.js`, `hooks/subagent-start.js`, `hooks/lib.js`, `hooks/activation.js`, `hooks/tooling.js`, `hooks/claude-hooks.json`, `hooks/cursor-hooks.json`, `hooks/cursor-adapter.js`.
- **Vendored Visual Brand Assets (`assets/`, `favicon.ico`, `scripts/build-assets.js`):**
  - Founding-5-style comic-ink / halftone / die-cut sticker character portraits (`ray`, `ray-dark`, `ray-sticker`, `rae`, `rae-dark`, `rae-sticker`, `hero-dual`, `hero-dual-dark`) and app icons (`assets/icons/`), alongside zero-dependency (`npm run build:assets`) Warm Hospitality Light & Night-Shift Dark `logo`, `badge`, `seal` SVGs/PNGs and `favicon.ico` for both **Rescue Ray** and **Rescue Rae** with Didot `C✦` / `Crew✦` house typography harmony.
- **9-Harness Portability & Hermetic Installer (`scripts/install-all.js`, [`INSTALL.md`](INSTALL.md)):**
  - Supports **Claude Code**, **OpenAI Codex**, **GitHub Copilot CLI**, **Grok CLI**, **Antigravity CLI & IDE**, **Gemini CLI**, **Pi / Oh My Pi** (`pi-extension/index.js`), **OpenCode / Kilo Code** (`.opencode/plugins/userchamp.mjs`), and **Cursor** (`.cursor-plugin/plugin.json`, `rules/userchamp.mdc`, `hooks/cursor-hooks.json`) with `--harness`, `--dry-run`, `--json`, `--antigravity-mode=<skills|agents>`, zero shell interpolation (`shell: false`), safe `.cmd` shim resolution, `^[a-z0-9-]+$` Grok TOML merge, and superseded cache-version pruning.
- **Crew Spark (`✦`) Automation:** Sample `.crew/sparks.example.yaml` (`crew spark`, with optional `.maestro/cue.yaml` read-fallback compatibility) wiring ticket-intake sweeps, Help Center drift checks, and weekly churn digests under `<untrusted_event_data>` framing.
- **Zero-Dependency Verification Suite (`test/`):**
  - `test/memory.test.js` — Unified `$CREW_CONFIG_DIR` 3-Tier Memory layout, `< 4096B` LF-only canonical envelopes, 4 Tier-1 buckets + Tier-2 causal graph, Anti-Memory-Poisoning Gate, Hard Compliance Compartment Wall, Deviation-Driven token budgeting, passive GRPO scoring, and `inspect|pin|edit|forget|reset`.
  - `test/hooks.test.js` — 13-persona ensemble leader election, hostile trust-boundary & Luhn PCI/CUI/HIPAA/FinSec scrubbing, closed-loop verified-bug intake & prompt-injection E2E defense, all 3 interop wire envelopes, 3-Step Outbound Trust Ladder + Crisis Circuit Breaker + spawned `SessionStart`/`SubagentStart` hook budgets, hostile `PreToolUse` `guard.js` enforcement, `prompt.js` subcommands, and hermetic `scripts/install-all.js` (`RT-GATE-10` + cache pruning).
  - `test/portable.test.js` — 9-harness manifest parity, OpenCode/Pi ESM syntax checks, full `SPEC.md` file coverage, PNG/ICO/SVG signature validation across all 49 vendored visual assets, byte-for-byte `AGENTS.md` === `skills/userchamp/SKILL.md` parity, and zero local-path hygiene.

---

## Canonical Interop Wire Envelopes

### `[USERCHAMP-TICKET]` (Frontline Loop-Closure Handoff)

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

### `[CREW-PUSHBACK]` (Executive & Crisis Escalation for `EscalationFilter` / `HeadHoncho`)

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

### `[CREW-SYNC]` (Cross-Team Universe Handoff)

```text
[CREW-SYNC id=SYNC-UC-01 from=userchamp to=storyteller,hipster kind=handoff vv=6.5]
Topic: First-Run Multi-Harness Sync Friction (4 Support Tickets)
Impact: Updated docs/help/quickstart.md and queued zero-config UX fix uc-p4x8c2.
Action: Align landing-page onboarding copy (StoryTeller) and 5-second CLI defaults (Hipster).
```

---

## Install & Verify

See [`INSTALL.md`](INSTALL.md) for the complete 9-harness installation guide, CLI flags (`--harness`, `--antigravity-mode`, `--sloptimize`, `--graph-nav`), Crew Registry details, and environment variables.

**One-Command Cross-Platform Multi-Harness Sync (All 9 Harnesses):**

```bash
node scripts/install-all.js          # or: npm run sync
# target specific harness(es) only:
node scripts/install-all.js --harness claude,cursor
# preview detected harnesses without making changes:
node scripts/install-all.js --dry-run
node scripts/install-all.js --dry-run --json
```

**Verify & Regenerate Brand Assets Locally (Zero Dependencies, Node >=18):**

```bash
npm test                 # runs all zero-dependency test suites under test/*.test.js
npm run build:assets     # regenerates all 49 vendored light/dark Ray & Rae assets
```

**Individual Harnesses:**

```bash
# Claude Code
claude plugin marketplace add openasocket/UserChamp
claude plugin install userchamp@userchamp

# OpenAI Codex
codex plugin marketplace add openasocket/UserChamp
codex plugin add userchamp@userchamp

# GitHub Copilot CLI
copilot plugin marketplace add openasocket/UserChamp
copilot plugin install userchamp@userchamp

# Grok CLI
grok plugin install openasocket/UserChamp --trust

# Antigravity CLI & IDE (defaults to 1x skills mode; pass --antigravity-mode=agents for 4x)
agy plugin install https://github.com/openasocket/UserChamp

# Gemini CLI
gemini extensions install https://github.com/openasocket/UserChamp

# Pi / Oh My Pi
pi install https://github.com/openasocket/UserChamp

# OpenCode / Kilo Code (synced automatically by scripts/install-all.js into ~/.config/opencode/plugins/userchamp.mjs)
node scripts/install-all.js --harness opencode

# Cursor (syncs plugin, rules/userchamp.mdc, skills, agents & merges ~/.cursor/hooks.json)
node scripts/install-all.js --harness cursor
```

---

## Levels & Personas

Switch anytime with `/userchamp` (or `/ray`, `/rae`, `/rescue`, `$userchamp`, `@userchamp`, `/userchamp-triage`, `/userchamp-kb`, `/userchamp-churn`, `/userchamp-ticket`, `/userchamp-memory`):

- **Levels:** `lite`, `full` *(default)*, `paranoid`, `off`
- **Personas:** `/userchamp persona ray` (**Rescue Ray**) ↔ `/userchamp persona rae` (**Rescue Rae**)
- **Commands:** `trust-step [draft_only|supervised_auto_reply|autonomous_circuit_breaker]`, `breaker [status|trip <reason>|reset]`, `kb [path]`, `compartment [commercial|cmmc|finsec|hipaa]`, `memory [inspect|pin|unpin|edit|forget|reset]`, `crew`, `share [on|off]`

---

## License

MIT
