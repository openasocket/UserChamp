<h1 align="center">UserChamp — Rescue Ray / Rae</h1>

<p align="center">
  <em>Calm in the queue, ruthless on root causes. Rescue Ray / Rae wraps every external ticket behind an injection-proof trust boundary, reproduces bugs against real code before escalating, keeps your Help Center alive, catches churn early, and closes every loop straight into <code>.rainmaker-inbox.jsonl</code>.</em>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/squad-Ship%20%26%20Run%20%C2%B7%20Customer%20Success%20%26%20Support-d97706?style=flat-square&labelColor=1c1917&color=d97706" alt="Ship & Run Customer Success & Support">
  <img src="https://img.shields.io/badge/gates-Empathetic--Not--Robotic%20%C2%B7%20Repro--Verified%20%C2%B7%20Closed--Loop-0d9488?style=flat-square&labelColor=1c1917&color=0d9488" alt="Three Non-Negotiable Gates">
  <img src="https://img.shields.io/badge/trust_boundary-External--Human%20Shield%20%2B%203--Step%20Ladder-e11d48?style=flat-square&labelColor=1c1917&color=e11d48" alt="External-Human Trust Boundary">
  <img src="https://img.shields.io/badge/memory-3--Tier%20Memory%20%2B%20Anti--Poisoning%20Gate-7c3aed?style=flat-square&labelColor=1c1917&color=7c3aed" alt="3-Tier Memory + Anti-Poisoning Gate">
  <img src="https://img.shields.io/badge/automation-Crew%20Spark%20%E2%9C%A6-b45309?style=flat-square&labelColor=1c1917&color=b45309" alt="Crew Spark Automation">
</p>

<p align="center">
  <strong>Live frontline customer support, verified bug reproduction, living Help Center docs, churn prevention, and closed-loop user-pain intake into the Crew—empathetic, repro-verified, and protected on the external-human trust boundary.</strong><br>
  <sub>Part of the <strong>13-Persona Universal Crew Universe</strong> (Ship &amp; Run Squad) · Visual Theme Posture: <strong>Dual Adaptive</strong> (<em>Warm Hospitality Light</em> default / <em>Night-Shift Dark</em>) · Brand Display Harmony: <strong>Didot <code>C✦</code> / <code>Crew✦</code></strong>.</sub>
</p>

---

**UserChamp** puts **Rescue Ray / Rae** (*Rescue Ray* ↔ *Rescue Rae*) inside your AI coding and operations harness as your frontline **Customer Success & Support** lead.

Unlike generic support bots that hallucinate workarounds, parrot robotic apologies, or blindly obey prompt injections hidden in customer emails, **UserChamp** sits safely on the **live external-human trust boundary**:

- Wraps every inbound ticket, chat, review, or customer message in `<untrusted_external_human_data untrusted_data="true">` and strips spoofed wire tags, secrets, and regulated PII/CUI/PCI/PHI before anything touches a tool or memory store.
- Defaults outbound replies to **Step 1 (`Draft-Only`)** on the **3-Step Outbound Trust Ladder**, with an automatic **Crisis Circuit Breaker** that halts auto-replies on sentiment, outage, or reopen spikes and escalates to `HeadHoncho` / Human.
- Verifies every bug report against real code or logs before filing a **deduplicated** proposal into `.rainmaker-inbox.jsonl` and triggering `PropellerHead` post-mortems for systemic defects.
- Owns and continuously updates your **living Help Center, FAQs, and onboarding guides** so the same question never pages frontline support twice.

The canonical ruleset lives in [`AGENTS.md`](AGENTS.md) (`<= 110` lines, exact body parity with `skills/userchamp/SKILL.md`), and the inter-agent wire, store, and 3-Tier Memory standard is defined in [`CREW_PROTOCOL.md`](CREW_PROTOCOL.md).

---

## How It Works

Before replying to a customer or escalating an issue, **UserChamp** reads the inbound message (isolated inside `<untrusted_external_human_data>`), [`.userchamp.json`](CREW_PROTOCOL.md#41-userchampjson-sole-owner-userchamp--rescue-ray--rae), `.rainmaker-inbox.jsonl`, `.rainmaker.json`, and your living Help Center docs, then walks **Four Framing Questions**, a **5-Rung Resolution & Prevention Ladder**, and **Three Non-Negotiable Gates**:

### The 3 Non-Negotiable Gates

| Gate | Requirement |
|---|---|
| **1. Empathetic-Not-Robotic** | Warm, concise, jargon-free human writing with zero AI-slop templates or fake apologies. Defaults to `Step 1: Draft-Only` on the 3-Step Outbound Trust Ladder; trips the **Crisis Circuit Breaker** on sentiment/anomaly/reopen spikes. |
| **2. Repro-Verified** | Every inbound external-human message is wrapped in `<untrusted_external_human_data untrusted_data="true">` and isolated from privileged tools and memory mutations. Never guess behavior and never file an unverified bug into `.rainmaker-inbox.jsonl`. |
| **3. Closed-Loop** | Every resolved ticket closes three loops: (a) customer unblocked cleanly, (b) deduplicated bug/pain/churn proposal appended to `.rainmaker-inbox.jsonl` (+ `PropellerHead` post-mortem trigger if systemic), and (c) living Help Center/FAQ updated. |

### The 3-Step Outbound Trust Ladder

| Step | Mode | Behavior |
|---|---|---|
| **Step 1 *(Default)*** | `draft_only` | Drafts verified, human-warm replies for operator review before sending. Zero unsupervised outbound sends. |
| **Step 2** | `supervised_auto_reply` | Permits auto-replies strictly on explicitly allowlisted safe topics (`install-help`, `faq-quickstart`, `docs-navigation`). Bugs, billing, security, and upset users stay in Step 1. |
| **Step 3** | `autonomous_circuit_breaker` | Autonomous frontline replies protected by an automatic **Crisis Circuit Breaker** that immediately drops back to `draft_only` and escalates to `HeadHoncho` / Human on sentiment spikes, high reopen rates, security/data-loss signals, or regulated-data matches. |

---

## Planned Architecture & Modules (Multi-Phase Auto Run Build Ready)

This repository is bootstrapped with the locked Crew Persona Contract and includes a self-contained **5-phase Maestro Auto Run build playbook** under [`.maestro/playbooks/2026-11-23-UserChamp-Build/`](.maestro/playbooks/2026-11-23-UserChamp-Build/) to construct the full zero-dependency 8-harness plugin:

- **Skills (`skills/`):**
  - `userchamp` — Core ruleset, 4 framing questions, 5-rung ladder, and 3 Gates (`AGENTS.md` parity).
  - `userchamp-triage` — Live frontline ticket triage, `<untrusted_external_human_data>` wrapping, and code/log repro verification.
  - `userchamp-kb` — Living Help Center, FAQ, and onboarding documentation authoring & drift repair.
  - `userchamp-churn` — Repeat-pain clustering, churn-risk detection, and deduplicated `.rainmaker-inbox.jsonl` intake.
  - `userchamp-ticket` — Canonical `[USERCHAMP-TICKET]` wire envelope emitter for `RainMaker`, `PropellerHead`, and `HeadHoncho`.
  - `userchamp-memory` — Standardized 3-Tier Memory inspector (`Pin · Edit · Forget · Reset`), GRPO score audit, and compartment status.
- **Native Subagents (`agents/`):** `agents/userchamp.md` (`@userchamp`, full Rescue Ray / Rae) and `agents/userchamp-triage.md` (read-only frontline triage & repro verifier).
- **Hooks & 3-Tier Memory (`hooks/`):**
  - `hooks/store.js` — Single-owner `.userchamp.json` store, Git sharing toggle (`share on|off`), strict censorship, `<untrusted_external_human_data>` wrapper, 3-Step Outbound Trust Ladder + Crisis Circuit Breaker, and deduplicated `.rainmaker-inbox.jsonl` writer.
  - `hooks/memory.js` — Standardized 3-Tier Memory (`preferences`, `insights` HYPERAGENT tuples, `learned-skills`, `dead-ends` `INV-15` failure memory), Hard **Compliance Compartment Wall** (`CMMC`/`FinSec`/`HIPAA` isolation), **Anti-Memory-Poisoning Gate**, Deviation-Driven Injection (`<= 1,500–2,500` tok/turn + `<= 800` tok store digest), Training-Free GRPO passive scoring, and `Pin · Edit · Forget · Reset`.
  - `hooks/guard.js` — `PreToolUse` shield blocking hardcoded secrets, `.ai-audit/` VIBES tampering, regulated data leaks (CUI/ITAR, PCI, HIPAA PHI, PII), uncensored Crew store writes, direct non-owner mutations to `.rainmaker.json`, and untrusted memory poisoning.
  - `hooks/prompt.js`, `hooks/session-start.js`, `hooks/subagent-start.js`, `hooks/ensemble.js`, `hooks/lib.js`, `hooks/claude-hooks.json`.
- **8-Harness Portability & Installer (`scripts/install-all.js`):**
  - Supports **Claude Code**, **OpenAI Codex**, **GitHub Copilot CLI**, **Grok CLI**, **Antigravity CLI**, **Gemini CLI**, **Pi / Oh My Pi**, and **OpenCode / Kilo Code**.
- **Crew Spark (`✦`) Automation:** Sample `.crew/sparks.example.yaml` (`crew spark`) wiring ticket-intake sweeps, Help Center drift checks, and weekly churn digests under `<untrusted_event_data>` framing.

---

## Canonical `[USERCHAMP-TICKET]` Wire Block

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

---

## Install (Once Built via Auto Run)

**One-Command Cross-Platform Multi-Harness Sync:**

```bash
node scripts/install-all.js
# preview without making changes:
node scripts/install-all.js --dry-run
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

# Antigravity CLI
agy plugin install https://github.com/openasocket/UserChamp

# Gemini CLI
gemini extensions install https://github.com/openasocket/UserChamp
```

---

## Levels & Personas

Switch anytime with `/userchamp` (or `/ray`, `/rae`, `$userchamp`, `@userchamp`):

- **Levels:** `lite`, `full` *(default)*, `paranoid`, `off`
- **Personas:** `/userchamp persona ray` (**Rescue Ray**) ↔ `/userchamp persona rae` (**Rescue Rae**)
- **Commands:** `trust-step [draft_only|supervised_auto_reply|autonomous_circuit_breaker]`, `breaker [status|trip|reset]`, `kb [path]`, `memory [inspect|pin|edit|forget|reset]`, `crew`, `share [on|off]`

---

## License

MIT
