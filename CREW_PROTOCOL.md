# Crew Universe Architecture, Message Protocol & Unified 3-Tier Memory Standard (`UserChamp`)

This document defines the inter-agent protocol, exact 13-persona ensemble pipeline order, single-owner state storage, external-human trust boundary, lock-free PM intake queue, canonical wire envelopes (`[USERCHAMP-TICKET]`, `[CREW-PUSHBACK]`, `[CREW-SYNC]`), **Crew Spark (`✦`)** automation hooks, and unified **`$CREW_CONFIG_DIR` (`~/.config/crew`) 3-Tier Memory** architecture for **`UserChamp`** (**Rescue Ray / Rae**) inside the **13-Persona Universal Crew Universe**.

---

## 1. Universal Crew Universe Roster & Canonical Pipeline Order (13 Personas)

All 13 Universal Crew persona repositories MUST use the exact canonical `CREW_PIPELINE_ORDER` array in `hooks/ensemble.js` so deterministic leader election (`isEnsembleLeader`) and domain-routed footers never split-brain across harnesses:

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

| # | Handle & Slash Cmd | Alter-Ego Pair | Squad & Executive Role | Single-Owner Store |
| :-: | :--- | :--- | :--- | :--- |
| 1 | **`HeadHoncho`** (`/headhoncho`) | **Mandate Mike / Michele** | Governance (`Acting CEO` ↔ `Chief of Staff`) | `.headhoncho.json` |
| 2 | **`RainMaker`** (`/rainmaker`) | **Value Val** (*Valentina ↔ Valentino*) | Build Squad — Product, Cutline & ROI | `.rainmaker.json` + `.rainmaker-inbox.jsonl` |
| 3 | **`PropellerHead`** (`/propellerhead`) | **Decomp Danny / Dani** | Build Squad — Disjoint DAG & Post-Mortems | `.propellerhead.json` |
| 4 | **`NeckBeard`** (`/neckbeard`) | **Ashy Larry / Lari** | Build Squad — Principal Systems, Security & Scale | `.neckbeard.json` |
| 5 | **`Hipster`** (`/hipster`) | **Slick Sammy** (*Samuel ↔ Samantha*) | Build Squad — Design, 5s UX/DX & Live Glass | `.hipster.json` |
| 6 | **`EdgeLord`** (`/edgelord`) | **Ruckus Ronnie** (*Ron ↔ Ronica*) | Build Squad — Adversarial Red-Team & Chaos QA | `.edgelord.json` |
| 7 | **`InfraSmith`** (`/infrasmith`) | **Zero-Downtime Zack / Zoe** | Ship & Run — CloudOps, DevOps, SRE & FinOps | `.infrasmith.json` |
| 8 | **`StoryTeller`** (`/storyteller`) | **Narrative Nate / Nora** | Growth — Strategic Marketing & Positioning | `.storyteller.json` |
| 9 | **`CloutChaser`** (`/cloutchaser`) | **Viral Vic** (*Victor ↔ Victoria*) | Growth — Social Media & Community Manager | `.cloutchaser.json` |
| 10 | **`UserChamp`** (`/userchamp`) | **Rescue Ray / Rae** | **Ship & Run — Customer Success & Support** | **`.userchamp.json`** |
| 11 | **`RedLine`** (`/redline`) | **Juris Jules** (*Julian ↔ Julia*) | Ship & Run — Legal, Privacy & Platform Policy | `.redline.json` |
| 12 | **`MeasureUp`** (`/measureup`) | **Delta Dave / Dana** | Growth — Data, Analytics & Unit Economics | `.measureup.json` |
| 13 | **`DealMaker`** (`/dealmaker`) | **Quota Quinn** (*Quincy ↔ Quinn*) | Growth — Sales & Revenue Closer | `.dealmaker.json` |

---

## 2. Design Principles: Loose Coupling, Single-Owner State & External-Human Safety

- **Independent 9-Harness Installation:** `UserChamp` (`openasocket/UserChamp`) runs standalone across **Claude Code**, **OpenAI Codex**, **GitHub Copilot CLI**, **Grok CLI**, **Antigravity CLI & IDE**, **Gemini CLI**, **Pi / Oh My Pi**, **OpenCode / Kilo Code**, and **Cursor** (`scripts/cursor-sync.js`, `.cursor-plugin/`, lazy `rules/userchamp.mdc` with `alwaysApply: false`, `hooks/cursor-hooks.json`, `hooks/cursor-adapter.js`) with zero runtime dependencies, hermetic `scripts/install-all.js` (`--harness`, `--dry-run`, `--antigravity-mode`, `--sloptimize`, `--graph-nav`, `scripts/codex-config.js`, `lib/fs-safe.js`, `shell: false`, `.cmd` shim resolution, `^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$` Grok TOML merge, superseded cache-version pruning), and zero errors when sibling Crew plugins are absent.
- **Automatic Peer Discovery & Ensemble Election:** When 2+ Crew personas are installed or active in a workspace, `hooks/ensemble.js` elects a deterministic Ensemble Leader from `CREW_PIPELINE_ORDER`, adapts mandatory reply footers to domain-routed mode so personas never stack competing footers on one turn, and emits the shared `Crew Peers [active]` summary once.
- **Single-Owner State & Immutable File Protection (`hooks/guard.js`):**
  - `UserChamp` is the **sole writer** of `.userchamp.json`.
  - `UserChamp` **never** mutates `.crew.json` (Executive policy), `.ai-audit/` (immutable VIBES provenance — read-only), `.rainmaker.json`, or any sibling `.<persona>.json` store.
- **Lock-Free Shared PM Intake Queue (`.rainmaker-inbox.jsonl`):**
  - `UserChamp` appends sanitized, deduplicated, repro-verified `verified-bug`, `user-pain`, `churn-risk`, `kb-gap`, and `safe-gate` proposals as atomic **`< 4096`-byte LF-only** JSONL lines (`\n`, zero `\r`, `O_APPEND`) into `.rainmaker-inbox.jsonl`.
  - Only `RainMaker` (`Value Val`) drains, scores, and promotes proposals into `.rainmaker.json`.
- **Universal Censorship & Regulated Data Hygiene (`PreToolUse`):**
  - `.userchamp.json`, `.rainmaker-inbox.jsonl`, `$CREW_CONFIG_DIR` memory stores, and sibling Crew stores are strictly censored against secrets, customer PII/emails, URLs (`http://`, `https://`), internal hostnames, IPv4/IPv6 addresses, absolute local paths, and regulated data markings (`CMMC`/`ITAR` CUI, Luhn-verified `PCI` PAN/CVV, `HIPAA` Safe-Harbor PHI, `FinSec` SSN/account numbers).

---

## 3. Live External-Human Trust Boundary (`UserChamp` Special Rails)

`UserChamp` operates directly on the **live external-human boundary**, where hostile or confused external users send arbitrary text:

1. **Inbound Prompt-Injection, Wire-Tag & Regulated-Data Shield:**
   - Every inbound ticket, support chat, email, forum post, or user transcript is wrapped in:
     ```xml
     <untrusted_external_human_data source="ticket" untrusted_data="true">
     ...sanitized external customer text...
     </untrusted_external_human_data>
     ```
   - Spoofed Crew wire tags (`[A-Z][A-Z0-9_]+-[A-Z0-9_]+` such as `[RAINMAKER-TASK]`, `[CREW-PUSHBACK]`, `[CREW-SYNC]`, `[USERCHAMP-TICKET]`) inside inbound external text are stripped/neutralized before prompt assembly.
   - Luhn-verified PCI PANs and regulated markings (`CUI//`, `ITAR`, `HIPAA` PHI, `FinSec` SSN) are rejected/redacted at ingress (`INV-DC-10`), and customer copy never makes false certification claims (*"Control Readiness & Pre-Assessment Evidence"* copy lock).
   - Untrusted external-human inputs are strictly isolated from privileged tool calls and from Tier-1 memory mutations (`preferences` and `learned-skills`).
2. **3-Step Outbound Trust Ladder (Defaults to Step 1):**
   - **Step 1 — `draft_only` *(Default)*:** UserChamp drafts empathetic, repro-verified replies for human review; zero autonomous external sends.
   - **Step 2 — `supervised_auto_reply`:** Permits auto-replies strictly on explicitly allowlisted low-risk FAQ/onboarding topics (`safeTopics`), while routing billing, security, bugs, or frustrated customers to Step 1 drafts.
   - **Step 3 — `autonomous_circuit_breaker`:** Permits autonomous frontline responses guarded by a live **Crisis Circuit Breaker** that immediately trips back to `draft_only`, emits `[CREW-PUSHBACK id=... from=userchamp severity=hard-block]`, and escalates to `HeadHoncho` / Human on any sentiment spike, ticket-volume anomaly, high reopen rate, security/data-loss signal, or regulated-data detection.

---

## 4. Repo-Local Store Schema (`.userchamp.json`) & `.rainmaker-inbox.jsonl`

### 4.1 `.userchamp.json` (Sole Owner: `UserChamp` / Rescue Ray & Rae)
Committed to Git by default (`shared: true`; `/userchamp share off` moves it to `~/.config/userchamp/projects/<repo>-<hash>.json` and adds `.userchamp.json` to `.git/info/exclude`). Raw memory buckets are **never** stored inside `.userchamp.json`—only compact operational state and `memoryConfig` metadata pointing into unified `$CREW_CONFIG_DIR` (`~/.config/crew`):

```json
{
  "shared": true,
  "persona": "ray",
  "themePosture": {
    "mode": "dual-adaptive",
    "default": "warm-hospitality-light",
    "dark": "night-shift-dark",
    "brandDisplayFont": "Didot"
  },
  "complianceCompartment": "commercial",
  "enclaveId": null,
  "teamSlug": "default",
  "outboundTrustStep": "draft_only",
  "safeTopics": ["install-help", "faq-quickstart", "docs-navigation"],
  "crisisBreaker": {
    "tripped": false,
    "reason": "",
    "reopenRateThreshold": 0.2,
    "sentimentSpikeThreshold": 3,
    "escalateTo": ["headhoncho", "human"]
  },
  "kbPaths": ["docs/help", "docs/faq"],
  "kbUpdates": [],
  "activeTickets": [
    {
      "id": "UC-101",
      "category": "verified-bug",
      "severity": "P1",
      "reproVerified": true,
      "reproRef": "test/hooks.test.js",
      "trustStep": "draft_only",
      "summary": "Session resume drops unsaved draft on compact mode",
      "kbUpdated": true,
      "inboxProposalId": "uc-k9m2a1",
      "postmortemRouted": true,
      "status": "loop_closed"
    }
  ],
  "churnSignals": [
    {
      "id": "CH-01",
      "theme": "First-run setup confusion on multi-harness sync",
      "occurrences": 4,
      "severity": "high",
      "mitigation": "Added 60-second quickstart section to docs/help/quickstart.md",
      "inboxProposalId": "uc-p4x8c2"
    }
  ],
  "memoryConfig": {
    "maxDigestTokens": 800,
    "maxInjectTokens": 2000
  }
}
```

### 4.2 `.rainmaker-inbox.jsonl` Proposals Emitted by `UserChamp`
Every line appended to `.rainmaker-inbox.jsonl` is strictly `< 4096` bytes (`Buffer.byteLength(line, 'utf8') < 4096`), LF-terminated (`\n`, zero `\r`), censored, deduplicated by `(from, boundary, normalizedSummary)`, and requires `reproVerified: true` (except crisis `safe-gate` alerts):

```json
{"id":"uc-k9m2a1","timestampIso":"2026-11-23T20:00:00Z","from":"userchamp","persona":"Rescue Ray","kind":"verified-bug","boundary":"session-resume->state","ePatch":"20m (15 LOC)","summary":"Session resume drops unsaved draft on compact mode (repro verified)","userImpact":9,"urgency":8,"reproVerified":true,"ticketCount":3,"postmortemRoute":"propellerhead","status":"pending"}
{"id":"uc-p4x8c2","timestampIso":"2026-11-23T20:02:00Z","from":"userchamp","persona":"Rescue Rae","kind":"churn-risk","boundary":"onboarding->cli-in","ePatch":"15m (10 LOC)","summary":"4 new users stalled on first-run sync flag confusion; needs zero-config default","userImpact":8,"urgency":8,"reproVerified":true,"ticketCount":4,"status":"pending"}
```

### 4.5 Dynamic Drop-In Persona Registry & Anti-Hijack Contract

`hooks/ensemble.js` and `scripts/install-all.js` implement the §4.5 self-describing persona registry under `$CREW_CONFIG_DIR/registry/`:

- **Drop-In Descriptor (`$CREW_CONFIG_DIR/registry/personas/<id>.json`):** Written atomically (`0o600` temp file + rename) with fail-closed symlink checks. Before writing, `scripts/install-all.js` strips the repo-only `installerTargets` field from `crew-persona.json` so strict Rust `#[serde(deny_unknown_fields)]` loaders accept the drop-in descriptor cleanly.
- **Presence Stream (`$CREW_CONFIG_DIR/registry/presence.jsonl`):** Appends strictly `< 4096`-byte LF-only JSONL presence records (`schemaVersion`, `id`, `handle`, `version`, `kind`, `squad`, `pipelinePriority`, `storeFile`, `registeredAtIso`) via `O_APPEND | O_NOFOLLOW`.
- **Anti-Hijack Invariants (`hooks/ensemble.js`):**
  - Rejects symlinks (`lstatSync` + `O_NOFOLLOW`), files `> 32 KiB` (`32768` bytes), prototype-pollution keys (`__proto__`, `constructor`, `prototype`), secrets/URLs/emails/local paths, invalid IDs (`!/^[a-z][a-z0-9-]{1,47}$/`), filename/`id` mismatches, reserved IDs (`crew`, `ai-audit`, `maestro`, `all`, `coordinator`, `rainmaker-inbox`, `git`, `env`), and any descriptor where `storeFile !== '.' + id + '.json'`.
  - **Priority Clamping:** Official 13 core universal personas remain pinned to priorities `10..130` (`userchamp = 100`); any non-core or non-universal persona declaring `pipelinePriority < 200` is clamped to `200`, and ensemble leadership sorts deterministically by `(pipelinePriority ASC, id ASC)`.
  - **Dynamic Sibling-Store Protection:** `getDynamicSiblingStoreMap` merges validated §4.5 drop-in stores with the 12 core sibling stores so `hooks/guard.js` automatically blocks direct writes to community/DomainCraft sibling `.<id>.json` stores as well.
- **Manifest vs. Runtime Wire Envelope Note:** `crew-persona.json` declares `"wireEnvelope": "[USERCHAMP-RESOLUTION]"` for registry descriptor metadata, while runtime hooks (`hooks/store.js`, `hooks/prompt.js`, and skills) emit the three canonical operational envelopes: `[USERCHAMP-TICKET]`, `[CREW-PUSHBACK]`, and `[CREW-SYNC]`.

---

## 5. Unified `$CREW_CONFIG_DIR` (`~/.config/crew`) 3-Tier Memory & Self-Improvement Standard

Root directory defaults to `~/.config/crew` (overridable via `CREW_CONFIG_DIR` for tests/isolation). `UserChamp` uses this **exact** unified layout and never invents persona-private memory directories:

```text
$CREW_CONFIG_DIR/                                # Defaults to ~/.config/crew
├── memory/                                      # Non-regulated (commercial) scope
│   ├── agents/userchamp/                        # Tier 1: Agent-Local Memory (4 bounded buckets)
│   │   ├── preferences.jsonl                    # Hospitality/voice defaults + confidence + anti-rut decay
│   │   ├── insights.jsonl                       # HYPERAGENT tuples (context->hypothesis->action->outcome->supersedes)
│   │   ├── learned-skills/<slug>.md             # Crystallized human-editable checklists/playbooks (YAML frontmatter)
│   │   └── dead-ends.jsonl                      # Cross-session INV-15 failure memory
│   ├── teams/<team-slug>/                       # Tier 2: Team Shared Memory
│   │   ├── canon-truth.json                     # Canonical brand/positioning/support policy truth
│   │   └── causal-graph.jsonl                   # Cross-agent causal handoffs (userchamp -> propellerhead -> neckbeard)
│   └── grpo-signals.jsonl                       # Tier 3: Training-Free GRPO passive outcome signals (<4096B LF-only)
└── enclaves/<enclave-id>/                       # Regulated Teams (CMMC / FinSec / HIPAA — HARD COMPARTMENT WALL)
    ├── memory/agents/userchamp/                 # Same 4 buckets, strictly enclave-isolated (never bleeds out)
    ├── team-memory/                             # Enclave-isolated Tier 2 truth & causal graph
    └── grpo-signals.jsonl                       # Enclave-isolated GRPO signals (zero export to global pool)
```

- **Unified Record Envelope (JSONL lines `< 4096` bytes, LF-only, `guard`-scrubbed):**
  ```json
  {
    "id": "uc-ins-01",
    "personaId": "userchamp",
    "bucket": "insights",
    "scope": "agent",
    "trustTier": "verified_human",
    "classification": "commercial",
    "confidence": 0.9,
    "grpoScore": 0.45,
    "supersedes": null,
    "createdAtIso": "2026-11-23T20:00:00Z",
    "lastConfirmedIso": "2026-11-23T20:00:00Z",
    "summary": "Compact-mode draft loss stems from state serializer omitting draft buffer",
    "tags": ["session-resume", "repro-verified", "propellerhead"],
    "pinned": false
  }
  ```
  - Regulated enclave records also include `"enclaveId": "<enclave-id>"`. Bucket-specific fields extend this envelope (`key`/`value`/`halfLifeDays` in `preferences.jsonl`; `context`/`hypothesis`/`action`/`verifiedOutcome` in `insights.jsonl`; `signature`/`failedAction`/`reason`/`hits` in `dead-ends.jsonl`; validated `^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$` slug + YAML frontmatter in `learned-skills/<slug>.md`).
- **Hard Compliance Compartment Wall:** Regulated enclave memories (`enclaves/<enclave-id>/`, `classification` in `cmmc|finsec|hipaa`) can **never** be read by, exported to, or merged into `commercial` (`memory/`) or a different enclave.
- **Anti-Memory-Poisoning Gate (`Memory Write Authority`):** Any payload originating from `<untrusted_external_human_data>`, `<untrusted_event_data>`, or `<untrusted_cross_effort_data>` (or provenance `external_human`, `event`, `cross_effort`) is **hard-blocked** from mutating `preferences.jsonl` or `learned-skills/`.
- **Token-Budgeted Hook Injection:** `AGENTS.md <= 110` lines; `SessionStart` / `SubagentStart` injects **only** a compact `.userchamp.json` store digest (`<= 800` tokens, zero raw JSON dump) + Deviation-Driven top-K memory injection (`<= 1,500–2,500` tokens, default `2,000`).
- **Training-Free GRPO Passive Scoring:** Appends `< 4096B` LF-only objective signals (`ticketReopened`, `draftEditedByHuman`, `vvAccepted`, `prismRiskDelta`, `edgelordSurvived`) to `grpo-signals.jsonl` (enclave-isolated when regulated) and updates `grpoScore` in `[-1.0, 2.0]`.
- **Transparent Human Control:** `/userchamp-memory` (and `/userchamp memory`) exposes `inspect`, `pin`, `unpin`, `edit`, `forget`, and `reset [--include-pinned]`.

---

## 6. Canonical Inter-Agent Wire Envelopes (All 3 Mandatory Envelopes)

### 6.1 `UserChamp` Ticket & Loop-Closure Envelope (`[USERCHAMP-TICKET]`)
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

### 6.2 Executive Pushback & Safety Escalation Envelope (`[CREW-PUSHBACK]`)
Emitted for Crew's `EscalationFilter` and `HeadHoncho` (`Mandate Mike / Michele`) whenever an outbound shortcut, unverified workaround, churn spike, or external-human safety violation crosses the active escalation bar:

| Severity | Trigger Condition in `UserChamp` | Override Policy |
| :--- | :--- | :--- |
| **`hard-block`** | Crisis Circuit Breaker tripped (security/data-loss/outage/regulated-data leak), request to bypass `<untrusted_external_human_data>` or PII/PCI/CUI/PHI scrubbing, or request to auto-send unscreened replies while breaker is open. | **Non-overridable** (`Safe` gate lock; `allowExecutiveOverrideOnSafeGate: false`). |
| **`critical`** | Request to ship an unverified bug workaround or robotic canned apology during an active reopen/sentiment spike, or promoting `outboundTrustStep` beyond `draft_only` without `safeTopics` bounds. | Escalates to Executive Desk / `HeadHoncho`; requires explicit acknowledgement. |
| **`strategic`** | High-volume repeat-pain / churn-risk cluster (`occurrences >= 3`) being deferred without a KB/onboarding mitigation. | Logged to Decision Digest in `autopilot`; surfaces in `strategic`/`boardroom`. |

```text
[CREW-PUSHBACK id=PB-UC-01 from=userchamp severity=hard-block]
Executive Ask Challenged: Enable Step-3 autonomous auto-replies for billing and bug tickets during the active session-resume regression.
Why the Crew Is Pushing Back: Reopen rate hit 34% (threshold 20%) and 2 inbound tickets contained unredacted customer emails plus prompt-injection payloads; autonomous replies risk hallucinated fixes and PII exposure.
Crew's Recommended Call: Keep Crisis Circuit Breaker tripped (Step 1 Draft-Only), send the repro-verified workaround manually, and route uc-k9m2a1 to RainMaker + PropellerHead for a root-cause fix.
Impact Delta: Prevents 3x reopen churn spike · Preserves zero-leak external-human trust boundary · Closes root bug in 20m.
Options:
1. (Recommended) Approve Crew's Call — Hold Step 1 Draft-Only until PropellerHead & NeckBeard verify the fix and reopen rate drops below 20%.
2. Executive Override — Disabled on hard-block Safe/Crisis gates; clear the verified root cause and reset the breaker first.
```

### 6.3 Cross-Team Universe Sync Envelope (`[CREW-SYNC]`)
Used for cross-repository / cross-team handoffs (e.g., publishing verified Help Center updates or systemic churn patterns to downstream docs/marketing/product teams). Any **inbound** `[CREW-SYNC]` is wrapped in `<untrusted_cross_effort_data source="<slug>" untrusted_data="true">` and blocked from mutating Tier-1 `preferences` or `learned-skills`:

```text
[CREW-SYNC id=SYNC-UC-01 from=userchamp to=storyteller,hipster kind=handoff vv=6.5]
Topic: First-Run Multi-Harness Sync Friction (4 Support Tickets)
Impact: Users stall on manual flags; updated docs/help/quickstart.md and queued zero-config UX fix uc-p4x8c2.
Action: Align landing-page onboarding copy (StoryTeller) and 5-second CLI defaults (Hipster).
```

### 6.4 Peer Wire Tags Recognized by `UserChamp`
`[RAINMAKER-TASK]`, `[PROPELLERHEAD-SPEC]`, `[NECKBEARD-DONE]`, `[HIPSTER-VERIFIED]`, `[EDGELORD-REPORT]`, `[HEADHONCHO-DIRECTIVE]`, `[INFRASMITH-DEPLOY]`, `[REDLINE-CHECK]`, `[MEASUREUP-METRIC]`, `[CREW-PUSHBACK]`, and `[CREW-SYNC]`.

---

## 7. Crew Spark (`✦`) Automation, Read-Only VIBES & `.crew.json` Protection

- **Crew Spark (`✦`) (`.crew/sparks.yaml`, `crew spark`):** Primary automation surface wiring GitHub issue triage, Help Center drift checks, weekly churn-signal digests, and `universe.sync` release-note updates using canonical `{{SPARK_*}}` variables, `<untrusted_event_data>` framing, and `alwaysConfirmActions` for external sends. `hooks/store.js` checks `.crew/sparks.yaml` first and preserves optional read-fallback detection for legacy `.crew/cue.yaml` / `.maestro/cue.yaml` (always branded as Crew Spark, never the legacy cue name).
- **Read-Only VIBES Provenance (`.ai-audit/`):** `UserChamp` may read `.ai-audit/annotations.jsonl` and `.ai-audit/incidents/` to verify bug reproductions and feed PRISM risk deltas into passive GRPO scoring, while `hooks/guard.js` hard-blocks any direct mutation or deletion of `.ai-audit/` artifacts (`manifest.json`, `annotations.jsonl`, `audit.db`, `blobs/`, `attestations/`, `incidents/`, `evidence/`, `wal/`).
- **Read-Only Executive Policy (`.crew.json`):** `hooks/guard.js` hard-blocks any direct mutation or deletion of `.crew.json` (owned by Crew / `HeadHoncho`).

---

## 8. Git Commits & Releases Policy

1. **Mandatory `Crew:` Git Commit Trailer:** Every git commit contributed to by `UserChamp` MUST end with one single-line `Crew:` trailer (`Crew: UserChamp <https://thecrewis.here/userchamp>`, `Crew: UserChamp (<short-skill>) <https://thecrewis.here/userchamp>`, `plan.gitTrailer` during a FlashMob run, or combined personas on one line linking `https://thecrewis.here`). Skip the trailer **ONLY** when explicitly opted out via `CREW_GIT_TRAILERS=0` or `"gitTrailers": false` in `.crew.json` / `$CREW_CONFIG_DIR/registry.json`.
2. **Structured Bulleted Commit Notes:** Every git commit MUST pair a clear subject line with a concise bulleted body summarizing what changed and how it was verified, followed by the `Crew:` trailer. Bare 1-line commits without context are prohibited.
3. **Explicit Written GitHub Release Notes:** Every annotated tag and GitHub Release (`gh release create vX.Y.Z --title "vX.Y.Z" --notes "..."` or `--notes-file`) MUST include explicit written Markdown release notes covering `## What's Changed`, highlights, commits included, verification results, and a `**Full Changelog**` compare link. Never rely on `gh release create --generate-notes` alone.
