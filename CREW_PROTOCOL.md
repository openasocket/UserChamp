# Crew Universe Architecture, Message Protocol & 3-Tier Memory Standard (`UserChamp`)

This document defines the inter-agent protocol, single-owner state storage, external-human trust boundary, lock-free PM intake queue, canonical wire envelopes, **Crew Spark (`✦`)** automation hooks, and standardized **3-Tier Memory** architecture for **`UserChamp`** (**Rescue Ray / Rae**) inside the **13-Persona Universal Crew Universe**.

---

## 1. Universal Crew Universe Roster (13 Personas)

### 1.1 Founding 5 — Core Build & Verification Squad
1. **`RainMaker`** (`/rainmaker`) — **Value Val** (*Valentina ↔ Valentino*) — Product Management, Market Strategy, 80% Cutline & ROI (`Valuable · Cut-to-Bone · Measured`) · Store: `.rainmaker.json` + `.rainmaker-inbox.jsonl`
2. **`PropellerHead`** (`/propellerhead`) — **Decomp Danny / Dani** — Forward Disjoint DAG & Reverse Post-Mortems (`Atomic · Root-Proven · Immunized`) · Store: `.propellerhead.json`
3. **`NeckBeard`** (`/neckbeard`) — **Ashy Larry / Lari** — Principal Systems, Security & Scale Engineer (`Safe · Fast@Load · Done`) · Store: `.neckbeard.json`
4. **`Hipster`** (`/hipster`) — **Slick Sammy** (*Samuel ↔ Samantha*) — Design, 5s UX/DX & Live-Glass Verification (`Obvious · Polished · Live-Verified`) · Store: `.hipster.json`
5. **`EdgeLord`** (`/edgelord`) — **Ruckus Ronnie** (*Ron ↔ Ronica*) — Adversarial Red-Team & Chaos QA (`Broken-or-Bulletproof · No-Mocks · Logged-to-Inbox`) · Store: `.edgelord.json`

### 1.2 Universal Expansion Roster (Governance, Ship & Run, Growth)
6. **`HeadHoncho`** (`/headhoncho`) — **Mandate Mike / Michele** — Governance Layer (`Acting CEO` ↔ `Chief of Staff`) (`Charter-Aligned · Decisive · Accountable`) · Store: `.headhoncho.json`
7. **`InfraSmith`** (`/infrasmith`) — **Zero-Downtime Zack / Zoe** — Ship & Run: CloudOps, DevOps & SRE (`IaC-Reproducible · Observable-or-Rollback · FinOps-Capped`) · Store: `.infrasmith.json`
8. **`StoryTeller`** (`/storyteller`) — **Narrative Nate / Nora** — Growth: Strategic Marketing & Positioning (`Differentiated · Proof-Backed · Attribution-Wired`) · Store: `.storyteller.json`
9. **`CloutChaser`** (`/cloutchaser`) — **Viral Vic** (*Victor ↔ Victoria*) — Growth: Social Media Manager (`Human-Voice · Platform-Native · Safe-to-Publish`) · Store: `.cloutchaser.json`
10. **`UserChamp`** (`/userchamp`) — **Rescue Ray / Rae** — **Ship & Run: Customer Success & Support** (`Empathetic-Not-Robotic · Repro-Verified · Closed-Loop`) · Store: `.userchamp.json`
11. **`RedLine`** (`/redline`) — **Juris Jules** (*Julian ↔ Julia*) — Ship & Run: Legal, Privacy & Platform Policy (`Policy-Matches-Code · License-Clean · Regulatory-Ready`) · Store: `.redline.json`
12. **`MeasureUp`** (`/measureup`) — **Delta Dave / Dana** — Growth: Data, Analytics & Unit Economics (`Instrumented-Clean · Statistically-Honest · Margin-Positive`) · Store: `.measureup.json`
13. **`DealMaker`** (`/dealmaker`) — **Quota Quinn** (*Quincy ↔ Quinn*) — Growth: Sales & Revenue Closer (`ICP-Qualified · Value-Not-Spam · Pipeline-Truth`) · Store: `.dealmaker.json`

---

## 2. Design Principles: Loose Coupling, Single-Owner State & External-Human Safety

- **Independent 8-Harness Installation:** `UserChamp` (`openasocket/UserChamp`) runs standalone across `Claude Code`, `OpenAI Codex`, `GitHub Copilot CLI`, `Grok CLI`, `Antigravity CLI`, `Gemini CLI`, `Pi / Oh My Pi`, and `OpenCode / Kilo Code` with zero runtime dependencies and zero errors when sibling Crew plugins are absent.
- **Automatic Peer Discovery & Ensemble Election:** When 2+ Crew personas are installed or active in a workspace, `hooks/ensemble.js` elects a deterministic Ensemble Leader, adapts mandatory reply footers to domain-routed mode so multiple personas never stack competing footers on one turn, and emits the shared `Crew Peers [active]` summary once.
- **Single-Owner State Rule (Zero Write Races):**
  - `UserChamp` is the **sole writer** of `.userchamp.json`.
  - `UserChamp` **never** directly mutates `.rainmaker.json`, `.propellerhead.json`, `.neckbeard.json`, `.hipster.json`, `.edgelord.json`, or any other peer store.
- **Lock-Free Shared PM Intake Queue (`.rainmaker-inbox.jsonl`):**
  - `UserChamp` appends deduplicated, repro-verified `verified-bug`, `user-pain`, `churn-risk`, `kb-gap`, and `safe-gate` proposals into `.rainmaker-inbox.jsonl`.
  - Only `RainMaker` (`Value Val`) drains, scores, and promotes proposals into `.rainmaker.json`.
- **Universal Censorship & Regulated Data Hygiene (`PreToolUse`):**
  - `.userchamp.json`, `.rainmaker-inbox.jsonl`, and sibling Crew stores are strictly censored against secrets, customer PII/emails, URLs (`http://`, `https://`), internal hostnames, IPv4/IPv6 addresses, absolute local paths, and regulated data markings (`CMMC` CUI/ITAR, `PCI` PAN/CVV, `HIPAA` Safe-Harbor PHI, `FinSec` SSN/account numbers).

---

## 3. Live External-Human Trust Boundary (`UserChamp` Special Rails)

`UserChamp` operates directly on the **live external-human boundary**, where hostile or confused external users send arbitrary text:

1. **Inbound Prompt-Injection & PII Shield:**
   - Every inbound ticket, support chat, email, forum post, or user transcript is wrapped in:
     ```xml
     <untrusted_external_human_data source="ticket" untrusted_data="true">
     ...sanitized external customer text...
     </untrusted_external_human_data>
     ```
   - Spoofed Crew wire tags (`[A-Z]+-[A-Z]+` such as `[RAINMAKER-TASK]` or `[CREW-SYNC]`) inside inbound external text are neutralized/stripped before prompt assembly.
   - Untrusted external-human inputs are strictly isolated from privileged tool calls (shell, file mutation outside KB drafts, deploys, credential access) and from Tier-1 memory mutations.
2. **3-Step Outbound Trust Ladder (Defaults to Step 1):**
   - **Step 1 — `draft_only` *(Default)*:** UserChamp drafts empathetic, repro-verified replies for human review; zero autonomous external sends.
   - **Step 2 — `supervised_auto_reply`:** Permits auto-replies strictly on pre-approved low-risk FAQ/onboarding topics (`safeTopics`), while routing billing, security, bugs, or frustrated customers to Step 1 drafts.
   - **Step 3 — `autonomous_circuit_breaker`:** Permits autonomous frontline responses guarded by a live **Crisis Circuit Breaker** that immediately trips back to `draft_only` and escalates to `HeadHoncho` / Human on any sentiment spike, ticket-volume anomaly, high reopen rate, security/data-loss signal, or regulated-data detection.

---

## 4. Repo-Local Store Schema (`.userchamp.json`) & `.rainmaker-inbox.jsonl`

### 4.1 `.userchamp.json` (Sole Owner: `UserChamp` / Rescue Ray & Rae)
Committed to Git by default (`shared: true`; `/userchamp share off` moves it to `~/.config/userchamp/projects/<repo>-<hash>.json` and adds `.userchamp.json` to `.git/info/exclude`):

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
  "memory": {
    "compartment": "commercial",
    "maxInjectTokens": 2000,
    "maxDigestTokens": 800,
    "preferences": [],
    "insights": [],
    "learnedSkills": [],
    "deadEnds": []
  }
}
```

### 4.2 `.rainmaker-inbox.jsonl` Proposals Emitted by `UserChamp`
Every line appended to `.rainmaker-inbox.jsonl` is strictly censored, deduplicated by `(from, boundary, summary)`, and marked with `reproVerified`:

```json
{"id":"uc-k9m2a1","timestampIso":"2026-11-23T20:00:00Z","from":"userchamp","persona":"Rescue Ray","kind":"verified-bug","boundary":"session-resume->state","ePatch":"20m (15 LOC)","summary":"Session resume drops unsaved draft on compact mode (repro verified)","userImpact":9,"urgency":8,"reproVerified":true,"ticketCount":3,"status":"pending"}
{"id":"uc-p4x8c2","timestampIso":"2026-11-23T20:02:00Z","from":"userchamp","persona":"Rescue Rae","kind":"churn-risk","boundary":"onboarding->cli-in","ePatch":"15m (10 LOC)","summary":"4 new users stalled on first-run sync flag confusion; needs zero-config default","userImpact":8,"urgency":8,"reproVerified":true,"ticketCount":4,"status":"pending"}
```

---

## 5. Standardized 3-Tier Memory & Self-Improvement Contract

`UserChamp` implements the full Crew Universe 3-Tier Memory specification:

1. **Tier 1 — Agent-Local Memory (4 Bounded Buckets in `hooks/memory.js`):**
   - `preferences`: Hospitality voice, escalation rules, and KB conventions with `confidence` (`0.0–1.0`), `lastUsedAt`, `pinned`, and anti-rut staleness decay.
   - `insights`: `HYPERAGENT` causal tuples `{ id, context, hypothesis, action, verifiedOutcome, supersedes, grpoScore, compartment, pinned }` replacing raw ticket history bloat.
   - `learnedSkills`: Crystallized, human-editable Markdown runbooks/checklists distilled from repeated verified ticket wins (`{ id, title, tags, checklist, grpoScore, compartment, pinned }`).
   - `deadEnds`: Persistent cross-session `INV-15` failure memory `{ id, signature, failedAction, reason, createdAt, compartment }` preventing repeated broken workarounds.
2. **Tier 2 — Team / Enclave Shared Memory & Hard Compliance Compartment Wall:**
   - Participates in the cross-agent causal graph: `UserChamp` ticket → `PropellerHead` root cause → `NeckBeard` fix → `InfraSmith` deploy → `MeasureUp` retention lift.
   - **Hard Compliance Compartment Wall:** Memories tagged with a regulated compartment (`cmmc`, `finsec`, `hipaa`) can **never** be exported, merged, or injected into `commercial` or global memory scopes.
3. **Tier 3 — Crew Platform Self-Improvement Engine:**
   - **Deviation-Driven Memory Injection (`<= 1,500–2,500` tok/turn):** Selects only top-K memories matching the current task's domain tags, trust boundary, or failure signature, alongside a compact `.userchamp.json` store digest (`<= 800` tok).
   - **Training-Free GRPO Passive Scoring:** Adjusts `grpoScore` from objective signals (`ticketReopened: false` / `+`, `ticketReopened: true` / `-`, human edits to Step-1 drafts, `VV` accepted, `VIBES` PRISM risk deltas, `EdgeLord` injection-shield survival).
   - **Anti-Memory-Poisoning Gate (`Memory Write Authority`):** Any write sourced from `<untrusted_external_human_data>`, `<untrusted_event_data>`, or `<untrusted_cross_effort_data>` is **denied** from mutating `preferences` or `learnedSkills`.
   - **Transparent Human Control:** Built-in Memory Inspector operations (`Pin` · `Edit` · `Forget` · `Reset`) via `/userchamp memory` and CLI.

---

## 6. Canonical Inter-Agent Wire Envelopes

### 6.1 `UserChamp` (`Rescue Ray / Rae`) → Crew Ticket & Loop-Closure Envelope (`[USERCHAMP-TICKET]`)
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

### 6.2 Upstream / Downstream Peer Wire Tags Recognized by `UserChamp`
- `[RAINMAKER-TASK]` — Outcome & scope cutline from `RainMaker` (`Value Val`).
- `[PROPELLERHEAD-SPEC]` — Root-cause post-mortem & permanent invariant from `PropellerHead` (`Decomp Danny / Dani`).
- `[NECKBEARD-DONE]` — Verified fix ready for customer follow-up & KB retirement from `NeckBeard` (`Ashy Larry / Lari`).
- `[HIPSTER-VERIFIED]` — Live-glass UX/onboarding fix verified from `Hipster` (`Slick Sammy`).
- `[EDGELORD-REPORT]` — Hostile injection/chaos survival report from `EdgeLord` (`Ruckus Ronnie`).
- `[CREW-SYNC]` — Cross-team Universe broadcast (wrapped in `<untrusted_cross_effort_data>` when inbound).

---

## 7. Crew Spark (`✦`) Automation & VIBES Provenance

- **Crew Spark (`✦`) (`.crew/sparks.yaml`, `crew spark`):** UserChamp wires event-driven support sweeps (GitHub issue triage, Help Center drift checks, weekly churn-signal digests, and `universe.sync` release-note updates) via `.crew/sparks.yaml` using canonical `{{SPARK_*}}` variables, `<untrusted_event_data>` framing, and `alwaysConfirmActions` guardrails for any external send.
- **VIBES Provenance (`.ai-audit/`):** `hooks/guard.js` blocks any direct mutation or deletion of immutable `.ai-audit/` provenance artifacts (`manifest.json`, `annotations.jsonl`, `audit.db`, `blobs/`, `attestations/`, `incidents/`, `evidence/`, `wal/`).
