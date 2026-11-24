# UserChamp Build — Phase 4: 8-Harness Manifests, Native Adapters, Crew Spark Template & 1-Command Installer

Package `UserChamp` for all 8 AI agent harnesses (`Claude Code`, `OpenAI Codex`, `GitHub Copilot CLI`, `Grok CLI`, `Antigravity CLI`, `Gemini CLI`, `Pi / Oh My Pi`, `OpenCode / Kilo Code`), add an opt-in Crew Spark (`✦`) automation template, and build the cross-platform zero-dependency `scripts/install-all.js` installer.

<!-- MAESTRO:MODEL tier="medium" effort="medium" reason="Manifest creation, adapter wiring, and the cross-platform installer follow locked Crew patterns from RainMaker and require careful parity across all 8 harnesses." -->

- [ ] Create all static harness manifests sharing the exact `package.json` description pitch:
  - `plugin.json`: `{ "name": "userchamp", "description": "<exact pitch>", "skills": "./skills" }` (NO `hooks` key).
  - `gemini-extension.json`: `{ "name": "userchamp", "version": "0.1.0", "description": "<exact pitch>", "contextFileName": "AGENTS.md" }`.
  - `.claude-plugin/plugin.json`: includes `"name": "userchamp"`, `"version": "0.1.0"`, `"description": "<exact pitch>"`, `"author": { "name": "userchamp contributors" }`, `"keywords": ["customer-support", "customer-success", "triage", "help-center", "churn-prevention", "multi-agent-crew", "crew-spark", "vibes"]`, `"hooks": ["./hooks/claude-hooks.json"]`.
  - `.claude-plugin/marketplace.json`: marketplace descriptor for `openasocket/UserChamp` with matching top-level and `plugins[0]` descriptions.
  - `.codex-plugin/plugin.json`: `{ "name": "userchamp", "version": "0.1.0", "description": "<exact pitch>", "skills": "./skills/", "hooks": "./hooks/claude-hooks.json" }`.
  - `.github/plugin/plugin.json`: `{ "name": "userchamp", "version": "0.1.0", "description": "<exact pitch>", "skills": "./skills" }` (NO `hooks` key).
  - `.github/copilot-instructions.md`: concise GitHub Copilot instructions referencing `AGENTS.md`, the 3 Gates (`Empathetic-Not-Robotic`, `Repro-Verified`, `Closed-Loop`), `<untrusted_external_human_data>`, `Step 1: Draft-Only`, and `.userchamp.json`.
  - `.grok-plugin/marketplace.json`: `{ "name": "userchamp", "plugins": [{ "name": "userchamp", "description": "<exact pitch>", "source": "./skills", "category": "productivity" }] }`.
  - Confirm `hooks/hooks.json` does NOT exist (only `hooks/claude-hooks.json`) and validate every JSON file parses cleanly.

- [ ] Create native host adapters for OpenCode / Kilo Code and Pi / Oh My Pi, plus the opt-in Crew Spark (`✦`) template:
  - `.opencode/plugins/userchamp.mjs`: ESM plugin mirroring `RainMaker/.opencode/plugins/rainmaker.mjs` — loads all 6 bundled `UserChamp` skills, registers `/userchamp` command, and injects `formatEnsembleRules` + `formatStoreDigest` + Deviation-Driven top-K memories on `context`, `compaction`, and `experimental.chat.system.transform`.
  - `pi-extension/package.json` (`{ "type": "module" }`) and `pi-extension/index.js`: ESM extension mirroring `RainMaker/pi-extension/index.js` — renders a live TUI status strip (e.g. `● 🛟 userchamp(ray): FULL · draft_only`), registers `/userchamp`, `/ray`, `/rae`, and `/userchamp-triage|kb|churn|ticket|memory` commands with tab completion, and injects ruleset + digest + top-K memories on `before_agent_start`.
  - `.crew/sparks.example.yaml`: Self-documented **Crew Spark (`✦`)** automation example (`pipeline_name: userchamp-frontline`) demonstrating 3 safe subscriptions (`github.issue` frontline triage wrapped in `<untrusted_event_data>`, `file.changed` living Help Center drift check, and `time.scheduled` weekly churn-signal digest to `.rainmaker-inbox.jsonl`), using canonical `{{SPARK_*}}` variables, `alwaysConfirmActions: true`, and zero hardcoded secrets or local paths.
  - Verify ESM syntax on `.opencode/plugins/userchamp.mjs` and `pi-extension/index.js` with `node --check`.

- [ ] Implement `scripts/install-all.js` (executable cross-platform 8-harness installer & updater):
  - Mirrors `RainMaker/scripts/install-all.js` with `REPO_SLUG = 'openasocket/UserChamp'`, `REPO_URL = 'https://github.com/openasocket/UserChamp'`, `REPO_GIT_URL = 'https://github.com/openasocket/UserChamp.git'`, and `SYNC_ITEMS` listing all shipped UserChamp files/directories (`AGENTS.md`, `README.md`, `SPEC.md`, `CREW_PROTOCOL.md`, `LICENSE`, `package.json`, `plugin.json`, `gemini-extension.json`, `.claude-plugin`, `.codex-plugin`, `.github`, `.grok-plugin`, `.opencode`, `.crew`, `pi-extension`, `agents`, `skills`, `hooks`).
  - Auto-discovers and syncs all 8 harnesses (`Claude Code`, `OpenAI Codex`, `Grok CLI`, `Antigravity CLI`, `Gemini CLI`, `GitHub Copilot CLI`, `Pi / Oh My Pi`, `OpenCode / Kilo Code`) using safe argument arrays (`spawnSync` with `shell: isWinCmd` only for Windows `.cmd`/`.bat`), preserving sibling Crew plugins in `~/.grok/config.toml` via `mergeGrokEnabledPluginsToml(tomlContent, 'userchamp')`.
  - Supports `--dry-run` and `--json` flags, exports `{ findBinaryOnPath, mergeGrokEnabledPluginsToml, syncAllHarnesses, formatSyncReport }`.
  - Verify `node scripts/install-all.js --dry-run --json` exits 0 and emits valid JSON describing all 8 harnesses.
