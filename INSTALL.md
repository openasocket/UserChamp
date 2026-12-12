# Installing UserChamp (`Rescue Ray / Rae`)

UserChamp is a zero-dependency (`Node >=18`), cross-platform (macOS, Linux, Windows) plugin for **9 AI agent harnesses**. Every subprocess runs with `shell: false`, scrubbed child environments, safe Windows `.cmd` shim resolution, and fail-closed symlink checks.

---

## Quick Start (One-Command Cross-Platform Installer)

Run the auto-discovery installer from the repository root to sync every detected harness and register UserChamp in the unified Crew Registry:

```bash
node scripts/install-all.js
# or via npm scripts / package bin:
npm run sync
npm run install:all
npx userchamp-sync
```

Preview detected harnesses and planned actions without modifying any files or invoking harness CLIs:

```bash
node scripts/install-all.js --dry-run
node scripts/install-all.js --dry-run --json
```

Target specific harness(es) only (comma-separated or repeatable):

```bash
node scripts/install-all.js --harness claude,cursor
node scripts/install-all.js --harness antigravity --harness codex
```

---

## Installer CLI Flags (`scripts/install-all.js`)

| Flag | Values / Default | Description |
|---|---|---|
| `--harness <id[,id...]>` / `--harnesses` | CSV or repeatable; default: all 9 detected harnesses | Target only specific harness IDs: `claude`, `codex`, `copilot`, `grok`, `antigravity`, `gemini`, `pi`, `opencode`, `cursor`. Also accepts `--harness=claude,cursor`. |
| `--dry-run` | boolean (default: `false`) | Plan the sync without writing files or running harness CLIs. |
| `--json` | boolean (default: `false`) | Emit a machine-readable JSON sync report to stdout. |
| `--no-pull` | boolean | Skip remote pull (accepted for Crew installer parity). |
| `--antigravity-mode=<skills\|agents>` | `skills` *(default, 1x)* or `agents` *(4x)* | Controls Antigravity plugin delegation mode. Aliases: `1x`/`skill`/`off`/`disabled`/`false`/`0` -> `skills`; `4x`/`agent`/`custom`/`on`/`enabled`/`true`/`1` -> `agents`. |
| `--antigravity-skills` | alias | Alias for `--antigravity-mode=skills` (1x default). |
| `--antigravity-agents` | alias | Alias for `--antigravity-mode=agents` (4x custom agents). |
| `--sloptimize[=auto\|enabled\|disabled]` | `auto` *(default)*, `enabled`, `disabled` | Configure SlopTimize (`st`) token-savings policy. Persists `toolingIntegration` to `${XDG_CONFIG_HOME:-~/.config}/userchamp/config.json` (read-only fallback from `$CREW_CONFIG_DIR/registry.json`, which `install-all.js` never writes). Bare `--sloptimize` sets `enabled`. |
| `--no-sloptimize` | alias | Alias for `--sloptimize=disabled`. |
| `--graph-nav[=auto\|enabled\|disabled]` | `auto` *(default)*, `enabled`, `disabled` | Configure `crew-graph` code-graph navigation policy. Persists `toolingIntegration` to `${XDG_CONFIG_HOME:-~/.config}/userchamp/config.json` (read-only fallback from `$CREW_CONFIG_DIR/registry.json`, which `install-all.js` never writes). Bare `--graph-nav` sets `enabled`. |
| `--no-graph-nav` | alias | Alias for `--graph-nav=disabled`. |
| `-h`, `--help` | boolean | Print CLI usage help and exit `0`. |

### Skill Scoping & Antigravity 1x Skills Mode

- **Plugin-scoped skills by default:** UserChamp's installer keeps skills scoped inside each harness's plugin directory rather than scattering duplicate standalone copies (Cursor additionally mirrors `skills/`, `agents/`, and `rules/` into its native `~/.cursor/` directories as required by Cursor discovery).
- **Antigravity 1x `skills` mode (default):** To avoid Antigravity CLI `>= 1.5.17`'s 4x custom-agent quota billing multiplier, `scripts/antigravity-mode.js` moves the installed plugin's `agents/` directory to `agents.disabled/`, strips `"agents"` from both `plugin.json` and `.cursor-plugin/plugin.json` inside `~/.gemini/config/plugins/userchamp` while keeping all `skills/` active, and upserts a fenced `<!-- crew-antigravity-1x:start -->` ... `<!-- crew-antigravity-1x:end -->` delegation rule into `~/.gemini/GEMINI.md`.
- **Reversible 4x rollback:** Re-run `node scripts/install-all.js --harness antigravity --antigravity-mode=agents` (or `--antigravity-agents`) anytime to restore `agents/` from `agents.disabled/` and remove the fenced rule block from `~/.gemini/GEMINI.md`.

---

## Supported Harnesses (All 9)

### 1. Claude Code (`claude`)

- **Manifests & Hooks:** `.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`, `hooks/claude-hooks.json`.
- **What the installer does:** Runs `claude plugin marketplace add/update` and `claude plugin update/install userchamp@userchamp`, syncs marketplace and versioned cache directories under `${CLAUDE_CONFIG_DIR:-~/.claude}/plugins/`, prunes superseded cache versions, and updates `known_marketplaces.json`, `installed_plugins.json`, and `settings.json` (`enabledPlugins` and `extraKnownMarketplaces`).
- **Standalone silent standby (`hooks/activation.js`):** Enforces **standalone silent standby** by default (0 bytes on `SessionStart`, ordinary prompts, generic/utility subagents, and `PreToolUse` guard until invoked via one-shot `/userchamp <prompt>`, `/userchamp on`, `/crew on`, or explicit env opt-in) across both Claude Code and Cursor.
- **Manual CLI install:**
  ```bash
  claude plugin marketplace add openasocket/UserChamp
  claude plugin install userchamp@userchamp
  ```

### 2. OpenAI Codex (`codex`)

- **Manifest & Config:** `.codex-plugin/plugin.json` (`skills: "./skills/"`; no dead `hooks` key), `scripts/codex-config.js`, and `${CODEX_HOME:-~/.codex}/config.toml`.
- **What the installer does:** Safely migrates legacy `features.multi_agent` keys via `scripts/codex-config.js` (using `codex app-server` TOML APIs rather than fragile regex edits), runs `codex plugin marketplace add` / `codex plugin add userchamp@userchamp`, syncs the versioned cache, prunes superseded versions and stale `plugin-install-*` siblings, and ensures `[marketplaces.userchamp]` and `[plugins."userchamp@userchamp"]` are enabled in `config.toml`.
- **Manual CLI install:**
  ```bash
  codex plugin marketplace add openasocket/UserChamp
  codex plugin add userchamp@userchamp
  ```

### 3. GitHub Copilot CLI (`copilot`)

- **Manifest & Instructions:** `.github/plugin/plugin.json` and `.github/copilot-instructions.md`.
- **What the installer does:** Runs `copilot plugin marketplace add openasocket/UserChamp`, then `copilot plugin update userchamp@userchamp` (falling back to `copilot plugin install userchamp@userchamp`) when `copilot` is on `PATH`, and mirrors the plugin tree into `~/.copilot/plugins/userchamp`.
- **Manual CLI install:**
  ```bash
  copilot plugin marketplace add openasocket/UserChamp
  copilot plugin install userchamp@userchamp
  ```

### 4. Grok CLI (`grok`)

- **Manifest & Config:** `.grok-plugin/marketplace.json` (`source: "./"`) and `~/.grok/config.toml`.
- **What the installer does:** Runs `grok plugin install openasocket/UserChamp --trust` when `grok` is on `PATH`, safely merges `"userchamp"` into `[plugins] enabled` in `~/.grok/config.toml` (validating IDs against `^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$`), syncs `~/.grok/installed-plugins/`, and prunes duplicate `userchamp-*` directories and stale `registry.json` entries.
- **Manual CLI install:**
  ```bash
  grok plugin install openasocket/UserChamp --trust
  ```

### 5. Antigravity CLI & IDE (`antigravity`)

- **Manifest:** Root `plugin.json` (`skills: "./skills"`, `agents: "./agents"`).
- **What the installer does:** Runs `agy plugin install https://github.com/openasocket/UserChamp` when `agy` is on `PATH`, syncs `~/.gemini/config/plugins/userchamp` with anti-hijack symlink checks, applies the selected mode (`skills` 1x default vs `agents` 4x) via `scripts/antigravity-mode.js`, and syncs the fenced 1x delegation rule in `~/.gemini/GEMINI.md`.
- **Manual CLI install:**
  ```bash
  agy plugin install https://github.com/openasocket/UserChamp
  ```

### 6. Gemini CLI (`gemini`)

- **Manifest:** `gemini-extension.json` (`contextFileName: "AGENTS.md"`).
- **What the installer does:** Detects `gemini` on `PATH` or an existing `~/.gemini/extensions` directory (requires `~/.gemini` to exist) and copies the extension into `~/.gemini/extensions/userchamp` directly without invoking the `gemini` binary.
- **Manual CLI install:**
  ```bash
  gemini extensions install https://github.com/openasocket/UserChamp
  ```

### 7. Pi / Oh My Pi (`pi`)

- **Entrypoint:** `pi-extension/index.js` (declared via `"pi"` in `package.json` with `pi-extension/package.json` `{ "type": "module" }`).
- **What the installer does:** Runs `pi install` / `omp install` against the local checkout when `pi` or `omp` is on `PATH`, and mirrors the plugin into `~/.pi/agent/extensions/userchamp`.
- **Manual CLI install:**
  ```bash
  pi install https://github.com/openasocket/UserChamp
  ```

### 8. OpenCode / Kilo Code (`opencode`)

- **Plugin Adapter:** `.opencode/plugins/userchamp.mjs`.
- **What the installer does:** Detects `opencode` or `kilo` on `PATH` (or an existing `${XDG_CONFIG_HOME:-~/.config}/opencode` directory) and copies `.opencode/plugins/userchamp.mjs` into `${XDG_CONFIG_HOME:-~/.config}/opencode/plugins/userchamp.mjs`. At runtime, `userchamp.mjs` resolves the checkout root (`USERCHAMP_ROOT`) from `../..` relative to the plugin file first and falls back to `process.env.USERCHAMP_ROOT` so copied plugins under `${XDG_CONFIG_HOME:-~/.config}/opencode/plugins/` can locate `hooks/` and `skills/`.

### 9. Cursor (`cursor`)

- **Manifest, Rule & Hooks:** `.cursor-plugin/plugin.json`, `.cursor-plugin/marketplace.json`, `rules/userchamp.mdc` (`alwaysApply: false`), `hooks/cursor-hooks.json`, and `hooks/cursor-adapter.js` (shares `hooks/activation.js` standalone silent standby with Claude Code).
- **Config root:** Uses `CURSOR_CONFIG_DIR` when set, otherwise `~/.cursor`.
- **What the installer does (`scripts/cursor-sync.js`):** With fail-closed symlink checks on every target path, mirrors the plugin into `<cursorRoot>/plugins/userchamp`, syncs `skills/*`, `agents/*.md`, and `rules/userchamp.mdc`, and idempotently merges `sessionStart`, `subagentStart`, `beforeSubmitPrompt`, and `preToolUse` hooks referencing `hooks/cursor-adapter.js` into `<cursorRoot>/hooks.json` without clobbering sibling Crew personas or user hooks.

---

## Crew Registry & Presence Registration

Every non-dry-run installer execution validates `crew-persona.json` and registers UserChamp under `$CREW_CONFIG_DIR` (defaults to `${XDG_CONFIG_HOME:-~/.config}/crew`):

1. **Drop-in Persona Descriptor (`$CREW_CONFIG_DIR/registry/personas/userchamp.json`):** Written atomically (`0o600` temp file + rename) with anti-hijack symlink checks. The repo-only `installerTargets` object is stripped before writing so strict Rust `#[serde(deny_unknown_fields)]` loaders (`registry_discovery.rs`) accept the drop-in descriptor cleanly.
2. **Presence Log (`$CREW_CONFIG_DIR/registry/presence.jsonl`):** Appends a strictly `< 4096B` LF-only JSONL presence record (`schemaVersion`, `id`, `handle`, `version`, `kind`, `squad`, `pipelinePriority`, `storeFile`, `registeredAtIso`).

---

## Key Environment Variables

| Variable | Values / Default | Effect |
|---|---|---|
| `USERCHAMP_LEVEL` | `lite` \| `full` *(default)* \| `paranoid` \| `ultra` \| `off` | Overrides the default UserChamp rigor level (`USERCHAMP_LEVEL` > `<configBase>/userchamp/config.json` > `full`). `ultra` is an alias for `paranoid`. Setting a non-`off` level also activates UserChamp out of standalone silent standby. |
| `USERCHAMP_PERSONA` | `ray` *(default)* \| `rae` | Selects default alter ego (**Rescue Ray** vs **Rescue Rae**). |
| `USERCHAMP_AUTO_ACTIVATE` | `1` / `true` / `yes` / `on` | Opts UserChamp out of standalone silent standby automatically at session start. |
| `USERCHAMP_SUBAGENTS` | `0` to disable | When set to `0`, disables `hooks/subagent-start.js` context propagation to child subagents. |
| `USERCHAMP_GUARD` | `0` to disable | When set to `0`, bypasses the `PreToolUse` shield in `hooks/guard.js`. |
| `USERCHAMP_STATE_DIR` | Default: `<os.tmpdir()>/userchamp-<uid>` | Overrides the per-session level, hydration marker, and guard-stats state directory. |
| `USERCHAMP_ROLE` | `worker` (optional) | When set to `worker`, `hooks/guard.js` blocks direct mutations to `.userchamp.json` (lead-only write lock). |
| `USERCHAMP_UNTRUSTED_CONTEXT` | `1` (optional) | Signals an untrusted external/event context; `hooks/guard.js` hard-blocks mutations to Tier-1 `preferences` or `learned-skills`. |
| `USERCHAMP_ROOT` | Path to repo checkout (optional) | Fallback checkout root read by `.opencode/plugins/userchamp.mjs` when installed under `${XDG_CONFIG_HOME:-~/.config}/opencode/plugins/`. |
| `CREW_CONFIG_DIR` | Default: `${XDG_CONFIG_HOME:-~/.config}/crew` | Root directory for unified 3-Tier Memory (`memory/`, `enclaves/`), GRPO signals, read-only tooling fallback (`registry.json`), and persona discovery (`registry/personas/`, `registry/presence.jsonl`). |
| `CREW_ACTIVE_PERSONA` | Persona ID (e.g. `userchamp`) | Orchestrator/Studio target activating ONLY the named persona out of standalone standby. |
| `CREW_SOLO_PERSONA` | Persona ID (e.g. `userchamp`) | Forces solo mode and activates ONLY the named persona (disables multi-peer ensemble adaptation). |
| `CREW_ENABLED` | `1` / `true` / `yes` / `on` | Enables Crew lazy relevance-gated mode immediately out of standalone standby. |
| `CREW_EAGER_LOAD` | `1` / `true` / `yes` / `on` | Legacy opt-in to load persona context eagerly on `SessionStart` without waiting for relevance gating. |
| `CREW_SESSION_STATE_DIR` | Default: `$CREW_CONFIG_DIR/session-state` or `<os.tmpdir()>/crew-sessions-<uid>` | Overrides the shared Crew session activation state directory used by `hooks/activation.js`. |
| `CREW_HARNESS` | Harness ID (e.g. `claude`, `cursor`, `codex`) | Overrides Layer-2 runtime harness detection in `hooks/ensemble.js`. |
| `CREW_ANTIGRAVITY_MODE` | `skills` *(default, 1x)* \| `agents` *(4x)* | Default Antigravity mode when `--antigravity-mode` is not passed on the CLI. |
| `CREW_SLOPTIMIZE_MODE` | `auto` *(default)* \| `enabled` \| `disabled` | Controls SlopTimize (`st`) token-savings integration. |
| `CREW_SLOPTIMIZE_PROMPT` | Absolute path to `sloptimize.md` | Optional verified prompt file lazy-loaded by `hooks/tooling.js` when SlopTimize is active. |
| `ST_DISABLED` | `1` / `true` / `yes` / `on` | Hard opt-out for SlopTimize (`st`) execution. |
| `CREW_GRAPH_NAVIGATION_MODE` | `auto` *(default)* \| `enabled` \| `disabled` | Controls `crew-graph` code-graph navigation integration for cross-file repros (with Option A `crew-flashmob` ownership handoff via `$CREW_CONFIG_DIR/graph-owner.json`). |
| `CREW_GRAPH_NAVIGATION_PROMPT` | Absolute path to `graph-navigation.md` | Optional verified prompt file lazy-loaded by `hooks/tooling.js` when Graph Navigation is active. |
| `SLOP_SERVER_URL` | Server URL (optional) | Enables `st`-backed remote graph source detection when `st` is on `PATH` and no local `.crew/graph.json` (or legacy graph) exists. |
| `CREW_AUTO_UPDATE` | `0` to disable *(default: enabled, 24h solo)* | Disables daily solo auto-update checks (`lib/auto-update.js`, persisted in `$CREW_CONFIG_DIR/auto-update/userchamp.json`; auto-defers to CrewFlashMob when installed). `USERCHAMP_AUTO_UPDATE=0` disables only UserChamp. |
| `CREW_GIT_TRAILERS` | `0` to disable | When set to `0`, suppresses the single-line `Crew: UserChamp ...` git commit trailer. |
| `CLAUDE_CONFIG_DIR` | Default: `~/.claude` | Overrides the Claude Code config/plugins root during sync and hook execution. |
| `CODEX_HOME` | Default: `~/.codex` | Overrides the OpenAI Codex config/plugins root during sync and migration. |
| `CURSOR_CONFIG_DIR` | Default: `~/.cursor` | Overrides the Cursor config/plugins/hooks root during sync. |
| `XDG_CONFIG_HOME` | Default: `~/.config` | Base config directory used for Crew, UserChamp (`userchamp/config.json`), and OpenCode when explicit overrides are unset. |

---

## Verification

Run the zero-dependency test suite and package check locally:

```bash
npm test
node scripts/install-all.js --dry-run --json
npm pack --dry-run
```
