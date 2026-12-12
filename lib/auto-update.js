#!/usr/bin/env node
'use strict';
/**
 * Zero-dependency, zero-token daily (24-hour) solo auto-update checker &
 * CLI-harness updater for UserChamp (Rescue Ray / Rae).
 *
 * Design & safety contract:
 * - Defers cleanly to CrewFlashMob when `$CREW_CONFIG_DIR/registry/personas/flashmob.json`
 *   exists AND `$CREW_CONFIG_DIR/auto-update.json` does not disable `enabled` or
 *   `updatePersonas` (status: `deferred_to_flashmob`), avoiding races or duplicate updates.
 * - Persists state atomically (`0o600`, symlink fail-closed via `lstatSync`) in
 *   `$CREW_CONFIG_DIR/auto-update/userchamp.json` with an exclusive `wx` (`O_EXCL|O_NOFOLLOW`)
 *   lockfile (`userchamp.lock`, 5-minute stale guard).
 * - Default schedule: daily (`DEFAULT_INTERVAL_HOURS = 24`, configurable `1..168`,
 *   disableable via `CREW_AUTO_UPDATE=0` / `USERCHAMP_AUTO_UPDATE=0` or config).
 * - Fast (< 1 ms), zero-stdout non-blocking trigger (`maybeSpawnBackgroundUpdateCheck`)
 *   for SessionStart / host hooks: spawns a detached, unref'd background updater ONLY
 *   when >= `intervalHours` elapsed, inside a CLI harness (never inside Crew Desktop
 *   `CREW_APP=1`), not in test context (`NODE_TEST_CONTEXT`), and not under
 *   `CREW_ENCLAVE=1` / `CREW_NO_NETWORK=1`.
 * - HTTPS-only GitHub release query (`https://api.github.com/repos/openasocket/UserChamp/releases/latest`),
 *   strict semver validation, 5s timeout, `<= 256 KiB` body cap.
 * - Never overwrites a dirty local git worktree (reports `update_available`).
 * - For standalone installs, shallow-clones `v<latest>` into a private temp directory
 *   with hardened git flags (`core.hooksPath=/dev/null`, `core.fsmonitor=false`,
 *   `core.symlinks=false`, `protocol.file.allow=never`, `shell: false`), verifies
 *   `package.json` and `crew-persona.json` versions match the tag, and syncs installed
 *   harness copies via `scripts/install-all.js --no-pull`.
 */

const crypto = require('node:crypto');
const fs = require('node:fs');
const https = require('node:https');
const os = require('node:os');
const path = require('node:path');
const { spawn, spawnSync } = require('node:child_process');

const {
  assertNoSymlinksInAncestors,
  assertNotSymlinkIfExists,
  getHomeDir,
  isPlainObject,
  readRegularFileBounded,
  writeFileAtomicSafe,
} = require('./fs-safe');

const ROOT = path.resolve(__dirname, '..');
const SELF_CLI_PATH = path.join(__dirname, 'auto-update.js');

const PLUGIN_ID = 'userchamp';
const REPO_SLUG = 'openasocket/UserChamp';
const REPO_GIT_URL = `https://github.com/${REPO_SLUG}.git`;
const GITHUB_LATEST_RELEASE_URL = `https://api.github.com/repos/${REPO_SLUG}/releases/latest`;

const AUTO_UPDATE_SCHEMA_VERSION = 1;
const DEFAULT_INTERVAL_HOURS = 24;
const MIN_INTERVAL_HOURS = 1;
const MAX_INTERVAL_HOURS = 168;
const MAX_STATE_FILE_BYTES = 16 * 1024;
const MAX_GITHUB_RESPONSE_BYTES = 256 * 1024;
const DEFAULT_HTTP_TIMEOUT_MS = 5000;
const DEFAULT_GIT_TIMEOUT_MS = 20000;
const DEFAULT_INSTALL_TIMEOUT_MS = 45000;
const LOCK_STALE_MS = 5 * 60 * 1000;
const MAX_AUTO_UPDATE_CLI_BYTES = 8192;

const CLI_HARNESS_IDS = Object.freeze(
  new Set([
    'claude',
    'codex',
    'antigravity',
    'grok',
    'gemini',
    'copilot',
    'pi',
    'opencode',
    'cursor',
  ])
);

const HARNESS_ALIASES = Object.freeze({
  claude: 'claude',
  'claude-code': 'claude',
  claudecode: 'claude',
  codex: 'codex',
  'openai-codex': 'codex',
  antigravity: 'antigravity',
  agy: 'antigravity',
  'antigravity-cli': 'antigravity',
  grok: 'grok',
  'grok-cli': 'grok',
  gemini: 'gemini',
  'gemini-cli': 'gemini',
  copilot: 'copilot',
  'github-copilot': 'copilot',
  pi: 'pi',
  omp: 'pi',
  'oh-my-pi': 'pi',
  opencode: 'opencode',
  kilo: 'opencode',
  kilocode: 'opencode',
  cursor: 'cursor',
  'cursor-agent': 'cursor',
  crew: 'crew',
  'crew-app': 'crew',
});

const ENV_HARNESS_PROBES = Object.freeze([
  { host: 'crew', vars: ['CREW_APP', 'CREW_RUN_ID'] },
  {
    host: 'antigravity',
    vars: [
      'ANTIGRAVITY_CLI',
      'AGY_SESSION_ID',
      'ANTIGRAVITY_SESSION_ID',
      'ANTIGRAVITY_CONVERSATION_ID',
      'ANTIGRAVITY_AGENT',
      'AGY_CONFIG_DIR',
    ],
  },
  { host: 'claude', vars: ['CLAUDE_PLUGIN_ROOT', 'CLAUDECODE', 'CLAUDE_CODE_ENTRYPOINT'] },
  { host: 'codex', vars: ['CODEX_THREAD_ID', 'CODEX_SANDBOX', 'CODEX_CI'] },
  { host: 'grok', vars: ['GROK_SESSION_ID', 'GROK_HOOK_EVENT', 'GROK_WORKSPACE_ROOT', 'GROK_LEADER_SOCKET'] },
  { host: 'cursor', vars: ['CURSOR_PLUGIN_ROOT', 'CURSOR_AGENT', 'CURSOR_TRACE_ID'] },
  { host: 'gemini', vars: ['GEMINI_CLI', 'GEMINI_EXTENSION_DIR', 'GEMINI_EXTENSION_ROOT'] },
  { host: 'copilot', vars: ['COPILOT_CLI', 'GITHUB_COPILOT_CLI'] },
  { host: 'opencode', vars: ['OPENCODE', 'OPENCODE_SESSION_ID', 'KILO_SESSION_ID'] },
  { host: 'pi', vars: ['PI_CODING_AGENT', 'PI_CODING_AGENT_DIR', 'OMP_SESSION_ID'] },
]);

const HARDENED_GIT_FLAGS = Object.freeze([
  '-c', 'core.hooksPath=/dev/null',
  '-c', 'core.fsmonitor=false',
  '-c', 'core.symlinks=false',
  '-c', 'protocol.file.allow=never',
]);

const DANGEROUS_CHILD_ENV_VARS = Object.freeze([
  'NODE_OPTIONS',
  'NODE_EXTRA_CA_CERTS',
  'NODE_PATH',
  'NODE_TLS_REJECT_UNAUTHORIZED',
  'LD_PRELOAD',
  'LD_LIBRARY_PATH',
  'LD_AUDIT',
  'DYLD_INSERT_LIBRARIES',
  'DYLD_LIBRARY_PATH',
  'DYLD_FRAMEWORK_PATH',
  'ELECTRON_RUN_AS_NODE',
  'GIT_SSH_COMMAND',
  'GIT_SSH',
  'GIT_CONFIG',
  'GIT_CONFIG_GLOBAL',
  'GIT_CONFIG_SYSTEM',
  'GIT_CONFIG_PARAMETERS',
  'GIT_CONFIG_COUNT',
  'GIT_EXEC_PATH',
  'GIT_EXTERNAL_DIFF',
  'GIT_ASKPASS',
  'SSH_ASKPASS',
  'BASH_ENV',
  'ENV',
  'ZDOTDIR',
]);

const VALID_SEMVER_RE = /^v?(\d{1,5})\.(\d{1,5})\.(\d{1,5})(?:-([0-9A-Za-z.-]{1,32}))?$/;

function parseEnvBool(raw) {
  if (raw === undefined || raw === null) return null;
  const s = String(raw).trim().toLowerCase();
  if (s === '1' || s === 'true' || s === 'yes' || s === 'on') return true;
  if (s === '0' || s === 'false' || s === 'no' || s === 'off') return false;
  return null;
}

function hasNonEmptyEnv(env, name) {
  return Boolean(env && env[name] !== undefined && String(env[name]).trim() !== '');
}

function sanitizeShortText(raw, maxLen = 160) {
  if (raw === undefined || raw === null) return null;
  const cleaned = String(raw).replace(/[\x00-\x1f\x7f]/g, ' ').trim();
  if (!cleaned) return null;
  return cleaned.length <= maxLen ? cleaned : `${cleaned.slice(0, maxLen - 1)}…`;
}

function scrubChildEnv(env = process.env) {
  const clean = { ...(env && typeof env === 'object' ? env : process.env) };
  for (const key of DANGEROUS_CHILD_ENV_VARS) {
    delete clean[key];
  }
  clean.GIT_CONFIG_NOSYSTEM = '1';
  clean.GIT_TERMINAL_PROMPT = '0';
  return clean;
}

function resolveCrewConfigDir(env = process.env) {
  const safe = env && typeof env === 'object' ? env : process.env;
  if (typeof safe.CREW_CONFIG_DIR === 'string' && safe.CREW_CONFIG_DIR.trim()) {
    return path.resolve(safe.CREW_CONFIG_DIR.trim());
  }
  const xdg = typeof safe.XDG_CONFIG_HOME === 'string' && safe.XDG_CONFIG_HOME.trim()
    ? safe.XDG_CONFIG_HOME.trim()
    : path.join(getHomeDir(safe), '.config');
  return path.resolve(xdg, 'crew');
}

function resolveAutoUpdatePaths(env = process.env) {
  const cfgDir = resolveCrewConfigDir(env);
  const autoUpdateDir = path.join(cfgDir, 'auto-update');
  return {
    cfgDir,
    autoUpdateDir,
    statePath: path.join(autoUpdateDir, `${PLUGIN_ID}.json`),
    lockPath: path.join(autoUpdateDir, `${PLUGIN_ID}.lock`),
    flashmobRegistryPath: path.join(cfgDir, 'registry', 'personas', 'flashmob.json'),
    flashmobAutoUpdatePath: path.join(cfgDir, 'auto-update.json'),
  };
}

function normalizeSemver(raw) {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  const match = VALID_SEMVER_RE.exec(trimmed);
  if (!match) return null;
  const major = Number(match[1]);
  const minor = Number(match[2]);
  const patch = Number(match[3]);
  if (!Number.isSafeInteger(major) || !Number.isSafeInteger(minor) || !Number.isSafeInteger(patch)) {
    return null;
  }
  const pre = match[4] ? `-${match[4]}` : '';
  return `${major}.${minor}.${patch}${pre}`;
}

function parseSemverParts(raw) {
  const norm = normalizeSemver(raw);
  if (!norm) return null;
  const match = VALID_SEMVER_RE.exec(norm);
  if (!match) return null;
  return {
    major: Number(match[1]),
    minor: Number(match[2]),
    patch: Number(match[3]),
    prerelease: match[4] || '',
  };
}

/**
 * Compare two semver strings (`a` vs `b`).
 * Returns 1 if a > b, -1 if a < b, 0 if equal, or null if either is invalid.
 */
function compareSemver(a, b) {
  const pa = parseSemverParts(a);
  const pb = parseSemverParts(b);
  if (!pa || !pb) return null;
  if (pa.major !== pb.major) return pa.major > pb.major ? 1 : -1;
  if (pa.minor !== pb.minor) return pa.minor > pb.minor ? 1 : -1;
  if (pa.patch !== pb.patch) return pa.patch > pb.patch ? 1 : -1;
  if (!pa.prerelease && pb.prerelease) return 1;
  if (pa.prerelease && !pb.prerelease) return -1;
  if (pa.prerelease === pb.prerelease) return 0;
  return pa.prerelease > pb.prerelease ? 1 : -1;
}

function parseIntervalHours(raw, fallback = DEFAULT_INTERVAL_HOURS) {
  if (raw === undefined || raw === null || raw === '') return fallback;
  const n = Number(raw);
  if (!Number.isFinite(n) || !Number.isInteger(n) || n < MIN_INTERVAL_HOURS || n > MAX_INTERVAL_HOURS) {
    throw new Error(
      `Invalid auto-update interval "${raw}": expected integer hours between ${MIN_INTERVAL_HOURS} and ${MAX_INTERVAL_HOURS}`
    );
  }
  return n;
}

function readManifestVersionSafe(filePath, baseDir) {
  try {
    const resolvedBase = path.resolve(baseDir);
    const resolvedFile = path.resolve(filePath);
    assertNoSymlinksInAncestors(resolvedFile, resolvedBase);
    const st = assertNotSymlinkIfExists(resolvedFile, path.basename(resolvedFile));
    if (!st || !st.isFile() || st.size <= 0 || st.size > 65536) return null;
    const raw = readRegularFileBounded(resolvedFile, {
      maxBytes: 65536,
      baseDir: resolvedBase,
      label: path.basename(resolvedFile),
    });
    const parsed = JSON.parse(raw);
    return isPlainObject(parsed) ? normalizeSemver(parsed.version) : null;
  } catch {
    return null;
  }
}

function readInstalledVersion(rootDir = ROOT) {
  const resolvedRoot = path.resolve(rootDir);
  return (
    readManifestVersionSafe(path.join(resolvedRoot, 'package.json'), resolvedRoot) ||
    readManifestVersionSafe(path.join(resolvedRoot, 'crew-persona.json'), resolvedRoot) ||
    '0.0.0'
  );
}

function isEnclaveOrNoNetwork(env = process.env) {
  const safeEnv = env && typeof env === 'object' ? env : process.env;
  return (
    parseEnvBool(safeEnv.CREW_ENCLAVE) === true ||
    parseEnvBool(safeEnv.CREW_NO_NETWORK) === true
  );
}

function normalizeHarnessName(raw) {
  if (typeof raw !== 'string') return null;
  const key = raw.trim().toLowerCase().replace(/[_\s]+/g, '-');
  if (!key || key === 'auto') return null;
  return HARNESS_ALIASES[key] || null;
}

function detectRuntimeHarness(env = process.env, explicitHarness = null) {
  const safeEnv = env && typeof env === 'object' ? env : process.env;

  if (explicitHarness !== null && explicitHarness !== undefined && String(explicitHarness).trim() !== '') {
    const normalized = normalizeHarnessName(String(explicitHarness));
    if (normalized) {
      return { host: normalized, source: 'explicit' };
    }
    return { host: 'unknown', source: 'invalid' };
  }

  // Crew Desktop explicitly sets CREW_APP — never auto-update as a CLI harness there
  if (hasNonEmptyEnv(safeEnv, 'CREW_APP') && parseEnvBool(safeEnv.CREW_APP) !== false) {
    return { host: 'crew', source: 'env:CREW_APP' };
  }

  if (hasNonEmptyEnv(safeEnv, 'CREW_HARNESS')) {
    const normalized = normalizeHarnessName(String(safeEnv.CREW_HARNESS));
    if (normalized) {
      return { host: normalized, source: 'env:CREW_HARNESS' };
    }
    return { host: 'unknown', source: 'env:CREW_HARNESS' };
  }

  for (const probe of ENV_HARNESS_PROBES) {
    for (const varName of probe.vars) {
      if (hasNonEmptyEnv(safeEnv, varName)) {
        if (probe.host === 'crew' && parseEnvBool(safeEnv[varName]) === false) {
          continue;
        }
        return { host: probe.host, source: `env:${varName}` };
      }
    }
  }

  return { host: 'unknown', source: 'none' };
}

function isRunningInCliHarness(env = process.env, explicitHarness = null) {
  const safeEnv = env && typeof env === 'object' ? env : process.env;
  // Crew Desktop hard-guard: never auto-update as a CLI harness when CREW_APP is active
  if (hasNonEmptyEnv(safeEnv, 'CREW_APP') && parseEnvBool(safeEnv.CREW_APP) !== false) {
    return { isCliHarness: false, harness: 'crew', source: 'env:CREW_APP' };
  }
  const detected = detectRuntimeHarness(safeEnv, explicitHarness);
  const host = detected && detected.host ? String(detected.host).toLowerCase() : 'unknown';
  return {
    isCliHarness: CLI_HARNESS_IDS.has(host),
    harness: host,
    source: (detected && detected.source) || 'none',
  };
}

/**
 * Check whether CrewFlashMob is installed and owns persona auto-updates.
 *
 * Defers (returns `{ deferred: true }`) when:
 *   1. `$CREW_CONFIG_DIR/registry/personas/flashmob.json` exists as a regular non-symlink file, AND
 *   2. CrewFlashMob auto-update is enabled with persona updates on (neither `enabled: false`
 *      nor `updatePersonas: false` in `$CREW_CONFIG_DIR/auto-update.json`, and
 *      `CREW_AUTO_UPDATE_PERSONAS` is not explicitly false).
 */
function shouldDeferToFlashMob(env = process.env) {
  const safeEnv = env && typeof env === 'object' ? env : process.env;
  const { cfgDir, flashmobRegistryPath, flashmobAutoUpdatePath } = resolveAutoUpdatePaths(safeEnv);

  // 1. Verify CrewFlashMob presence via $CREW_CONFIG_DIR/registry/personas/flashmob.json
  try {
    assertNoSymlinksInAncestors(flashmobRegistryPath, cfgDir);
    const regStat = assertNotSymlinkIfExists(flashmobRegistryPath, 'flashmob registry');
    if (!regStat || !regStat.isFile()) {
      return {
        deferred: false,
        flashmobInstalled: false,
        reason: 'flashmob_not_installed',
      };
    }
  } catch {
    // Fail closed on symlink tampering in registry path — do not blindly defer to tampered file
    return {
      deferred: false,
      flashmobInstalled: false,
      reason: 'flashmob_registry_untrusted',
    };
  }

  // Env explicitly disabling CrewFlashMob persona updates lets UserChamp run solo if enabled
  if (parseEnvBool(safeEnv.CREW_AUTO_UPDATE_PERSONAS) === false) {
    return {
      deferred: false,
      flashmobInstalled: true,
      reason: 'flashmob_persona_updates_disabled_env',
    };
  }

  // 2. Check CrewFlashMob's $CREW_CONFIG_DIR/auto-update.json
  try {
    assertNoSymlinksInAncestors(flashmobAutoUpdatePath, cfgDir);
    const fmStat = assertNotSymlinkIfExists(flashmobAutoUpdatePath, 'flashmob auto-update config');
    if (fmStat && fmStat.isFile() && fmStat.size > 0 && fmStat.size <= MAX_STATE_FILE_BYTES) {
      const raw = readRegularFileBounded(flashmobAutoUpdatePath, {
        maxBytes: MAX_STATE_FILE_BYTES,
        baseDir: cfgDir,
        label: 'flashmob auto-update config',
      });
      const parsed = JSON.parse(raw);
      if (isPlainObject(parsed)) {
        if (parsed.enabled === false) {
          return {
            deferred: false,
            flashmobInstalled: true,
            reason: 'flashmob_auto_update_disabled',
          };
        }
        if (parsed.updatePersonas === false) {
          return {
            deferred: false,
            flashmobInstalled: true,
            reason: 'flashmob_persona_updates_disabled',
          };
        }
      }
    }
  } catch (err) {
    if (err && /Anti-hijack violation/i.test(String(err.message || ''))) {
      return {
        deferred: false,
        flashmobInstalled: true,
        reason: 'flashmob_config_untrusted',
      };
    }
    // Missing or unreadable auto-update.json means CrewFlashMob uses its defaults (enabled: true, updatePersonas: true)
  }

  return {
    deferred: true,
    flashmobInstalled: true,
    reason: 'flashmob_owns_persona_updates',
  };
}

function defaultAutoUpdateState(rootDir = ROOT) {
  return {
    schemaVersion: AUTO_UPDATE_SCHEMA_VERSION,
    pluginId: PLUGIN_ID,
    enabled: true,
    intervalHours: DEFAULT_INTERVAL_HOURS,
    installedVersion: readInstalledVersion(rootDir),
    latestVersion: null,
    lastCheckedAt: null,
    lastCheckStatus: 'idle',
    lastUpdatedAt: null,
    lastUpdatedFrom: null,
    lastHarness: null,
    lastError: null,
    sourceRepo: REPO_SLUG,
  };
}

function readAutoUpdateState(options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const env = opts.env && typeof opts.env === 'object' ? opts.env : process.env;
  const rootDir = opts.rootDir || ROOT;
  const defaults = defaultAutoUpdateState(rootDir);
  const { cfgDir, statePath } = resolveAutoUpdatePaths(env);

  let merged = { ...defaults };
  try {
    assertNoSymlinksInAncestors(statePath, cfgDir);
    const st = assertNotSymlinkIfExists(statePath, 'auto-update config');
    if (st && st.isFile() && st.size > 0 && st.size <= MAX_STATE_FILE_BYTES) {
      const raw = readRegularFileBounded(statePath, {
        maxBytes: MAX_STATE_FILE_BYTES,
        baseDir: cfgDir,
        label: 'auto-update config',
      });
      const parsed = JSON.parse(raw);
      if (isPlainObject(parsed)) {
        const intervalHours =
          Number.isInteger(parsed.intervalHours) &&
          parsed.intervalHours >= MIN_INTERVAL_HOURS &&
          parsed.intervalHours <= MAX_INTERVAL_HOURS
            ? parsed.intervalHours
            : DEFAULT_INTERVAL_HOURS;
        merged = {
          ...defaults,
          enabled: typeof parsed.enabled === 'boolean' ? parsed.enabled : defaults.enabled,
          intervalHours,
          installedVersion: defaults.installedVersion,
          latestVersion: normalizeSemver(parsed.latestVersion),
          lastCheckedAt:
            typeof parsed.lastCheckedAt === 'string' && parsed.lastCheckedAt.trim()
              ? parsed.lastCheckedAt.trim()
              : null,
          lastCheckStatus:
            typeof parsed.lastCheckStatus === 'string' && parsed.lastCheckStatus.trim()
              ? sanitizeShortText(parsed.lastCheckStatus, 40)
              : 'idle',
          lastUpdatedAt:
            typeof parsed.lastUpdatedAt === 'string' && parsed.lastUpdatedAt.trim()
              ? parsed.lastUpdatedAt.trim()
              : null,
          lastUpdatedFrom: normalizeSemver(parsed.lastUpdatedFrom),
          lastHarness:
            typeof parsed.lastHarness === 'string' && parsed.lastHarness.trim()
              ? sanitizeShortText(parsed.lastHarness, 32)
              : null,
          lastError: sanitizeShortText(parsed.lastError, 160),
        };
      }
    }
  } catch {
    // Fail open to safe defaults if state is absent or unreadable
  }

  // Env kill-switches always override persisted enabled=true
  if (
    parseEnvBool(env.CREW_AUTO_UPDATE) === false ||
    parseEnvBool(env.USERCHAMP_AUTO_UPDATE) === false
  ) {
    merged.enabled = false;
  }

  return merged;
}

function writeAutoUpdateState(nextState, options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const env = opts.env && typeof opts.env === 'object' ? opts.env : process.env;
  const rootDir = opts.rootDir || ROOT;
  const { cfgDir, autoUpdateDir, statePath } = resolveAutoUpdatePaths(env);

  assertNoSymlinksInAncestors(autoUpdateDir, cfgDir);
  fs.mkdirSync(autoUpdateDir, { recursive: true, mode: 0o700 });
  assertNoSymlinksInAncestors(statePath, cfgDir);
  assertNotSymlinkIfExists(statePath, 'auto-update config');

  const defaults = defaultAutoUpdateState(rootDir);
  const src = nextState && typeof nextState === 'object' ? nextState : {};
  const payload = {
    schemaVersion: AUTO_UPDATE_SCHEMA_VERSION,
    pluginId: PLUGIN_ID,
    enabled: typeof src.enabled === 'boolean' ? src.enabled : defaults.enabled,
    intervalHours: parseIntervalHours(src.intervalHours, defaults.intervalHours),
    installedVersion: normalizeSemver(src.installedVersion) || defaults.installedVersion,
    latestVersion: normalizeSemver(src.latestVersion),
    lastCheckedAt:
      typeof src.lastCheckedAt === 'string' && src.lastCheckedAt.trim()
        ? src.lastCheckedAt.trim()
        : null,
    lastCheckStatus: sanitizeShortText(src.lastCheckStatus, 40) || 'idle',
    lastUpdatedAt:
      typeof src.lastUpdatedAt === 'string' && src.lastUpdatedAt.trim()
        ? src.lastUpdatedAt.trim()
        : null,
    lastUpdatedFrom: normalizeSemver(src.lastUpdatedFrom),
    lastHarness: sanitizeShortText(src.lastHarness, 32),
    lastError: sanitizeShortText(src.lastError, 160),
    sourceRepo: REPO_SLUG,
  };

  writeFileAtomicSafe(statePath, `${JSON.stringify(payload, null, 2)}\n`, {
    mode: 0o600,
    dirMode: 0o700,
    baseDir: cfgDir,
    label: 'auto-update config',
  });
  return payload;
}

function updateAutoUpdateConfig(patch = {}, options = {}) {
  const current = readAutoUpdateState(options);
  const next = { ...current };
  if (patch.toggle === true) {
    next.enabled = !current.enabled;
  } else if (typeof patch.enabled === 'boolean') {
    next.enabled = patch.enabled;
  }
  if (patch.intervalHours !== undefined) {
    next.intervalHours = parseIntervalHours(patch.intervalHours, current.intervalHours);
  }
  return writeAutoUpdateState(next, options);
}

function isUpdateCheckDue(state, nowMs = Date.now()) {
  const s = state && typeof state === 'object' ? state : defaultAutoUpdateState();
  const intervalHours =
    Number.isInteger(s.intervalHours) &&
    s.intervalHours >= MIN_INTERVAL_HOURS &&
    s.intervalHours <= MAX_INTERVAL_HOURS
      ? s.intervalHours
      : DEFAULT_INTERVAL_HOURS;
  const intervalMs = intervalHours * 60 * 60 * 1000;

  if (!s.enabled) {
    return { due: false, reason: 'disabled', intervalMs, nextCheckAt: null };
  }
  if (!s.lastCheckedAt) {
    return { due: true, reason: 'never_checked', intervalMs, nextCheckAt: new Date(nowMs).toISOString() };
  }
  const lastMs = Date.parse(s.lastCheckedAt);
  if (!Number.isFinite(lastMs)) {
    return { due: true, reason: 'invalid_timestamp', intervalMs, nextCheckAt: new Date(nowMs).toISOString() };
  }
  const nextMs = lastMs + intervalMs;
  if (nowMs >= nextMs) {
    return { due: true, reason: 'interval_elapsed', intervalMs, nextCheckAt: new Date(nextMs).toISOString() };
  }
  return { due: false, reason: 'not_due', intervalMs, nextCheckAt: new Date(nextMs).toISOString() };
}

function tryAcquireUpdateLock(lockPath, autoUpdateDir, cfgDir, nowMs = Date.now()) {
  try {
    assertNoSymlinksInAncestors(autoUpdateDir, cfgDir);
    fs.mkdirSync(autoUpdateDir, { recursive: true, mode: 0o700 });
    assertNoSymlinksInAncestors(lockPath, cfgDir);
    const existing = assertNotSymlinkIfExists(lockPath, 'auto-update lock');
    if (existing) {
      if (!existing.isFile()) {
        return null;
      }
      const ageMs = nowMs - existing.mtimeMs;
      if (ageMs < LOCK_STALE_MS) {
        return null;
      }
      try {
        fs.unlinkSync(lockPath);
      } catch {
        return null;
      }
    }
    const openFlags =
      fs.constants.O_WRONLY |
      fs.constants.O_CREAT |
      fs.constants.O_EXCL |
      (fs.constants.O_NOFOLLOW || 0);
    const fd = fs.openSync(lockPath, openFlags, 0o600);
    try {
      fs.writeSync(
        fd,
        JSON.stringify({ pid: process.pid, startedAt: new Date(nowMs).toISOString() })
      );
    } finally {
      fs.closeSync(fd);
    }
    let released = false;
    return () => {
      if (released) return;
      released = true;
      try {
        fs.unlinkSync(lockPath);
      } catch {
        // ignore cleanup races
      }
    };
  } catch {
    return null;
  }
}

function fetchJsonHttps(
  urlString,
  { timeoutMs = DEFAULT_HTTP_TIMEOUT_MS, userAgent = PLUGIN_ID, httpsModule = https } = {},
  redirectsLeft = 3
) {
  return new Promise((resolve, reject) => {
    let parsedUrl;
    try {
      parsedUrl = new URL(urlString);
    } catch (err) {
      reject(new Error(`Invalid URL: ${err.message}`));
      return;
    }
    if (parsedUrl.protocol !== 'https:') {
      reject(new Error('Refusing non-HTTPS update check URL'));
      return;
    }

    let settled = false;
    const failOnce = (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    };
    const succeedOnce = (val) => {
      if (settled) return;
      settled = true;
      resolve(val);
    };

    const req = httpsModule.get(
      parsedUrl,
      {
        headers: {
          'User-Agent': userAgent,
          Accept: 'application/vnd.github+json',
        },
        timeout: timeoutMs,
      },
      (res) => {
        const status = res.statusCode || 0;
        if (
          (status === 301 || status === 302 || status === 307 || status === 308) &&
          res.headers &&
          res.headers.location &&
          redirectsLeft > 0
        ) {
          res.resume();
          let nextUrl;
          try {
            nextUrl = new URL(res.headers.location, parsedUrl);
          } catch (err) {
            failOnce(new Error(`Invalid redirect URL: ${err.message}`));
            return;
          }
          if (nextUrl.protocol !== 'https:') {
            failOnce(new Error('Refusing non-HTTPS redirect URL'));
            return;
          }
          fetchJsonHttps(nextUrl.toString(), { timeoutMs, userAgent, httpsModule }, redirectsLeft - 1).then(
            succeedOnce,
            failOnce
          );
          return;
        }
        if (status < 200 || status >= 300) {
          res.resume();
          failOnce(new Error(`HTTP ${status} from release check`));
          return;
        }
        const chunks = [];
        let total = 0;
        res.on('data', (chunk) => {
          if (settled) return;
          const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
          total += buf.length;
          if (total > MAX_GITHUB_RESPONSE_BYTES) {
            const err = new Error('Release metadata exceeded 256 KiB cap');
            failOnce(err);
            req.destroy(err);
            return;
          }
          chunks.push(buf);
        });
        res.on('end', () => {
          if (settled) return;
          try {
            const text = Buffer.concat(chunks, total).toString('utf8');
            succeedOnce(JSON.parse(text));
          } catch (err) {
            failOnce(new Error(`Invalid release JSON: ${err.message}`));
          }
        });
      }
    );
    req.on('timeout', () => {
      const err = new Error(`Release check timed out after ${timeoutMs}ms`);
      failOnce(err);
      req.destroy(err);
    });
    req.on('error', failOnce);
  });
}

function runGitSync(args, { cwd, env, timeoutMs = DEFAULT_GIT_TIMEOUT_MS, spawnSyncFn = spawnSync } = {}) {
  const res = spawnSyncFn('git', [...HARDENED_GIT_FLAGS, ...args], {
    cwd,
    env: scrubChildEnv(env),
    encoding: 'utf8',
    timeout: timeoutMs,
    maxBuffer: 512 * 1024,
    shell: false,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  return {
    ok: Boolean(res && !res.error && res.status === 0),
    status: res && typeof res.status === 'number' ? res.status : 1,
    stdout: res && typeof res.stdout === 'string' ? res.stdout : '',
    stderr:
      res && typeof res.stderr === 'string'
        ? res.stderr
        : res && res.error
          ? res.error.message
          : '',
  };
}

function fetchLatestVersionViaGitTags({
  env = process.env,
  timeoutMs = DEFAULT_GIT_TIMEOUT_MS,
  spawnSyncFn = spawnSync,
} = {}) {
  const res = runGitSync(['ls-remote', '--tags', '--refs', REPO_GIT_URL, 'v*'], {
    env,
    timeoutMs,
    spawnSyncFn,
  });
  if (!res.ok) return null;
  let best = null;
  for (const line of res.stdout.split(/\r?\n/)) {
    const idx = line.indexOf('refs/tags/');
    if (idx < 0) continue;
    const tag = line.slice(idx + 'refs/tags/'.length).trim();
    const ver = normalizeSemver(tag);
    if (!ver) continue;
    if (ver.includes('-')) continue;
    if (!best || compareSemver(ver, best) > 0) {
      best = ver;
    }
  }
  return best;
}

async function fetchLatestReleaseVersion(options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const installedVersion = opts.installedVersion || readInstalledVersion(opts.rootDir || ROOT);
  const timeoutMs =
    Number.isInteger(opts.timeoutMs) && opts.timeoutMs > 0
      ? opts.timeoutMs
      : DEFAULT_HTTP_TIMEOUT_MS;
  const fetchJson = typeof opts.fetchJson === 'function' ? opts.fetchJson : fetchJsonHttps;

  try {
    const body = await fetchJson(GITHUB_LATEST_RELEASE_URL, {
      timeoutMs,
      userAgent: `${PLUGIN_ID}/${installedVersion}`,
    });
    const ver = normalizeSemver(body && (body.tag_name || body.name));
    if (ver) {
      return { ok: true, version: ver, source: 'github-releases' };
    }
  } catch (httpErr) {
    if (opts.allowGitFallback !== false) {
      const gitVer = fetchLatestVersionViaGitTags({
        env: opts.env || process.env,
        timeoutMs: Math.max(timeoutMs, 10000),
        spawnSyncFn: opts.spawnSyncFn,
      });
      if (gitVer) {
        return { ok: true, version: gitVer, source: 'git-tags' };
      }
    }
    return {
      ok: false,
      version: null,
      error: sanitizeShortText(httpErr && httpErr.message ? httpErr.message : String(httpErr), 140),
    };
  }
  return { ok: false, version: null, error: 'Latest release did not contain a valid semver tag' };
}

function runInstallAllScript(
  installScriptPath,
  { cwd, env, timeoutMs = DEFAULT_INSTALL_TIMEOUT_MS, spawnSyncFn = spawnSync } = {}
) {
  const resolvedCwd = path.resolve(cwd);
  assertNoSymlinksInAncestors(installScriptPath, resolvedCwd);
  const st = assertNotSymlinkIfExists(installScriptPath, 'scripts/install-all.js');
  if (!st || !st.isFile()) {
    return { ok: false, status: 1, stdout: '', stderr: 'scripts/install-all.js not found or unsafe' };
  }
  const res = spawnSyncFn(process.execPath, [installScriptPath, '--no-pull'], {
    cwd: resolvedCwd,
    env: scrubChildEnv(env),
    encoding: 'utf8',
    timeout: timeoutMs,
    maxBuffer: 1024 * 1024,
    shell: false,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  return {
    ok: Boolean(res && !res.error && res.status === 0),
    status: res && typeof res.status === 'number' ? res.status : 1,
    stdout: res && typeof res.stdout === 'string' ? res.stdout : '',
    stderr:
      res && typeof res.stderr === 'string'
        ? res.stderr
        : res && res.error
          ? res.error.message
          : '',
  };
}

function verifyClonedReleaseManifests(cloneDir, expectedVersion) {
  const resolvedClone = path.resolve(cloneDir);
  const pkgVersion = readManifestVersionSafe(path.join(resolvedClone, 'package.json'), resolvedClone);
  if (pkgVersion !== expectedVersion) {
    return {
      ok: false,
      error: `Cloned tag v${expectedVersion} package.json version mismatch (${pkgVersion || 'missing'})`,
    };
  }
  const personaPath = path.join(resolvedClone, 'crew-persona.json');
  if (fs.existsSync(personaPath)) {
    const personaVersion = readManifestVersionSafe(personaPath, resolvedClone);
    if (personaVersion !== expectedVersion) {
      return {
        ok: false,
        error: `Cloned tag v${expectedVersion} crew-persona.json version mismatch (${personaVersion || 'missing'})`,
      };
    }
  }
  return { ok: true, version: pkgVersion };
}

function applyUserChampUpdate({
  latestVersion,
  rootDir = ROOT,
  env = process.env,
  repoGitUrl = REPO_GIT_URL,
  spawnSyncFn = spawnSync,
} = {}) {
  const resolvedRoot = path.resolve(rootDir);
  const hasGitDir = fs.existsSync(path.join(resolvedRoot, '.git'));

  // Strategy 1: In-place fast-forward update when running from a local git checkout
  if (hasGitDir) {
    const statusRes = runGitSync(['status', '--porcelain'], {
      cwd: resolvedRoot,
      env,
      timeoutMs: 3000,
      spawnSyncFn,
    });
    if (!statusRes.ok || statusRes.stdout.trim() !== '') {
      return {
        ok: false,
        skippedDirtyWorktree: true,
        error: 'Local git checkout has uncommitted changes; skipping automatic git pull',
      };
    }

    const branchRes = runGitSync(['rev-parse', '--abbrev-ref', 'HEAD'], {
      cwd: resolvedRoot,
      env,
      timeoutMs: 3000,
      spawnSyncFn,
    });
    const remotesRes = runGitSync(['remote'], {
      cwd: resolvedRoot,
      env,
      timeoutMs: 3000,
      spawnSyncFn,
    });
    const remotes = remotesRes.ok
      ? remotesRes.stdout.split(/\r?\n/).map((s) => s.trim()).filter(Boolean)
      : [];

    if (!branchRes.ok || branchRes.stdout.trim() !== 'main' || !remotes.includes('origin')) {
      return {
        ok: false,
        skippedDirtyWorktree: true,
        error: 'Local git checkout is not on main with origin remote; skipping automatic git pull',
      };
    }

    const pullRes = runGitSync(['pull', '--ff-only', 'origin', 'main', '--tags'], {
      cwd: resolvedRoot,
      env,
      timeoutMs: DEFAULT_GIT_TIMEOUT_MS,
      spawnSyncFn,
    });
    if (!pullRes.ok) {
      return {
        ok: false,
        error: sanitizeShortText(pullRes.stderr || 'git pull --ff-only failed', 140),
      };
    }
    const installScript = path.join(resolvedRoot, 'scripts', 'install-all.js');
    const syncRes = runInstallAllScript(installScript, { cwd: resolvedRoot, env, spawnSyncFn });
    if (!syncRes.ok) {
      return {
        ok: false,
        error: sanitizeShortText(syncRes.stderr || 'install-all sync failed', 140),
      };
    }
    return {
      ok: true,
      method: 'git-ff-install',
      installedVersion: readInstalledVersion(resolvedRoot),
    };
  }

  // Strategy 2: Standalone/cached harness install — shallow-clone release tag into a private temp dir
  const safeVer = normalizeSemver(latestVersion);
  if (!safeVer) {
    return { ok: false, error: 'Invalid target version for standalone update' };
  }
  const tmpDir = fs.mkdtempSync(
    path.join(os.tmpdir(), `userchamp-auto-update-${crypto.randomBytes(4).toString('hex')}-`)
  );
  try {
    try {
      fs.chmodSync(tmpDir, 0o700);
    } catch {
      // Best-effort on non-POSIX filesystems
    }
    const cloneDir = path.join(tmpDir, 'repo');
    const cloneRes = runGitSync(
      ['clone', '--depth', '1', '--branch', `v${safeVer}`, repoGitUrl, cloneDir],
      { cwd: tmpDir, env, timeoutMs: DEFAULT_GIT_TIMEOUT_MS, spawnSyncFn }
    );
    if (!cloneRes.ok) {
      return {
        ok: false,
        error: sanitizeShortText(cloneRes.stderr || `git clone v${safeVer} failed`, 140),
      };
    }
    const verifyRes = verifyClonedReleaseManifests(cloneDir, safeVer);
    if (!verifyRes.ok) {
      return {
        ok: false,
        error: verifyRes.error,
      };
    }
    const installScript = path.join(cloneDir, 'scripts', 'install-all.js');
    const syncRes = runInstallAllScript(installScript, { cwd: cloneDir, env, spawnSyncFn });
    if (!syncRes.ok) {
      return {
        ok: false,
        error: sanitizeShortText(syncRes.stderr || 'install-all sync failed', 140),
      };
    }
    return {
      ok: true,
      method: 'release-clone-install',
      installedVersion: verifyRes.version,
    };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

/**
 * Check for UserChamp updates (daily / every `intervalHours`, default 24h) and
 * apply automatically when running solo inside a supported CLI harness.
 */
async function checkAndMaybeAutoUpdate(options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const env = opts.env && typeof opts.env === 'object' ? opts.env : process.env;
  const rootDir = opts.rootDir || ROOT;
  const nowMs = Number.isFinite(opts.nowMs) ? opts.nowMs : Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const force = Boolean(opts.force);
  const checkOnly = Boolean(opts.checkOnly);
  const fetchLatest = typeof opts.fetchLatest === 'function' ? opts.fetchLatest : fetchLatestReleaseVersion;
  const applyUpdate = typeof opts.applyUpdate === 'function' ? opts.applyUpdate : applyUserChampUpdate;

  const state = readAutoUpdateState({ env, rootDir });
  const installedVersion = readInstalledVersion(rootDir);
  const harnessInfo = isRunningInCliHarness(env, opts.harness || null);

  if (!force && !state.enabled) {
    return {
      ok: true,
      checked: false,
      updated: false,
      status: 'skipped_disabled',
      installedVersion,
      latestVersion: state.latestVersion,
      harness: harnessInfo.harness,
      isCliHarness: harnessInfo.isCliHarness,
      state,
    };
  }

  if (isEnclaveOrNoNetwork(env)) {
    const nextState = writeAutoUpdateState(
      {
        ...state,
        installedVersion,
        lastCheckStatus: 'skipped_enclave',
        lastHarness: harnessInfo.harness,
        lastError: null,
      },
      { env, rootDir }
    );
    return {
      ok: true,
      checked: false,
      updated: false,
      status: 'skipped_enclave',
      installedVersion,
      latestVersion: nextState.latestVersion,
      harness: harnessInfo.harness,
      isCliHarness: harnessInfo.isCliHarness,
      state: nextState,
    };
  }

  // Defer to CrewFlashMob's 8-hour persona updater when present and enabled
  if (!opts.ignoreFlashMobDeferral) {
    const deferral = shouldDeferToFlashMob(env);
    if (deferral.deferred) {
      const nextState = writeAutoUpdateState(
        {
          ...state,
          installedVersion,
          lastCheckStatus: 'deferred_to_flashmob',
          lastHarness: harnessInfo.harness,
          lastError: null,
        },
        { env, rootDir }
      );
      return {
        ok: true,
        checked: false,
        updated: false,
        deferred: true,
        status: 'deferred_to_flashmob',
        reason: deferral.reason,
        installedVersion,
        latestVersion: nextState.latestVersion,
        harness: harnessInfo.harness,
        isCliHarness: harnessInfo.isCliHarness,
        state: nextState,
      };
    }
  }

  const dueInfo = isUpdateCheckDue(state, nowMs);
  if (!force && !dueInfo.due) {
    return {
      ok: true,
      checked: false,
      updated: false,
      status: state.lastCheckStatus || 'not_due',
      reason: dueInfo.reason,
      nextCheckAt: dueInfo.nextCheckAt,
      installedVersion,
      latestVersion: state.latestVersion,
      harness: harnessInfo.harness,
      isCliHarness: harnessInfo.isCliHarness,
      state,
    };
  }

  const { cfgDir, autoUpdateDir, lockPath } = resolveAutoUpdatePaths(env);
  const releaseLock = tryAcquireUpdateLock(lockPath, autoUpdateDir, cfgDir, nowMs);
  if (!releaseLock) {
    return {
      ok: true,
      checked: false,
      updated: false,
      status: 'locked',
      installedVersion,
      latestVersion: state.latestVersion,
      harness: harnessInfo.harness,
      isCliHarness: harnessInfo.isCliHarness,
      state,
    };
  }

  try {
    const latestRes = await fetchLatest({ installedVersion, env, rootDir, timeoutMs: opts.timeoutMs });
    if (!latestRes || !latestRes.ok || !normalizeSemver(latestRes.version)) {
      const errMsg = sanitizeShortText(
        (latestRes && latestRes.error) || 'Failed to resolve latest release version',
        160
      );
      const nextState = writeAutoUpdateState(
        {
          ...state,
          installedVersion,
          lastCheckedAt: nowIso,
          lastCheckStatus: 'error',
          lastHarness: harnessInfo.harness,
          lastError: errMsg,
        },
        { env, rootDir }
      );
      return {
        ok: false,
        checked: true,
        updated: false,
        status: 'error',
        error: errMsg,
        installedVersion,
        latestVersion: nextState.latestVersion,
        harness: harnessInfo.harness,
        isCliHarness: harnessInfo.isCliHarness,
        state: nextState,
      };
    }

    const latestVersion = normalizeSemver(latestRes.version);
    const cmp = compareSemver(latestVersion, installedVersion);

    if (cmp === null || cmp <= 0) {
      const nextState = writeAutoUpdateState(
        {
          ...state,
          installedVersion,
          latestVersion,
          lastCheckedAt: nowIso,
          lastCheckStatus: 'up_to_date',
          lastHarness: harnessInfo.harness,
          lastError: null,
        },
        { env, rootDir }
      );
      return {
        ok: true,
        checked: true,
        updated: false,
        status: 'up_to_date',
        installedVersion,
        latestVersion,
        harness: harnessInfo.harness,
        isCliHarness: harnessInfo.isCliHarness,
        state: nextState,
      };
    }

    if (checkOnly) {
      const nextState = writeAutoUpdateState(
        {
          ...state,
          installedVersion,
          latestVersion,
          lastCheckedAt: nowIso,
          lastCheckStatus: 'update_available',
          lastHarness: harnessInfo.harness,
          lastError: null,
        },
        { env, rootDir }
      );
      return {
        ok: true,
        checked: true,
        updated: false,
        updateAvailable: true,
        status: 'update_available',
        installedVersion,
        latestVersion,
        harness: harnessInfo.harness,
        isCliHarness: harnessInfo.isCliHarness,
        state: nextState,
      };
    }

    if (!harnessInfo.isCliHarness && !opts.allowNonCli) {
      const nextState = writeAutoUpdateState(
        {
          ...state,
          installedVersion,
          latestVersion,
          lastCheckedAt: nowIso,
          lastCheckStatus: 'skipped_non_cli',
          lastHarness: harnessInfo.harness,
          lastError: null,
        },
        { env, rootDir }
      );
      return {
        ok: true,
        checked: true,
        updated: false,
        updateAvailable: true,
        status: 'skipped_non_cli',
        installedVersion,
        latestVersion,
        harness: harnessInfo.harness,
        isCliHarness: false,
        state: nextState,
      };
    }

    // Running solo inside a CLI harness -> apply update automatically
    const applyRes = await applyUpdate({
      installedVersion,
      latestVersion,
      rootDir,
      env,
      harness: harnessInfo.harness,
    });

    if (applyRes && applyRes.ok) {
      const updatedVersion = normalizeSemver(applyRes.installedVersion) || latestVersion;
      const nextState = writeAutoUpdateState(
        {
          ...state,
          installedVersion: updatedVersion,
          latestVersion,
          lastCheckedAt: nowIso,
          lastCheckStatus: 'updated',
          lastUpdatedAt: nowIso,
          lastUpdatedFrom: installedVersion,
          lastHarness: harnessInfo.harness,
          lastError: null,
        },
        { env, rootDir }
      );
      return {
        ok: true,
        checked: true,
        updated: true,
        status: 'updated',
        method: applyRes.method || 'auto',
        previousVersion: installedVersion,
        installedVersion: updatedVersion,
        latestVersion,
        harness: harnessInfo.harness,
        isCliHarness: true,
        state: nextState,
      };
    }

    const applyErr = sanitizeShortText(
      (applyRes && applyRes.error) || 'Failed to apply UserChamp update',
      160
    );
    const nextStatus = applyRes && applyRes.skippedDirtyWorktree ? 'update_available' : 'error';
    const nextState = writeAutoUpdateState(
      {
        ...state,
        installedVersion,
        latestVersion,
        lastCheckedAt: nowIso,
        lastCheckStatus: nextStatus,
        lastHarness: harnessInfo.harness,
        lastError: applyErr,
      },
      { env, rootDir }
    );
    return {
      ok: nextStatus === 'update_available',
      checked: true,
      updated: false,
      updateAvailable: true,
      status: nextStatus,
      error: applyErr,
      installedVersion,
      latestVersion,
      harness: harnessInfo.harness,
      isCliHarness: true,
      state: nextState,
    };
  } finally {
    releaseLock();
  }
}

/**
 * Fast (< 1 ms), zero-stdout, non-blocking trigger for SessionStart and host
 * lifecycle hooks. Spawns a detached, unref'd background updater ONLY when:
 *   1. Not in a Node test context (unless explicitly enabled for tests)
 *   2. Not in enclave / no-network mode (`CREW_ENCLAVE=1` / `CREW_NO_NETWORK=1`)
 *   3. Not disabled via env (`CREW_AUTO_UPDATE=0` / `USERCHAMP_AUTO_UPDATE=0`) or config
 *   4. Running inside a supported CLI harness (never Crew Desktop `CREW_APP=1`)
 *   5. Not deferred to CrewFlashMob (`$CREW_CONFIG_DIR/registry/personas/flashmob.json`)
 *   6. At least `intervalHours` (default 24h) have elapsed since `lastCheckedAt`
 *   7. No fresh update lockfile exists (`< 5m` old)
 */
function maybeSpawnBackgroundUpdateCheck(options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const env = opts.env && typeof opts.env === 'object' ? opts.env : process.env;
  const nowMs = Number.isFinite(opts.nowMs) ? opts.nowMs : Date.now();
  const spawnFn = typeof opts.spawn === 'function' ? opts.spawn : spawn;

  // 1. Never spawn detached network children during unit tests
  if (
    env.NODE_TEST_CONTEXT &&
    !opts.allowInTest &&
    parseEnvBool(env.CREW_AUTO_UPDATE_ALLOW_IN_TEST) !== true
  ) {
    return { spawned: false, reason: 'test_context' };
  }

  // 2. Hard-block under enclave / no-network
  if (isEnclaveOrNoNetwork(env)) {
    return { spawned: false, reason: 'enclave' };
  }

  // 3. Fast in-memory env kill-switch before touching disk
  if (
    parseEnvBool(env.CREW_AUTO_UPDATE) === false ||
    parseEnvBool(env.USERCHAMP_AUTO_UPDATE) === false
  ) {
    return { spawned: false, reason: 'disabled' };
  }

  // 4. Only auto-update inside supported CLI harnesses (never Crew Desktop)
  const harnessInfo = isRunningInCliHarness(env, opts.harness || null);
  if (!harnessInfo.isCliHarness) {
    return { spawned: false, reason: 'non_cli_harness', harness: harnessInfo.harness };
  }

  // 5. Defer to CrewFlashMob's 8h updater when installed & enabled
  if (!opts.ignoreFlashMobDeferral) {
    const deferral = shouldDeferToFlashMob(env);
    if (deferral.deferred) {
      return { spawned: false, reason: 'deferred_to_flashmob', harness: harnessInfo.harness };
    }
  }

  // 6. Check persisted config & 24h cadence
  const state = readAutoUpdateState({ env, rootDir: opts.rootDir || ROOT });
  const due = isUpdateCheckDue(state, nowMs);
  if (!due.due) {
    return { spawned: false, reason: due.reason, nextCheckAt: due.nextCheckAt };
  }

  // 7. Skip spawning if another background check holds a fresh lock
  const { cfgDir, lockPath } = resolveAutoUpdatePaths(env);
  try {
    assertNoSymlinksInAncestors(lockPath, cfgDir);
    const lockSt = assertNotSymlinkIfExists(lockPath, 'auto-update lock');
    if (lockSt && lockSt.isFile() && nowMs - lockSt.mtimeMs < LOCK_STALE_MS) {
      return { spawned: false, reason: 'locked' };
    }
  } catch {
    return { spawned: false, reason: 'lock_error' };
  }

  const cliPath = opts.cliPath || SELF_CLI_PATH;
  const child = spawnFn(
    process.execPath,
    [cliPath, 'check', '--background', '--harness', harnessInfo.harness],
    {
      detached: true,
      stdio: 'ignore',
      env,
      shell: false,
      windowsHide: true,
    }
  );
  if (child && typeof child.unref === 'function') {
    child.unref();
  }
  return { spawned: true, reason: due.reason, harness: harnessInfo.harness };
}

function getAutoUpdateStatusSummary(options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const env = opts.env && typeof opts.env === 'object' ? opts.env : process.env;
  const nowMs = Number.isFinite(opts.nowMs) ? opts.nowMs : Date.now();
  const state = readAutoUpdateState({ env, rootDir: opts.rootDir || ROOT });
  const due = isUpdateCheckDue(state, nowMs);
  const harnessInfo = isRunningInCliHarness(env, opts.harness || null);
  const deferral = shouldDeferToFlashMob(env);
  return {
    schemaVersion: AUTO_UPDATE_SCHEMA_VERSION,
    pluginId: PLUGIN_ID,
    enabled: state.enabled,
    intervalHours: state.intervalHours,
    installedVersion: state.installedVersion,
    latestVersion: state.latestVersion,
    lastCheckedAt: state.lastCheckedAt,
    nextCheckAt: due.nextCheckAt,
    checkDue: due.due,
    status: deferral.deferred ? 'deferred_to_flashmob' : state.lastCheckStatus,
    deferredToFlashMob: deferral.deferred,
    deferralReason: deferral.reason,
    lastUpdatedAt: state.lastUpdatedAt,
    lastUpdatedFrom: state.lastUpdatedFrom,
    lastError: state.lastError,
    harness: harnessInfo.harness,
    isCliHarness: harnessInfo.isCliHarness,
    enclaveBlocked: isEnclaveOrNoNetwork(env),
  };
}

function formatBoundedJson(payload, maxBytes = MAX_AUTO_UPDATE_CLI_BYTES) {
  const text = `${JSON.stringify(payload, null, 2)}\n`;
  if (Buffer.byteLength(text, 'utf8') <= maxBytes) return text;
  const compact = `${JSON.stringify(payload)}\n`;
  if (Buffer.byteLength(compact, 'utf8') <= maxBytes) return compact;
  const minimal = {
    ok: payload && payload.ok !== false,
    pluginId: PLUGIN_ID,
    status: (payload && payload.status) || 'unknown',
    installedVersion: (payload && payload.installedVersion) || null,
    latestVersion: (payload && payload.latestVersion) || null,
    truncated: true,
  };
  return `${JSON.stringify(minimal)}\n`;
}

function parseAutoUpdateCliArgs(argv = []) {
  const args = Array.isArray(argv) ? argv : [];
  const parsed = {
    command: 'status',
    intervalHours: undefined,
    json: false,
    force: false,
    checkOnly: false,
    background: false,
    allowNonCli: false,
    ignoreFlashMobDeferral: false,
    harness: null,
    help: false,
  };

  let positionalIdx = 0;
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === '--help' || arg === '-h') parsed.help = true;
    else if (arg === '--json') parsed.json = true;
    else if (arg === '--force') parsed.force = true;
    else if (arg === '--check-only') parsed.checkOnly = true;
    else if (arg === '--background') parsed.background = true;
    else if (arg === '--allow-non-cli') parsed.allowNonCli = true;
    else if (arg === '--solo') parsed.ignoreFlashMobDeferral = true;
    else if (arg === '--harness') {
      if (i + 1 >= args.length) throw new Error('Missing value for --harness');
      i += 1;
      parsed.harness = args[i];
    } else if (arg.startsWith('--harness=')) {
      parsed.harness = arg.slice('--harness='.length);
    } else if (arg === '--interval') {
      if (i + 1 >= args.length) throw new Error('Missing value for --interval');
      i += 1;
      parsed.intervalHours = args[i];
    } else if (arg.startsWith('--interval=')) {
      parsed.intervalHours = arg.slice('--interval='.length);
    } else if (arg.startsWith('-')) {
      throw new Error(`Unknown option: ${arg}`);
    } else if (positionalIdx === 0) {
      parsed.command = arg.toLowerCase();
      positionalIdx += 1;
    } else if (positionalIdx === 1 && parsed.command === 'interval') {
      parsed.intervalHours = arg;
      positionalIdx += 1;
    } else {
      throw new Error(`Unexpected argument: ${arg}`);
    }
  }
  return parsed;
}

function formatHelpText() {
  return [
    'Usage: node lib/auto-update.js <command> [options]',
    '',
    'Commands:',
    '  status               Show solo auto-update state (default)',
    '  check                Check for a newer UserChamp release and update if eligible',
    '  enable | on          Enable daily solo auto-updates',
    '  disable | off        Disable daily solo auto-updates',
    '  toggle               Toggle daily solo auto-updates',
    '  interval <hours>     Set check cadence in hours (1..168, default 24)',
    '',
    'Options:',
    '  --json               Emit compact JSON output (<= 8 KiB)',
    '  --force              Bypass 24h cadence throttle (still honors enclave & FlashMob deferral)',
    '  --check-only         Check latest version without applying updates',
    '  --background         Run silently with 0 stdout bytes',
    '  --harness <id>       Override detected runtime harness',
    '  --allow-non-cli      Permit applying updates outside CLI harness env detection',
    '  --solo               Ignore CrewFlashMob deferral for an explicit manual check',
    '  -h, --help           Show this help text',
  ].join('\n');
}

async function runAutoUpdateCli(argv = process.argv.slice(2), options = {}) {
  const env = (options && options.env) || process.env;
  const rootDir = (options && options.rootDir) || ROOT;
  let parsed;
  try {
    parsed = parseAutoUpdateCliArgs(argv);
  } catch (err) {
    return {
      exitCode: 1,
      stdout: '',
      stderr: `Error: ${err && err.message ? err.message : String(err)}\n`,
    };
  }

  if (parsed.help) {
    return { exitCode: 0, stdout: `${formatHelpText()}\n`, stderr: '' };
  }

  let result;
  try {
    if (parsed.command === 'status') {
      result = getAutoUpdateStatusSummary({ env, rootDir, harness: parsed.harness });
    } else if (parsed.command === 'enable' || parsed.command === 'on') {
      result = updateAutoUpdateConfig({ enabled: true }, { env, rootDir });
    } else if (parsed.command === 'disable' || parsed.command === 'off') {
      result = updateAutoUpdateConfig({ enabled: false }, { env, rootDir });
    } else if (parsed.command === 'toggle') {
      result = updateAutoUpdateConfig({ toggle: true }, { env, rootDir });
    } else if (parsed.command === 'interval') {
      if (parsed.intervalHours === undefined) {
        throw new Error('Missing hours value: expected integer between 1 and 168');
      }
      result = updateAutoUpdateConfig({ intervalHours: parsed.intervalHours }, { env, rootDir });
    } else if (parsed.command === 'check') {
      result = await checkAndMaybeAutoUpdate({
        env,
        rootDir,
        force: parsed.force,
        checkOnly: parsed.checkOnly,
        harness: parsed.harness,
        allowNonCli: parsed.allowNonCli,
        ignoreFlashMobDeferral: parsed.ignoreFlashMobDeferral,
        fetchLatest: options.fetchLatest,
        applyUpdate: options.applyUpdate,
        nowMs: options.nowMs,
      });
    } else {
      throw new Error(`Unknown command "${parsed.command}". Run with --help for usage.`);
    }
  } catch (err) {
    if (parsed.background) {
      return { exitCode: 0, stdout: '', stderr: '' };
    }
    return {
      exitCode: 1,
      stdout: '',
      stderr: `Error: ${err && err.message ? err.message : String(err)}\n`,
    };
  }

  if (parsed.background) {
    return { exitCode: 0, stdout: '', stderr: '' };
  }

  const ok = result && result.ok !== false;
  if (parsed.json) {
    return {
      exitCode: ok ? 0 : 1,
      stdout: formatBoundedJson(result),
      stderr: '',
    };
  }

  const lines = [
    `UserChamp solo auto-update: ${result.status || (result.enabled ? 'enabled' : 'disabled')}`,
    `  installed : v${result.installedVersion || readInstalledVersion(rootDir)}`,
    `  latest    : ${result.latestVersion ? `v${result.latestVersion}` : 'unknown'}`,
    `  cadence   : every ${result.intervalHours || (result.state && result.state.intervalHours) || DEFAULT_INTERVAL_HOURS}h`,
  ];
  if (result.deferredToFlashMob || result.deferred) {
    lines.push('  owner     : CrewFlashMob (8h fleet updater active)');
  }
  if (result.error) {
    lines.push(`  note      : ${result.error}`);
  }
  return {
    exitCode: ok ? 0 : 1,
    stdout: `${lines.join('\n')}\n`,
    stderr: '',
  };
}

if (require.main === module) {
  runAutoUpdateCli(process.argv.slice(2))
    .then(({ exitCode, stdout, stderr }) => {
      if (stdout) process.stdout.write(stdout);
      if (stderr) process.stderr.write(stderr);
      process.exit(exitCode || 0);
    })
    .catch((err) => {
      process.stderr.write(`Error: ${err && err.message ? err.message : String(err)}\n`);
      process.exit(1);
    });
}

module.exports = {
  PLUGIN_ID,
  REPO_SLUG,
  REPO_GIT_URL,
  GITHUB_LATEST_RELEASE_URL,
  AUTO_UPDATE_SCHEMA_VERSION,
  DEFAULT_INTERVAL_HOURS,
  MIN_INTERVAL_HOURS,
  MAX_INTERVAL_HOURS,
  MAX_STATE_FILE_BYTES,
  MAX_GITHUB_RESPONSE_BYTES,
  DEFAULT_HTTP_TIMEOUT_MS,
  LOCK_STALE_MS,
  MAX_AUTO_UPDATE_CLI_BYTES,
  CLI_HARNESS_IDS,
  HARDENED_GIT_FLAGS,
  parseEnvBool,
  scrubChildEnv,
  resolveCrewConfigDir,
  resolveAutoUpdatePaths,
  normalizeSemver,
  parseSemverParts,
  compareSemver,
  parseIntervalHours,
  readInstalledVersion,
  isEnclaveOrNoNetwork,
  detectRuntimeHarness,
  isRunningInCliHarness,
  shouldDeferToFlashMob,
  defaultAutoUpdateState,
  readAutoUpdateState,
  writeAutoUpdateState,
  updateAutoUpdateConfig,
  isUpdateCheckDue,
  tryAcquireUpdateLock,
  fetchJsonHttps,
  fetchLatestVersionViaGitTags,
  fetchLatestReleaseVersion,
  verifyClonedReleaseManifests,
  applyUserChampUpdate,
  checkAndMaybeAutoUpdate,
  maybeSpawnBackgroundUpdateCheck,
  getAutoUpdateStatusSummary,
  parseAutoUpdateCliArgs,
  runAutoUpdateCli,
};
