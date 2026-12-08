'use strict';
// Configurable tri-state tooling policy (auto | enabled | disabled) for SlopTimize (`st`)
// shell token savings and `crew-graph` codebase graph navigation (with read-only legacy
// fallback to `.propellerhead-graph/graph.json` and `rustygraphify-out/graph.json` plus
// CrewFlashMob ownership deferral via `$CREW_CONFIG_DIR/graph-owner.json`) in UserChamp
// standalone and Crew-managed sessions.
// Zero external dependencies, Node >=18, no hardcoded local filesystem paths.

const fs = require('node:fs');
const path = require('node:path');
const { configBase, crewConfigDir, writeAtomic, readRegularFileBounded } = require('./lib');
const {
  CODE_GRAPH_CANDIDATES,
  FLASHMOB_OWNER,
  PERSONA_OWNER_SLUG,
  findCrewGraphBinary,
  readGraphOwner,
  resolveEffectiveGraphOwnership,
} = require('../lib/graph-owner');

const VALID_TOOLING_MODES = new Set(['auto', 'enabled', 'disabled']);
const MAX_PROMPT_BYTES = 64 * 1024;
const CONTROL_CHAR_RE = /[\r\n\0]/;
const SAFE_WIN_PATHEXT = new Set(['.exe', '.cmd', '.bat']);

function normalizeToolingMode(raw, flagName = 'tooling mode') {
  if (raw === undefined || raw === null || raw === '') return 'auto';
  const normalized = String(raw).trim().toLowerCase();
  if (normalized === 'true' || normalized === 'on' || normalized === '1' || normalized === 'yes') {
    return 'enabled';
  }
  if (normalized === 'false' || normalized === 'off' || normalized === '0' || normalized === 'no') {
    return 'disabled';
  }
  if (!VALID_TOOLING_MODES.has(normalized)) {
    throw new Error(`Invalid ${flagName}: expected auto, enabled, or disabled`);
  }
  return normalized;
}

function normalizeExplicitFlagMode(raw, flagName) {
  if (raw === undefined || raw === null || String(raw).trim() === '') {
    throw new Error(`Invalid ${flagName}: expected auto, enabled, or disabled`);
  }
  return normalizeToolingMode(raw, flagName);
}

function isStDisabledEnv(env = process.env) {
  if (!env || env.ST_DISABLED === undefined || env.ST_DISABLED === null) return false;
  const val = String(env.ST_DISABLED).trim().toLowerCase();
  return val === '1' || val === 'true' || val === 'yes' || val === 'on';
}

function assertNotSymlinkIfExists(targetPath, label) {
  let st;
  try {
    st = fs.lstatSync(targetPath);
  } catch (err) {
    if (err && err.code === 'ENOENT') return null;
    throw err;
  }
  if (st.isSymbolicLink()) {
    throw new Error(`Anti-hijack violation: ${label} must not be a symlink.`);
  }
  return st;
}

function getUserchampConfigPath(env = process.env) {
  return path.join(configBase(env), 'userchamp', 'config.json');
}

function resolveVerifiedPromptPath(candidatePath, expectedBasename) {
  if (typeof candidatePath !== 'string') return null;
  const trimmed = candidatePath.trim();
  if (!trimmed || CONTROL_CHAR_RE.test(trimmed)) return null;
  if (!path.isAbsolute(trimmed)) return null;
  if (expectedBasename && path.basename(trimmed) !== expectedBasename) return null;
  try {
    const st = fs.lstatSync(trimmed);
    if (st.isSymbolicLink() || !st.isFile()) return null;
    if (st.size <= 0 || st.size > MAX_PROMPT_BYTES) return null;
    return trimmed;
  } catch {
    return null;
  }
}

function readJsonRegularFile(filePath, maxBytes = 256 * 1024) {
  try {
    const raw = readRegularFileBounded(filePath, maxBytes);
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function safeTryNormalizeMode(raw) {
  if (raw === undefined || raw === null || raw === '') return undefined;
  try {
    return normalizeToolingMode(raw);
  } catch {
    return undefined;
  }
}

function readPersistedToolingConfig(env = process.env) {
  const cfg = readJsonRegularFile(getUserchampConfigPath(env));
  const ti = cfg && cfg.toolingIntegration;
  if (!ti || typeof ti !== 'object' || Array.isArray(ti)) return {};
  return {
    sloptimize: safeTryNormalizeMode(ti.sloptimize),
    graphNavigation: safeTryNormalizeMode(ti.graphNavigation),
    sloptimizePromptPath: typeof ti.sloptimizePromptPath === 'string' ? ti.sloptimizePromptPath : null,
    graphNavigationPromptPath:
      typeof ti.graphNavigationPromptPath === 'string' ? ti.graphNavigationPromptPath : null,
  };
}

function readCrewRegistryTooling(env = process.env) {
  const regPath = path.join(crewConfigDir(env), 'registry.json');
  const reg = readJsonRegularFile(regPath, 1024 * 1024);
  const exec = reg && reg.executiveModel;
  if (!exec || typeof exec !== 'object' || Array.isArray(exec)) return {};
  const ti = exec.toolingIntegration && typeof exec.toolingIntegration === 'object' ? exec.toolingIntegration : {};
  return {
    sloptimize: safeTryNormalizeMode(ti.sloptimize),
    graphNavigation: safeTryNormalizeMode(ti.graphNavigation),
    sloptimizePromptPath:
      typeof exec.sloptimizePromptPath === 'string'
        ? exec.sloptimizePromptPath
        : typeof ti.sloptimizePromptPath === 'string'
          ? ti.sloptimizePromptPath
          : null,
    graphNavigationPromptPath:
      typeof exec.graphNavigationPromptPath === 'string'
        ? exec.graphNavigationPromptPath
        : typeof ti.graphNavigationPromptPath === 'string'
          ? ti.graphNavigationPromptPath
          : null,
  };
}

function resolveToolingIntegrationOptions(options = {}) {
  const env = options.env || process.env;
  const persisted = options.ignorePersisted ? {} : readPersistedToolingConfig(env);
  const registry = readCrewRegistryTooling(env);

  const rawSloptimize =
    options.sloptimizeMode !== undefined
      ? options.sloptimizeMode
      : env && env.CREW_SLOPTIMIZE_MODE !== undefined && env.CREW_SLOPTIMIZE_MODE !== ''
        ? env.CREW_SLOPTIMIZE_MODE
        : isStDisabledEnv(env)
          ? 'disabled'
          : persisted.sloptimize ?? registry.sloptimize ?? 'auto';

  const rawGraphNav =
    options.graphNavigationMode !== undefined
      ? options.graphNavigationMode
      : env && env.CREW_GRAPH_NAVIGATION_MODE !== undefined && env.CREW_GRAPH_NAVIGATION_MODE !== ''
        ? env.CREW_GRAPH_NAVIGATION_MODE
        : persisted.graphNavigation ?? registry.graphNavigation ?? 'auto';

  const sloptimize = normalizeToolingMode(rawSloptimize, '--sloptimize');
  const graphNavigation = normalizeToolingMode(rawGraphNav, '--graph-nav');

  const sloptimizePromptPath =
    resolveVerifiedPromptPath(options.sloptimizePromptPath, 'sloptimize.md') ||
    resolveVerifiedPromptPath(env && env.CREW_SLOPTIMIZE_PROMPT, 'sloptimize.md') ||
    resolveVerifiedPromptPath(persisted.sloptimizePromptPath, 'sloptimize.md') ||
    resolveVerifiedPromptPath(registry.sloptimizePromptPath, 'sloptimize.md') ||
    null;

  const graphNavigationPromptPath =
    resolveVerifiedPromptPath(options.graphNavigationPromptPath, 'graph-navigation.md') ||
    resolveVerifiedPromptPath(env && env.CREW_GRAPH_NAVIGATION_PROMPT, 'graph-navigation.md') ||
    resolveVerifiedPromptPath(persisted.graphNavigationPromptPath, 'graph-navigation.md') ||
    resolveVerifiedPromptPath(registry.graphNavigationPromptPath, 'graph-navigation.md') ||
    null;

  return {
    sloptimize,
    graphNavigation,
    sloptimizePromptPath,
    graphNavigationPromptPath,
  };
}

function persistToolingConfig(tooling, options = {}) {
  const env = options.env || process.env;
  const dryRun = Boolean(options.dryRun);
  const configPath = getUserchampConfigPath(env);
  const configDir = path.dirname(configPath);
  const normalized = {
    sloptimize: normalizeToolingMode(tooling && tooling.sloptimize, '--sloptimize'),
    graphNavigation: normalizeToolingMode(tooling && tooling.graphNavigation, '--graph-nav'),
    sloptimizePromptPath:
      resolveVerifiedPromptPath(tooling && tooling.sloptimizePromptPath, 'sloptimize.md') || null,
    graphNavigationPromptPath:
      resolveVerifiedPromptPath(tooling && tooling.graphNavigationPromptPath, 'graph-navigation.md') || null,
  };

  if (dryRun) {
    return {
      persisted: false,
      dryRun: true,
      configPath,
      ...normalized,
      action: `would persist tooling policy (sloptimize=${normalized.sloptimize}, graph-nav=${normalized.graphNavigation})`,
    };
  }

  assertNotSymlinkIfExists(configBase(env), 'XDG_CONFIG_HOME');
  assertNotSymlinkIfExists(configDir, 'userchamp config directory');
  const existingStat = assertNotSymlinkIfExists(configPath, 'userchamp config.json');

  let existing = {};
  if (existingStat) {
    if (!existingStat.isFile()) {
      throw new Error('Invalid userchamp config.json: target must be a regular file.');
    }
    let raw;
    try {
      raw = readRegularFileBounded(configPath, 256 * 1024);
    } catch (err) {
      const wrapped = new Error(
        `Invalid userchamp config.json: ${err && err.message ? err.message : 'unreadable file'}`
      );
      if (err && err.code) wrapped.code = err.code;
      throw wrapped;
    }
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch {
      throw new Error('Invalid userchamp config.json: malformed JSON.');
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('Invalid userchamp config.json: expected a top-level JSON object.');
    }
    existing = parsed;
  }

  const next = {
    ...existing,
    toolingIntegration: {
      ...normalized,
      updatedAt: new Date().toISOString(),
    },
  };
  writeAtomic(configPath, JSON.stringify(next, null, 2) + '\n');

  return {
    persisted: true,
    dryRun: false,
    configPath,
    ...normalized,
    action: `persisted tooling policy (sloptimize=${normalized.sloptimize}, graph-nav=${normalized.graphNavigation})`,
  };
}

function findExecutableOnPath(binaryName, env = process.env) {
  if (!binaryName || typeof binaryName !== 'string' || CONTROL_CHAR_RE.test(binaryName)) {
    return null;
  }
  const isWin = process.platform === 'win32';
  const pathSep = isWin ? ';' : ':';
  const rawPath = env && typeof env.PATH === 'string' ? env.PATH : '';
  const dirs = rawPath.split(pathSep).filter(Boolean);
  if (dirs.length === 0) return null;

  const exts = isWin
    ? env && env.PATHEXT
      ? env.PATHEXT.split(';')
          .map((e) => e.trim().toLowerCase())
          .filter((e) => SAFE_WIN_PATHEXT.has(e))
      : ['.exe', '.cmd', '.bat']
    : [''];

  for (const dir of dirs) {
    for (const ext of exts) {
      const candidate = path.join(dir, isWin ? `${binaryName}${ext}` : binaryName);
      try {
        const st = fs.statSync(candidate);
        if (!st.isFile()) continue;
        if (!isWin) {
          if ((st.mode & 0o111) === 0) continue;
          fs.accessSync(candidate, fs.constants.X_OK);
        }
        return candidate;
      } catch {
        continue;
      }
    }
  }
  return null;
}

function hasVerifiedLocalGraph(cwd) {
  if (!cwd || typeof cwd !== 'string') return null;
  for (const cand of CODE_GRAPH_CANDIDATES) {
    const parts = cand.rel.split('/');
    const outDir = path.join(cwd, parts[0]);
    const graphFile = path.join(cwd, ...parts);
    try {
      const dirStat = fs.lstatSync(outDir);
      if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) continue;
      const fileStat = fs.lstatSync(graphFile);
      if (fileStat.isSymbolicLink() || !fileStat.isFile()) continue;
      return graphFile;
    } catch {
      continue;
    }
  }
  return null;
}

function evaluateToolingState(options = {}) {
  const env = options.env || process.env;
  const cwd = options.cwd || process.cwd();
  const resolved = resolveToolingIntegrationOptions(options);

  const stDisabledEnv = isStDisabledEnv(env);
  const stBinary = findExecutableOnPath('st', env);
  const crewGraphMatch = findCrewGraphBinary(env, { allowLegacy: false, includeDefaultDirs: true });
  const crewGraphBinary = crewGraphMatch.found ? crewGraphMatch.path : null;
  const propellerGraphBinary = findExecutableOnPath('propeller-graph', env);
  const rustygraphifyBinary = findExecutableOnPath('rustygraphify', env);
  const localGraphPath = hasVerifiedLocalGraph(cwd);
  const hasSlopServer = Boolean(env && typeof env.SLOP_SERVER_URL === 'string' && env.SLOP_SERVER_URL.trim());

  let ownedByFlashmob = false;
  let graphOwner = PERSONA_OWNER_SLUG;
  let recommendedRefreshCommand = `crew-graph build --json --owner ${PERSONA_OWNER_SLUG} --respect-owner`;
  let graphOwnerTampered = false;
  try {
    const ownership = resolveEffectiveGraphOwnership({ cwd, env });
    ownedByFlashmob = ownership.ownedByFlashmob;
    graphOwner = ownership.effectiveOwner;
    recommendedRefreshCommand = ownership.recommendedRefreshCommand;
  } catch (err) {
    if (err && /symlink|anti-hijack/i.test(String(err.message || ''))) {
      graphOwnerTampered = true;
    }
  }

  const sloptimizeOptOut = resolved.sloptimize === 'disabled' || stDisabledEnv;
  const sloptimizeActive = !sloptimizeOptOut && Boolean(stBinary);
  const sloptimizeReason = stDisabledEnv
    ? 'disabled_by_st_disabled_env'
    : resolved.sloptimize === 'disabled'
      ? 'disabled_by_policy'
      : !stBinary
        ? 'st_binary_not_found'
        : 'active';

  const graphOptOut = resolved.graphNavigation === 'disabled';
  const hasGraphTool = Boolean(crewGraphBinary || stBinary || propellerGraphBinary || rustygraphifyBinary);
  const hasGraphSource = Boolean(localGraphPath) || (Boolean(stBinary) && hasSlopServer);
  const graphNavigationActive = !graphOptOut && !graphOwnerTampered && hasGraphTool && hasGraphSource;
  const graphNavigationReason = graphOptOut
    ? 'disabled_by_policy'
    : graphOwnerTampered
      ? 'graph_symlink_blocked'
      : !hasGraphTool
        ? 'graph_binary_not_found'
        : !hasGraphSource
          ? 'repo_graph_not_active'
          : 'active';

  return {
    sloptimize: {
      mode: resolved.sloptimize,
      active: sloptimizeActive,
      optOut: sloptimizeOptOut,
      reason: sloptimizeReason,
      binary: sloptimizeActive ? stBinary : null,
      promptPath: sloptimizeActive ? resolved.sloptimizePromptPath : null,
      usePrefix: sloptimizeActive,
    },
    graphNavigation: {
      mode: resolved.graphNavigation,
      active: graphNavigationActive,
      optOut: graphOptOut,
      reason: graphNavigationReason,
      crewGraphBinary: graphNavigationActive ? crewGraphBinary : null,
      stBinary: graphNavigationActive ? stBinary : null,
      propellerGraphBinary: graphNavigationActive ? propellerGraphBinary : null,
      rustygraphifyBinary: graphNavigationActive ? rustygraphifyBinary : null,
      localGraphPath: localGraphPath || null,
      graphOwner: ownedByFlashmob ? FLASHMOB_OWNER : graphOwner,
      ownedByFlashmob,
      recommendedRefreshCommand,
      promptPath: graphNavigationActive ? resolved.graphNavigationPromptPath : null,
    },
  };
}

function lazyLoadToolingPrompt(tool, options = {}) {
  const key = String(tool || '').trim().toLowerCase();
  const state = evaluateToolingState(options);

  if (key === 'sloptimize') {
    if (!state.sloptimize.active) {
      return {
        tool: 'sloptimize',
        loaded: false,
        active: false,
        reason: state.sloptimize.reason,
        path: null,
        content: null,
      };
    }
    if (!state.sloptimize.promptPath) {
      return {
        tool: 'sloptimize',
        loaded: false,
        active: true,
        reason: 'prompt_path_not_configured',
        path: null,
        content: null,
      };
    }
    let content;
    try {
      content = readRegularFileBounded(state.sloptimize.promptPath, MAX_PROMPT_BYTES);
    } catch {
      return {
        tool: 'sloptimize',
        loaded: false,
        active: true,
        reason: 'prompt_path_not_configured',
        path: null,
        content: null,
      };
    }
    return {
      tool: 'sloptimize',
      loaded: true,
      active: true,
      reason: 'loaded',
      path: state.sloptimize.promptPath,
      content,
    };
  }

  if (key === 'graph-navigation' || key === 'graphnavigation' || key === 'graph-nav') {
    if (!state.graphNavigation.active) {
      return {
        tool: 'graph-navigation',
        loaded: false,
        active: false,
        reason: state.graphNavigation.reason,
        path: null,
        content: null,
      };
    }
    if (!state.graphNavigation.promptPath) {
      return {
        tool: 'graph-navigation',
        loaded: false,
        active: true,
        reason: 'prompt_path_not_configured',
        path: null,
        content: null,
      };
    }
    let content;
    try {
      content = readRegularFileBounded(state.graphNavigation.promptPath, MAX_PROMPT_BYTES);
    } catch {
      return {
        tool: 'graph-navigation',
        loaded: false,
        active: true,
        reason: 'prompt_path_not_configured',
        path: null,
        content: null,
      };
    }
    return {
      tool: 'graph-navigation',
      loaded: true,
      active: true,
      reason: 'loaded',
      path: state.graphNavigation.promptPath,
      content,
    };
  }

  throw new Error(`Unknown tooling prompt target: ${String(tool).slice(0, 64)}`);
}

function formatToolingRuntimeHint(state) {
  if (!state || typeof state !== 'object') return '';
  const lines = [];

  if (state.sloptimize && state.sloptimize.active) {
    lines.push(
      `SlopTimize (st) active (mode=${state.sloptimize.mode}): prefix shell commands with \`st\` for token savings; lazy-load \`$CREW_SLOPTIMIZE_PROMPT\` (or \`executiveModel.sloptimizePromptPath\` in \`$CREW_CONFIG_DIR/registry.json\`) only when needed.`
    );
  } else if (state.sloptimize && state.sloptimize.optOut) {
    lines.push(
      `SlopTimize (st) disabled (${state.sloptimize.reason}): run ordinary shell commands with zero \`st\` prefixing; skip \`sloptimize.md\`.`
    );
  }

  if (state.graphNavigation && state.graphNavigation.active) {
    const ownerHint = state.graphNavigation.ownedByFlashmob
      ? 'owned by `crew-flashmob` (read-only; refresh via `crew-flashmob graph refresh`)'
      : 'solo mode (`crew-graph build --json --owner userchamp --respect-owner`)';
    lines.push(
      `Graph Navigation active (mode=${state.graphNavigation.mode}, ${ownerHint}): for cross-file repros, lazy-load \`$CREW_GRAPH_NAVIGATION_PROMPT\` (or \`executiveModel.graphNavigationPromptPath\` in \`$CREW_CONFIG_DIR/registry.json\`) using sanitized symbols only.`
    );
  } else if (state.graphNavigation && state.graphNavigation.optOut) {
    lines.push(
      'Graph Navigation disabled: use ordinary search/reads; skip graph tools and `graph-navigation.md`.'
    );
  }

  return lines.join('\n');
}

module.exports = {
  VALID_TOOLING_MODES,
  normalizeToolingMode,
  normalizeExplicitFlagMode,
  isStDisabledEnv,
  getUserchampConfigPath,
  resolveVerifiedPromptPath,
  readPersistedToolingConfig,
  readCrewRegistryTooling,
  resolveToolingIntegrationOptions,
  persistToolingConfig,
  findExecutableOnPath,
  hasVerifiedLocalGraph,
  readGraphOwner,
  evaluateToolingState,
  lazyLoadToolingPrompt,
  formatToolingRuntimeHint,
};
