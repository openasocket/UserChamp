#!/usr/bin/env node
'use strict';

const { migrateCodexConfig } = require('./codex-config');
const { syncCursorHarness, mergeCursorHooksJson } = require('./cursor-sync');
const {
  normalizeAntigravityMode,
  resolveAntigravityMode,
  applyAntigravityPluginMode,
  syncAntigravityGlobalRule,
} = require('./antigravity-mode');
// Cross-platform (Windows, macOS, Linux) hermetic auto-discovery installer & updater
// for UserChamp (Rescue Ray / Rae).
// Zero external dependencies, Node >=18.
// Discovers and syncs all 8 compatible AI agent harnesses:
//   1. Claude Code
//   2. OpenAI Codex
//   3. Grok CLI
//   4. Antigravity CLI
//   5. Gemini CLI
//   6. GitHub Copilot CLI
//   7. Pi / Oh My Pi
//   8. OpenCode / Kilo Code
// Enforces RT-GATE-10 (shell: false always, safe npm .cmd shim resolution, scrubbed child env),
// strict ^[a-z0-9-]+$ Grok TOML merging, and superseded cache-version / duplicate pruning.

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const {
  getCrewConfigDir,
  validatePersonaDescriptorFile,
} = require('../hooks/ensemble');
const {
  normalizeToolingMode,
  normalizeExplicitFlagMode,
  resolveToolingIntegrationOptions,
  persistToolingConfig,
} = require('../hooks/tooling');

const ROOT = path.resolve(__dirname, '..');
const PLUGIN_ID = 'userchamp';
const REPO_SLUG = 'openasocket/UserChamp';
const REPO_URL = 'https://github.com/openasocket/UserChamp';
const REPO_GIT_URL = 'https://github.com/openasocket/UserChamp.git';
const PRESENCE_MAX_LINE_BYTES = 4096;

let atomicRegistryNonce = 0;

const SYNC_ITEMS = [
  'AGENTS.md',
  'README.md',
  'SPEC.md',
  'CREW_PROTOCOL.md',
  'LICENSE',
  'package.json',
  'crew-persona.json',
  'plugin.json',
  'gemini-extension.json',
  '.claude-plugin',
  '.cursor-plugin',
  'rules',
  '.codex-plugin',
  '.github',
  '.grok-plugin',
  '.opencode',
  '.crew',
  'pi-extension',
  'agents',
  'skills',
  'hooks',
  'assets',
  'favicon.ico',
];

const SAFE_PLUGIN_ID_RE = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;
const SAFE_VERSION_RE = /^[0-9A-Za-z][0-9A-Za-z._-]{0,63}$/;
const SHELL_METACHAR_RE = /[&|;<>^%!`$\r\n\0"'()\t]/;
const CONTROL_CHAR_RE = /[\r\n\0]/;
const CMD_BATCH_EXT_RE = /\.(?:cmd|bat)[\s.]*$/i;
const SAFE_WIN_PATHEXT = new Set(['.exe', '.cmd', '.bat']);

const DANGEROUS_CHILD_ENV_VARS = [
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
];

function assertSafePluginId(value, context = 'pluginId') {
  if (
    typeof value !== 'string' ||
    value.length === 0 ||
    value.length > 64 ||
    !SAFE_PLUGIN_ID_RE.test(value)
  ) {
    throw new Error(
      `Invalid ${context}: must match ^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$ (1-64 chars), got ${JSON.stringify(String(value).slice(0, 64))}`
    );
  }
  return value;
}

function readCurrentVersion() {
  try {
    const raw = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version;
    if (
      typeof raw === 'string' &&
      SAFE_VERSION_RE.test(raw) &&
      !raw.includes('..') &&
      !raw.includes('/') &&
      !raw.includes('\\')
    ) {
      return raw;
    }
  } catch {
    // Fallback to default version
  }
  return '0.1.0';
}

function getHomeDir(env = process.env) {
  return (env && (env.HOME || env.USERPROFILE)) || os.homedir();
}

function scrubChildEnv(env = process.env) {
  const clean = { ...(env || {}) };
  for (const key of DANGEROUS_CHILD_ENV_VARS) {
    delete clean[key];
  }
  clean.GIT_CONFIG_NOSYSTEM = '1';
  return clean;
}

function containsShellMetacharacters(value) {
  return typeof value !== 'string' || SHELL_METACHAR_RE.test(value);
}

/**
 * Parses a Windows npm `.cmd` shim (e.g., `"%dp0%\node_modules\pkg\bin\cli.js"` or
 * `"%~dp0\node_modules\pkg\bin\cli.js"`) into a verified, base-dir-contained Node.js
 * entrypoint via `fs.realpathSync` so shims run via `process.execPath` with `shell: false`
 * (`RT-GATE-10`).
 */
function resolveCmdShim(cmdPath) {
  if (typeof cmdPath !== 'string' || !CMD_BATCH_EXT_RE.test(cmdPath)) {
    return null;
  }
  if (/[\s.]$/.test(cmdPath)) {
    return null;
  }
  try {
    const stat = fs.lstatSync(cmdPath);
    if (!stat.isFile() || stat.size > 16384) return null;

    const content = fs.readFileSync(cmdPath, 'utf8');
    const match = content.match(/"(?:%dp0%|%~dp0)[\\/]([^"\r\n]+\.(?:c?js|mjs))"/i);
    if (!match) return null;

    const relScript = match[1].replace(/\\/g, '/');
    if (
      relScript.startsWith('/') ||
      relScript.includes('\0') ||
      relScript.split('/').includes('..')
    ) {
      return null;
    }

    const baseDir = fs.realpathSync(path.dirname(cmdPath));
    const candidate = path.resolve(baseDir, relScript);
    const resolvedScript = fs.realpathSync(candidate);

    const relCheck = path.relative(baseDir, resolvedScript);
    if (!relCheck || relCheck.startsWith('..') || path.isAbsolute(relCheck)) {
      return null;
    }
    if (!/\.(?:c?js|mjs)$/i.test(resolvedScript)) {
      return null;
    }
    if (!fs.statSync(resolvedScript).isFile()) {
      return null;
    }
    return {
      command: process.execPath,
      scriptPath: resolvedScript,
    };
  } catch {
    return null;
  }
}

/**
 * Builds a strictly shell-free spawn specification (`shell: false` always) (`RT-GATE-10`).
 * Rejects NUL/CR/LF in all args, rejects shell metacharacters on `.cmd`/`.bat` shims,
 * resolves verifiable npm `.cmd` shims to direct `node <script>`, and refuses unresolvable shims.
 */
function buildSafeSpawnSpec(binPath, args) {
  if (typeof binPath !== 'string' || !binPath || !Array.isArray(args)) {
    return { ok: false, error: 'invalid command arguments' };
  }
  if (CONTROL_CHAR_RE.test(binPath)) {
    return { ok: false, error: 'control characters rejected in executable path' };
  }
  for (const arg of args) {
    if (typeof arg !== 'string' || CONTROL_CHAR_RE.test(arg)) {
      return { ok: false, error: 'control characters rejected in command argument' };
    }
  }

  if (CMD_BATCH_EXT_RE.test(binPath)) {
    if (/[\s.]$/.test(binPath)) {
      return { ok: false, error: 'trailing dot/space rejected on .cmd/.bat path (RT-GATE-10)' };
    }
    if (containsShellMetacharacters(binPath)) {
      return { ok: false, error: 'shell metacharacters rejected in .cmd/.bat path (RT-GATE-10)' };
    }
    for (const arg of args) {
      if (containsShellMetacharacters(arg)) {
        return { ok: false, error: 'shell metacharacters rejected in .cmd/.bat arguments (RT-GATE-10)' };
      }
    }
    const resolved = resolveCmdShim(binPath);
    if (!resolved) {
      return {
        ok: false,
        error: 'refused to execute unresolvable .cmd/.bat shim without verified Node entrypoint (RT-GATE-10)',
      };
    }
    return {
      ok: true,
      command: resolved.command,
      args: [resolved.scriptPath, ...args],
      shell: false,
      resolvedFromShim: true,
    };
  }

  return {
    ok: true,
    command: binPath,
    args: [...args],
    shell: false,
    resolvedFromShim: false,
  };
}

function findBinaryOnPath(binaryName, env = process.env) {
  if (!binaryName || typeof binaryName !== 'string') return null;
  const isWin = process.platform === 'win32';
  const home = getHomeDir(env);
  const pathSep = isWin ? ';' : ':';
  const hasExplicitEmptyPath =
    env && Object.prototype.hasOwnProperty.call(env, 'PATH') && env.PATH === '';
  const rawDirs = ((env && env.PATH) || '').split(pathSep).filter(Boolean);

  const userExtraDirs = isWin
    ? [
        path.join(home, '.grok', 'bin'),
        path.join(home, 'AppData', 'Roaming', 'npm'),
        path.join(home, 'AppData', 'Local', 'Programs'),
      ]
    : [path.join(home, '.grok', 'bin'), path.join(home, '.local', 'bin')];

  const systemExtraDirs = isWin ? [] : ['/opt/homebrew/bin', '/usr/local/bin'];
  const extraDirs = hasExplicitEmptyPath
    ? userExtraDirs
    : [...userExtraDirs, ...systemExtraDirs];
  const searchDirs = [...new Set([...rawDirs, ...extraDirs])];

  const exts = isWin
    ? env && env.PATHEXT
      ? env.PATHEXT.split(';')
          .map((e) => e.trim().toLowerCase())
          .filter((e) => SAFE_WIN_PATHEXT.has(e))
      : ['.exe', '.cmd', '.bat']
    : [''];

  for (const dir of searchDirs) {
    for (const ext of exts) {
      const candidate = path.join(dir, isWin ? `${binaryName}${ext}` : binaryName);
      try {
        const st = fs.statSync(candidate);
        if (st.isFile()) return candidate;
      } catch {
        continue;
      }
    }
  }
  return null;
}

function runCliSafe(binPath, args, env = process.env, timeoutMs = 25000) {
  const spec = buildSafeSpawnSpec(binPath, args);
  if (!spec.ok) {
    return { ok: false, status: -1, stdout: '', stderr: spec.error };
  }
  const res = spawnSync(spec.command, spec.args, {
    cwd: ROOT,
    env: scrubChildEnv(env),
    encoding: 'utf8',
    timeout: timeoutMs,
    shell: false,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  return {
    ok: res.status === 0,
    status: res.status ?? -1,
    stdout: String(res.stdout || '').trim(),
    stderr: String(res.stderr || '').trim(),
  };
}

function copyTreeFiltered(srcDir, destDir) {
  fs.mkdirSync(destDir, { recursive: true });
  for (const item of SYNC_ITEMS) {
    const srcPath = path.join(srcDir, item);
    if (!fs.existsSync(srcPath)) continue;
    const destPath = path.join(destDir, item);
    fs.cpSync(srcPath, destPath, { recursive: true, force: true });
  }
}

function getLatestCommitSha(env = process.env) {
  const gitBin = findBinaryOnPath('git', env);
  if (!gitBin) return '';
  const nullDev = process.platform === 'win32' ? 'NUL' : '/dev/null';
  const res = runCliSafe(
    gitBin,
    ['-c', `core.hooksPath=${nullDev}`, '-c', 'core.fsmonitor=false', 'rev-parse', 'HEAD'],
    env,
    5000
  );
  return res.ok && /^[0-9a-fA-F]{7,40}$/.test(res.stdout) ? res.stdout.slice(0, 40) : '';
}

// ---------------------------------------------------------------------------
// Strict ^[a-z0-9-]+$ Grok TOML Merger (Single-Line & Multi-Line Safe)
// ---------------------------------------------------------------------------

function stripTomlCommentOutsideQuotes(line) {
  let inQuote = null;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (inQuote) {
      if (inQuote === '"' && ch === '\\' && i + 1 < line.length) {
        i += 1;
        continue;
      }
      if (ch === inQuote) {
        inQuote = null;
      }
    } else if (ch === '"' || ch === "'") {
      inQuote = ch;
    } else if (ch === '#') {
      return line.slice(0, i);
    }
  }
  return line;
}

function extractTomlStringElements(block) {
  const bracketStart = block.indexOf('[');
  const bracketEnd = block.lastIndexOf(']');
  if (bracketStart === -1 || bracketEnd <= bracketStart) return [];
  const inner = block.slice(bracketStart + 1, bracketEnd);
  const items = [];
  let i = 0;
  while (i < inner.length) {
    const ch = inner[i];
    if (ch === '#') {
      while (i < inner.length && inner[i] !== '\n') i += 1;
      continue;
    }
    if (ch === '"' || ch === "'") {
      const quote = ch;
      i += 1;
      let val = '';
      let closed = false;
      while (i < inner.length) {
        const c = inner[i];
        if (quote === '"' && c === '\\' && i + 1 < inner.length) {
          val += '\\' + inner[i + 1];
          i += 2;
          continue;
        }
        if (c === quote) {
          closed = true;
          i += 1;
          break;
        }
        val += c;
        i += 1;
      }
      if (closed) items.push(val);
    } else {
      i += 1;
    }
  }
  return items;
}

function countBracketDeltaOutsideQuotes(text) {
  let delta = 0;
  let inQuote = null;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (inQuote) {
      if (inQuote === '"' && ch === '\\' && i + 1 < text.length) {
        i += 1;
        continue;
      }
      if (ch === inQuote) inQuote = null;
    } else if (ch === '"' || ch === "'") {
      inQuote = ch;
    } else if (ch === '#') {
      break;
    } else if (ch === '[') {
      delta += 1;
    } else if (ch === ']') {
      delta -= 1;
    }
  }
  return delta;
}

function mergeGrokEnabledPluginsToml(tomlContent, pluginId) {
  const safePluginId = assertSafePluginId(pluginId, 'pluginId');
  const text = String(tomlContent || '').replace(/\r\n/g, '\n');
  const lines = text.split('\n');

  const hasRealPluginsHeader = lines.some(
    (line) => stripTomlCommentOutsideQuotes(line).trim() === '[plugins]'
  );
  if (!hasRealPluginsHeader) {
    const prefix = text.trimEnd();
    return (prefix ? `${prefix}\n\n` : '') + `[plugins]\nenabled = ["${safePluginId}"]\n`;
  }

  const collected = new Set();
  let scanInPlugins = false;
  let collectingBlock = false;
  let bracketDepth = 0;
  let blockBuf = '';

  const ingestBlock = (rawBlock) => {
    for (const rawItem of extractTomlStringElements(rawBlock)) {
      const clean = rawItem.trim();
      if (clean && clean.length <= 64 && SAFE_PLUGIN_ID_RE.test(clean)) {
        collected.add(clean);
      }
    }
  };

  for (const line of lines) {
    const code = stripTomlCommentOutsideQuotes(line);
    const trimmed = code.trim();
    if (!collectingBlock && /^\[.+\]$/.test(trimmed)) {
      scanInPlugins = trimmed === '[plugins]';
      continue;
    }
    if (scanInPlugins && !collectingBlock && /^enabled\s*=\s*\[/.test(trimmed)) {
      collectingBlock = true;
      blockBuf = code;
      bracketDepth = countBracketDeltaOutsideQuotes(code);
      if (bracketDepth <= 0) {
        ingestBlock(blockBuf);
        collectingBlock = false;
        blockBuf = '';
      }
      continue;
    }
    if (collectingBlock) {
      blockBuf += '\n' + code;
      bracketDepth += countBracketDeltaOutsideQuotes(code);
      if (bracketDepth <= 0) {
        ingestBlock(blockBuf);
        collectingBlock = false;
        blockBuf = '';
      }
    }
  }
  if (collectingBlock && blockBuf) {
    ingestBlock(blockBuf);
  }

  collected.add(safePluginId);
  const formattedArray = `enabled = [${[...collected].map((p) => `"${p}"`).join(', ')}]`;

  const out = [];
  let inPlugins = false;
  let insertedEnabledLine = false;
  let skippingBlock = false;
  let skipDepth = 0;

  for (const line of lines) {
    const code = stripTomlCommentOutsideQuotes(line);
    const trimmed = code.trim();
    if (skippingBlock) {
      skipDepth += countBracketDeltaOutsideQuotes(code);
      if (skipDepth <= 0) {
        skippingBlock = false;
      }
      continue;
    }
    if (/^\[.+\]$/.test(trimmed)) {
      if (inPlugins && !insertedEnabledLine) {
        out.push(formattedArray);
        insertedEnabledLine = true;
      }
      inPlugins = trimmed === '[plugins]';
      out.push(line);
      continue;
    }
    if (inPlugins && /^enabled\s*=\s*\[/.test(trimmed)) {
      if (!insertedEnabledLine) {
        out.push(formattedArray);
        insertedEnabledLine = true;
      }
      const depth = countBracketDeltaOutsideQuotes(code);
      if (depth > 0) {
        skippingBlock = true;
        skipDepth = depth;
      }
      continue;
    }
    out.push(line);
  }
  if (inPlugins && !insertedEnabledLine) {
    out.push(formattedArray);
  }
  return out.join('\n');
}

// ---------------------------------------------------------------------------
// 8-Harness Syncers (with Superseded Cache-Version & Duplicate Pruning)
// ---------------------------------------------------------------------------

function syncClaudeCode(binPath, home, version, commitSha, opts) {
  const claudeRoot = (opts.env && opts.env.CLAUDE_CONFIG_DIR) || path.join(home, '.claude');
  const pluginsRoot = path.join(claudeRoot, 'plugins');
  const hasDir = fs.existsSync(claudeRoot);
  if (!binPath && !hasDir) {
    return { harness: 'Claude Code', detected: false, action: 'skipped (not installed)' };
  }
  if (opts.dryRun) {
    return {
      harness: 'Claude Code',
      detected: true,
      binary: binPath || claudeRoot,
      action: `would update to v${version} and prune superseded cache versions`,
    };
  }

  const actions = [];
  if (binPath) {
    runCliSafe(binPath, ['plugin', 'marketplace', 'add', REPO_SLUG], opts.env);
    runCliSafe(binPath, ['plugin', 'marketplace', 'update', PLUGIN_ID], opts.env);
    const up = runCliSafe(binPath, ['plugin', 'update', `${PLUGIN_ID}@${PLUGIN_ID}`], opts.env);
    if (!up.ok) {
      runCliSafe(binPath, ['plugin', 'install', `${PLUGIN_ID}@${PLUGIN_ID}`], opts.env);
    }
    actions.push('CLI updated');
  }

  if (fs.existsSync(pluginsRoot) || hasDir) {
    fs.mkdirSync(pluginsRoot, { recursive: true });
    const nowIso = new Date().toISOString();
    const mpDir = path.join(pluginsRoot, 'marketplaces', PLUGIN_ID);
    copyTreeFiltered(ROOT, mpDir);

    const cacheParent = path.join(pluginsRoot, 'cache', PLUGIN_ID, PLUGIN_ID);
    const targetCacheDir = path.join(cacheParent, version);
    copyTreeFiltered(ROOT, targetCacheDir);

    // Prune all superseded version directories instead of leaving stale copies behind
    let prunedCount = 0;
    if (fs.existsSync(cacheParent)) {
      for (const entry of fs.readdirSync(cacheParent)) {
        if (entry !== version) {
          fs.rmSync(path.join(cacheParent, entry), { recursive: true, force: true });
          prunedCount += 1;
        }
      }
    }

    const knownMpFile = path.join(pluginsRoot, 'known_marketplaces.json');
    try {
      const known = fs.existsSync(knownMpFile)
        ? JSON.parse(fs.readFileSync(knownMpFile, 'utf8'))
        : {};
      known[PLUGIN_ID] = {
        source: { source: 'github', repo: REPO_SLUG },
        installLocation: mpDir,
        lastUpdated: nowIso,
      };
      fs.writeFileSync(knownMpFile, JSON.stringify(known, null, 2) + '\n', 'utf8');
    } catch {
      // Best-effort known_marketplaces.json sync
    }

    const installedFile = path.join(pluginsRoot, 'installed_plugins.json');
    if (fs.existsSync(installedFile)) {
      try {
        const data = JSON.parse(fs.readFileSync(installedFile, 'utf8'));
        data.plugins = data.plugins || {};
        const key = `${PLUGIN_ID}@${PLUGIN_ID}`;
        const prevEntry = Array.isArray(data.plugins[key]) && data.plugins[key][0];
        data.plugins[key] = [
          {
            scope: (prevEntry && prevEntry.scope) || 'user',
            installPath: targetCacheDir,
            version,
            installedAt: (prevEntry && prevEntry.installedAt) || nowIso,
            lastUpdated: nowIso,
            ...(commitSha ? { gitCommitSha: commitSha } : {}),
          },
        ];
        fs.writeFileSync(installedFile, JSON.stringify(data, null, 2) + '\n', 'utf8');
      } catch {
        // Best-effort installed_plugins.json sync
      }
    }

    const settingsFile = path.join(claudeRoot, 'settings.json');
    if (fs.existsSync(settingsFile)) {
      try {
        const s = JSON.parse(fs.readFileSync(settingsFile, 'utf8'));
        s.enabledPlugins = s.enabledPlugins || {};
        s.enabledPlugins[`${PLUGIN_ID}@${PLUGIN_ID}`] = true;
        s.extraKnownMarketplaces = s.extraKnownMarketplaces || {};
        s.extraKnownMarketplaces[PLUGIN_ID] = {
          source: { source: 'github', repo: REPO_SLUG },
        };
        fs.writeFileSync(settingsFile, JSON.stringify(s, null, 2) + '\n', 'utf8');
      } catch {
        // Best-effort settings.json sync
      }
    }

    actions.push(
      `cache & marketplaces synced -> v${version}${prunedCount > 0 ? ` (pruned ${prunedCount} old)` : ''}`
    );
  }

  return {
    harness: 'Claude Code',
    detected: true,
    binary: binPath || claudeRoot,
    action: actions.join(' · '),
  };
}

function syncCodex(binPath, home, version, opts) {
  migrateCodexConfig({ home, env: opts.env, binary: binPath, dryRun: opts.dryRun });
  const codexRoot = (opts.env && opts.env.CODEX_HOME) || path.join(home, '.codex');
  const hasDir = fs.existsSync(codexRoot);
  if (!binPath && !hasDir) {
    return { harness: 'OpenAI Codex', detected: false, action: 'skipped (not installed)' };
  }
  if (opts.dryRun) {
    return {
      harness: 'OpenAI Codex',
      detected: true,
      binary: binPath || codexRoot,
      action: `would update to v${version} and prune superseded caches`,
    };
  }

  const actions = [];
  if (binPath) {
    runCliSafe(binPath, ['plugin', 'marketplace', 'add', REPO_SLUG], opts.env);
    runCliSafe(binPath, ['plugin', 'add', `${PLUGIN_ID}@${PLUGIN_ID}`], opts.env);
    actions.push('CLI updated');
  }

  if (hasDir || fs.existsSync(codexRoot)) {
    const personaCacheRoot = path.join(codexRoot, 'plugins', 'cache', PLUGIN_ID);
    const cacheParent = path.join(personaCacheRoot, PLUGIN_ID);
    const targetCacheDir = path.join(cacheParent, version);
    copyTreeFiltered(ROOT, targetCacheDir);

    // Prune superseded version directories AND stale plugin-install-* siblings
    let prunedCount = 0;
    if (fs.existsSync(cacheParent)) {
      for (const entry of fs.readdirSync(cacheParent)) {
        if (entry !== version) {
          fs.rmSync(path.join(cacheParent, entry), { recursive: true, force: true });
          prunedCount += 1;
        }
      }
    }
    if (fs.existsSync(personaCacheRoot)) {
      for (const sibling of fs.readdirSync(personaCacheRoot)) {
        if (sibling.startsWith('plugin-install-')) {
          fs.rmSync(path.join(personaCacheRoot, sibling), { recursive: true, force: true });
          prunedCount += 1;
        }
      }
    }

    const codexConfig = path.join(codexRoot, 'config.toml');
    if (fs.existsSync(codexConfig)) {
      try {
        let toml = fs.readFileSync(codexConfig, 'utf8');
        let changed = false;
        if (!toml.includes(`[marketplaces.${PLUGIN_ID}]`)) {
          toml =
            toml.trimEnd() +
            `\n\n[marketplaces.${PLUGIN_ID}]\nsource_type = "git"\nsource = "${REPO_GIT_URL}"\n`;
          changed = true;
        }
        if (!toml.includes(`[plugins."${PLUGIN_ID}@${PLUGIN_ID}"]`)) {
          toml =
            toml.trimEnd() + `\n\n[plugins."${PLUGIN_ID}@${PLUGIN_ID}"]\nenabled = true\n`;
          changed = true;
        } else {
          const updated = toml.replace(
            /(\[plugins\."userchamp@userchamp"\]\s*\n\s*enabled\s*=\s*)false/g,
            '$1true'
          );
          if (updated !== toml) {
            toml = updated;
            changed = true;
          }
        }
        if (changed) fs.writeFileSync(codexConfig, toml, 'utf8');
      } catch {
        // Best-effort Codex config.toml sync
      }
    }

    actions.push(
      `cache & config.toml synced -> v${version}${prunedCount > 0 ? ` (pruned ${prunedCount} stale)` : ''}`
    );
  }

  return {
    harness: 'OpenAI Codex',
    detected: true,
    binary: binPath || codexRoot,
    action: actions.join(' · ') || `updated to v${version}`,
  };
}

function syncGrok(binPath, home, version, commitSha, opts) {
  const grokRoot = path.join(home, '.grok');
  const hasDir = fs.existsSync(grokRoot);
  if (!binPath && !hasDir) {
    return { harness: 'Grok CLI', detected: false, action: 'skipped (not installed)' };
  }
  if (opts.dryRun) {
    return {
      harness: 'Grok CLI',
      detected: true,
      binary: binPath || grokRoot,
      action: `would update to v${version} and prune duplicate installs`,
    };
  }

  const actions = [];
  if (binPath) {
    runCliSafe(binPath, ['plugin', 'install', REPO_SLUG, '--trust'], opts.env);
    actions.push('CLI updated');
  }

  const nowIso = new Date().toISOString();
  const grokConfig = path.join(grokRoot, 'config.toml');
  if (fs.existsSync(grokConfig)) {
    try {
      const raw = fs.readFileSync(grokConfig, 'utf8');
      const normalized = mergeGrokEnabledPluginsToml(raw, PLUGIN_ID);
      if (normalized !== raw) {
        fs.writeFileSync(grokConfig, normalized, 'utf8');
        actions.push('merged config.toml');
      }
    } catch {
      // Best-effort Grok config.toml merge
    }
  }

  const installedDir = path.join(grokRoot, 'installed-plugins');
  if (fs.existsSync(installedDir)) {
    const hashDirRe = new RegExp(`^${PLUGIN_ID}-[0-9a-f]{6,}$`, 'i');
    const matchingDirs = fs
      .readdirSync(installedDir, { withFileTypes: true })
      .filter(
        (d) =>
          d.isDirectory() &&
          (d.name.toLowerCase() === PLUGIN_ID ||
            d.name.toLowerCase() === `${PLUGIN_ID}-local` ||
            d.name.toLowerCase().startsWith(`${PLUGIN_ID}-`))
      )
      .map((d) => {
        const full = path.join(installedDir, d.name);
        let mtimeMs = 0;
        try {
          mtimeMs = fs.statSync(full).mtimeMs;
        } catch {
          mtimeMs = 0;
        }
        const priority = hashDirRe.test(d.name)
          ? 0
          : d.name.toLowerCase() === `${PLUGIN_ID}-local`
            ? 1
            : 2;
        return { name: d.name, full, priority, mtimeMs };
      })
      .sort((a, b) => {
        if (a.priority !== b.priority) return a.priority - b.priority;
        return b.mtimeMs - a.mtimeMs;
      });

    const canonical = matchingDirs[0];
    const targetFolder = (canonical && canonical.name) || `${PLUGIN_ID}-local`;
    const targetPath = path.join(installedDir, targetFolder);
    copyTreeFiltered(ROOT, targetPath);

    // Prune duplicate userchamp-* directories and stale registry.json keys
    let prunedCount = 0;
    for (const stale of matchingDirs.slice(1)) {
      try {
        fs.rmSync(stale.full, { recursive: true, force: true });
        prunedCount += 1;
      } catch {
        // Ignore cleanup failure
      }
    }

    const regFile = path.join(installedDir, 'registry.json');
    try {
      const reg = fs.existsSync(regFile)
        ? JSON.parse(fs.readFileSync(regFile, 'utf8'))
        : { version: 1, repos: {} };
      reg.repos = reg.repos || {};
      for (const regKey of Object.keys(reg.repos)) {
        const lower = regKey.toLowerCase();
        if (
          regKey !== targetFolder &&
          (lower === PLUGIN_ID || lower === `${PLUGIN_ID}-local` || lower.startsWith(`${PLUGIN_ID}-`))
        ) {
          delete reg.repos[regKey];
        }
      }
      const existing = reg.repos[targetFolder];
      reg.repos[targetFolder] = {
        kind: {
          type: 'Git',
          url: REPO_URL,
          commit: commitSha || (existing && existing.kind && existing.kind.commit) || 'HEAD',
        },
        installed_at: (existing && existing.installed_at) || nowIso,
        updated_at: nowIso,
        path: targetPath,
        plugins: { [PLUGIN_ID]: {} },
      };
      fs.writeFileSync(regFile, JSON.stringify(reg, null, 2) + '\n', 'utf8');
    } catch {
      // Best-effort registry.json update
    }

    actions.push(
      `synced ${targetFolder} -> v${version}${prunedCount > 0 ? ` (pruned ${prunedCount} duplicate)` : ''}`
    );
  }

  return {
    harness: 'Grok CLI',
    detected: true,
    binary: binPath || grokRoot,
    action: actions.join(' · ') || `updated to v${version}`,
  };
}

function syncAntigravity(binPath, home, version, opts) {
  const agyPluginsRoot = path.join(home, '.gemini', 'config', 'plugins');
  const agyPluginDir = path.join(agyPluginsRoot, PLUGIN_ID);
  const hasDir = fs.existsSync(agyPluginsRoot);
  const antigravityMode = resolveAntigravityMode(
    { antigravityMode: opts && opts.antigravityMode },
    opts && opts.env
  );
  if (!binPath && !hasDir) {
    return { harness: 'Antigravity CLI', detected: false, action: 'skipped (not installed)' };
  }
  if (opts.dryRun) {
    return {
      harness: 'Antigravity CLI',
      detected: true,
      binary: binPath || agyPluginDir,
      action: `would update to v${version} (mode=${antigravityMode})`,
    };
  }

  if (binPath) {
    runCliSafe(binPath, ['plugin', 'install', REPO_URL], opts.env);
  }
  let hasPluginDir = false;
  try {
    fs.lstatSync(agyPluginDir);
    hasPluginDir = true;
  } catch {
    hasPluginDir = false;
  }
  if (hasDir || hasPluginDir) {
    if (hasPluginDir && fs.lstatSync(agyPluginDir).isSymbolicLink()) {
      throw new Error(`Anti-hijack violation: Antigravity pluginDir must not be a symlink (${agyPluginDir})`);
    }
    copyTreeFiltered(ROOT, agyPluginDir);
    hasPluginDir = true;
  }
  if (hasPluginDir) {
    applyAntigravityPluginMode(agyPluginDir, antigravityMode);
    syncAntigravityGlobalRule(home, antigravityMode);
  }
  return {
    harness: 'Antigravity CLI',
    detected: true,
    binary: binPath || agyPluginDir,
    action: `synced ~/.gemini/config/plugins/${PLUGIN_ID} -> v${version} (mode=${antigravityMode})`,
  };
}

function syncGeminiCli(binPath, home, version, opts) {
  const geminiRoot = path.join(home, '.gemini');
  const geminiExtRoot = path.join(geminiRoot, 'extensions');
  const hasDir = fs.existsSync(geminiExtRoot);
  if (!binPath && !hasDir) {
    return { harness: 'Gemini CLI', detected: false, action: 'skipped (not installed)' };
  }
  if (opts.dryRun) {
    return {
      harness: 'Gemini CLI',
      detected: true,
      binary: binPath || geminiExtRoot,
      action: `would update to v${version}`,
    };
  }

  const extDir = path.join(geminiExtRoot, PLUGIN_ID);
  if (fs.existsSync(geminiRoot)) {
    copyTreeFiltered(ROOT, extDir);
  }
  return {
    harness: 'Gemini CLI',
    detected: true,
    binary: binPath || extDir,
    action: `synced ~/.gemini/extensions/${PLUGIN_ID} -> v${version}`,
  };
}

function syncCopilotCli(binPath, home, version, opts) {
  const copilotRoot = path.join(home, '.copilot');
  const hasDir = fs.existsSync(copilotRoot);
  if (!binPath && !hasDir) {
    return { harness: 'GitHub Copilot CLI', detected: false, action: 'skipped (not installed)' };
  }
  if (opts.dryRun) {
    return {
      harness: 'GitHub Copilot CLI',
      detected: true,
      binary: binPath || copilotRoot,
      action: `would update to v${version}`,
    };
  }

  const actions = [];
  if (binPath) {
    runCliSafe(binPath, ['plugin', 'marketplace', 'add', REPO_SLUG], opts.env);
    const up = runCliSafe(binPath, ['plugin', 'update', `${PLUGIN_ID}@${PLUGIN_ID}`], opts.env);
    if (!up.ok) {
      runCliSafe(binPath, ['plugin', 'install', `${PLUGIN_ID}@${PLUGIN_ID}`], opts.env);
    }
    actions.push(`CLI updated -> v${version}`);
  }
  if (hasDir) {
    const dest = path.join(copilotRoot, 'plugins', PLUGIN_ID);
    copyTreeFiltered(ROOT, dest);
    actions.push(`synced ~/.copilot/plugins/${PLUGIN_ID} -> v${version}`);
  }
  return {
    harness: 'GitHub Copilot CLI',
    detected: true,
    binary: binPath || copilotRoot,
    action: actions.join(' · '),
  };
}

function syncPiAndOpenCode(bins, home, version, opts) {
  const results = [];
  const piBin = bins.pi || bins.omp;
  const piDir = path.join(home, '.pi', 'agent', 'extensions');
  if (piBin || fs.existsSync(piDir)) {
    if (opts.dryRun) {
      results.push({
        harness: 'Pi / Oh My Pi',
        detected: true,
        binary: piBin || piDir,
        action: `would sync pi-extension -> v${version}`,
      });
    } else {
      if (piBin) runCliSafe(piBin, ['install', ROOT], opts.env);
      if (fs.existsSync(piDir)) {
        copyTreeFiltered(ROOT, path.join(piDir, PLUGIN_ID));
      }
      results.push({
        harness: 'Pi / Oh My Pi',
        detected: true,
        binary: piBin || piDir,
        action: `synced pi-extension -> v${version}`,
      });
    }
  } else {
    results.push({ harness: 'Pi / Oh My Pi', detected: false, action: 'skipped (not installed)' });
  }

  const ocBin = bins.opencode || bins.kilo;
  const xdgConfig = (opts.env && opts.env.XDG_CONFIG_HOME) || path.join(home, '.config');
  const ocRoot = path.join(xdgConfig, 'opencode');
  const ocDir = path.join(ocRoot, 'plugins');
  if (ocBin || fs.existsSync(ocRoot)) {
    if (opts.dryRun) {
      results.push({
        harness: 'OpenCode / Kilo Code',
        detected: true,
        binary: ocBin || ocDir,
        action: `would sync ${PLUGIN_ID}.mjs -> v${version}`,
      });
    } else {
      fs.mkdirSync(ocDir, { recursive: true });
      fs.copyFileSync(
        path.join(ROOT, '.opencode', 'plugins', `${PLUGIN_ID}.mjs`),
        path.join(ocDir, `${PLUGIN_ID}.mjs`)
      );
      results.push({
        harness: 'OpenCode / Kilo Code',
        detected: true,
        binary: ocBin || ocDir,
        action: `synced ${PLUGIN_ID}.mjs -> v${version}`,
      });
    }
  } else {
    results.push({
      harness: 'OpenCode / Kilo Code',
      detected: false,
      action: 'skipped (not installed)',
    });
  }

  return results;
}

// ---------------------------------------------------------------------------
// §4.5 Dynamic Self-Describing Persona Registration (Atomic Drop-In Presence)
// ---------------------------------------------------------------------------

function validatePersonaManifest(manifestPath = path.join(ROOT, 'crew-persona.json'), repoRoot = ROOT) {
  const res = validatePersonaDescriptorFile(manifestPath, {
    baseDir: repoRoot,
    mode: 'repo-root',
    checkInstallerExists: true,
  });
  if (!res.valid || !res.descriptor) {
    throw new Error(`Invalid crew-persona.json: ${res.errors.join(' | ')}`);
  }
  if (res.descriptor.id !== PLUGIN_ID) {
    throw new Error(
      `Invalid crew-persona.json: expected id "${PLUGIN_ID}", got "${res.descriptor.id}".`
    );
  }
  return res.descriptor;
}

function assertNotSymlinkIfExists(targetPath, label) {
  let st;
  try {
    st = fs.lstatSync(targetPath);
  } catch {
    return null;
  }
  if (st.isSymbolicLink()) {
    throw new Error(`Anti-hijack violation: ${label} must not be a symlink.`);
  }
  return st;
}

function writeFileAtomic(filePath, content) {
  const tmpFile = `${filePath}.${process.pid}.${Date.now()}-${++atomicRegistryNonce}.tmp`;
  fs.writeFileSync(tmpFile, content, { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(tmpFile, filePath);
}

function registerPersonaPresence(options = {}) {
  const env = options.env || process.env;
  const dryRun = Boolean(options.dryRun);
  const manifestPath = options.manifestPath || path.join(ROOT, 'crew-persona.json');
  const repoRoot = options.repoRoot || ROOT;

  const descriptor = validatePersonaManifest(manifestPath, repoRoot);
  const crewDir = getCrewConfigDir(env);
  const registryDir = path.join(crewDir, 'registry');
  const personasDir = path.join(registryDir, 'personas');
  const personaFile = path.join(personasDir, `${descriptor.id}.json`);
  const presenceFile = path.join(registryDir, 'presence.jsonl');

  const presenceRecord = {
    schemaVersion: 1,
    id: descriptor.id,
    handle: descriptor.handle,
    version: descriptor.version,
    kind: descriptor.kind,
    squad: descriptor.squad,
    pipelinePriority: descriptor.pipelinePriority,
    storeFile: descriptor.storeFile,
    registeredAtIso: new Date().toISOString(),
  };
  const presenceLine = JSON.stringify(presenceRecord) + '\n';
  const presenceBytes = Buffer.byteLength(presenceLine, 'utf8');
  if (presenceLine.includes('\r') || presenceBytes >= PRESENCE_MAX_LINE_BYTES) {
    throw new Error(
      `Presence record violates < ${PRESENCE_MAX_LINE_BYTES}B LF-only framing (${presenceBytes}B).`
    );
  }

  if (dryRun) {
    return {
      registered: false,
      dryRun: true,
      id: descriptor.id,
      personaFile,
      presenceFile,
      presenceBytes,
      action: `would register ${descriptor.id}.json and append ${presenceBytes}B presence line`,
    };
  }

  assertNotSymlinkIfExists(crewDir, 'CREW_CONFIG_DIR');
  assertNotSymlinkIfExists(registryDir, 'registry directory');
  assertNotSymlinkIfExists(personasDir, 'registry/personas directory');
  fs.mkdirSync(personasDir, { recursive: true, mode: 0o700 });

  assertNotSymlinkIfExists(personaFile, `registry/personas/${descriptor.id}.json`);
  assertNotSymlinkIfExists(presenceFile, 'registry/presence.jsonl');

  const descriptorPayload = JSON.stringify(descriptor, null, 2) + '\n';
  writeFileAtomic(personaFile, descriptorPayload);
  fs.appendFileSync(presenceFile, presenceLine, { encoding: 'utf8', mode: 0o600 });

  return {
    registered: true,
    dryRun: false,
    id: descriptor.id,
    personaFile,
    presenceFile,
    presenceBytes,
    action: `registered ${descriptor.id}.json (v${descriptor.version}) & appended ${presenceBytes}B presence line`,
  };
}

function parseCliArgs(argv = []) {
  const opts = {
    dryRun: false,
    json: false,
    help: false,
    pullRemote: true,
    sloptimizeMode: undefined,
    graphNavigationMode: undefined,
    antigravityMode: undefined,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--dry-run') opts.dryRun = true;
    else if (arg === '--json') opts.json = true;
    else if (arg === '--help' || arg === '-h') opts.help = true;
    else if (arg === '--no-pull') opts.pullRemote = false;
    else if (arg === '--sloptimize') opts.sloptimizeMode = 'enabled';
    else if (arg === '--no-sloptimize') opts.sloptimizeMode = 'disabled';
    else if (arg.startsWith('--sloptimize=')) {
      opts.sloptimizeMode = normalizeExplicitFlagMode(
        arg.slice('--sloptimize='.length),
        '--sloptimize'
      );
    } else if (arg === '--graph-nav') opts.graphNavigationMode = 'enabled';
    else if (arg === '--no-graph-nav') opts.graphNavigationMode = 'disabled';
    else if (arg.startsWith('--graph-nav=')) {
      opts.graphNavigationMode = normalizeExplicitFlagMode(
        arg.slice('--graph-nav='.length),
        '--graph-nav'
      );
    } else if (arg === '--antigravity-skills') {
      opts.antigravityMode = 'skills';
    } else if (arg === '--antigravity-agents') {
      opts.antigravityMode = 'agents';
    } else if (arg === '--antigravity-mode') {
      throw new Error('Invalid --antigravity-mode: expected skills or agents');
    } else if (arg.startsWith('--antigravity-mode=')) {
      opts.antigravityMode = normalizeAntigravityMode(
        arg.slice('--antigravity-mode='.length),
        '--antigravity-mode',
        { requireValue: true }
      );
    } else {
      throw new Error(`Unknown installer option: ${String(arg).slice(0, 80)}`);
    }
  }

  return opts;
}

function formatHelpText() {
  return [
    'Usage: node scripts/install-all.js [options]',
    '',
    'Options:',
    '  --dry-run                         Plan sync without writing files or running harness CLIs',
    '  --json                            Emit machine-readable JSON sync report',
    '  --no-pull                         Skip remote pull (accepted for Crew installer parity)',
    '  --sloptimize[=auto|enabled|disabled]',
    '                                    Configure SlopTimize (`st`) token-savings policy (default: CREW_SLOPTIMIZE_MODE or auto)',
    '  --no-sloptimize                   Disable SlopTimize (`st`) token savings (alias for --sloptimize=disabled)',
    '  --graph-nav[=auto|enabled|disabled]',
    '                                    Configure RustyGraphify graph-navigation policy (default: CREW_GRAPH_NAVIGATION_MODE or auto)',
    '  --no-graph-nav                    Disable graph navigation (alias for --graph-nav=disabled)',
    '  --antigravity-mode=<skills|agents>',
    '                                    Set Antigravity mode: skills (1x default, moves agents/ to agents.disabled/) or agents (4x custom agents)',
    '  --antigravity-skills              Use 1x skills mode on Antigravity (alias for --antigravity-mode=skills)',
    '  --antigravity-agents              Use 4x custom agents mode on Antigravity (alias for --antigravity-mode=agents)',
    '  -h, --help                        Show this help message',
  ].join('\n');
}

function syncAllHarnesses(options = {}) {
  const env = options.env || process.env;
  const dryRun = Boolean(options.dryRun);
  const home = getHomeDir(env);
  const version = readCurrentVersion();
  const commitSha = getLatestCommitSha(env);
  const antigravityMode = resolveAntigravityMode(options, env);
  const resolvedTooling = resolveToolingIntegrationOptions({
    env,
    sloptimizeMode: options.sloptimizeMode,
    graphNavigationMode: options.graphNavigationMode,
    sloptimizePromptPath: options.sloptimizePromptPath,
    graphNavigationPromptPath: options.graphNavigationPromptPath,
  });
  const tooling = persistToolingConfig(resolvedTooling, { env, dryRun });
  const effectiveEnv = {
    ...env,
    CREW_SLOPTIMIZE_MODE: resolvedTooling.sloptimize,
    CREW_GRAPH_NAVIGATION_MODE: resolvedTooling.graphNavigation,
  };
  if (resolvedTooling.sloptimizePromptPath) {
    effectiveEnv.CREW_SLOPTIMIZE_PROMPT = resolvedTooling.sloptimizePromptPath;
  }
  if (resolvedTooling.graphNavigationPromptPath) {
    effectiveEnv.CREW_GRAPH_NAVIGATION_PROMPT = resolvedTooling.graphNavigationPromptPath;
  }
  if (resolvedTooling.sloptimize === 'disabled') {
    effectiveEnv.ST_DISABLED = '1';
  }

  const registry = registerPersonaPresence({ env: effectiveEnv, dryRun });

  const bins = {
    claude: findBinaryOnPath('claude', effectiveEnv),
    codex: findBinaryOnPath('codex', effectiveEnv),
    copilot: findBinaryOnPath('copilot', effectiveEnv),
    grok: findBinaryOnPath('grok', effectiveEnv),
    agy: findBinaryOnPath('agy', effectiveEnv),
    gemini: findBinaryOnPath('gemini', effectiveEnv),
    pi: findBinaryOnPath('pi', effectiveEnv),
    omp: findBinaryOnPath('omp', effectiveEnv),
    opencode: findBinaryOnPath('opencode', effectiveEnv),
    kilo: findBinaryOnPath('kilo', effectiveEnv),
  };

  const opts = { env: effectiveEnv, dryRun, antigravityMode };
  const results = [
    syncClaudeCode(bins.claude, home, version, commitSha, opts),
    syncCodex(bins.codex, home, version, opts),
    syncGrok(bins.grok, home, version, commitSha, opts),
    syncAntigravity(bins.agy, home, version, opts),
    syncGeminiCli(bins.gemini, home, version, opts),
    syncCopilotCli(bins.copilot, home, version, opts),
    ...syncPiAndOpenCode(bins, home, version, opts),
    syncCursorHarness({ rootDir: ROOT, pluginId: 'userchamp', version, env: effectiveEnv, home, dryRun, syncItems: SYNC_ITEMS }),
  ];

  return {
    pluginId: PLUGIN_ID,
    repoSlug: REPO_SLUG,
    version,
    platform: `${process.platform} (${os.arch()})`,
    dryRun,
    antigravityMode,
    tooling,
    registry,
    results,
  };
}

function formatSyncReport(report) {
  const lines = [
    `UserChamp (Rescue Ray / Rae) Multi-Harness Installer & Updater (v${report.version} · ${report.platform}${report.dryRun ? ' · DRY RUN' : ''})`,
    '─'.repeat(90),
  ];
  for (const r of report.results) {
    const icon = r.detected ? '✓' : '○';
    const name = r.harness.padEnd(22, ' ');
    lines.push(`  ${icon} ${name} : ${r.action}`);
  }
  lines.push('─'.repeat(90));
  if (report.antigravityMode) {
    lines.push(`  Antigravity mode : ${report.antigravityMode}`);
  }
  if (report.tooling) {
    lines.push(`  Tooling policy   : ${report.tooling.action}`);
  }
  if (report.registry) {
    lines.push(`  Persona registry : ${report.registry.action}`);
  }
  const updatedCount = report.results.filter((r) => r.detected).length;
  lines.push(
    `  Harnesses synced : ${updatedCount} / ${report.results.length} compatible AI agent harnesses detected`
  );
  return lines.join('\n');
}

if (require.main === module) {
  let cliOpts;
  try {
    cliOpts = parseCliArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`Error: ${err && err.message ? err.message : String(err)}\n`);
    process.exit(1);
  }

  if (cliOpts.help) {
    process.stdout.write(formatHelpText() + '\n');
    process.exit(0);
  }

  const report = syncAllHarnesses({
    dryRun: cliOpts.dryRun,
    sloptimizeMode: cliOpts.sloptimizeMode,
    graphNavigationMode: cliOpts.graphNavigationMode,
    antigravityMode: cliOpts.antigravityMode,
  });
  if (cliOpts.json) {
    process.stdout.write(JSON.stringify(report, null, 2) + '\n');
  } else {
    process.stdout.write(formatSyncReport(report) + '\n');
  }
}

module.exports = {
  syncCursorHarness,
  mergeCursorHooksJson,
  REPO_SLUG,
  REPO_URL,
  REPO_GIT_URL,
  SYNC_ITEMS,
  SAFE_PLUGIN_ID_RE,
  assertSafePluginId,
  findBinaryOnPath,
  resolveCmdShim,
  buildSafeSpawnSpec,
  scrubChildEnv,
  runCliSafe,
  mergeGrokEnabledPluginsToml,
  getCrewConfigDir,
  validatePersonaManifest,
  registerPersonaPresence,
  parseCliArgs,
  formatHelpText,
  normalizeToolingMode,
  resolveToolingIntegrationOptions,
  persistToolingConfig,
  normalizeAntigravityMode,
  resolveAntigravityMode,
  applyAntigravityPluginMode,
  syncAntigravityGlobalRule,
  syncAllHarnesses,
  formatSyncReport,
};
