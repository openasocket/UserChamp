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
// Discovers and syncs all 9 compatible AI agent harnesses:
//   1. Claude Code
//   2. OpenAI Codex
//   3. Grok CLI
//   4. Antigravity CLI
//   5. Gemini CLI
//   6. GitHub Copilot CLI
//   7. Pi / Oh My Pi
//   8. OpenCode / Kilo Code
//   9. Cursor
// Enforces RT-GATE-10 (shell: false always, safe npm .cmd shim resolution, scrubbed child env),
// strict ^[a-z0-9-]+$ Grok TOML merging, fail-closed fs-safe I/O, and superseded cache-version / duplicate pruning.

const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const {
  isPlainObject,
  assertNoSymlinksInAncestors,
  assertNotSymlinkIfExists,
  assertNoSymlinksInTree,
  readRegularFileBounded,
  parseJsonPlainObject,
  writeFileAtomicSafe,
  copyFileSafe,
} = require('../lib/fs-safe');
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
const CLAUDE_DEFAULT_IMPORT_LINE = '@~/.claude/CLAUDE.md';
const CLAUDE_BRIDGE_START = '<!-- crew-claude-bridge:start -->';
const CLAUDE_BRIDGE_END = '<!-- crew-claude-bridge:end -->';
const LEGACY_GRAPH_NAV_START = '<!-- crew-graph-nav:start -->';
const LEGACY_GRAPH_NAV_END = '<!-- crew-graph-nav:end -->';
const MAX_CLAUDE_MD_BYTES = 256 * 1024;

const CANONICAL_HARNESSES = Object.freeze([
  'claude',
  'codex',
  'copilot',
  'grok',
  'antigravity',
  'gemini',
  'pi',
  'opencode',
  'cursor',
]);

const ALLOWED_HARNESSES = CANONICAL_HARNESSES;
const ALLOWED_HARNESS_SET = new Set(ALLOWED_HARNESSES);

const HARNESS_DISPLAY_LABELS = Object.freeze({
  claude: 'Claude Code',
  codex: 'OpenAI Codex',
  copilot: 'GitHub Copilot CLI',
  grok: 'Grok CLI',
  antigravity: 'Antigravity CLI',
  gemini: 'Gemini CLI',
  pi: 'Pi / Oh My Pi',
  opencode: 'OpenCode / Kilo Code',
  cursor: 'Cursor',
});

const SYNC_ITEMS = [
  'AGENTS.md',
  'README.md',
  'SPEC.md',
  'INSTALL.md',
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
  'lib',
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
    const rawPkg = readRegularFileBounded(path.join(ROOT, 'package.json'), {
      baseDir: ROOT,
      label: 'package.json',
    });
    const parsed = parseJsonPlainObject(rawPkg, 'package.json');
    const raw = parsed.version;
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
  return '0.2.5';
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
    const content = readRegularFileBounded(cmdPath, {
      maxBytes: 16384,
      label: 'cmd shim',
    });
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

function isExcludedFromInstall(srcDir, candidatePath) {
  const rel = path.relative(srcDir, candidatePath).replace(/\\/g, '/');
  return rel === '.crew/flashmob' || rel.startsWith('.crew/flashmob/');
}

function copyTreeFiltered(srcDir, destDir, options = {}) {
  const resolvedDest = path.resolve(destDir);
  const label = options.label || 'target plugin directory';

  assertNoSymlinksInAncestors(resolvedDest, options.baseDir);
  const existingDest = assertNotSymlinkIfExists(resolvedDest, label);
  if (existingDest) {
    if (!existingDest.isDirectory()) {
      throw new Error(`Refused overwriting non-directory ${label}: ${resolvedDest}`);
    }
    assertNoSymlinksInTree(resolvedDest, label);
  }

  const parentDir = path.dirname(resolvedDest);
  assertNoSymlinksInAncestors(parentDir, options.baseDir);
  fs.mkdirSync(parentDir, { recursive: true });
  assertNotSymlinkIfExists(parentDir, 'parent directory');

  const nonce = `${process.pid}-${crypto.randomBytes(6).toString('hex')}`;
  const stageDir = `${resolvedDest}.stage-${nonce}`;
  const backupDir = `${resolvedDest}.bak-${nonce}`;
  let movedToBackup = false;

  try {
    fs.mkdirSync(stageDir, { mode: 0o755 });
    for (const item of SYNC_ITEMS) {
      const srcPath = path.join(srcDir, item);
      if (!fs.existsSync(srcPath)) continue;
      assertNotSymlinkIfExists(srcPath, `source item ${item}`);
      fs.cpSync(srcPath, path.join(stageDir, item), {
        recursive: true,
        force: true,
        dereference: false,
        filter: (candidate) => !isExcludedFromInstall(srcDir, candidate),
      });
    }
    assertNoSymlinksInTree(stageDir, 'staged plugin directory');

    const currentDest = assertNotSymlinkIfExists(resolvedDest, label);
    if (currentDest) {
      if (!currentDest.isDirectory()) {
        throw new Error(`Refused overwriting non-directory ${label}: ${resolvedDest}`);
      }
      fs.renameSync(resolvedDest, backupDir);
      movedToBackup = true;
    }

    fs.renameSync(stageDir, resolvedDest);
    if (movedToBackup) {
      try {
        fs.rmSync(backupDir, { recursive: true, force: true });
      } catch {
        // Non-fatal backup cleanup failure
      }
    }
  } catch (err) {
    if (movedToBackup) {
      try {
        if (!fs.existsSync(resolvedDest) && fs.existsSync(backupDir)) {
          fs.renameSync(backupDir, resolvedDest);
        }
      } catch {
        // Ignore rollback failure
      }
    }
    try {
      fs.rmSync(stageDir, { recursive: true, force: true });
    } catch {
      // Ignore staging cleanup failure
    }
    throw err;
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
// Strict ^[a-z0-9-]+$ Grok TOML Merger (Single-Line & Multi-Line Fail-Closed)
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

function advanceTomlMultilineState(line, state) {
  let i = 0;
  while (i < line.length) {
    if (state.multilineQuote === '"""') {
      if (line[i] === '\\' && i + 1 < line.length) {
        i += 2;
        continue;
      }
      if (line.startsWith('"""', i)) {
        while (i + 3 < line.length && line[i + 3] === '"') {
          i += 1;
        }
        i += 3;
        state.multilineQuote = null;
        continue;
      }
      i += 1;
      continue;
    }
    if (state.multilineQuote === "'''") {
      if (line.startsWith("'''", i)) {
        while (i + 3 < line.length && line[i + 3] === "'") {
          i += 1;
        }
        i += 3;
        state.multilineQuote = null;
        continue;
      }
      i += 1;
      continue;
    }

    const ch = line[i];
    if (ch === '#') {
      break;
    }
    if (line.startsWith('"""', i)) {
      state.multilineQuote = '"""';
      i += 3;
      continue;
    }
    if (line.startsWith("'''", i)) {
      state.multilineQuote = "'''";
      i += 3;
      continue;
    }
    if (ch === '"') {
      i += 1;
      while (i < line.length) {
        if (line[i] === '\\' && i + 1 < line.length) {
          i += 2;
          continue;
        }
        if (line[i] === '"') {
          i += 1;
          break;
        }
        i += 1;
      }
      continue;
    }
    if (ch === "'") {
      i += 1;
      while (i < line.length && line[i] !== "'") {
        i += 1;
      }
      if (i < line.length) i += 1;
      continue;
    }
    i += 1;
  }
}

function parseTomlStringArrayFromLines(lines, startLineIdx, bracketCol) {
  const items = [];
  let lineIdx = startLineIdx;
  let col = bracketCol + 1;
  let expectValueOrClose = true;

  while (lineIdx < lines.length) {
    const line = lines[lineIdx];
    while (col < line.length && (line[col] === ' ' || line[col] === '\t')) {
      col += 1;
    }
    if (col >= line.length || line[col] === '#') {
      lineIdx += 1;
      col = 0;
      continue;
    }

    const ch = line[col];
    if (ch === ']') {
      col += 1;
      while (col < line.length && (line[col] === ' ' || line[col] === '\t')) {
        col += 1;
      }
      if (col < line.length && line[col] !== '#') {
        throw new Error(
          'Invalid Grok config.toml: unexpected trailing content after [plugins].enabled array'
        );
      }
      return { items, endLineIdx: lineIdx };
    }

    if (!expectValueOrClose) {
      if (ch === ',') {
        expectValueOrClose = true;
        col += 1;
        continue;
      }
      throw new Error(
        'Invalid Grok config.toml: expected comma or closing ] in [plugins].enabled array'
      );
    }

    if (ch === '"' || ch === "'") {
      const triple = ch === '"' ? '"""' : "'''";
      if (line.startsWith(triple, col)) {
        throw new Error(
          'Invalid Grok config.toml: multiline string is not valid in [plugins].enabled array'
        );
      }
      const quote = ch;
      col += 1;
      let val = '';
      let closed = false;
      while (col < line.length) {
        const c = line[col];
        if (quote === '"' && c === '\\' && col + 1 < line.length) {
          const next = line[col + 1];
          val += next === '"' || next === '\\' ? next : `\\${next}`;
          col += 2;
          continue;
        }
        if (c === quote) {
          closed = true;
          col += 1;
          break;
        }
        val += c;
        col += 1;
      }
      if (!closed) {
        throw new Error(
          'Invalid Grok config.toml: unclosed string in [plugins].enabled array'
        );
      }
      items.push(val);
      expectValueOrClose = false;
      continue;
    }

    if (ch === '[') {
      throw new Error(
        'Invalid Grok config.toml: unclosed or invalid [plugins].enabled array'
      );
    }
    throw new Error(
      'Invalid Grok config.toml: [plugins].enabled array must contain only string entries'
    );
  }

  throw new Error('Invalid Grok config.toml: unclosed [plugins].enabled array');
}

function mergeGrokEnabledPluginsToml(tomlContent, pluginId) {
  const safePluginId = assertSafePluginId(pluginId, 'pluginId');
  const text = String(tomlContent || '').replace(/\r\n/g, '\n');
  const lines = text.split('\n');

  const state = { multilineQuote: null };
  let hasRealPluginsHeader = false;
  let inPlugins = false;
  let firstPluginsInsertIdx = -1;
  const collected = new Set();
  const enabledSpans = [];

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (state.multilineQuote !== null) {
      advanceTomlMultilineState(line, state);
      continue;
    }

    const code = stripTomlCommentOutsideQuotes(line);
    const trimmed = code.trim();

    if (/^\[.+\]$/.test(trimmed)) {
      if (inPlugins && firstPluginsInsertIdx === -1) {
        firstPluginsInsertIdx = i;
      }
      if (/^\[\s*(?:"plugins"|'plugins')\s*\]$/.test(trimmed)) {
        throw new Error(
          'Invalid Grok config.toml: quoted [plugins] table header is not supported'
        );
      }
      inPlugins = /^\[\s*plugins\s*\]$/.test(trimmed);
      if (inPlugins) {
        hasRealPluginsHeader = true;
      }
      advanceTomlMultilineState(line, state);
      continue;
    }

    if (inPlugins) {
      if (/^(?:"enabled"|'enabled')\s*=/.test(trimmed)) {
        throw new Error(
          'Invalid Grok config.toml: quoted "enabled" key in [plugins] is not supported'
        );
      }
      if (/^enabled\s*=/.test(trimmed)) {
        const eqIdx = code.indexOf('=');
        const rhs = code.slice(eqIdx + 1).trim();
        if (!rhs.startsWith('[')) {
          throw new Error(
            'Invalid Grok config.toml: [plugins].enabled must be a TOML array of plugin IDs'
          );
        }
        const rawEqIdx = line.indexOf('=');
        const bracketCol = line.indexOf('[', rawEqIdx + 1);
        const parsed = parseTomlStringArrayFromLines(lines, i, bracketCol);
        for (const rawItem of parsed.items) {
          const clean = rawItem.trim();
          if (clean && clean.length <= 64 && SAFE_PLUGIN_ID_RE.test(clean)) {
            collected.add(clean);
          }
        }
        enabledSpans.push({ start: i, end: parsed.endLineIdx });
        i = parsed.endLineIdx;
        continue;
      }
    }

    advanceTomlMultilineState(line, state);
  }

  if (state.multilineQuote !== null) {
    throw new Error('Invalid Grok config.toml: unclosed multiline string');
  }

  if (!hasRealPluginsHeader) {
    const prefix = text.trimEnd();
    return (prefix ? `${prefix}\n\n` : '') + `[plugins]\nenabled = ["${safePluginId}"]\n`;
  }

  collected.add(safePluginId);
  const formattedArray = `enabled = [${[...collected].map((p) => `"${p}"`).join(', ')}]`;

  const out = [];
  if (enabledSpans.length > 0) {
    let spanIdx = 0;
    let inserted = false;
    for (let i = 0; i < lines.length; i += 1) {
      if (spanIdx < enabledSpans.length && i === enabledSpans[spanIdx].start) {
        if (!inserted) {
          out.push(formattedArray);
          inserted = true;
        }
        i = enabledSpans[spanIdx].end;
        spanIdx += 1;
        continue;
      }
      out.push(lines[i]);
    }
    return out.join('\n');
  }

  // [plugins] existed without an enabled key: insert at end of [plugins] table
  const insertAt = firstPluginsInsertIdx === -1 ? lines.length : firstPluginsInsertIdx;
  for (let i = 0; i < lines.length; i += 1) {
    if (i === insertAt) {
      out.push(formattedArray);
    }
    out.push(lines[i]);
  }
  if (insertAt === lines.length) {
    out.push(formattedArray);
  }
  return out.join('\n');
}

// ---------------------------------------------------------------------------
// 9-Harness Syncers (with Superseded Cache-Version & Duplicate Pruning)
// ---------------------------------------------------------------------------

function lstatExists(targetPath) {
  try {
    fs.lstatSync(targetPath);
    return true;
  } catch (err) {
    if (err && err.code === 'ENOENT') return false;
    throw err;
  }
}

function resolveStopDir(targetRoot, home) {
  const resolvedHome = path.resolve(home);
  const resolvedTarget = path.resolve(targetRoot);
  const insideHome =
    resolvedTarget === resolvedHome ||
    resolvedTarget.startsWith(`${resolvedHome}${path.sep}`);
  return insideHome ? resolvedHome : path.dirname(resolvedTarget);
}

function isClaudeProfileDirectory(dirPath) {
  try {
    const st = fs.lstatSync(dirPath);
    if (st.isSymbolicLink() || !st.isDirectory()) return false;
    for (const marker of ['settings.json', '.claude.json', 'plugins', 'projects']) {
      if (lstatExists(path.join(dirPath, marker))) return true;
    }
    return false;
  } catch {
    return false;
  }
}

function discoverClaudeConfigRoots(home, env = process.env, binPath = null) {
  const explicit =
    env && typeof env.CLAUDE_CONFIG_DIR === 'string' && env.CLAUDE_CONFIG_DIR.trim()
      ? env.CLAUDE_CONFIG_DIR.trim()
      : '';
  if (explicit) {
    const root = path.resolve(explicit);
    return lstatExists(root) || binPath ? [root] : [];
  }

  const roots = [];
  const defaultRoot = path.join(home, '.claude');
  if (lstatExists(defaultRoot) || binPath) {
    roots.push(defaultRoot);
  }

  try {
    const homeSt = fs.lstatSync(home);
    if (!homeSt.isSymbolicLink() && homeSt.isDirectory()) {
      const entries = fs.readdirSync(home).sort();
      for (const name of entries) {
        if (!/^\.claude-[A-Za-z0-9._-]+$/.test(name)) continue;
        const candidate = path.join(home, name);
        if (isClaudeProfileDirectory(candidate)) {
          roots.push(candidate);
        }
      }
    }
  } catch {
    // Ignore unreadable home directory
  }

  return roots;
}

function hasClaudeDefaultImport(text, defaultClaudeRoot = null) {
  const src = String(text || '');
  const resolvedDefaultMd =
    typeof defaultClaudeRoot === 'string' && defaultClaudeRoot.trim()
      ? path.join(path.resolve(defaultClaudeRoot.trim()), 'CLAUDE.md')
      : '';
  for (const rawLine of src.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line.startsWith('@')) continue;
    const ref = line.slice(1).trim();
    if (
      ref === '~/.claude/CLAUDE.md' ||
      ref === '$HOME/.claude/CLAUDE.md' ||
      (resolvedDefaultMd && ref === resolvedDefaultMd)
    ) {
      return true;
    }
  }
  return false;
}

function stripMarkedBlocksLinear(text, startMarker, endMarker) {
  const src = String(text || '');
  let out = '';
  let pos = 0;
  while (pos < src.length) {
    const startIdx = src.indexOf(startMarker, pos);
    if (startIdx === -1) {
      out += src.slice(pos);
      break;
    }
    const endIdx = src.indexOf(endMarker, startIdx + startMarker.length);
    if (endIdx === -1) {
      out += src.slice(pos);
      break;
    }
    const sliceEnd = startIdx > pos && src[startIdx - 1] === '\n' ? startIdx - 1 : startIdx;
    out += src.slice(pos, sliceEnd);
    out += '\n';
    let nextPos = endIdx + endMarker.length;
    if (nextPos < src.length && src[nextPos] === '\n') {
      nextPos += 1;
    }
    pos = nextPos;
  }
  return out;
}

/**
 * Claude Code 2.1.356+ CLAUDE.md import & deduplication hygiene:
 * - On the primary `~/.claude` profile, UserChamp adds zero `CLAUDE.md` bloat.
 * - On secondary profiles (`claudeRoot !== ~/.claude`), when `~/.claude/CLAUDE.md`
 *   exists and `CREW_CLAUDE_NO_IMPORT !== '1'`, links `@~/.claude/CLAUDE.md` and
 *   strips any duplicate managed Crew bridge/graph blocks already supplied by
 *   `~/.claude/CLAUDE.md` so zero duplicate tokens burn per turn.
 * - Fails closed on any symlinked `CLAUDE.md` or symlinked ancestor.
 */
function syncClaudeMdImportHygiene(claudeRoot, stopDir = null, options = {}) {
  if (typeof claudeRoot !== 'string' || !claudeRoot.trim() || claudeRoot.includes('\0')) {
    throw new Error('Invalid Claude config root');
  }
  const safeOpts = options && typeof options === 'object' ? options : {};
  const resolvedRoot = path.resolve(claudeRoot.trim());
  const claudeMdPath = path.join(resolvedRoot, 'CLAUDE.md');
  const rawDefaultRoot =
    typeof safeOpts.defaultClaudeRoot === 'string' && safeOpts.defaultClaudeRoot.trim()
      ? path.resolve(safeOpts.defaultClaudeRoot.trim())
      : '';
  const isSecondaryProfile = Boolean(rawDefaultRoot && rawDefaultRoot !== resolvedRoot);

  assertNoSymlinksInAncestors(claudeMdPath, stopDir);
  const existingStat = assertNotSymlinkIfExists(claudeMdPath, 'Claude CLAUDE.md');
  if (existingStat && !existingStat.isFile()) {
    throw new Error(`Invalid Claude CLAUDE.md: must be a regular file (${claudeMdPath})`);
  }

  if (!isSecondaryProfile) {
    return {
      changed: false,
      inheritedDefaultClaudeMd: false,
      deduplicatedBridge: false,
      path: claudeMdPath,
    };
  }

  const optEnv = safeOpts.env || process.env;
  const noDefaultImport =
    safeOpts.noDefaultImport === true ||
    String((optEnv && optEnv.CREW_CLAUDE_NO_IMPORT) || '').trim() === '1';

  let defaultClaudeMdExists = false;
  let defaultHasCrewBridge = false;
  let defaultHasLegacyGraphNav = false;
  try {
    const defStopDir = stopDir || path.dirname(rawDefaultRoot);
    const defMdPath = path.join(rawDefaultRoot, 'CLAUDE.md');
    assertNoSymlinksInAncestors(defMdPath, defStopDir);
    const defSt = assertNotSymlinkIfExists(defMdPath, 'Default Claude CLAUDE.md');
    if (defSt && defSt.isFile() && defSt.size > 0 && defSt.size <= MAX_CLAUDE_MD_BYTES) {
      const defText = readRegularFileBounded(defMdPath, {
        maxBytes: MAX_CLAUDE_MD_BYTES,
        baseDir: defStopDir,
        label: 'Default Claude CLAUDE.md',
      });
      defaultClaudeMdExists = Boolean(defText.trim());
      defaultHasCrewBridge =
        defText.includes(CLAUDE_BRIDGE_START) && defText.includes(CLAUDE_BRIDGE_END);
      defaultHasLegacyGraphNav =
        defText.includes(LEGACY_GRAPH_NAV_START) && defText.includes(LEGACY_GRAPH_NAV_END);
    }
  } catch {
    defaultClaudeMdExists = false;
    defaultHasCrewBridge = false;
    defaultHasLegacyGraphNav = false;
  }

  const existing = existingStat
    ? readRegularFileBounded(claudeMdPath, {
        maxBytes: MAX_CLAUDE_MD_BYTES,
        baseDir: stopDir || resolvedRoot,
        label: 'Claude CLAUDE.md',
      })
    : '';

  let inheritedDefaultClaudeMd = hasClaudeDefaultImport(existing, rawDefaultRoot);
  if (defaultClaudeMdExists && !noDefaultImport) {
    inheritedDefaultClaudeMd = true;
  }

  let bodyText = existing;
  const deduplicatedBridge = Boolean(
    inheritedDefaultClaudeMd && (defaultHasCrewBridge || defaultHasLegacyGraphNav)
  );
  if (inheritedDefaultClaudeMd && defaultHasCrewBridge) {
    if (bodyText.includes(CLAUDE_BRIDGE_START) && bodyText.includes(CLAUDE_BRIDGE_END)) {
      bodyText = stripMarkedBlocksLinear(bodyText, CLAUDE_BRIDGE_START, CLAUDE_BRIDGE_END);
    }
  }
  if (inheritedDefaultClaudeMd && defaultHasLegacyGraphNav) {
    if (bodyText.includes(LEGACY_GRAPH_NAV_START) && bodyText.includes(LEGACY_GRAPH_NAV_END)) {
      bodyText = stripMarkedBlocksLinear(bodyText, LEGACY_GRAPH_NAV_START, LEGACY_GRAPH_NAV_END);
    }
  }

  bodyText = bodyText.replace(/\n{3,}/g, '\n\n').trim();

  if (defaultClaudeMdExists && !noDefaultImport && !hasClaudeDefaultImport(bodyText, rawDefaultRoot)) {
    bodyText = bodyText
      ? `${CLAUDE_DEFAULT_IMPORT_LINE}\n\n${bodyText}`
      : CLAUDE_DEFAULT_IMPORT_LINE;
  }

  if (!bodyText && !existingStat) {
    return {
      changed: false,
      inheritedDefaultClaudeMd: false,
      deduplicatedBridge: false,
      path: claudeMdPath,
    };
  }

  const next = bodyText ? `${bodyText}\n` : '';
  if (next === existing) {
    return {
      changed: false,
      inheritedDefaultClaudeMd,
      deduplicatedBridge,
      path: claudeMdPath,
    };
  }

  writeFileAtomicSafe(claudeMdPath, next, {
    mode: 0o600,
    baseDir: stopDir || resolvedRoot,
    label: 'Claude CLAUDE.md',
  });
  return {
    changed: true,
    inheritedDefaultClaudeMd,
    deduplicatedBridge,
    path: claudeMdPath,
  };
}

function syncSingleClaudeConfigRoot(claudeRoot, home, version, commitSha, opts, binPath) {
  const stopDir = resolveStopDir(claudeRoot, home);
  const pluginsRoot = path.join(claudeRoot, 'plugins');
  const hasDir = lstatExists(claudeRoot);
  const actions = [];
  let cliError = null;

  if (binPath && !opts.noHooks) {
    const profileEnv = { ...opts.env, CLAUDE_CONFIG_DIR: claudeRoot };
    runCliSafe(binPath, ['plugin', 'marketplace', 'add', REPO_SLUG], profileEnv);
    runCliSafe(binPath, ['plugin', 'marketplace', 'update', PLUGIN_ID], profileEnv);
    const up = runCliSafe(binPath, ['plugin', 'update', `${PLUGIN_ID}@${PLUGIN_ID}`], profileEnv);
    const installRes = up.ok
      ? up
      : runCliSafe(binPath, ['plugin', 'install', `${PLUGIN_ID}@${PLUGIN_ID}`], profileEnv);
    if (installRes.ok) {
      actions.push('CLI updated');
    } else {
      cliError = installRes.stderr || `CLI exited with status ${installRes.status}`;
    }
  }

  const dirPresent = hasDir || lstatExists(claudeRoot) || lstatExists(pluginsRoot);
  if (!dirPresent) {
    const errMsg = cliError || 'Claude config directory not found and CLI install did not succeed';
    return {
      ok: false,
      error: errMsg,
      claudeRoot,
      actions,
    };
  }

  assertNoSymlinksInAncestors(claudeRoot, stopDir);
  const rootStat = assertNotSymlinkIfExists(claudeRoot, 'Claude config directory');
  if (rootStat && !rootStat.isDirectory()) {
    throw new Error(`Invalid Claude config directory: expected directory at ${claudeRoot}`);
  }
  assertNotSymlinkIfExists(pluginsRoot, 'Claude plugins directory');

  const knownMpFile = path.join(pluginsRoot, 'known_marketplaces.json');
  const installedFile = path.join(pluginsRoot, 'installed_plugins.json');
  const settingsFile = path.join(claudeRoot, 'settings.json');
  const claudeMdFile = path.join(claudeRoot, 'CLAUDE.md');

  // Pre-flight symlink & JSON validation before mutating disk
  assertNoSymlinksInAncestors(claudeMdFile, stopDir);
  const claudeMdStat = assertNotSymlinkIfExists(claudeMdFile, 'Claude CLAUDE.md');
  if (claudeMdStat && !claudeMdStat.isFile()) {
    throw new Error(`Invalid Claude CLAUDE.md: must be a regular file (${claudeMdFile})`);
  }

  const knownMpStat = assertNotSymlinkIfExists(knownMpFile, 'Claude known_marketplaces.json');
  const known = knownMpStat
    ? parseJsonPlainObject(
        readRegularFileBounded(knownMpFile, {
          baseDir: claudeRoot,
          label: 'Claude known_marketplaces.json',
        }),
        'Claude known_marketplaces.json'
      )
    : {};

  const installedStat = assertNotSymlinkIfExists(installedFile, 'Claude installed_plugins.json');
  const data = installedStat
    ? parseJsonPlainObject(
        readRegularFileBounded(installedFile, {
          baseDir: claudeRoot,
          label: 'Claude installed_plugins.json',
        }),
        'Claude installed_plugins.json'
      )
    : { version: 2, plugins: {} };
  if (data.plugins !== undefined && !isPlainObject(data.plugins)) {
    throw new Error('Invalid Claude installed_plugins.json: "plugins" must be a JSON plain object');
  }

  const settingsStat = assertNotSymlinkIfExists(settingsFile, 'Claude settings.json');
  const s = settingsStat
    ? parseJsonPlainObject(
        readRegularFileBounded(settingsFile, {
          baseDir: claudeRoot,
          label: 'Claude settings.json',
        }),
        'Claude settings.json'
      )
    : {};
  if (s.enabledPlugins !== undefined && !isPlainObject(s.enabledPlugins)) {
    throw new Error('Invalid Claude settings.json: "enabledPlugins" must be a JSON plain object');
  }
  if (s.extraKnownMarketplaces !== undefined && !isPlainObject(s.extraKnownMarketplaces)) {
    throw new Error(
      'Invalid Claude settings.json: "extraKnownMarketplaces" must be a JSON plain object'
    );
  }

  fs.mkdirSync(pluginsRoot, { recursive: true });

  const nowIso = new Date().toISOString();
  const mpDir = path.join(pluginsRoot, 'marketplaces', PLUGIN_ID);
  copyTreeFiltered(ROOT, mpDir, { baseDir: claudeRoot, label: 'Claude marketplace dir' });

  const cacheParent = path.join(pluginsRoot, 'cache', PLUGIN_ID, PLUGIN_ID);
  const targetCacheDir = path.join(cacheParent, version);
  copyTreeFiltered(ROOT, targetCacheDir, { baseDir: claudeRoot, label: 'Claude cache dir' });

  // Prune all superseded version directories instead of leaving stale copies behind
  let prunedCount = 0;
  const cacheParentStat = assertNotSymlinkIfExists(cacheParent, 'Claude cache parent');
  if (cacheParentStat && cacheParentStat.isDirectory()) {
    for (const entry of fs.readdirSync(cacheParent)) {
      if (entry !== version) {
        const stalePath = path.join(cacheParent, entry);
        assertNotSymlinkIfExists(stalePath, `Claude stale cache entry ${entry}`);
        fs.rmSync(stalePath, { recursive: true, force: true });
        prunedCount += 1;
      }
    }
  }

  known[PLUGIN_ID] = {
    source: { source: 'github', repo: REPO_SLUG },
    installLocation: mpDir,
    lastUpdated: nowIso,
  };
  writeFileAtomicSafe(knownMpFile, JSON.stringify(known, null, 2) + '\n', {
    mode: 0o600,
    baseDir: claudeRoot,
    label: 'Claude known_marketplaces.json',
  });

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
  writeFileAtomicSafe(installedFile, JSON.stringify(data, null, 2) + '\n', {
    mode: 0o600,
    baseDir: claudeRoot,
    label: 'Claude installed_plugins.json',
  });

  s.enabledPlugins = s.enabledPlugins || {};
  s.enabledPlugins[key] = opts.noHooks ? false : true;
  s.extraKnownMarketplaces = s.extraKnownMarketplaces || {};
  s.extraKnownMarketplaces[PLUGIN_ID] = {
    source: { source: 'github', repo: REPO_SLUG },
  };
  writeFileAtomicSafe(settingsFile, JSON.stringify(s, null, 2) + '\n', {
    mode: 0o600,
    baseDir: claudeRoot,
    label: 'Claude settings.json',
  });

  const mdHygiene = syncClaudeMdImportHygiene(claudeRoot, stopDir, {
    defaultClaudeRoot: path.join(home, '.claude'),
    env: opts.env,
  });

  actions.push(
    `cache & marketplaces synced -> v${version}${prunedCount > 0 ? ` (pruned ${prunedCount} old)` : ''}${opts.noHooks ? ' (managed/--no-hooks)' : ''}`
  );

  return {
    ok: true,
    claudeRoot,
    prunedCount,
    mdHygiene,
    actions,
  };
}

function syncClaudeCode(binPath, home, version, commitSha, opts) {
  const roots = discoverClaudeConfigRoots(home, opts.env, binPath);
  if (roots.length === 0) {
    return { id: 'claude', harness: HARNESS_DISPLAY_LABELS.claude, detected: false, action: 'skipped (not installed)' };
  }
  const profileNames = roots.map((r) => path.basename(r));
  const profileSuffix =
    roots.length > 1 ? ` across ${roots.length} profiles (${profileNames.join(', ')})` : '';
  if (opts.dryRun) {
    return {
      id: 'claude',
      harness: HARNESS_DISPLAY_LABELS.claude,
      detected: true,
      binary: binPath || roots[0],
      profiles: profileNames,
      action: `would update to v${version}${profileSuffix} and prune superseded cache versions`,
    };
  }

  let primaryActions = [];
  for (let i = 0; i < roots.length; i += 1) {
    const res = syncSingleClaudeConfigRoot(roots[i], home, version, commitSha, opts, binPath);
    if (!res.ok) {
      return {
        id: 'claude',
        harness: HARNESS_DISPLAY_LABELS.claude,
        detected: true,
        ok: false,
        error: res.error,
        binary: binPath || roots[i],
        profiles: profileNames,
        action: `error: ${res.error}`,
      };
    }
    if (i === 0) {
      primaryActions = res.actions;
    }
  }

  return {
    id: 'claude',
    harness: HARNESS_DISPLAY_LABELS.claude,
    detected: true,
    ok: true,
    binary: binPath || roots[0],
    profiles: profileNames,
    action: `${primaryActions.join(' · ')}${profileSuffix}`,
  };
}

function syncCodex(binPath, home, version, opts) {
  migrateCodexConfig({ home, env: opts.env, binary: binPath, dryRun: opts.dryRun });
  const codexRoot = (opts.env && opts.env.CODEX_HOME) || path.join(home, '.codex');
  const hasDir = fs.existsSync(codexRoot);
  if (!binPath && !hasDir) {
    return { id: 'codex', harness: HARNESS_DISPLAY_LABELS.codex, detected: false, action: 'skipped (not installed)' };
  }
  if (opts.dryRun) {
    return {
      id: 'codex',
      harness: HARNESS_DISPLAY_LABELS.codex,
      detected: true,
      binary: binPath || codexRoot,
      action: `would update to v${version} and prune superseded caches`,
    };
  }

  const actions = [];
  let cliError = null;
  if (binPath) {
    runCliSafe(binPath, ['plugin', 'marketplace', 'add', REPO_SLUG], opts.env);
    const addRes = runCliSafe(binPath, ['plugin', 'add', `${PLUGIN_ID}@${PLUGIN_ID}`], opts.env);
    if (addRes.ok) {
      actions.push('CLI updated');
    } else {
      cliError = addRes.stderr || `CLI exited with status ${addRes.status}`;
    }
  }

  if (!hasDir && !fs.existsSync(codexRoot)) {
    const errMsg = cliError || 'Codex config directory not found and CLI install did not succeed';
    return {
      id: 'codex',
      harness: HARNESS_DISPLAY_LABELS.codex,
      detected: true,
      ok: false,
      error: errMsg,
      binary: binPath || codexRoot,
      action: `error: ${errMsg}`,
    };
  }

  assertNoSymlinksInAncestors(codexRoot, home);
  assertNotSymlinkIfExists(codexRoot, 'Codex config directory');

  const personaCacheRoot = path.join(codexRoot, 'plugins', 'cache', PLUGIN_ID);
  const cacheParent = path.join(personaCacheRoot, PLUGIN_ID);
  const targetCacheDir = path.join(cacheParent, version);
  copyTreeFiltered(ROOT, targetCacheDir, { baseDir: codexRoot, label: 'Codex cache dir' });

  // Prune superseded version directories AND stale plugin-install-* siblings
  let prunedCount = 0;
  const cacheParentStat = assertNotSymlinkIfExists(cacheParent, 'Codex cache parent');
  if (cacheParentStat && cacheParentStat.isDirectory()) {
    for (const entry of fs.readdirSync(cacheParent)) {
      if (entry !== version) {
        const stalePath = path.join(cacheParent, entry);
        assertNotSymlinkIfExists(stalePath, `Codex stale cache entry ${entry}`);
        fs.rmSync(stalePath, { recursive: true, force: true });
        prunedCount += 1;
      }
    }
  }
  const personaCacheStat = assertNotSymlinkIfExists(personaCacheRoot, 'Codex persona cache root');
  if (personaCacheStat && personaCacheStat.isDirectory()) {
    for (const sibling of fs.readdirSync(personaCacheRoot)) {
      if (sibling.startsWith('plugin-install-')) {
        const staleSibling = path.join(personaCacheRoot, sibling);
        assertNotSymlinkIfExists(staleSibling, `Codex stale sibling ${sibling}`);
        fs.rmSync(staleSibling, { recursive: true, force: true });
        prunedCount += 1;
      }
    }
  }

  const codexConfig = path.join(codexRoot, 'config.toml');
  const codexConfigStat = assertNotSymlinkIfExists(codexConfig, 'Codex config.toml');
  let toml = codexConfigStat
    ? readRegularFileBounded(codexConfig, {
        baseDir: codexRoot,
        label: 'Codex config.toml',
      })
    : '';
  let changed = !codexConfigStat;
  if (!toml.includes(`[marketplaces.${PLUGIN_ID}]`)) {
    const prefix = toml.trimEnd();
    toml =
      (prefix ? `${prefix}\n\n` : '') +
      `[marketplaces.${PLUGIN_ID}]\nsource_type = "git"\nsource = "${REPO_GIT_URL}"\n`;
    changed = true;
  }
  if (!toml.includes(`[plugins."${PLUGIN_ID}@${PLUGIN_ID}"]`)) {
    const prefix = toml.trimEnd();
    toml =
      (prefix ? `${prefix}\n\n` : '') + `[plugins."${PLUGIN_ID}@${PLUGIN_ID}"]\nenabled = true\n`;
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
  if (changed) {
    writeFileAtomicSafe(codexConfig, toml, {
      mode: 0o600,
      baseDir: codexRoot,
      label: 'Codex config.toml',
    });
  }

  actions.push(
    `cache & config.toml synced -> v${version}${prunedCount > 0 ? ` (pruned ${prunedCount} stale)` : ''}`
  );

  return {
    id: 'codex',
    harness: HARNESS_DISPLAY_LABELS.codex,
    detected: true,
    ok: true,
    binary: binPath || codexRoot,
    action: actions.join(' · ') || `updated to v${version}`,
  };
}

function syncGrok(binPath, home, version, commitSha, opts) {
  const grokRoot = path.join(home, '.grok');
  const hasDir = fs.existsSync(grokRoot);
  if (!binPath && !hasDir) {
    return { id: 'grok', harness: HARNESS_DISPLAY_LABELS.grok, detected: false, action: 'skipped (not installed)' };
  }
  if (opts.dryRun) {
    return {
      id: 'grok',
      harness: HARNESS_DISPLAY_LABELS.grok,
      detected: true,
      binary: binPath || grokRoot,
      action: `would update to v${version} and prune duplicate installs`,
    };
  }

  const actions = [];
  let cliError = null;
  if (binPath) {
    const cliRes = runCliSafe(binPath, ['plugin', 'install', REPO_SLUG, '--trust'], opts.env);
    if (cliRes.ok) {
      actions.push('CLI updated');
    } else {
      cliError = cliRes.stderr || `CLI exited with status ${cliRes.status}`;
    }
  }

  if (!hasDir && !fs.existsSync(grokRoot)) {
    const errMsg = cliError || 'Grok config directory not found and CLI install did not succeed';
    return {
      id: 'grok',
      harness: HARNESS_DISPLAY_LABELS.grok,
      detected: true,
      ok: false,
      error: errMsg,
      binary: binPath || grokRoot,
      action: `error: ${errMsg}`,
    };
  }

  assertNoSymlinksInAncestors(grokRoot, home);
  assertNotSymlinkIfExists(grokRoot, 'Grok config directory');

  const nowIso = new Date().toISOString();
  const grokConfig = path.join(grokRoot, 'config.toml');
  const grokConfigStat = assertNotSymlinkIfExists(grokConfig, 'Grok config.toml');
  if (grokConfigStat) {
    const raw = readRegularFileBounded(grokConfig, {
      baseDir: grokRoot,
      label: 'Grok config.toml',
    });
    const normalized = mergeGrokEnabledPluginsToml(raw, PLUGIN_ID);
    if (normalized !== raw) {
      writeFileAtomicSafe(grokConfig, normalized, {
        mode: 0o600,
        baseDir: grokRoot,
        label: 'Grok config.toml',
      });
      actions.push('merged config.toml');
    }
  } else {
    const freshToml = mergeGrokEnabledPluginsToml('', PLUGIN_ID);
    writeFileAtomicSafe(grokConfig, freshToml, {
      mode: 0o600,
      baseDir: grokRoot,
      label: 'Grok config.toml',
    });
    actions.push('created config.toml');
  }

  const installedDir = path.join(grokRoot, 'installed-plugins');
  assertNotSymlinkIfExists(installedDir, 'Grok installed-plugins');
  fs.mkdirSync(installedDir, { recursive: true });

  const hashDirRe = new RegExp(`^${PLUGIN_ID}-[0-9a-f]{6,}$`, 'i');
  const matchingDirs = fs
    .readdirSync(installedDir, { withFileTypes: true })
    .filter(
      (d) =>
        d.isDirectory() &&
        !d.isSymbolicLink() &&
        (d.name.toLowerCase() === PLUGIN_ID ||
          d.name.toLowerCase() === `${PLUGIN_ID}-local` ||
          d.name.toLowerCase().startsWith(`${PLUGIN_ID}-`))
    )
    .map((d) => {
      const full = path.join(installedDir, d.name);
      let mtimeMs = 0;
      try {
        mtimeMs = fs.lstatSync(full).mtimeMs;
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
  copyTreeFiltered(ROOT, targetPath, { baseDir: grokRoot, label: 'Grok plugin dir' });

  // Prune duplicate userchamp-* directories and stale registry.json keys
  let prunedCount = 0;
  for (const stale of matchingDirs.slice(1)) {
    assertNotSymlinkIfExists(stale.full, `Grok duplicate plugin dir ${stale.name}`);
    fs.rmSync(stale.full, { recursive: true, force: true });
    prunedCount += 1;
  }

  const regFile = path.join(installedDir, 'registry.json');
  const regStat = assertNotSymlinkIfExists(regFile, 'Grok registry.json');
  const reg = regStat
    ? parseJsonPlainObject(
        readRegularFileBounded(regFile, {
          baseDir: grokRoot,
          label: 'Grok registry.json',
        }),
        'Grok registry.json'
      )
    : { version: 1, repos: {} };
  if (reg.repos !== undefined && !isPlainObject(reg.repos)) {
    throw new Error('Invalid Grok registry.json: "repos" must be a JSON plain object');
  }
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
  writeFileAtomicSafe(regFile, JSON.stringify(reg, null, 2) + '\n', {
    mode: 0o600,
    baseDir: grokRoot,
    label: 'Grok registry.json',
  });

  actions.push(
    `synced ${targetFolder} -> v${version}${prunedCount > 0 ? ` (pruned ${prunedCount} duplicate)` : ''}`
  );

  return {
    id: 'grok',
    harness: HARNESS_DISPLAY_LABELS.grok,
    detected: true,
    ok: true,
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
    return { id: 'antigravity', harness: HARNESS_DISPLAY_LABELS.antigravity, detected: false, action: 'skipped (not installed)' };
  }
  if (opts.dryRun) {
    return {
      id: 'antigravity',
      harness: HARNESS_DISPLAY_LABELS.antigravity,
      detected: true,
      binary: binPath || agyPluginDir,
      action: `would update to v${version} (mode=${antigravityMode})`,
    };
  }

  let cliError = null;
  let cliOk = false;
  if (binPath) {
    const cliRes = runCliSafe(binPath, ['plugin', 'install', REPO_URL], opts.env);
    if (cliRes.ok) {
      cliOk = true;
    } else {
      cliError = cliRes.stderr || `CLI exited with status ${cliRes.status}`;
    }
  }
  let hasPluginDir = false;
  try {
    fs.lstatSync(agyPluginDir);
    hasPluginDir = true;
  } catch {
    hasPluginDir = false;
  }
  if (!hasDir && !hasPluginDir && !cliOk) {
    const errMsg = cliError || 'Antigravity plugins directory not found and CLI install did not succeed';
    return {
      id: 'antigravity',
      harness: HARNESS_DISPLAY_LABELS.antigravity,
      detected: true,
      ok: false,
      error: errMsg,
      binary: binPath || agyPluginDir,
      action: `error: ${errMsg}`,
    };
  }
  if (hasDir || hasPluginDir) {
    assertNotSymlinkIfExists(agyPluginDir, 'Antigravity pluginDir');
    copyTreeFiltered(ROOT, agyPluginDir, { baseDir: home, label: 'Antigravity pluginDir' });
    hasPluginDir = true;
  }
  if (hasPluginDir) {
    applyAntigravityPluginMode(agyPluginDir, antigravityMode, { baseDir: home });
    syncAntigravityGlobalRule(home, antigravityMode);
  }
  return {
    id: 'antigravity',
    harness: HARNESS_DISPLAY_LABELS.antigravity,
    detected: true,
    ok: true,
    binary: binPath || agyPluginDir,
    action: `synced ~/.gemini/config/plugins/${PLUGIN_ID} -> v${version} (mode=${antigravityMode})`,
  };
}

function syncGeminiCli(binPath, home, version, opts) {
  const geminiRoot = path.join(home, '.gemini');
  const geminiExtRoot = path.join(geminiRoot, 'extensions');
  const hasDir = fs.existsSync(geminiExtRoot);
  if (!binPath && !hasDir) {
    return { id: 'gemini', harness: HARNESS_DISPLAY_LABELS.gemini, detected: false, action: 'skipped (not installed)' };
  }
  if (opts.dryRun) {
    return {
      id: 'gemini',
      harness: HARNESS_DISPLAY_LABELS.gemini,
      detected: true,
      binary: binPath || geminiExtRoot,
      action: `would update to v${version}`,
    };
  }

  const extDir = path.join(geminiExtRoot, PLUGIN_ID);
  if (!fs.existsSync(geminiRoot)) {
    const errMsg = 'Gemini config directory (~/.gemini) not found';
    return {
      id: 'gemini',
      harness: HARNESS_DISPLAY_LABELS.gemini,
      detected: true,
      ok: false,
      error: errMsg,
      binary: binPath || extDir,
      action: `error: ${errMsg}`,
    };
  }
  assertNoSymlinksInAncestors(extDir, home);
  copyTreeFiltered(ROOT, extDir, { baseDir: home, label: 'Gemini extension dir' });
  return {
    id: 'gemini',
    harness: HARNESS_DISPLAY_LABELS.gemini,
    detected: true,
    ok: true,
    binary: binPath || extDir,
    action: `synced ~/.gemini/extensions/${PLUGIN_ID} -> v${version}`,
  };
}

function syncCopilotCli(binPath, home, version, opts) {
  const copilotRoot = path.join(home, '.copilot');
  const hasDir = fs.existsSync(copilotRoot);
  if (!binPath && !hasDir) {
    return { id: 'copilot', harness: HARNESS_DISPLAY_LABELS.copilot, detected: false, action: 'skipped (not installed)' };
  }
  if (opts.dryRun) {
    return {
      id: 'copilot',
      harness: HARNESS_DISPLAY_LABELS.copilot,
      detected: true,
      binary: binPath || copilotRoot,
      action: `would update to v${version}`,
    };
  }

  const actions = [];
  let cliError = null;
  if (binPath) {
    runCliSafe(binPath, ['plugin', 'marketplace', 'add', REPO_SLUG], opts.env);
    const up = runCliSafe(binPath, ['plugin', 'update', `${PLUGIN_ID}@${PLUGIN_ID}`], opts.env);
    const installRes = up.ok
      ? up
      : runCliSafe(binPath, ['plugin', 'install', `${PLUGIN_ID}@${PLUGIN_ID}`], opts.env);
    if (installRes.ok) {
      actions.push(`CLI updated -> v${version}`);
    } else {
      cliError = installRes.stderr || `CLI exited with status ${installRes.status}`;
    }
  }
  if (hasDir || fs.existsSync(copilotRoot)) {
    const dest = path.join(copilotRoot, 'plugins', PLUGIN_ID);
    copyTreeFiltered(ROOT, dest, { baseDir: home, label: 'Copilot plugin dir' });
    actions.push(`synced ~/.copilot/plugins/${PLUGIN_ID} -> v${version}`);
  } else if (actions.length === 0) {
    const errMsg = cliError || 'Copilot config directory not found and CLI install did not succeed';
    return {
      id: 'copilot',
      harness: HARNESS_DISPLAY_LABELS.copilot,
      detected: true,
      ok: false,
      error: errMsg,
      binary: binPath || copilotRoot,
      action: `error: ${errMsg}`,
    };
  }
  return {
    id: 'copilot',
    harness: HARNESS_DISPLAY_LABELS.copilot,
    detected: true,
    ok: true,
    binary: binPath || copilotRoot,
    action: actions.join(' · '),
  };
}

function syncPi(bins, home, version, opts) {
  const piBin = bins.pi || bins.omp;
  const piDir = path.join(home, '.pi', 'agent', 'extensions');
  if (!piBin && !fs.existsSync(piDir)) {
    return { id: 'pi', harness: HARNESS_DISPLAY_LABELS.pi, detected: false, action: 'skipped (not installed)' };
  }
  if (opts.dryRun) {
    return {
      id: 'pi',
      harness: HARNESS_DISPLAY_LABELS.pi,
      detected: true,
      binary: piBin || piDir,
      action: `would sync pi-extension -> v${version}`,
    };
  }
  let cliOk = false;
  let cliError = null;
  if (piBin) {
    const cliRes = runCliSafe(piBin, ['install', ROOT], opts.env);
    if (cliRes.ok) {
      cliOk = true;
    } else {
      cliError = cliRes.stderr || `CLI exited with status ${cliRes.status}`;
    }
  }
  if (fs.existsSync(piDir)) {
    copyTreeFiltered(ROOT, path.join(piDir, PLUGIN_ID), {
      baseDir: home,
      label: 'Pi extension dir',
    });
  } else if (!cliOk) {
    const errMsg = cliError || 'Pi extensions directory not found and CLI install did not succeed';
    return {
      id: 'pi',
      harness: HARNESS_DISPLAY_LABELS.pi,
      detected: true,
      ok: false,
      error: errMsg,
      binary: piBin || piDir,
      action: `error: ${errMsg}`,
    };
  }
  return {
    id: 'pi',
    harness: HARNESS_DISPLAY_LABELS.pi,
    detected: true,
    ok: true,
    binary: piBin || piDir,
    action: `synced pi-extension -> v${version}`,
  };
}

function syncOpenCode(bins, home, version, opts) {
  const ocBin = bins.opencode || bins.kilo;
  const xdgConfig = (opts.env && opts.env.XDG_CONFIG_HOME) || path.join(home, '.config');
  const ocRoot = path.join(xdgConfig, 'opencode');
  const ocDir = path.join(ocRoot, 'plugins');
  if (!ocBin && !fs.existsSync(ocRoot)) {
    return {
      id: 'opencode',
      harness: HARNESS_DISPLAY_LABELS.opencode,
      detected: false,
      action: 'skipped (not installed)',
    };
  }
  if (opts.dryRun) {
    return {
      id: 'opencode',
      harness: HARNESS_DISPLAY_LABELS.opencode,
      detected: true,
      binary: ocBin || ocDir,
      action: `would sync ${PLUGIN_ID}.mjs -> v${version}`,
    };
  }
  const destFile = path.join(ocDir, `${PLUGIN_ID}.mjs`);
  if (opts.noHooks) {
    return {
      id: 'opencode',
      harness: HARNESS_DISPLAY_LABELS.opencode,
      detected: true,
      ok: true,
      binary: ocBin || ocDir,
      action: `skipped ${PLUGIN_ID}.mjs hook plugin (managed/--no-hooks)`,
    };
  }
  assertNoSymlinksInAncestors(destFile, xdgConfig);
  assertNotSymlinkIfExists(ocRoot, 'OpenCode config dir');
  assertNotSymlinkIfExists(ocDir, 'OpenCode plugins dir');
  copyFileSafe(
    path.join(ROOT, '.opencode', 'plugins', `${PLUGIN_ID}.mjs`),
    destFile,
    {
      mode: 0o644,
      baseDir: xdgConfig,
      srcBaseDir: ROOT,
      label: 'OpenCode plugin',
    }
  );
  return {
    id: 'opencode',
    harness: HARNESS_DISPLAY_LABELS.opencode,
    detected: true,
    ok: true,
    binary: ocBin || ocDir,
    action: `synced ${PLUGIN_ID}.mjs -> v${version}`,
  };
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

function appendLineSafe(filePath, line, options = {}) {
  const resolved = path.resolve(filePath);
  assertNoSymlinksInAncestors(resolved, options.baseDir);
  assertNotSymlinkIfExists(resolved, options.label || 'log file');
  const openFlags =
    fs.constants.O_WRONLY |
    fs.constants.O_CREAT |
    fs.constants.O_APPEND |
    (fs.constants.O_NOFOLLOW || 0);
  const data = Buffer.from(String(line), 'utf8');
  let fd;
  try {
    fd = fs.openSync(resolved, openFlags, options.mode !== undefined ? options.mode : 0o600);
    let offset = 0;
    while (offset < data.length) {
      offset += fs.writeSync(fd, data, offset, data.length - offset);
    }
    fs.fsyncSync(fd);
  } finally {
    if (fd !== undefined) {
      fs.closeSync(fd);
    }
  }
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

  assertNoSymlinksInAncestors(personaFile, crewDir);
  assertNotSymlinkIfExists(crewDir, 'CREW_CONFIG_DIR');
  assertNotSymlinkIfExists(registryDir, 'registry directory');
  assertNotSymlinkIfExists(personasDir, 'registry/personas directory');
  fs.mkdirSync(personasDir, { recursive: true, mode: 0o700 });

  assertNotSymlinkIfExists(personaFile, `registry/personas/${descriptor.id}.json`);
  assertNotSymlinkIfExists(presenceFile, 'registry/presence.jsonl');

  // Strip repo-only installerTargets and tooling metadata before writing drop-in JSON so Rust
  // #[serde(deny_unknown_fields)] in registry_discovery.rs accepts it cleanly.
  const dropInDescriptor = { ...descriptor };
  delete dropInDescriptor.installerTargets;
  delete dropInDescriptor.tooling;
  const descriptorPayload = JSON.stringify(dropInDescriptor, null, 2) + '\n';
  writeFileAtomicSafe(personaFile, descriptorPayload, {
    mode: 0o600,
    baseDir: crewDir,
    label: `registry/personas/${descriptor.id}.json`,
  });
  appendLineSafe(presenceFile, presenceLine, {
    mode: 0o600,
    baseDir: crewDir,
    label: 'registry/presence.jsonl',
  });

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

function parseHarnessArgValue(rawValue, flagName = '--harness') {
  if (rawValue === undefined || rawValue === null) {
    throw new Error(
      `Invalid ${flagName}: expected one or more harness IDs (${ALLOWED_HARNESSES.join(', ')})`
    );
  }
  const str = String(rawValue);
  if (str.trim() === '') {
    throw new Error(
      `Invalid ${flagName}: value must not be empty; allowed harnesses: ${ALLOWED_HARNESSES.join(', ')}`
    );
  }
  const parsed = [];
  const seen = new Set();
  for (const part of str.split(',')) {
    const token = part.trim().toLowerCase();
    if (!token) {
      throw new Error(
        `Invalid ${flagName}: empty harness entry in ${JSON.stringify(str)}; allowed harnesses: ${ALLOWED_HARNESSES.join(', ')}`
      );
    }
    if (!ALLOWED_HARNESS_SET.has(token)) {
      throw new Error(
        `Invalid ${flagName}: unknown harness ${JSON.stringify(token)}; allowed harnesses: ${ALLOWED_HARNESSES.join(', ')}`
      );
    }
    if (!seen.has(token)) {
      seen.add(token);
      parsed.push(token);
    }
  }
  if (parsed.length === 0) {
    throw new Error(
      `Invalid ${flagName}: expected at least one harness (${ALLOWED_HARNESSES.join(', ')})`
    );
  }
  return parsed;
}

function normalizeHarnessSelection(rawHarnesses, flagName = '--harness') {
  if (rawHarnesses === undefined || rawHarnesses === null) {
    return null;
  }
  const inputs = Array.isArray(rawHarnesses)
    ? rawHarnesses
    : typeof rawHarnesses === 'string'
      ? [rawHarnesses]
      : null;
  if (!inputs || inputs.length === 0) {
    throw new Error(
      `Invalid ${flagName}: expected one or more harness IDs (${ALLOWED_HARNESSES.join(', ')})`
    );
  }
  const selected = [];
  const seen = new Set();
  for (const entry of inputs) {
    for (const id of parseHarnessArgValue(entry, flagName)) {
      if (!seen.has(id)) {
        seen.add(id);
        selected.push(id);
      }
    }
  }
  return selected;
}

function parseCliArgs(argv = []) {
  const opts = {
    dryRun: false,
    json: false,
    help: false,
    pullRemote: true,
    noHooks: false,
    sloptimizeMode: undefined,
    graphNavigationMode: undefined,
    antigravityMode: undefined,
    harnesses: null,
  };
  let selectedHarnesses = null;
  const addHarnesses = (rawValue, flagName) => {
    const parsed = parseHarnessArgValue(rawValue, flagName);
    if (!selectedHarnesses) selectedHarnesses = [];
    for (const id of parsed) {
      if (!selectedHarnesses.includes(id)) {
        selectedHarnesses.push(id);
      }
    }
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--dry-run') opts.dryRun = true;
    else if (arg === '--json') opts.json = true;
    else if (arg === '--help' || arg === '-h') opts.help = true;
    else if (arg === '--no-pull') opts.pullRemote = false;
    else if (arg === '--no-hooks') opts.noHooks = true;
    else if (arg === '--harness' || arg === '--harnesses') {
      if (i + 1 >= argv.length) {
        throw new Error(
          `Invalid ${arg}: missing value; allowed harnesses: ${ALLOWED_HARNESSES.join(', ')}`
        );
      }
      const nextVal = argv[i + 1];
      if (typeof nextVal !== 'string' || nextVal.startsWith('-')) {
        throw new Error(
          `Invalid ${arg}: missing value before ${JSON.stringify(String(nextVal))}; allowed harnesses: ${ALLOWED_HARNESSES.join(', ')}`
        );
      }
      i += 1;
      addHarnesses(nextVal, arg);
    } else if (arg.startsWith('--harness=') || arg.startsWith('--harnesses=')) {
      const eqIdx = arg.indexOf('=');
      const flagName = arg.slice(0, eqIdx);
      addHarnesses(arg.slice(eqIdx + 1), flagName);
    } else if (arg === '--sloptimize') opts.sloptimizeMode = 'enabled';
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

  opts.harnesses = selectedHarnesses;
  return opts;
}

function formatHelpText() {
  return [
    'Usage: node scripts/install-all.js [options]',
    '',
    'Options:',
    '  --harness <id[,id...]>            Target only specific harness(es), comma-separated or repeatable',
    `                                    (${ALLOWED_HARNESSES.join(', ')}; alias: --harnesses)`,
    '  --dry-run                         Plan sync without writing files or running harness CLIs',
    '  --json                            Emit machine-readable JSON sync report',
    '  --no-pull                         Skip remote pull (accepted for Crew installer parity)',
    '  --no-hooks                        Skip standalone hook registration (also honored via CREW_MANAGED_INSTALL=1)',
    '  --sloptimize[=auto|enabled|disabled]',
    '                                    Configure SlopTimize (`st`) token-savings policy (default: CREW_SLOPTIMIZE_MODE or auto)',
    '  --no-sloptimize                   Disable SlopTimize (`st`) token savings (alias for --sloptimize=disabled)',
    '  --graph-nav[=auto|enabled|disabled]',
    '                                    Configure crew-graph code-graph navigation policy (default: CREW_GRAPH_NAVIGATION_MODE or auto)',
    '  --no-graph-nav                    Disable graph navigation (alias for --graph-nav=disabled)',
    '  --antigravity-mode=<skills|agents>',
    '                                    Set Antigravity mode: skills (1x default, moves agents/ to agents.disabled/) or agents (4x custom agents)',
    '  --antigravity-skills              Use 1x skills mode on Antigravity (alias for --antigravity-mode=skills)',
    '  --antigravity-agents              Use 4x custom agents mode on Antigravity (alias for --antigravity-mode=agents)',
    '  -h, --help                        Show this help message',
  ].join('\n');
}

function makeNotSelectedResult(id) {
  return {
    id,
    harness: HARNESS_DISPLAY_LABELS[id] || id,
    detected: false,
    selected: false,
    action: 'skipped (not selected)',
  };
}

function syncAllHarnesses(options = {}) {
  const env = options.env || process.env;
  const dryRun = Boolean(options.dryRun);
  const noHooks =
    Boolean(options.noHooks) ||
    String((env && env.CREW_MANAGED_INSTALL) || '').trim() === '1';
  const selectedHarnesses = normalizeHarnessSelection(options.harnesses, '--harness');
  const selectedSet = selectedHarnesses ? new Set(selectedHarnesses) : null;
  const isSelected = (id) => !selectedSet || selectedSet.has(id);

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

  const opts = { env: effectiveEnv, dryRun, noHooks, antigravityMode };
  const runHarness = (id, fn) => {
    if (!isSelected(id)) return makeNotSelectedResult(id);
    try {
      const res = fn();
      const ok = res.ok !== false;
      return {
        ...res,
        id: res.id || id,
        harness: res.harness || HARNESS_DISPLAY_LABELS[id] || id,
        selected: true,
        ok,
      };
    } catch (err) {
      const message = err && err.message ? err.message : String(err);
      return {
        id,
        harness: HARNESS_DISPLAY_LABELS[id] || id,
        detected: true,
        selected: true,
        ok: false,
        error: message,
        action: `error: ${message}`,
      };
    }
  };

  const results = [
    runHarness('claude', () =>
      syncClaudeCode(findBinaryOnPath('claude', effectiveEnv), home, version, commitSha, opts)
    ),
    runHarness('codex', () =>
      syncCodex(findBinaryOnPath('codex', effectiveEnv), home, version, opts)
    ),
    runHarness('grok', () =>
      syncGrok(findBinaryOnPath('grok', effectiveEnv), home, version, commitSha, opts)
    ),
    runHarness('antigravity', () =>
      syncAntigravity(findBinaryOnPath('agy', effectiveEnv), home, version, opts)
    ),
    runHarness('gemini', () =>
      syncGeminiCli(findBinaryOnPath('gemini', effectiveEnv), home, version, opts)
    ),
    runHarness('copilot', () =>
      syncCopilotCli(findBinaryOnPath('copilot', effectiveEnv), home, version, opts)
    ),
    runHarness('pi', () =>
      syncPi(
        {
          pi: findBinaryOnPath('pi', effectiveEnv),
          omp: findBinaryOnPath('omp', effectiveEnv),
        },
        home,
        version,
        opts
      )
    ),
    runHarness('opencode', () =>
      syncOpenCode(
        {
          opencode: findBinaryOnPath('opencode', effectiveEnv),
          kilo: findBinaryOnPath('kilo', effectiveEnv),
        },
        home,
        version,
        opts
      )
    ),
    runHarness('cursor', () =>
      syncCursorHarness({
        rootDir: ROOT,
        pluginId: 'userchamp',
        version,
        env: effectiveEnv,
        home,
        dryRun,
        noHooks,
        syncItems: SYNC_ITEMS,
      })
    ),
  ];

  return {
    pluginId: PLUGIN_ID,
    repoSlug: REPO_SLUG,
    version,
    platform: `${process.platform} (${os.arch()})`,
    dryRun,
    noHooks,
    selectedHarnesses: selectedHarnesses ? [...selectedHarnesses] : null,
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
    const icon = r.ok === false ? '✗' : r.detected ? '✓' : '○';
    const label = r.harness || HARNESS_DISPLAY_LABELS[r.id] || r.id || 'unknown';
    const name = label.padEnd(22, ' ');
    lines.push(`  ${icon} ${name} : ${r.action}`);
  }
  lines.push('─'.repeat(90));
  if (Array.isArray(report.selectedHarnesses) && report.selectedHarnesses.length > 0) {
    lines.push(`  Target harnesses : ${report.selectedHarnesses.join(', ')}`);
  }
  if (report.antigravityMode) {
    lines.push(`  Antigravity mode : ${report.antigravityMode}`);
  }
  if (report.tooling) {
    lines.push(`  Tooling policy   : ${report.tooling.action}`);
  }
  if (report.registry) {
    lines.push(`  Persona registry : ${report.registry.action}`);
  }
  const eligible = report.results.filter((r) => r.selected !== false);
  const updatedCount = eligible.filter((r) => r.detected && r.ok !== false).length;
  const failedCount = eligible.filter((r) => r.ok === false).length;
  lines.push(
    Array.isArray(report.selectedHarnesses) && report.selectedHarnesses.length > 0
      ? `  Harnesses synced : ${updatedCount} / ${eligible.length} selected AI agent harness(es) detected${failedCount > 0 ? ` (${failedCount} failed)` : ''}`
      : `  Harnesses synced : ${updatedCount} / ${report.results.length} compatible AI agent harnesses detected${failedCount > 0 ? ` (${failedCount} failed)` : ''}`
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

  let report;
  try {
    report = syncAllHarnesses({
      dryRun: cliOpts.dryRun,
      noHooks: cliOpts.noHooks,
      sloptimizeMode: cliOpts.sloptimizeMode,
      graphNavigationMode: cliOpts.graphNavigationMode,
      antigravityMode: cliOpts.antigravityMode,
      harnesses: cliOpts.harnesses,
    });
  } catch (err) {
    process.stderr.write(`Error: ${err && err.message ? err.message : String(err)}\n`);
    process.exit(1);
  }
  if (cliOpts.json) {
    process.stdout.write(JSON.stringify(report, null, 2) + '\n');
  } else {
    process.stdout.write(formatSyncReport(report) + '\n');
  }
  if (Array.isArray(report.results) && report.results.some((r) => r.ok === false)) {
    process.exitCode = 1;
  }
}

module.exports = {
  syncCursorHarness,
  mergeCursorHooksJson,
  REPO_SLUG,
  REPO_URL,
  REPO_GIT_URL,
  CLAUDE_DEFAULT_IMPORT_LINE,
  CLAUDE_BRIDGE_START,
  CLAUDE_BRIDGE_END,
  LEGACY_GRAPH_NAV_START,
  LEGACY_GRAPH_NAV_END,
  SYNC_ITEMS,
  CANONICAL_HARNESSES,
  ALLOWED_HARNESSES,
  HARNESS_DISPLAY_LABELS,
  SAFE_PLUGIN_ID_RE,
  assertSafePluginId,
  isClaudeProfileDirectory,
  discoverClaudeConfigRoots,
  hasClaudeDefaultImport,
  syncClaudeMdImportHygiene,
  findBinaryOnPath,
  resolveCmdShim,
  buildSafeSpawnSpec,
  scrubChildEnv,
  runCliSafe,
  copyTreeFiltered,
  mergeGrokEnabledPluginsToml,
  getCrewConfigDir,
  validatePersonaManifest,
  registerPersonaPresence,
  parseHarnessArgValue,
  normalizeHarnessSelection,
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
