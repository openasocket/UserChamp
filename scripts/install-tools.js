#!/usr/bin/env node
'use strict';
// UserChamp Cross-Platform Local CLI Tool Installer (macOS / Linux / Windows).
// Explicit, user-invoked installer for UserChamp's 4 local support & KB CLI tools:
//   - sqlite3 (indexing): FTS5 local ticket clustering index
//   - jq      (data):     deterministic JSON inspection and filtering
//   - rg      (search):   fast KB-vs-code drift scanning
//   - lychee  (kb-links): Help Center and KB broken-link verification
//
// Security invariants:
//   - Explicit user-invoked only; NEVER called automatically by hooks or read commands.
//   - shell: false on every child process invocation (strict argv arrays; zero remote shell-pipe scripts).
//   - Scrubbed child environment strips NODE_OPTIONS, LD_PRELOAD, LD_LIBRARY_PATH,
//     all DYLD_* variables, BASH_ENV, ENV, PROMPT_COMMAND, GIT_SSH_COMMAND, GIT_EXEC_PATH.
//   - Compact JSON output strictly capped at <= 8192 UTF-8 bytes.
//   - Zero external runtime dependencies (Node >= 18).

const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { filterWindowsPathext, getHomeDir } = require('../lib/fs-safe');

const MAX_JSON_OUTPUT_BYTES = 8192;

const VALID_CATEGORIES = Object.freeze(new Set([
  'indexing',
  'data',
  'search',
  'kb-links',
  'all',
]));

const SCRUBBED_ENV_KEYS = Object.freeze(new Set([
  'NODE_OPTIONS',
  'LD_PRELOAD',
  'LD_LIBRARY_PATH',
  'DYLD_INSERT_LIBRARIES',
  'DYLD_LIBRARY_PATH',
  'BASH_ENV',
  'ENV',
  'PROMPT_COMMAND',
  'GIT_SSH_COMMAND',
  'GIT_EXEC_PATH',
]));

const TOOL_CATALOG = Object.freeze({
  sqlite3: Object.freeze({
    id: 'sqlite3',
    category: 'indexing',
    binaries: Object.freeze(['sqlite3']),
    purpose: 'FTS5 local ticket clustering index',
  }),
  jq: Object.freeze({
    id: 'jq',
    category: 'data',
    binaries: Object.freeze(['jq']),
    purpose: 'Deterministic JSON inspection and filtering',
  }),
  rg: Object.freeze({
    id: 'rg',
    category: 'search',
    binaries: Object.freeze(['rg']),
    purpose: 'Fast KB-vs-code drift scanning',
  }),
  lychee: Object.freeze({
    id: 'lychee',
    category: 'kb-links',
    binaries: Object.freeze(['lychee']),
    purpose: 'Help Center and KB broken-link verification',
  }),
});

// Each recipe strategy has:
//   manager: key in PACKAGE_MANAGER_BINARIES
//   args: strict argument array passed to the manager binary (shell: false)
//   needsRoot?: true when Linux system package manager requires root/sudo
//   note?: optional platform guidance
const TOOL_INSTALL_RECIPES = Object.freeze({
  sqlite3: Object.freeze({
    homepage: 'https://sqlite.org/download.html',
    darwin: Object.freeze([
      Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'sqlite']) }),
    ]),
    linux: Object.freeze([
      Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'sqlite']) }),
      Object.freeze({ manager: 'apt', args: Object.freeze(['install', '-y', 'sqlite3']), needsRoot: true }),
      Object.freeze({ manager: 'dnf', args: Object.freeze(['install', '-y', 'sqlite']), needsRoot: true }),
      Object.freeze({ manager: 'pacman', args: Object.freeze(['-S', '--noconfirm', 'sqlite']), needsRoot: true }),
    ]),
    win32: Object.freeze([
      Object.freeze({
        manager: 'winget',
        args: Object.freeze([
          'install',
          '--id',
          'SQLite.SQLite',
          '-e',
          '--accept-package-agreements',
          '--accept-source-agreements',
        ]),
      }),
      Object.freeze({ manager: 'scoop', args: Object.freeze(['install', 'sqlite']) }),
      Object.freeze({ manager: 'choco', args: Object.freeze(['install', 'sqlite', '-y']) }),
    ]),
  }),
  jq: Object.freeze({
    homepage: 'https://jqlang.org/download/',
    darwin: Object.freeze([
      Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'jq']) }),
    ]),
    linux: Object.freeze([
      Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'jq']) }),
      Object.freeze({ manager: 'apt', args: Object.freeze(['install', '-y', 'jq']), needsRoot: true }),
      Object.freeze({ manager: 'dnf', args: Object.freeze(['install', '-y', 'jq']), needsRoot: true }),
      Object.freeze({ manager: 'pacman', args: Object.freeze(['-S', '--noconfirm', 'jq']), needsRoot: true }),
    ]),
    win32: Object.freeze([
      Object.freeze({
        manager: 'winget',
        args: Object.freeze([
          'install',
          '--id',
          'jqlang.jq',
          '-e',
          '--accept-package-agreements',
          '--accept-source-agreements',
        ]),
      }),
      Object.freeze({ manager: 'scoop', args: Object.freeze(['install', 'jq']) }),
      Object.freeze({ manager: 'choco', args: Object.freeze(['install', 'jq', '-y']) }),
    ]),
  }),
  rg: Object.freeze({
    homepage: 'https://github.com/BurntSushi/ripgrep#installation',
    darwin: Object.freeze([
      Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'ripgrep']) }),
      Object.freeze({ manager: 'cargo', args: Object.freeze(['install', 'ripgrep']) }),
    ]),
    linux: Object.freeze([
      Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'ripgrep']) }),
      Object.freeze({ manager: 'apt', args: Object.freeze(['install', '-y', 'ripgrep']), needsRoot: true }),
      Object.freeze({ manager: 'dnf', args: Object.freeze(['install', '-y', 'ripgrep']), needsRoot: true }),
      Object.freeze({ manager: 'pacman', args: Object.freeze(['-S', '--noconfirm', 'ripgrep']), needsRoot: true }),
      Object.freeze({ manager: 'cargo', args: Object.freeze(['install', 'ripgrep']) }),
    ]),
    win32: Object.freeze([
      Object.freeze({
        manager: 'winget',
        args: Object.freeze([
          'install',
          '--id',
          'BurntSushi.ripgrep.MSVC',
          '-e',
          '--accept-package-agreements',
          '--accept-source-agreements',
        ]),
      }),
      Object.freeze({ manager: 'scoop', args: Object.freeze(['install', 'ripgrep']) }),
      Object.freeze({ manager: 'choco', args: Object.freeze(['install', 'ripgrep', '-y']) }),
      Object.freeze({ manager: 'cargo', args: Object.freeze(['install', 'ripgrep']) }),
    ]),
  }),
  lychee: Object.freeze({
    homepage: 'https://lychee.cli.rs/installation/',
    darwin: Object.freeze([
      Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'lychee']) }),
      Object.freeze({ manager: 'cargo', args: Object.freeze(['install', 'lychee']) }),
    ]),
    linux: Object.freeze([
      Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'lychee']) }),
      Object.freeze({ manager: 'pacman', args: Object.freeze(['-S', '--noconfirm', 'lychee']), needsRoot: true }),
      Object.freeze({ manager: 'cargo', args: Object.freeze(['install', 'lychee']) }),
    ]),
    win32: Object.freeze([
      Object.freeze({
        manager: 'winget',
        args: Object.freeze([
          'install',
          '--id',
          'lycheeverse.lychee',
          '-e',
          '--accept-package-agreements',
          '--accept-source-agreements',
        ]),
      }),
      Object.freeze({ manager: 'scoop', args: Object.freeze(['install', 'lychee']) }),
      Object.freeze({ manager: 'choco', args: Object.freeze(['install', 'lychee', '-y']) }),
      Object.freeze({ manager: 'cargo', args: Object.freeze(['install', 'lychee']) }),
    ]),
  }),
});

const PACKAGE_MANAGER_BINARIES = Object.freeze({
  brew: Object.freeze(['brew']),
  cargo: Object.freeze(['cargo']),
  apt: Object.freeze(['apt-get']),
  dnf: Object.freeze(['dnf']),
  pacman: Object.freeze(['pacman']),
  winget: Object.freeze(['winget']),
  scoop: Object.freeze(['scoop']),
  choco: Object.freeze(['choco']),
  sudo: Object.freeze(['sudo']),
});

function scrubChildEnv(env = process.env) {
  const clean = {};
  for (const [k, v] of Object.entries(env || {})) {
    const upper = k.toUpperCase();
    if (SCRUBBED_ENV_KEYS.has(upper) || upper.startsWith('DYLD_')) continue;
    clean[k] = v;
  }
  return clean;
}

function getDefaultSearchDirs(platform, home, env) {
  if (platform === 'win32') {
    const dirs = [
      path.join(home, 'scoop', 'shims'),
      path.join(home, '.cargo', 'bin'),
      path.join(home, '.local', 'bin'),
      path.join(home, 'AppData', 'Local', 'Microsoft', 'WindowsApps'),
    ];
    if (env && typeof env.ChocolateyInstall === 'string' && env.ChocolateyInstall.trim()) {
      dirs.push(path.join(env.ChocolateyInstall.trim(), 'bin'));
    }
    return dirs;
  }
  if (platform === 'darwin') {
    return [
      '/opt/homebrew/bin',
      '/usr/local/bin',
      path.join(home, '.cargo', 'bin'),
      path.join(home, '.local', 'bin'),
    ];
  }
  return [
    path.join(path.sep, 'home', 'linuxbrew', '.linuxbrew', 'bin'),
    '/usr/local/bin',
    '/usr/bin',
    path.join(home, '.cargo', 'bin'),
    path.join(home, '.local', 'bin'),
  ];
}

function findExecutable(binName, env = process.env, options = {}) {
  if (typeof binName !== 'string' || !binName.trim() || binName.includes('\0')) {
    return null;
  }
  const platform = options.platform || process.platform;
  const isWin = platform === 'win32';
  const home = getHomeDir(env);
  const pathSep = isWin ? ';' : ':';
  const rawDirs = String((env && env.PATH) || '').split(pathSep).filter(Boolean);
  const extraDirs = options.includeDefaultDirs === false
    ? []
    : getDefaultSearchDirs(platform, home, env);
  const dirs = [...new Set([...rawDirs, ...extraDirs])];
  const exts = isWin ? filterWindowsPathext(env && env.PATHEXT) : [''];

  for (const dir of dirs) {
    for (const ext of exts) {
      const candidate = path.join(dir, isWin ? `${binName}${ext}` : binName);
      try {
        const st = fs.statSync(candidate);
        if (!st.isFile()) continue;
        if (!isWin) fs.accessSync(candidate, fs.constants.X_OK);
        return candidate;
      } catch {
        // Continue searching
      }
    }
  }
  return null;
}

function detectPackageManagers(env = process.env, options = {}) {
  const platform = options.platform || process.platform;
  const detected = {};
  for (const [mgr, bins] of Object.entries(PACKAGE_MANAGER_BINARIES)) {
    for (const bin of bins) {
      const found = findExecutable(bin, env, {
        platform,
        includeDefaultDirs: options.includeDefaultDirs,
      });
      if (found) {
        detected[mgr] = found;
        break;
      }
    }
  }
  return detected;
}

function detectToolBinary(toolId, env = process.env, options = {}) {
  const spec = TOOL_CATALOG[toolId];
  if (!spec) return null;
  for (const bin of spec.binaries) {
    const found = findExecutable(bin, env, options);
    if (found) return found;
  }
  return null;
}

function normalizePlatform(rawPlatform) {
  const p = String(rawPlatform || process.platform).trim().toLowerCase();
  if (p === 'macos' || p === 'mac' || p === 'osx' || p === 'darwin') return 'darwin';
  if (p === 'linux') return 'linux';
  if (p === 'windows' || p === 'win' || p === 'win32') return 'win32';
  throw new Error(`Unsupported platform "${rawPlatform}". Expected darwin, linux, or win32.`);
}

function selectTargetTools({ tools = [], categories = [] } = {}) {
  const allIds = Object.keys(TOOL_CATALOG);
  const wantedCats = new Set();

  for (const cat of categories) {
    if (!VALID_CATEGORIES.has(cat)) {
      throw new Error(
        `Unknown category "${cat}". Valid categories: indexing, data, search, kb-links, all`
      );
    }
    if (cat !== 'all') {
      wantedCats.add(cat);
    }
  }

  if (tools.length > 0) {
    const unknown = tools.filter((id) => !TOOL_CATALOG[id]);
    if (unknown.length > 0) {
      throw new Error(
        `Unknown tool ID(s): ${unknown.join(', ')}. Valid IDs: ${allIds.join(', ')}`
      );
    }
    const deduped = [...new Set(tools)];
    if (wantedCats.size > 0 && !categories.includes('all')) {
      return deduped.filter((id) => wantedCats.has(TOOL_CATALOG[id].category));
    }
    return deduped;
  }

  if (categories.length === 0 || categories.includes('all')) {
    return allIds;
  }
  return allIds.filter((id) => wantedCats.has(TOOL_CATALOG[id].category));
}

function resolveInstallCommand(toolId, {
  platform = process.platform,
  managers = {},
  noSudo = false,
  isRoot = (typeof process.getuid === 'function' ? process.getuid() === 0 : false),
} = {}) {
  const plat = normalizePlatform(platform);
  const recipe = TOOL_INSTALL_RECIPES[toolId];
  if (!recipe) return null;
  const strategies = recipe[plat] || [];

  for (const strat of strategies) {
    const mgrBin = managers[strat.manager];
    if (!mgrBin) continue;

    if (strat.needsRoot && plat === 'linux' && !isRoot) {
      if (noSudo || !managers.sudo) continue;
      return {
        manager: strat.manager,
        binary: managers.sudo,
        args: [mgrBin, ...strat.args],
        display: `sudo ${path.basename(mgrBin)} ${strat.args.join(' ')}`,
        note: strat.note || null,
        homepage: recipe.homepage,
      };
    }

    return {
      manager: strat.manager,
      binary: mgrBin,
      args: [...strat.args],
      display: `${path.basename(mgrBin)} ${strat.args.join(' ')}`,
      note: strat.note || null,
      homepage: recipe.homepage,
    };
  }

  return {
    manager: null,
    binary: null,
    args: [],
    display: null,
    note: `No supported package manager found on PATH for ${toolId} on ${plat}. Install manually: ${recipe.homepage}`,
    homepage: recipe.homepage,
    suggestedManagers: [...new Set(strategies.map((s) => s.manager))],
  };
}

function buildInstallPlan(options = {}) {
  const env = options.env || process.env;
  const platform = normalizePlatform(options.platform || process.platform);
  const managers = options.managers || detectPackageManagers(env, {
    platform,
    includeDefaultDirs: options.includeDefaultDirs,
  });
  const selectedIds = selectTargetTools({
    tools: options.tools || [],
    categories: options.categories || [],
  });
  const noSudo = Boolean(options.noSudo);
  const isRoot = typeof options.isRoot === 'boolean'
    ? options.isRoot
    : (typeof process.getuid === 'function' ? process.getuid() === 0 : false);

  const items = selectedIds.map((id) => {
    const spec = TOOL_CATALOG[id];
    const installedPath = options.skipDetectInstalled
      ? null
      : detectToolBinary(id, env, { platform, includeDefaultDirs: options.includeDefaultDirs });
    const plan = resolveInstallCommand(id, { platform, managers, noSudo, isRoot });
    return {
      id,
      category: spec.category,
      binaries: [...spec.binaries],
      purpose: spec.purpose,
      installed: Boolean(installedPath),
      installedPath: installedPath || null,
      action: installedPath
        ? 'already-installed'
        : (plan && plan.binary ? 'install' : 'manual-required'),
      manager: plan ? plan.manager : null,
      binary: plan ? plan.binary : null,
      args: plan ? plan.args : [],
      command: plan ? plan.display : null,
      note: plan ? plan.note : null,
      homepage: plan ? plan.homepage : null,
      suggestedManagers: (plan && plan.suggestedManagers) || [],
    };
  });

  return {
    platform,
    noSudo,
    managers: Object.keys(managers).sort(),
    totalSelected: items.length,
    alreadyInstalled: items.filter((i) => i.installed).length,
    toInstall: items.filter((i) => i.action === 'install').length,
    manualRequired: items.filter((i) => i.action === 'manual-required').length,
    items,
  };
}

function resolveWindowsSafeInvocation(binary, args, env = process.env, options = {}) {
  const platform = options.platform || process.platform;
  if (platform !== 'win32' || typeof binary !== 'string') {
    return { binary, args };
  }
  const lower = binary.toLowerCase();
  if (!lower.endsWith('.cmd') && !lower.endsWith('.bat')) {
    return { binary, args };
  }
  // Prefer sibling .ps1 executed directly by pwsh/powershell (shell: false, avoids cmd.exe /c)
  const siblingPs1 = binary.slice(0, -4) + '.ps1';
  if (fs.existsSync(siblingPs1)) {
    const pwsh =
      findExecutable('pwsh', env, { platform }) ||
      findExecutable('powershell', env, { platform }) ||
      'powershell.exe';
    return {
      binary: pwsh,
      args: ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', siblingPs1, ...args],
    };
  }
  return { binary, args };
}

function executeInstallPlan(plan, options = {}) {
  const dryRun = Boolean(options.dryRun);
  const checkOnly = Boolean(options.checkOnly);
  const env = scrubChildEnv(options.env || process.env);
  const spawnFn = options.spawnFn || spawnSync;
  const failFast = Boolean(options.failFast);
  const timeoutMs = Math.max(10000, Number(options.timeoutMs) || 300000);
  const onProgress = typeof options.onProgress === 'function' ? options.onProgress : null;

  const results = [];
  for (const item of plan.items) {
    if (item.action === 'already-installed') {
      const rec = { ...item, status: 'skipped-installed', ok: true };
      results.push(rec);
      if (onProgress) onProgress(rec);
      continue;
    }
    if (item.action === 'manual-required' || !item.binary) {
      const rec = { ...item, status: 'manual-required', ok: false };
      results.push(rec);
      if (onProgress) onProgress(rec);
      continue;
    }
    if (dryRun || checkOnly) {
      const rec = { ...item, status: 'would-install', ok: true };
      results.push(rec);
      if (onProgress) onProgress(rec);
      continue;
    }

    const inv = resolveWindowsSafeInvocation(item.binary, item.args, env, {
      platform: plan.platform,
    });
    const res = spawnFn(inv.binary, inv.args, {
      env,
      encoding: 'utf8',
      timeout: timeoutMs,
      shell: false,
      stdio: options.inheritStdio ? 'inherit' : ['ignore', 'pipe', 'pipe'],
    });
    const ok = !res.error && res.status === 0;
    const rec = {
      ...item,
      status: ok ? 'installed' : 'failed',
      ok,
      exitCode: typeof res.status === 'number' ? res.status : -1,
      error: res.error
        ? String(res.error.message || res.error).slice(0, 240)
        : (!ok ? String(res.stderr || res.stdout || '').trim().slice(0, 240) : null),
    };
    results.push(rec);
    if (onProgress) onProgress(rec);
    if (!ok && failFast) break;
  }

  const installedCount = results.filter((r) => r.status === 'installed').length;
  const failedCount = results.filter((r) => r.status === 'failed').length;
  const manualCount = results.filter((r) => r.status === 'manual-required').length;
  return {
    platform: plan.platform,
    dryRun: dryRun || checkOnly,
    checkOnly,
    noSudo: Boolean(plan.noSudo),
    managers: plan.managers,
    summary: {
      total: plan.totalSelected,
      alreadyInstalled: plan.alreadyInstalled,
      installed: installedCount,
      wouldInstall: results.filter((r) => r.status === 'would-install').length,
      failed: failedCount,
      manualRequired: manualCount,
    },
    results,
  };
}

function formatCompactJson(report, maxBytes = MAX_JSON_OUTPUT_BYTES) {
  const compact = JSON.stringify(report);
  if (Buffer.byteLength(compact, 'utf8') <= maxBytes) {
    return compact;
  }

  // Progressively shed verbose text fields while preserving core structured results
  const trimmed = {
    platform: report.platform,
    dryRun: report.dryRun,
    checkOnly: report.checkOnly,
    noSudo: report.noSudo,
    managers: report.managers,
    summary: report.summary,
    truncated: true,
    results: (report.results || []).map((r) => ({
      id: r.id,
      category: r.category,
      installed: r.installed,
      action: r.action,
      status: r.status,
      ok: r.ok,
      manager: r.manager || null,
      command: r.command || null,
      ...(r.exitCode !== undefined ? { exitCode: r.exitCode } : {}),
    })),
  };
  const trimmedJson = JSON.stringify(trimmed);
  if (Buffer.byteLength(trimmedJson, 'utf8') <= maxBytes) {
    return trimmedJson;
  }

  return JSON.stringify({
    platform: report.platform,
    dryRun: report.dryRun,
    summary: report.summary,
    truncated: true,
  });
}

function parseCsvFlagValue(flagName, rawValue) {
  const items = String(rawValue || '')
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  if (items.length === 0) {
    throw new Error(`Flag ${flagName} requires a non-empty value.`);
  }
  return items;
}

function readNextFlagValue(argv, index, flagName) {
  const next = argv[index + 1];
  if (next === undefined || next === '' || next.startsWith('-')) {
    throw new Error(`Flag ${flagName} requires a value.`);
  }
  return next;
}

function parseCliArgs(argv = []) {
  const opts = {
    dryRun: false,
    checkOnly: false,
    json: false,
    noSudo: false,
    failFast: false,
    help: false,
    platform: null,
    categories: [],
    tools: [],
  };

  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--dry-run') {
      opts.dryRun = true;
    } else if (a === '--check' || a === '--list') {
      opts.checkOnly = true;
      opts.dryRun = true;
    } else if (a === '--json') {
      opts.json = true;
    } else if (a === '--no-sudo') {
      opts.noSudo = true;
    } else if (a === '--fail-fast') {
      opts.failFast = true;
    } else if (a === '-h' || a === '--help') {
      opts.help = true;
    } else if (a === '--platform') {
      opts.platform = readNextFlagValue(argv, i, '--platform');
      i += 1;
    } else if (a.startsWith('--platform=')) {
      const val = a.slice('--platform='.length).trim();
      if (!val) throw new Error('Flag --platform requires a non-empty value.');
      opts.platform = val;
    } else if (a === '--category' || a === '--categories') {
      const val = readNextFlagValue(argv, i, a);
      i += 1;
      opts.categories.push(...parseCsvFlagValue(a, val));
    } else if (a.startsWith('--category=') || a.startsWith('--categories=')) {
      const eq = a.indexOf('=');
      opts.categories.push(...parseCsvFlagValue(a.slice(0, eq), a.slice(eq + 1)));
    } else if (a === '--tool' || a === '--tools') {
      const val = readNextFlagValue(argv, i, a);
      i += 1;
      opts.tools.push(...parseCsvFlagValue(a, val));
    } else if (a.startsWith('--tool=') || a.startsWith('--tools=')) {
      const eq = a.indexOf('=');
      opts.tools.push(...parseCsvFlagValue(a.slice(0, eq), a.slice(eq + 1)));
    } else {
      throw new Error(`Unknown option: ${a}`);
    }
  }
  return opts;
}

function printUsage() {
  console.log([
    'UserChamp Cross-Platform Local CLI Tool Installer (macOS / Linux / Windows)',
    '',
    'Usage: node scripts/install-tools.js [options]  (or: npm run install:tools -- [options])',
    '',
    'Options:',
    '  --check, --list                 Show installed vs. missing status for all 4 local tools',
    '  --dry-run                       Preview exact install plan without installing anything',
    '  --category <list>               Filter by category: indexing,data,search,kb-links,all',
    '  --tools <id[,id...]>            Select specific tool IDs only (comma-separated)',
    '  --platform <darwin|linux|win32> Override OS target for --dry-run / --check inspection',
    '  --no-sudo                       Skip Linux root package managers (use user-space only)',
    '  --fail-fast                     Stop on first install failure (default: continue remaining)',
    '  --json                          Output compact machine-readable JSON summary (<= 8 KiB)',
    '  -h, --help                      Show this help text',
    '',
    'Supported tools (4):',
    `  ${Object.keys(TOOL_CATALOG).join(', ')}`,
    '',
    'Note: UserChamp NEVER silently installs tools from hooks or reads; this script is strictly opt-in.',
  ].join('\n'));
}

function main(argv = process.argv.slice(2)) {
  let opts;
  try {
    opts = parseCliArgs(argv);
  } catch (err) {
    console.error(`[userchamp-install-tools] ${err.message}`);
    process.exit(2);
  }

  if (opts.help) {
    printUsage();
    process.exit(0);
  }

  let plan;
  try {
    plan = buildInstallPlan({
      platform: opts.platform || process.platform,
      categories: opts.categories,
      tools: opts.tools,
      noSudo: opts.noSudo,
    });
  } catch (err) {
    console.error(`[userchamp-install-tools] ${err.message}`);
    process.exit(2);
  }

  if (!opts.json) {
    console.log(
      `UserChamp Tool Installer (${plan.platform}) — detected package managers: ${plan.managers.join(', ') || 'none'}`
    );
  }

  const report = executeInstallPlan(plan, {
    dryRun: opts.dryRun,
    checkOnly: opts.checkOnly,
    failFast: opts.failFast,
    inheritStdio: !opts.json && !opts.dryRun,
    onProgress: (rec) => {
      if (opts.json) return;
      if (rec.status === 'skipped-installed') {
        console.log(`  [ok]      ${rec.id.padEnd(8)} (${rec.category.padEnd(8)}) already installed at ${rec.installedPath}`);
      } else if (rec.status === 'would-install') {
        console.log(`  [plan]    ${rec.id.padEnd(8)} (${rec.category.padEnd(8)}) -> ${rec.command}`);
      } else if (rec.status === 'installed') {
        console.log(`  [added]   ${rec.id.padEnd(8)} (${rec.category.padEnd(8)}) installed via ${rec.manager}`);
      } else if (rec.status === 'manual-required') {
        console.log(`  [manual]  ${rec.id.padEnd(8)} (${rec.category.padEnd(8)}) ${rec.note}`);
      } else {
        console.log(`  [failed]  ${rec.id.padEnd(8)} (${rec.category.padEnd(8)}) ${rec.command} -> ${rec.error || `exit ${rec.exitCode}`}`);
      }
    },
  });

  if (opts.json) {
    console.log(formatCompactJson(report, MAX_JSON_OUTPUT_BYTES));
  } else {
    const s = report.summary;
    console.log('');
    console.log(
      `Summary: total=${s.total} installed=${s.alreadyInstalled + s.installed} `
      + (opts.dryRun ? `wouldInstall=${s.wouldInstall} ` : `newlyInstalled=${s.installed} failed=${s.failed} `)
      + `manualRequired=${s.manualRequired}`
    );
    if (!opts.dryRun && s.installed > 0) {
      const hint = plan.platform === 'win32'
        ? 'Ensure %USERPROFILE%\\.cargo\\bin, %USERPROFILE%\\.local\\bin, and %USERPROFILE%\\scoop\\shims are on PATH.'
        : 'Ensure ~/.cargo/bin and ~/.local/bin are on PATH, then run `npm run check:tools` to verify.';
      console.log(`Tip: ${hint}`);
    }
  }

  if (!opts.dryRun && report.summary.failed > 0) {
    process.exit(1);
  }
}

if (require.main === module) {
  main();
}

module.exports = {
  MAX_JSON_OUTPUT_BYTES,
  VALID_CATEGORIES,
  SCRUBBED_ENV_KEYS,
  TOOL_CATALOG,
  TOOL_INSTALL_RECIPES,
  PACKAGE_MANAGER_BINARIES,
  scrubChildEnv,
  findExecutable,
  detectPackageManagers,
  detectToolBinary,
  normalizePlatform,
  selectTargetTools,
  resolveInstallCommand,
  resolveWindowsSafeInvocation,
  buildInstallPlan,
  executeInstallPlan,
  formatCompactJson,
  parseCliArgs,
};
