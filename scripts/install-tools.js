#!/usr/bin/env node
'use strict';
// UserChamp Cross-Platform Local CLI Tool Installer (macOS / Linux / Windows).
// Explicit, user-invoked installer for UserChamp's 5 local support, graph & KB CLI tools:
//   - crew-graph (graph):    standalone pure-Rust 25-language code-graph builder (.crew/graph.json)
//   - sqlite3    (indexing): FTS5 local ticket clustering index
//   - jq         (data):     deterministic JSON inspection and filtering
//   - rg         (search):   fast KB-vs-code drift scanning
//   - lychee     (kb-links): Help Center and KB broken-link verification
//
// Option A graph ownership handoff:
//   - Solo persona mode: installs `crew-graph` via SHA-256-verified prebuilt GitHub Release
//     binary from `openasocket/crew-graph`, or falls back to `cargo install --git`.
//   - CrewFlashMob takeover (`$CREW_CONFIG_DIR/graph-owner.json` has `owner: "crew-flashmob"`):
//     defers graph tooling management cleanly to `crew-flashmob` without fighting over installs.
//
// Security invariants:
//   - Explicit user-invoked only; NEVER called automatically by hooks or read commands.
//   - shell: false on every child process invocation (strict argv arrays; zero remote shell-pipe scripts).
//   - Scrubbed child environment strips NODE_OPTIONS, LD_PRELOAD, LD_LIBRARY_PATH,
//     all DYLD_* variables, BASH_ENV, ENV, PROMPT_COMMAND, GIT_SSH_COMMAND, GIT_EXEC_PATH.
//   - Compact JSON output strictly capped at <= 8192 UTF-8 bytes.
//   - Zero external runtime dependencies (Node >= 18).

const crypto = require('node:crypto');
const fs = require('node:fs');
const https = require('node:https');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const {
  assertNoSymlinksInAncestors,
  assertNotSymlinkIfExists,
  filterWindowsPathext,
  getHomeDir,
  isPathWithin,
  writeFileAtomicSafe,
} = require('../lib/fs-safe');
const {
  CREW_GRAPH_GIT_URL,
  CREW_GRAPH_REPO_URL,
  FLASHMOB_OWNER,
  MIN_CREW_GRAPH_VERSION,
  compareSemver,
  getCrewGraphVersion,
  isEnclaveBlocked,
  readGraphOwner,
  resolveCrewGraphReleaseAsset,
} = require('../lib/graph-owner');

const MAX_JSON_OUTPUT_BYTES = 8192;
const MAX_RELEASE_ARCHIVE_BYTES = 32 * 1024 * 1024;
const MAX_CHECKSUMS_BYTES = 64 * 1024;
const MAX_HTTPS_REDIRECTS = 5;
const ALLOWED_RELEASE_HOSTS = Object.freeze(new Set([
  'github.com',
  'objects.githubusercontent.com',
  'release-assets.githubusercontent.com',
]));

const VALID_CATEGORIES = Object.freeze(new Set([
  'graph',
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
  'crew-graph': Object.freeze({
    id: 'crew-graph',
    category: 'graph',
    binaries: Object.freeze(['crew-graph']),
    minVersion: MIN_CREW_GRAPH_VERSION,
    purpose: 'Standalone pure-Rust 25-language code-graph builder (.crew/graph.json)',
  }),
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
  'crew-graph': Object.freeze({
    homepage: CREW_GRAPH_REPO_URL,
    darwin: Object.freeze([
      Object.freeze({
        manager: 'release',
        args: Object.freeze(['--install-crew-graph-release']),
        note: 'Downloads SHA-256-verified prebuilt crew-graph binary from GitHub Releases into ~/.local/bin.',
      }),
      Object.freeze({
        manager: 'cargo',
        args: Object.freeze([
          'install',
          '--git',
          CREW_GRAPH_GIT_URL,
          '--locked',
          'crew-graph',
        ]),
        note: 'Builds crew-graph (25 languages, AGPL-3.0-only, zero C deps) from source into ~/.cargo/bin.',
      }),
    ]),
    linux: Object.freeze([
      Object.freeze({
        manager: 'release',
        args: Object.freeze(['--install-crew-graph-release']),
        note: 'Downloads SHA-256-verified prebuilt crew-graph binary from GitHub Releases into ~/.local/bin.',
      }),
      Object.freeze({
        manager: 'cargo',
        args: Object.freeze([
          'install',
          '--git',
          CREW_GRAPH_GIT_URL,
          '--locked',
          'crew-graph',
        ]),
        note: 'Builds crew-graph (25 languages, AGPL-3.0-only, zero C deps) from source into ~/.cargo/bin.',
      }),
    ]),
    win32: Object.freeze([
      Object.freeze({
        manager: 'release',
        args: Object.freeze(['--install-crew-graph-release']),
        note: 'Downloads SHA-256-verified prebuilt crew-graph.exe from GitHub Releases into %USERPROFILE%\\.local\\bin.',
      }),
      Object.freeze({
        manager: 'cargo',
        args: Object.freeze([
          'install',
          '--git',
          CREW_GRAPH_GIT_URL,
          '--locked',
          'crew-graph',
        ]),
        note: 'Builds crew-graph (25 languages, AGPL-3.0-only, zero C deps) from source into %USERPROFILE%\\.cargo\\bin.',
      }),
    ]),
  }),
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
  const arch = options.arch || (platform === process.platform ? process.arch : 'x64');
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
  if (resolveCrewGraphReleaseAsset(platform, arch)) {
    detected.release = process.execPath;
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
        `Unknown category "${cat}". Valid categories: graph, indexing, data, search, kb-links, all`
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
  arch = undefined,
  managers = {},
  noSudo = false,
  isRoot = (typeof process.getuid === 'function' ? process.getuid() === 0 : false),
} = {}) {
  const plat = normalizePlatform(platform);
  const resolvedArch = arch || (plat === process.platform ? process.arch : 'x64');
  const recipe = TOOL_INSTALL_RECIPES[toolId];
  if (!recipe) return null;
  const strategies = recipe[plat] || [];

  for (const strat of strategies) {
    const mgrBin = managers[strat.manager];
    if (!mgrBin) continue;

    if (strat.manager === 'release' && toolId === 'crew-graph') {
      const asset = resolveCrewGraphReleaseAsset(plat, resolvedArch);
      if (!asset) continue;
      const args = [__filename, '--install-crew-graph-release', '--platform', plat, '--arch', asset.arch];
      return {
        manager: 'release',
        binary: mgrBin,
        args,
        display: `node scripts/install-tools.js --install-crew-graph-release --platform ${plat} --arch ${asset.arch}`,
        note: `${strat.note} (${asset.asset}, SHA-256 verified)`,
        homepage: recipe.homepage,
        releaseAsset: asset,
      };
    }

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

function parseSha256Sums(text) {
  const map = new Map();
  for (const rawLine of String(text || '').split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const m = line.match(/^([a-fA-F0-9]{64})\s+\*?(.+)$/);
    if (!m) continue;
    const hash = m[1].toLowerCase();
    const filename = path.basename(m[2].trim());
    if (filename) map.set(filename, hash);
  }
  return map;
}

function verifySha256Checksum(buffer, expectedHex) {
  if (!Buffer.isBuffer(buffer) || typeof expectedHex !== 'string' || !/^[a-fA-F0-9]{64}$/.test(expectedHex)) {
    return false;
  }
  const actual = crypto.createHash('sha256').update(buffer).digest('hex');
  const aBuf = Buffer.from(actual, 'hex');
  const eBuf = Buffer.from(expectedHex.toLowerCase(), 'hex');
  return aBuf.length === eBuf.length && crypto.timingSafeEqual(aBuf, eBuf);
}

function downloadHttpsBounded(rawUrl, { maxBytes = MAX_RELEASE_ARCHIVE_BYTES, timeoutMs = 30000, redirectsLeft = MAX_HTTPS_REDIRECTS } = {}) {
  return new Promise((resolve, reject) => {
    let parsed;
    try {
      parsed = new URL(rawUrl);
    } catch {
      reject(new Error(`Invalid download URL: ${rawUrl}`));
      return;
    }
    if (parsed.protocol !== 'https:' || !ALLOWED_RELEASE_HOSTS.has(parsed.hostname.toLowerCase())) {
      reject(new Error(`Refused untrusted download host: ${parsed.protocol}//${parsed.hostname}`));
      return;
    }

    const req = https.get(parsed, { timeout: timeoutMs, headers: { 'User-Agent': 'UserChamp-Tool-Installer' } }, (res) => {
      const code = res.statusCode || 0;
      if (code >= 300 && code < 400 && res.headers.location) {
        res.resume();
        if (redirectsLeft <= 0) {
          reject(new Error('Too many HTTPS redirects while downloading crew-graph release.'));
          return;
        }
        const nextUrl = new URL(res.headers.location, parsed).toString();
        downloadHttpsBounded(nextUrl, { maxBytes, timeoutMs, redirectsLeft: redirectsLeft - 1 })
          .then(resolve, reject);
        return;
      }
      if (code !== 200) {
        res.resume();
        reject(new Error(`HTTP ${code} downloading ${parsed.pathname}`));
        return;
      }
      const chunks = [];
      let total = 0;
      res.on('data', (chunk) => {
        total += chunk.length;
        if (total > maxBytes) {
          req.destroy(new Error(`Download exceeded ${maxBytes} byte limit`));
          return;
        }
        chunks.push(chunk);
      });
      res.on('end', () => resolve(Buffer.concat(chunks)));
      res.on('error', reject);
    });
    req.on('timeout', () => req.destroy(new Error(`Timed out after ${timeoutMs}ms downloading ${parsed.pathname}`)));
    req.on('error', reject);
  });
}

async function installCrewGraphRelease(options = {}) {
  const env = options.env || process.env;
  if (isEnclaveBlocked(env, Boolean(options.enclave))) {
    throw new Error('Remote crew-graph release download blocked by --enclave / CREW_ENCLAVE / CREW_NO_NETWORK.');
  }
  const plat = normalizePlatform(options.platform || process.platform);
  const arch = options.arch || (plat === process.platform ? process.arch : 'x64');
  const asset = resolveCrewGraphReleaseAsset(plat, arch);
  if (!asset) {
    throw new Error(`No prebuilt crew-graph release binary for ${plat}/${arch}. Use cargo fallback: cargo install --git ${CREW_GRAPH_GIT_URL} --locked crew-graph`);
  }

  const downloadFn = options.downloadFn || downloadHttpsBounded;
  const spawnFn = options.spawnFn || spawnSync;
  const home = getHomeDir(env);
  const installDir = options.installDir ? path.resolve(options.installDir) : path.join(home, '.local', 'bin');
  const destPath = path.join(installDir, asset.binaryName);

  assertNoSymlinksInAncestors(destPath, home);
  assertNotSymlinkIfExists(installDir, 'crew-graph install directory');
  assertNotSymlinkIfExists(destPath, 'crew-graph binary');

  const sumsBuf = await downloadFn(asset.checksumsUrl, { maxBytes: MAX_CHECKSUMS_BYTES });
  const sums = parseSha256Sums(sumsBuf.toString('utf8'));
  const expectedSha = sums.get(asset.asset);
  if (!expectedSha) {
    throw new Error(`SHA256SUMS.txt missing checksum entry for ${asset.asset}`);
  }

  const archiveBuf = await downloadFn(asset.url, { maxBytes: MAX_RELEASE_ARCHIVE_BYTES });
  if (!verifySha256Checksum(archiveBuf, expectedSha)) {
    throw new Error(`SHA-256 verification failed for ${asset.asset}`);
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'userchamp-crew-graph-'));
  try {
    const archivePath = path.join(tmpDir, asset.asset);
    const extractDir = path.join(tmpDir, 'extracted');
    fs.mkdirSync(extractDir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(archivePath, archiveBuf, { mode: 0o600 });

    const cleanEnv = scrubChildEnv(env);
    let extractRes;
    if (asset.archive === 'tar.gz') {
      extractRes = spawnFn('tar', ['-xzf', archivePath, '-C', extractDir], {
        env: cleanEnv,
        encoding: 'utf8',
        timeout: 60000,
        shell: false,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
    } else {
      const pwsh =
        findExecutable('pwsh', env, { platform: plat }) ||
        findExecutable('powershell', env, { platform: plat }) ||
        'powershell.exe';
      const psScript = `Expand-Archive -LiteralPath '${archivePath.replace(/'/g, "''")}' -DestinationPath '${extractDir.replace(/'/g, "''")}' -Force`;
      const psArgs = ['-NoProfile', '-Command', psScript];
      extractRes = spawnFn(pwsh, psArgs, {
        shell: false,
        env: cleanEnv,
        encoding: 'utf8',
        timeout: 60000,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
    }
    if (extractRes.error || extractRes.status !== 0) {
      throw new Error(
        `Failed to extract ${asset.asset}: ${String(extractRes.error ? extractRes.error.message : extractRes.stderr || extractRes.stdout || `exit ${extractRes.status}`).trim().slice(0, 200)}`
      );
    }

    const findBinaryInDir = (dir, depth = 0) => {
      if (depth > 3) return null;
      for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, ent.name);
        const st = fs.lstatSync(full);
        if (st.isSymbolicLink()) continue;
        if (st.isFile() && ent.name === asset.binaryName && isPathWithin(extractDir, full)) {
          return full;
        }
        if (st.isDirectory()) {
          const nested = findBinaryInDir(full, depth + 1);
          if (nested) return nested;
        }
      }
      return null;
    };

    const extractedBin = findBinaryInDir(extractDir);
    if (!extractedBin) {
      throw new Error(`Archive ${asset.asset} did not contain regular file ${asset.binaryName}`);
    }

    const binBuf = fs.readFileSync(extractedBin);
    fs.mkdirSync(installDir, { recursive: true, mode: 0o755 });
    writeFileAtomicSafe(destPath, binBuf, {
      mode: plat === 'win32' ? 0o644 : 0o755,
      baseDir: home,
      label: 'crew-graph binary',
    });
    if (plat !== 'win32') {
      fs.chmodSync(destPath, 0o755);
    }

    return {
      ok: true,
      asset: asset.asset,
      sha256: expectedSha,
      installedPath: destPath,
    };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

function buildInstallPlan(options = {}) {
  const env = options.env || process.env;
  const platform = normalizePlatform(options.platform || process.platform);
  const arch = options.arch || (platform === process.platform ? process.arch : 'x64');
  const managers = options.managers || detectPackageManagers(env, {
    platform,
    arch,
    includeDefaultDirs: options.includeDefaultDirs,
  });
  const explicitTools = Array.isArray(options.tools) ? options.tools : [];
  const selectedIds = selectTargetTools({
    tools: explicitTools,
    categories: options.categories || [],
  });
  const noSudo = Boolean(options.noSudo);
  const upgrade = Boolean(options.upgrade);
  const enclave = isEnclaveBlocked(env, Boolean(options.enclave));
  const isRoot = typeof options.isRoot === 'boolean'
    ? options.isRoot
    : (typeof process.getuid === 'function' ? process.getuid() === 0 : false);

  let graphOwner = { exists: false, owner: null, ownedByFlashmob: false };
  try {
    graphOwner = readGraphOwner({ env, crewConfigDir: options.crewConfigDir });
  } catch (err) {
    // Fail-closed symlink tampering propagates when checking ownership
    if (err && /symlink|anti-hijack/i.test(String(err.message || ''))) {
      throw err;
    }
  }
  const explicitCrewGraph = explicitTools.includes('crew-graph');

  const items = selectedIds.map((id) => {
    const spec = TOOL_CATALOG[id];
    const installedPath = options.skipDetectInstalled
      ? null
      : detectToolBinary(id, env, { platform, includeDefaultDirs: options.includeDefaultDirs });
    const installedVersion =
      installedPath && id === 'crew-graph' && !options.skipVersionProbe
        ? getCrewGraphVersion(installedPath, { env, spawnFn: options.versionSpawnFn })
        : null;
    const minVersion = spec.minVersion || null;
    const outdated = Boolean(
      installedVersion && minVersion && compareSemver(installedVersion, minVersion) < 0
    );
    const plan = resolveInstallCommand(id, { platform, arch, managers, noSudo, isRoot });

    if (id === 'crew-graph' && graphOwner.ownedByFlashmob) {
      if (installedPath && !upgrade) {
        const outdatedHint = outdated
          ? ` Installed v${installedVersion} < v${minVersion}; run \`crew-flashmob graph upgrade\`.`
          : '';
        return {
          id,
          category: spec.category,
          binaries: [...spec.binaries],
          purpose: spec.purpose,
          installed: true,
          installedPath,
          installedVersion,
          minVersion,
          outdated,
          action: 'already-installed',
          managedBy: FLASHMOB_OWNER,
          manager: null,
          binary: null,
          args: [],
          command: outdated ? 'crew-flashmob graph upgrade' : null,
          note: `Graph tooling is owned by ${FLASHMOB_OWNER} ($CREW_CONFIG_DIR/graph-owner.json); use \`crew-flashmob graph build\` / \`crew-flashmob graph refresh\`.${outdatedHint}`,
          homepage: plan ? plan.homepage : CREW_GRAPH_REPO_URL,
          suggestedManagers: [],
        };
      }
      if (!explicitCrewGraph) {
        const ownerCmd = installedPath && upgrade ? 'crew-flashmob graph upgrade' : 'crew-flashmob graph build';
        return {
          id,
          category: spec.category,
          binaries: [...spec.binaries],
          purpose: spec.purpose,
          installed: Boolean(installedPath),
          installedPath: installedPath || null,
          installedVersion,
          minVersion,
          outdated,
          action: 'managed-by-owner',
          managedBy: FLASHMOB_OWNER,
          manager: null,
          binary: null,
          args: [],
          command: ownerCmd,
          note: `Graph tooling is owned by ${FLASHMOB_OWNER} ($CREW_CONFIG_DIR/graph-owner.json); UserChamp yields graph installs/upgrades to CrewFlashMob (use \`${ownerCmd}\`, or pass \`--tools crew-graph${upgrade ? ' --upgrade' : ''}\` for explicit solo override).`,
          homepage: plan ? plan.homepage : CREW_GRAPH_REPO_URL,
          suggestedManagers: [],
        };
      }
    }

    const wantsUpgrade = Boolean(installedPath && upgrade);
    const effectiveArgs = plan
      ? (wantsUpgrade && plan.manager === 'cargo' && !plan.args.includes('--force')
          ? [...plan.args.slice(0, -1), '--force', plan.args[plan.args.length - 1]]
          : [...plan.args])
      : [];
    const effectiveCommand = plan && plan.display
      ? (wantsUpgrade && plan.manager === 'cargo' && !plan.args.includes('--force')
          ? `${plan.manager} ${effectiveArgs.join(' ')}`
          : plan.display)
      : null;

    let action;
    if (installedPath && !wantsUpgrade) {
      action = 'already-installed';
    } else if (enclave) {
      action = 'blocked-enclave';
    } else if (plan && plan.binary) {
      action = wantsUpgrade ? 'upgrade' : 'install';
    } else {
      action = 'manual-required';
    }

    let note = plan ? plan.note : null;
    if (action === 'blocked-enclave') {
      note = 'Remote download/install blocked by --enclave / CREW_ENCLAVE / CREW_NO_NETWORK (offline check only).';
    } else if (action === 'already-installed' && outdated) {
      note = `crew-graph v${installedVersion} < v${minVersion}; upgrade with \`node scripts/install-tools.js --tools crew-graph --upgrade\` or \`crew-flashmob graph upgrade\`.`;
    }

    return {
      id,
      category: spec.category,
      binaries: [...spec.binaries],
      purpose: spec.purpose,
      installed: Boolean(installedPath),
      installedPath: installedPath || null,
      installedVersion,
      minVersion,
      outdated,
      action,
      managedBy: null,
      manager: plan ? plan.manager : null,
      binary: action === 'blocked-enclave' ? null : (plan ? plan.binary : null),
      args: action === 'blocked-enclave' ? [] : effectiveArgs,
      command: action === 'blocked-enclave' ? null : effectiveCommand,
      note,
      homepage: plan ? plan.homepage : null,
      suggestedManagers: (plan && plan.suggestedManagers) || [],
    };
  });

  return {
    platform,
    arch,
    noSudo,
    upgrade,
    enclave,
    managers: Object.keys(managers).sort(),
    graphOwner: {
      owner: graphOwner.owner,
      ownedByFlashmob: Boolean(graphOwner.ownedByFlashmob),
    },
    totalSelected: items.length,
    alreadyInstalled: items.filter((i) => i.installed).length,
    outdated: items.filter((i) => i.outdated).length,
    delegatedToOwner: items.filter((i) => i.action === 'managed-by-owner').length,
    toInstall: items.filter((i) => i.action === 'install').length,
    toUpgrade: items.filter((i) => i.action === 'upgrade').length,
    blockedEnclave: items.filter((i) => i.action === 'blocked-enclave').length,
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
    if (item.action === 'managed-by-owner') {
      const rec = { ...item, status: 'delegated-to-owner', ok: true };
      results.push(rec);
      if (onProgress) onProgress(rec);
      continue;
    }
    if (item.action === 'blocked-enclave') {
      const rec = { ...item, status: 'blocked-enclave', ok: false };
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
      const rec = {
        ...item,
        status: item.action === 'upgrade' ? 'would-upgrade' : 'would-install',
        ok: true,
      };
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
      status: ok ? (item.action === 'upgrade' ? 'upgraded' : 'installed') : 'failed',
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
  const upgradedCount = results.filter((r) => r.status === 'upgraded').length;
  const failedCount = results.filter((r) => r.status === 'failed').length;
  const blockedEnclaveCount = results.filter((r) => r.status === 'blocked-enclave').length;
  const manualCount = results.filter((r) => r.status === 'manual-required').length;
  const delegatedCount = results.filter((r) => r.status === 'delegated-to-owner').length;
  return {
    platform: plan.platform,
    dryRun: dryRun || checkOnly,
    checkOnly,
    noSudo: Boolean(plan.noSudo),
    upgrade: Boolean(plan.upgrade),
    enclave: Boolean(plan.enclave),
    managers: plan.managers,
    graphOwner: plan.graphOwner || { owner: null, ownedByFlashmob: false },
    summary: {
      total: plan.totalSelected,
      alreadyInstalled: plan.alreadyInstalled,
      outdated: plan.outdated || 0,
      delegatedToOwner: delegatedCount,
      installed: installedCount,
      upgraded: upgradedCount,
      wouldInstall: results.filter((r) => r.status === 'would-install').length,
      wouldUpgrade: results.filter((r) => r.status === 'would-upgrade').length,
      blockedEnclave: blockedEnclaveCount,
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
    upgrade: false,
    enclave: false,
    help: false,
    installCrewGraphRelease: false,
    platform: null,
    arch: null,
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
    } else if (a === '--upgrade') {
      opts.upgrade = true;
    } else if (a === '--enclave') {
      opts.enclave = true;
    } else if (a === '--install-crew-graph-release') {
      opts.installCrewGraphRelease = true;
    } else if (a === '-h' || a === '--help') {
      opts.help = true;
    } else if (a === '--platform') {
      opts.platform = readNextFlagValue(argv, i, '--platform');
      i += 1;
    } else if (a.startsWith('--platform=')) {
      const val = a.slice('--platform='.length).trim();
      if (!val) throw new Error('Flag --platform requires a non-empty value.');
      opts.platform = val;
    } else if (a === '--arch') {
      opts.arch = readNextFlagValue(argv, i, '--arch');
      i += 1;
    } else if (a.startsWith('--arch=')) {
      const val = a.slice('--arch='.length).trim();
      if (!val) throw new Error('Flag --arch requires a non-empty value.');
      opts.arch = val;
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
    '  --check, --list                 Show installed vs. missing status for all 5 local tools',
    '  --dry-run                       Preview exact install plan without installing anything',
    '  --upgrade                       Upgrade already-installed tools (e.g., crew-graph via release / cargo --force)',
    '  --enclave                       Hard-block remote downloads/installs (offline check only)',
    '  --category <list>               Filter by category: graph,indexing,data,search,kb-links,all',
    '  --tools <id[,id...]>            Select specific tool IDs only (comma-separated)',
    '  --platform <darwin|linux|win32> Override OS target for --dry-run / --check inspection',
    '  --no-sudo                       Skip Linux root package managers (use user-space only)',
    '  --fail-fast                     Stop on first install failure (default: continue remaining)',
    '  --json                          Output compact machine-readable JSON summary (<= 8 KiB)',
    '  -h, --help                      Show this help text',
    '',
    'Supported tools (5):',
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

  if (opts.installCrewGraphRelease) {
    installCrewGraphRelease({
      platform: opts.platform || process.platform,
      arch: opts.arch || undefined,
      enclave: opts.enclave,
    })
      .then((res) => {
        if (opts.json) {
          console.log(JSON.stringify(res));
        } else {
          console.log(`[userchamp-install-tools] Installed ${res.asset} (sha256=${res.sha256.slice(0, 12)}...) to ${res.installedPath}`);
        }
        process.exit(0);
      })
      .catch((err) => {
        console.error(`[userchamp-install-tools] ${err.message}`);
        process.exit(1);
      });
    return;
  }

  let plan;
  try {
    plan = buildInstallPlan({
      platform: opts.platform || process.platform,
      arch: opts.arch || undefined,
      categories: opts.categories,
      tools: opts.tools,
      noSudo: opts.noSudo,
      upgrade: opts.upgrade,
      enclave: opts.enclave,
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
        const ownerSuffix = rec.managedBy ? ` (managed by ${rec.managedBy})` : '';
        const verSuffix = rec.installedVersion
          ? ` (v${rec.installedVersion}${rec.outdated ? `, OUTDATED < v${rec.minVersion}; run \`crew-flashmob graph upgrade\` or \`--upgrade\`` : ''})`
          : '';
        console.log(`  [ok]      ${rec.id.padEnd(15)} (${rec.category.padEnd(8)}) already installed at ${rec.installedPath}${verSuffix}${ownerSuffix}`);
      } else if (rec.status === 'delegated-to-owner') {
        console.log(`  [owner]   ${rec.id.padEnd(15)} (${rec.category.padEnd(8)}) managed by ${rec.managedBy} — use \`${rec.command || 'crew-flashmob graph build'}\``);
      } else if (rec.status === 'blocked-enclave') {
        console.log(`  [enclave] ${rec.id.padEnd(15)} (${rec.category.padEnd(8)}) ${rec.note}`);
      } else if (rec.status === 'would-install' || rec.status === 'would-upgrade') {
        console.log(`  [plan]    ${rec.id.padEnd(15)} (${rec.category.padEnd(8)}) -> ${rec.command}`);
      } else if (rec.status === 'installed' || rec.status === 'upgraded') {
        console.log(`  [added]   ${rec.id.padEnd(15)} (${rec.category.padEnd(8)}) ${rec.status} via ${rec.manager}`);
      } else if (rec.status === 'manual-required') {
        console.log(`  [manual]  ${rec.id.padEnd(15)} (${rec.category.padEnd(8)}) ${rec.note}`);
      } else {
        console.log(`  [failed]  ${rec.id.padEnd(15)} (${rec.category.padEnd(8)}) ${rec.command} -> ${rec.error || `exit ${rec.exitCode}`}`);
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

  if (!opts.dryRun && (report.summary.failed > 0 || report.summary.blockedEnclave > 0)) {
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
  ALLOWED_RELEASE_HOSTS,
  scrubChildEnv,
  findExecutable,
  detectPackageManagers,
  detectToolBinary,
  normalizePlatform,
  selectTargetTools,
  resolveInstallCommand,
  resolveWindowsSafeInvocation,
  parseSha256Sums,
  verifySha256Checksum,
  downloadHttpsBounded,
  installCrewGraphRelease,
  buildInstallPlan,
  executeInstallPlan,
  formatCompactJson,
  parseCliArgs,
};
