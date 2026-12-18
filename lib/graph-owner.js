'use strict';
// Zero-dependency Option A Code-Graph Discovery & Ownership Handoff Coordinator for UserChamp.
//
// Contract (Option A — standalone `openasocket/crew-graph` + CrewFlashMob ownership handoff):
//   - Canonical code-graph binary: `crew-graph` (`https://github.com/openasocket/crew-graph`)
//   - Canonical graph store: `.crew/graph.json` (schema `crew.code-graph.v1`)
//   - Read-only discovery precedence:
//       1. `.crew/graph.json`                (`crew-graph`)
//       2. `.propellerhead-graph/graph.json` (`propeller-graph`, read-only legacy fallback)
//       3. `rustygraphify-out/graph.json`    (`rustygraphify`, read-only legacy fallback)
//   - Solo mode (CrewFlashMob not installed): builds via
//       `crew-graph build --json --owner userchamp --respect-owner`
//   - CrewFlashMob takeover (`$CREW_CONFIG_DIR/graph-owner.json` or `.crew/graph.json`
//     has `owner === "crew-flashmob"`): UserChamp reads `.crew/graph.json` read-only,
//     NEVER overwrites `.crew/graph.json` or fights over graph ownership, and delegates
//     refresh/build recommendations to `crew-flashmob graph refresh`.
//
// Security invariants:
//   - Fail-closed symlink rejection on `$CREW_CONFIG_DIR`, `graph-owner.json`, and repo graphs.
//   - `shell: false` subprocess execution with scrubbed child environment.
//   - Zero raw user-home path leaks in JSON status metadata.

const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const {
  assertNoSymlinksInAncestors,
  assertNotSymlinkIfExists,
  assertPathWithinRoot,
  filterWindowsPathext,
  getHomeDir,
  isPathWithin,
  isPlainObject,
  readRegularFileBounded,
} = require('./fs-safe');

const GRAPH_OWNER_SCHEMA_VERSION = 1;
const PERSONA_OWNER_SLUG = 'userchamp';
const FLASHMOB_OWNER = 'crew-flashmob';
const CREW_GRAPH_BINARY = 'crew-graph';
const CREW_GRAPH_REPO = 'openasocket/crew-graph';
const CREW_GRAPH_REPO_URL = `https://github.com/${CREW_GRAPH_REPO}`;
const CREW_GRAPH_GIT_URL = `${CREW_GRAPH_REPO_URL}.git`;
const CREW_GRAPH_RELEASE_BASE = `${CREW_GRAPH_REPO_URL}/releases/latest/download`;
const MIN_CREW_GRAPH_VERSION = '0.4.0';
const DEFAULT_VERSION_TIMEOUT_MS = 3000;
const SEMVER_TOKEN_RE = /^v?(\d{1,5})\.(\d{1,5})\.(\d{1,5})(?:-([0-9A-Za-z.-]{1,32}))?$/;
const CREW_GRAPH_STORE_REL = '.crew/graph.json';
const LEGACY_PROPELLER_STORE_REL = '.propellerhead-graph/graph.json';
const LEGACY_RUSTY_STORE_REL = 'rustygraphify-out/graph.json';

const MAX_OWNER_FILE_BYTES = 16 * 1024;
const MAX_GRAPH_META_BYTES = 8 * 1024 * 1024;
const DEFAULT_BUILD_TIMEOUT_MS = 60000;
const OWNER_ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const CONTROL_CHAR_RE = /[\r\n\0]/;

const CODE_GRAPH_CANDIDATES = Object.freeze([
  Object.freeze({ rel: CREW_GRAPH_STORE_REL, source: 'crew-graph', legacy: false }),
  Object.freeze({ rel: LEGACY_PROPELLER_STORE_REL, source: 'propeller-graph', legacy: true }),
  Object.freeze({ rel: LEGACY_RUSTY_STORE_REL, source: 'rustygraphify', legacy: true }),
]);

const CREW_GRAPH_RELEASE_ASSETS = Object.freeze({
  'darwin:arm64': Object.freeze({
    asset: 'crew-graph-aarch64-apple-darwin.tar.gz',
    archive: 'tar.gz',
    binaryName: 'crew-graph',
  }),
  'darwin:x64': Object.freeze({
    asset: 'crew-graph-x86_64-apple-darwin.tar.gz',
    archive: 'tar.gz',
    binaryName: 'crew-graph',
  }),
  'linux:x64': Object.freeze({
    asset: 'crew-graph-x86_64-unknown-linux-gnu.tar.gz',
    archive: 'tar.gz',
    binaryName: 'crew-graph',
  }),
  'linux:arm64': Object.freeze({
    asset: 'crew-graph-aarch64-unknown-linux-gnu.tar.gz',
    archive: 'tar.gz',
    binaryName: 'crew-graph',
  }),
  'win32:x64': Object.freeze({
    asset: 'crew-graph-x86_64-pc-windows-msvc.zip',
    archive: 'zip',
    binaryName: 'crew-graph.exe',
  }),
});

const SCRUBBED_ENV_KEYS = Object.freeze(new Set([
  'NODE_OPTIONS',
  'LD_PRELOAD',
  'LD_LIBRARY_PATH',
  'LD_AUDIT',
  'DYLD_INSERT_LIBRARIES',
  'DYLD_LIBRARY_PATH',
  'DYLD_FALLBACK_LIBRARY_PATH',
  'DYLD_FRAMEWORK_PATH',
  'BASH_ENV',
  'ENV',
  'PROMPT_COMMAND',
  'GIT_SSH_COMMAND',
  'GIT_EXEC_PATH',
]));

function scrubChildEnv(env = process.env) {
  const out = {};
  for (const [k, v] of Object.entries(env || {})) {
    if (v === undefined || v === null) continue;
    const upper = k.toUpperCase();
    if (SCRUBBED_ENV_KEYS.has(upper)) continue;
    if (upper.startsWith('LD_') || upper.startsWith('DYLD_') || upper.startsWith('BASH_FUNC_')) continue;
    out[k] = String(v);
  }
  return out;
}

function isValidOwnerId(raw) {
  return typeof raw === 'string' && OWNER_ID_RE.test(raw.trim());
}

function isEnclaveBlocked(env = process.env, explicitEnclave = false) {
  if (explicitEnclave === true) return true;
  if (!env || typeof env !== 'object') return false;
  const enc = String(env.CREW_ENCLAVE || '').trim().toLowerCase();
  const noNet = String(env.CREW_NO_NETWORK || '').trim().toLowerCase();
  return enc === '1' || enc === 'true' || enc === 'yes' || noNet === '1' || noNet === 'true' || noNet === 'yes';
}

function parseSemverParts(raw) {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 64) return null;
  const m = SEMVER_TOKEN_RE.exec(trimmed);
  if (!m) return null;
  const major = Number.parseInt(m[1], 10);
  const minor = Number.parseInt(m[2], 10);
  const patch = Number.parseInt(m[3], 10);
  const prerelease = m[4] || '';
  return {
    major,
    minor,
    patch,
    prerelease,
    normalized: `${major}.${minor}.${patch}${prerelease ? `-${prerelease}` : ''}`,
  };
}

/**
 * Extract a normalized semver string from `crew-graph --version` stdout/stderr
 * (e.g. `crew-graph 0.4.0` -> `0.4.0`). Linear O(N) token scan (zero ReDoS).
 */
function parseCrewGraphVersion(raw) {
  if (typeof raw !== 'string' || !raw.trim()) return null;
  const bounded = raw.slice(0, 512);
  for (const tok of bounded.split(/[\s,();]+/)) {
    if (!tok) continue;
    const parsed = parseSemverParts(tok);
    if (parsed) return parsed.normalized;
  }
  return null;
}

function compareSemver(a, b) {
  const pa = parseSemverParts(String(a || ''));
  const pb = parseSemverParts(String(b || ''));
  if (!pa || !pb) return null;
  if (pa.major !== pb.major) return pa.major < pb.major ? -1 : 1;
  if (pa.minor !== pb.minor) return pa.minor < pb.minor ? -1 : 1;
  if (pa.patch !== pb.patch) return pa.patch < pb.patch ? -1 : 1;
  if (pa.prerelease === pb.prerelease) return 0;
  if (!pa.prerelease) return 1;
  if (!pb.prerelease) return -1;
  return pa.prerelease < pb.prerelease ? -1 : 1;
}

/**
 * Offline `<10 ms` binary version probe (`crew-graph --version`, `shell: false`, scrubbed env).
 */
function getCrewGraphVersion(binPath, options = {}) {
  if (typeof binPath !== 'string' || !binPath.trim()) return null;
  const env = options.env || process.env;
  const spawnFn = typeof options.spawnFn === 'function' ? options.spawnFn : spawnSync;
  const timeoutMs = Number.isInteger(options.timeoutMs) && options.timeoutMs > 0
    ? Math.min(options.timeoutMs, 10000)
    : DEFAULT_VERSION_TIMEOUT_MS;
  try {
    const res = spawnFn(binPath, ['--version'], {
      encoding: 'utf8',
      shell: false,
      env: scrubChildEnv(env),
      timeout: timeoutMs,
      maxBuffer: 16 * 1024,
    });
    if (!res || res.error || res.status !== 0) return null;
    return parseCrewGraphVersion(`${String(res.stdout || '')}\n${String(res.stderr || '')}`);
  } catch {
    return null;
  }
}

/**
 * Offline version readiness check for `crew-graph` against `MIN_CREW_GRAPH_VERSION`.
 * Zero network I/O; returns structured outdated status and owner-aware upgrade hint.
 */
function inspectCrewGraphVersion(options = {}) {
  const env = options.env || process.env;
  let ownedByFlashmob = Boolean(options.ownedByFlashmob);
  if (options.ownedByFlashmob === undefined) {
    try {
      ownedByFlashmob = Boolean(readGraphOwner({ env, crewConfigDir: options.crewConfigDir }).ownedByFlashmob);
    } catch {
      ownedByFlashmob = false;
    }
  }
  const bin = options.binaryPath
    ? { found: true, path: options.binaryPath }
    : findCrewGraphBinary(env, { allowLegacy: false, includeDefaultDirs: options.includeDefaultDirs });
  if (!bin.found) {
    return {
      found: false,
      binaryPath: null,
      version: null,
      minVersion: MIN_CREW_GRAPH_VERSION,
      outdated: false,
      ownedByFlashmob,
      upgradeHint: ownedByFlashmob
        ? 'crew-flashmob graph upgrade'
        : 'node scripts/install-tools.js --tools crew-graph --upgrade',
    };
  }
  const version = getCrewGraphVersion(bin.path, {
    env,
    spawnFn: options.spawnFn,
    timeoutMs: options.timeoutMs,
  });
  const outdated = Boolean(version && compareSemver(version, MIN_CREW_GRAPH_VERSION) < 0);
  return {
    found: true,
    binaryPath: bin.path,
    version,
    minVersion: MIN_CREW_GRAPH_VERSION,
    outdated,
    ownedByFlashmob,
    upgradeHint: outdated
      ? (ownedByFlashmob
          ? 'crew-flashmob graph upgrade'
          : 'node scripts/install-tools.js --tools crew-graph --upgrade')
      : null,
  };
}

function resolveCrewConfigDir(env = process.env) {
  const safeEnv = env && typeof env === 'object' ? env : process.env;
  if (typeof safeEnv.CREW_CONFIG_DIR === 'string' && safeEnv.CREW_CONFIG_DIR.trim()) {
    return path.resolve(safeEnv.CREW_CONFIG_DIR.trim());
  }
  if (typeof safeEnv.XDG_CONFIG_HOME === 'string' && safeEnv.XDG_CONFIG_HOME.trim()) {
    return path.join(path.resolve(safeEnv.XDG_CONFIG_HOME.trim()), 'crew');
  }
  return path.join(getHomeDir(safeEnv), '.config', 'crew');
}

function resolveGraphOwnerPath(env = process.env, crewConfigDir = null) {
  const configDir = crewConfigDir ? path.resolve(crewConfigDir) : resolveCrewConfigDir(env);
  return {
    configDir,
    ownerPath: path.join(configDir, 'graph-owner.json'),
  };
}

function resolveStopDirForConfig(configDir, env = process.env) {
  try {
    const home = getHomeDir(env);
    if (home) {
      const resolvedHome = path.resolve(home);
      const resolvedCfg = path.resolve(configDir);
      if (isPathWithin(resolvedHome, resolvedCfg)) {
        return resolvedHome;
      }
    }
  } catch {
    // fallback to parent directory
  }
  return path.dirname(path.resolve(configDir));
}

/**
 * Read `$CREW_CONFIG_DIR/graph-owner.json` fail-closed.
 * Throws on symlink tampering on `graph-owner.json` or its ancestors.
 */
function readGraphOwner(options = {}) {
  const env = options.env || process.env;
  const { configDir, ownerPath } = resolveGraphOwnerPath(env, options.crewConfigDir || null);
  const stopDir = resolveStopDirForConfig(configDir, env);

  assertNoSymlinksInAncestors(ownerPath, stopDir);
  const st = assertNotSymlinkIfExists(ownerPath, 'graph-owner.json');
  if (!st || !st.isFile()) {
    return {
      exists: false,
      owner: null,
      ownedByFlashmob: false,
      version: null,
      binary: CREW_GRAPH_BINARY,
      storePath: CREW_GRAPH_STORE_REL,
      repoUrl: CREW_GRAPH_REPO_URL,
      updatedAt: null,
      ownerFile: '$CREW_CONFIG_DIR/graph-owner.json',
    };
  }

  const raw = readRegularFileBounded(ownerPath, {
    maxBytes: MAX_OWNER_FILE_BYTES,
    baseDir: stopDir,
    label: 'graph-owner.json',
  });

  let parsed = null;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return {
      exists: true,
      owner: null,
      ownedByFlashmob: false,
      version: null,
      binary: CREW_GRAPH_BINARY,
      storePath: CREW_GRAPH_STORE_REL,
      repoUrl: CREW_GRAPH_REPO_URL,
      updatedAt: null,
      ownerFile: '$CREW_CONFIG_DIR/graph-owner.json',
      invalid: true,
    };
  }

  if (!isPlainObject(parsed)) {
    return {
      exists: true,
      owner: null,
      ownedByFlashmob: false,
      version: null,
      binary: CREW_GRAPH_BINARY,
      storePath: CREW_GRAPH_STORE_REL,
      repoUrl: CREW_GRAPH_REPO_URL,
      updatedAt: null,
      ownerFile: '$CREW_CONFIG_DIR/graph-owner.json',
      invalid: true,
    };
  }

  const owner = isValidOwnerId(parsed.owner) ? parsed.owner.trim() : null;
  return {
    exists: true,
    owner,
    ownedByFlashmob: owner === FLASHMOB_OWNER,
    version: typeof parsed.version === 'string' ? parsed.version : null,
    binary: typeof parsed.binary === 'string' ? parsed.binary : CREW_GRAPH_BINARY,
    storePath: typeof parsed.storePath === 'string' ? parsed.storePath : CREW_GRAPH_STORE_REL,
    repoUrl: typeof parsed.repoUrl === 'string' ? parsed.repoUrl : CREW_GRAPH_REPO_URL,
    updatedAt: typeof parsed.updatedAt === 'string' ? parsed.updatedAt : null,
    ownerFile: '$CREW_CONFIG_DIR/graph-owner.json',
  };
}

/**
 * Resolve prebuilt GitHub Release asset metadata for `openasocket/crew-graph`.
 */
function resolveCrewGraphReleaseAsset(platform = process.platform, arch = process.arch) {
  const normPlat = String(platform || process.platform).trim().toLowerCase();
  const plat =
    normPlat === 'macos' || normPlat === 'mac' || normPlat === 'osx'
      ? 'darwin'
      : normPlat === 'windows' || normPlat === 'win'
        ? 'win32'
        : normPlat;
  const normArch = String(arch || process.arch).trim().toLowerCase();
  const mappedArch =
    normArch === 'aarch64' ? 'arm64' : normArch === 'x86_64' || normArch === 'amd64' ? 'x64' : normArch;
  const entry = CREW_GRAPH_RELEASE_ASSETS[`${plat}:${mappedArch}`];
  if (!entry) return null;
  return {
    platform: plat,
    arch: mappedArch,
    asset: entry.asset,
    archive: entry.archive,
    binaryName: entry.binaryName,
    url: `${CREW_GRAPH_RELEASE_BASE}/${entry.asset}`,
    checksumsUrl: `${CREW_GRAPH_RELEASE_BASE}/SHA256SUMS.txt`,
  };
}

/**
 * Inspect local code-graph artifacts in strict priority order:
 *   1. `.crew/graph.json`
 *   2. `.propellerhead-graph/graph.json` (read-only legacy fallback)
 *   3. `rustygraphify-out/graph.json`    (read-only legacy fallback)
 *
 * Fail-closed on any symlink in candidate paths or ancestors.
 */
function inspectRepoGraph(options = {}) {
  const resolvedRoot = path.resolve(options.cwd || process.cwd());
  const readMeta = options.readMeta !== false;

  for (const cand of CODE_GRAPH_CANDIDATES) {
    const fullPath = assertPathWithinRoot(resolvedRoot, cand.rel, `${cand.source} graph`);
    const st = assertNotSymlinkIfExists(fullPath, `${cand.source} graph`);
    if (!st || !st.isFile()) continue;

    let owner = null;
    let schema = null;
    let nodeCount = null;
    let edgeCount = null;
    let source = cand.source;

    if (readMeta && st.size > 0 && st.size <= MAX_GRAPH_META_BYTES) {
      try {
        const raw = readRegularFileBounded(fullPath, {
          maxBytes: MAX_GRAPH_META_BYTES,
          baseDir: resolvedRoot,
          label: `${cand.source} graph`,
        });
        const parsed = JSON.parse(raw);
        if (isPlainObject(parsed)) {
          owner = isValidOwnerId(parsed.owner) ? parsed.owner.trim() : null;
          schema = typeof parsed.schema === 'string' ? parsed.schema : null;
          if (schema && schema.startsWith('crew.')) {
            source = 'crew-graph';
          } else if (schema && schema.startsWith('propellerhead.') && cand.rel !== CREW_GRAPH_STORE_REL) {
            source = 'propeller-graph';
          }
          if (isPlainObject(parsed.stats)) {
            if (Number.isInteger(parsed.stats.nodeCount)) nodeCount = parsed.stats.nodeCount;
            if (Number.isInteger(parsed.stats.edgeCount)) edgeCount = parsed.stats.edgeCount;
          } else if (Array.isArray(parsed.nodes)) {
            nodeCount = parsed.nodes.length;
            edgeCount = Array.isArray(parsed.edges)
              ? parsed.edges.length
              : Array.isArray(parsed.links)
                ? parsed.links.length
                : null;
          }
        }
      } catch {
        // Leave metadata fields null if file is unreadable/unparseable
      }
    }

    return {
      present: true,
      path: cand.rel,
      fullPath,
      source,
      legacy: cand.legacy,
      owner,
      schema,
      bytes: st.size,
      nodeCount,
      edgeCount,
    };
  }

  return {
    present: false,
    path: CREW_GRAPH_STORE_REL,
    fullPath: null,
    source: 'none',
    legacy: false,
    owner: null,
    schema: null,
    bytes: null,
    nodeCount: null,
    edgeCount: null,
  };
}

/**
 * Combine `$CREW_CONFIG_DIR/graph-owner.json` and repo `.crew/graph.json` `"owner"`
 * to determine whether CrewFlashMob owns the graph or UserChamp operates solo.
 */
function resolveEffectiveGraphOwnership(options = {}) {
  const env = options.env || process.env;
  const cwd = path.resolve(options.cwd || process.cwd());
  const globalOwner = readGraphOwner({ env, crewConfigDir: options.crewConfigDir });
  const repoGraph = inspectRepoGraph({ cwd, readMeta: true });

  const ownedByFlashmob = Boolean(
    globalOwner.ownedByFlashmob ||
    (repoGraph.present && repoGraph.path === CREW_GRAPH_STORE_REL && repoGraph.owner === FLASHMOB_OWNER)
  );
  const effectiveOwner = ownedByFlashmob
    ? FLASHMOB_OWNER
    : (globalOwner.owner || (repoGraph.present ? repoGraph.owner : null) || PERSONA_OWNER_SLUG);

  return {
    ownedByFlashmob,
    effectiveOwner,
    canWriteGraph: !ownedByFlashmob,
    globalOwner,
    repoGraph,
    recommendedRefreshCommand: ownedByFlashmob
      ? 'crew-flashmob graph refresh'
      : `crew-graph build --json --owner ${PERSONA_OWNER_SLUG} --respect-owner`,
    recommendedBootstrapCommand: ownedByFlashmob
      ? 'crew-flashmob graph build'
      : `crew-graph build --json --owner ${PERSONA_OWNER_SLUG} --respect-owner`,
    recommendedBuildArgs: buildSoloGraphArgs({ root: null }),
  };
}

function isExecutableFile(filePath, platform = process.platform, rejectSymlink = false) {
  if (typeof filePath !== 'string' || !filePath.trim() || CONTROL_CHAR_RE.test(filePath)) {
    return false;
  }
  try {
    const st = rejectSymlink ? fs.lstatSync(filePath) : fs.statSync(filePath);
    if (rejectSymlink && st.isSymbolicLink()) return false;
    if (!st.isFile()) return false;
    if (platform !== 'win32') {
      if ((st.mode & 0o111) === 0) return false;
      fs.accessSync(filePath, fs.constants.X_OK);
    }
    return true;
  } catch {
    return false;
  }
}

/**
 * Locate `crew-graph` (or legacy `propeller-graph` / `rustygraphify` only when `allowLegacy: true`)
 * on `PATH` and standard user bin directories (`~/.local/bin`, `~/.cargo/bin`, `$CREW_CONFIG_DIR/bin`).
 */
function findCrewGraphBinary(env = process.env, options = {}) {
  const safeEnv = env || process.env;
  const platform = options.platform || process.platform;
  const isWin = platform === 'win32';
  const allowLegacy = Boolean(options.allowLegacy);
  const includeDefaultDirs = options.includeDefaultDirs !== false;

  const baseNames = allowLegacy
    ? [CREW_GRAPH_BINARY, 'propeller-graph', 'rustygraphify']
    : [CREW_GRAPH_BINARY];
  const exts = isWin ? filterWindowsPathext(safeEnv.PATHEXT) : [''];

  const searchDirs = [];
  const seen = new Set();
  const addDir = (d, rejectSymlink = false) => {
    if (typeof d !== 'string' || !d.trim() || CONTROL_CHAR_RE.test(d)) return;
    const resolved = path.resolve(d.trim());
    if (!seen.has(resolved)) {
      seen.add(resolved);
      searchDirs.push({ dir: resolved, rejectSymlink });
    }
  };

  const pathSep = isWin ? ';' : ':';
  const rawPath = String((safeEnv && (safeEnv.PATH || safeEnv.Path)) || '');
  for (const entry of rawPath.split(pathSep)) {
    addDir(entry, false);
  }

  if (includeDefaultDirs) {
    try {
      const home = getHomeDir(safeEnv);
      if (home) {
        addDir(path.join(home, '.local', 'bin'), true);
        addDir(path.join(home, '.cargo', 'bin'), true);
      }
    } catch {
      // ignore invalid HOME
    }
    try {
      addDir(path.join(resolveCrewConfigDir(safeEnv), 'bin'), true);
    } catch {
      // ignore
    }
  }

  for (const base of baseNames) {
    for (const { dir, rejectSymlink } of searchDirs) {
      for (const ext of exts) {
        const candidate = path.join(dir, isWin ? `${base}${ext}` : base);
        if (isExecutableFile(candidate, platform, rejectSymlink)) {
          return {
            found: true,
            binary: base,
            legacy: base !== CREW_GRAPH_BINARY,
            path: candidate,
          };
        }
      }
    }
  }

  return { found: false, binary: null, legacy: false, path: null };
}

function buildSoloGraphArgs(options = {}) {
  const args = ['build', '--json', '--owner', PERSONA_OWNER_SLUG, '--respect-owner'];
  if (options.root) {
    args.push('--root', path.resolve(options.root));
  }
  if (options.force) {
    args.push('--force');
  }
  return args;
}

/**
 * Build `.crew/graph.json` in solo UserChamp mode with `--owner userchamp --respect-owner`.
 * When CrewFlashMob owns `$CREW_CONFIG_DIR/graph-owner.json` or `.crew/graph.json`,
 * yields immediately without invoking `crew-graph` or touching `.crew/graph.json`.
 */
function runSoloGraphBuild(options = {}) {
  const env = options.env || process.env;
  const cwd = path.resolve(options.cwd || process.cwd());
  const spawnFn = options.spawnFn || spawnSync;
  const timeoutMs = Number.isInteger(options.timeoutMs) && options.timeoutMs > 0
    ? Math.min(options.timeoutMs, 300000)
    : DEFAULT_BUILD_TIMEOUT_MS;

  const ownership = resolveEffectiveGraphOwnership({
    cwd,
    env,
    crewConfigDir: options.crewConfigDir,
  });

  if (ownership.ownedByFlashmob) {
    return {
      ok: true,
      deferred: true,
      owner: FLASHMOB_OWNER,
      reason: 'owned-by-crew-flashmob',
      graphPath: CREW_GRAPH_STORE_REL,
      recommendedCommand: ownership.repoGraph.present
        ? 'crew-flashmob graph refresh'
        : 'crew-flashmob graph build',
    };
  }

  const bin = options.binaryPath
    ? { found: true, binary: CREW_GRAPH_BINARY, path: options.binaryPath }
    : findCrewGraphBinary(env, { allowLegacy: false, includeDefaultDirs: options.includeDefaultDirs });

  if (!bin.found) {
    return {
      ok: false,
      deferred: false,
      owner: PERSONA_OWNER_SLUG,
      binaryAvailable: false,
      graphPath: CREW_GRAPH_STORE_REL,
      error: `crew-graph binary not found; install with: node scripts/install-tools.js --tools crew-graph (or cargo install --git ${CREW_GRAPH_GIT_URL} --locked crew-graph)`,
    };
  }

  const args = buildSoloGraphArgs({ root: cwd, force: Boolean(options.force) });
  const res = spawnFn(bin.path, args, {
    encoding: 'utf8',
    shell: false,
    env: scrubChildEnv(env),
    timeout: timeoutMs,
    maxBuffer: 256 * 1024,
  });

  if (res.error) {
    return {
      ok: false,
      deferred: false,
      owner: PERSONA_OWNER_SLUG,
      binaryAvailable: true,
      graphPath: CREW_GRAPH_STORE_REL,
      error: String(res.error.message || res.error).slice(0, 240),
    };
  }

  if (res.status !== 0) {
    return {
      ok: false,
      deferred: false,
      owner: PERSONA_OWNER_SLUG,
      binaryAvailable: true,
      graphPath: CREW_GRAPH_STORE_REL,
      exitCode: res.status,
      error: String(res.stderr || res.stdout || `crew-graph exited with code ${res.status}`).trim().slice(0, 240),
    };
  }

  let parsed = null;
  try {
    parsed = JSON.parse(String(res.stdout || '').trim());
  } catch {
    parsed = null;
  }

  if (isPlainObject(parsed) && parsed.deferred === true) {
    return {
      ok: true,
      deferred: true,
      owner: typeof parsed.owner === 'string' ? parsed.owner : FLASHMOB_OWNER,
      reason: typeof parsed.reason === 'string' ? parsed.reason : 'owned-by-crew-flashmob',
      graphPath: CREW_GRAPH_STORE_REL,
      recommendedCommand: 'crew-flashmob graph refresh',
    };
  }

  return {
    ok: true,
    deferred: false,
    owner: PERSONA_OWNER_SLUG,
    binaryAvailable: true,
    graphPath: CREW_GRAPH_STORE_REL,
    nodeCount: isPlainObject(parsed) && Number.isInteger(parsed.nodeCount) ? parsed.nodeCount : null,
    edgeCount: isPlainObject(parsed) && Number.isInteger(parsed.edgeCount) ? parsed.edgeCount : null,
    cycleCount: isPlainObject(parsed) && Number.isInteger(parsed.cycleCount) ? parsed.cycleCount : null,
    symbolCount: isPlainObject(parsed) && Number.isInteger(parsed.symbolCount) ? parsed.symbolCount : null,
  };
}

module.exports = {
  GRAPH_OWNER_SCHEMA_VERSION,
  PERSONA_OWNER_SLUG,
  FLASHMOB_OWNER,
  CREW_GRAPH_BINARY,
  CREW_GRAPH_REPO,
  CREW_GRAPH_REPO_URL,
  CREW_GRAPH_GIT_URL,
  CREW_GRAPH_RELEASE_BASE,
  MIN_CREW_GRAPH_VERSION,
  CREW_GRAPH_STORE_REL,
  LEGACY_PROPELLER_STORE_REL,
  LEGACY_RUSTY_STORE_REL,
  CODE_GRAPH_CANDIDATES,
  CREW_GRAPH_RELEASE_ASSETS,
  scrubChildEnv,
  isValidOwnerId,
  isEnclaveBlocked,
  parseSemverParts,
  parseCrewGraphVersion,
  compareSemver,
  getCrewGraphVersion,
  inspectCrewGraphVersion,
  resolveCrewConfigDir,
  resolveGraphOwnerPath,
  readGraphOwner,
  resolveCrewGraphReleaseAsset,
  inspectRepoGraph,
  resolveEffectiveGraphOwnership,
  findCrewGraphBinary,
  buildSoloGraphArgs,
  runSoloGraphBuild,
};
