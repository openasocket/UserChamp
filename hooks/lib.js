'use strict';
// Shared runtime helpers for every UserChamp (Rescue Ray / Rae) hook:
// levels, personas (ray|rae), unified $CREW_CONFIG_DIR resolver, per-session atomic state,
// guard telemetry counters, bounded stdin I/O, and canonical rules loading.
// Zero external dependencies, Node >=18, no network calls.

const fs = require('fs');
const os = require('os');
const path = require('path');
const { createHash, randomBytes } = require('crypto');
const {
  CORE_UNIVERSAL_PRIORITIES,
  CORE_UNIVERSAL_IDS,
  CREW_PIPELINE_ORDER,
  CREW_STORE_FILES,
  RESERVED_PERSONA_IDS,
  PERSONA_ID_RE,
  MAX_DESCRIPTOR_BYTES,
  DOMAINCRAFT_PRIORITY_MIN,
  getHomeDir,
  clampPipelinePriority,
  comparePersonaOrder,
  validatePersonaDescriptorFile,
  loadDynamicPersonaRegistry,
  getCrewStoreFiles,
  getDynamicSiblingStoreMap,
  detectCrewEnsemble,
  formatEnsembleRules,
} = require('./ensemble');

const LEVELS = ['lite', 'full', 'paranoid'];
const DEFAULT_LEVEL = 'full';
const PERSONAS = ['ray', 'rae'];
const DEFAULT_PERSONA = 'ray';
const MAX_INPUT = 4 * 1024 * 1024;
const DEFAULT_MAX_FILE_BYTES = 2 * 1024 * 1024;

function readRegularFileBounded(filePath, maxBytes = DEFAULT_MAX_FILE_BYTES) {
  if (!filePath || typeof filePath !== 'string') {
    const err = new Error('Invalid file path');
    err.code = 'EINVAL';
    throw err;
  }
  const limit =
    Number.isFinite(maxBytes) && maxBytes >= 0 ? Math.floor(maxBytes) : DEFAULT_MAX_FILE_BYTES;
  const lst = fs.lstatSync(filePath);
  if (lst.isSymbolicLink()) {
    const err = new Error(`Refusing to read symlink: ${filePath}`);
    err.code = 'ELOOP';
    throw err;
  }
  if (!lst.isFile()) {
    const err = new Error(`Refusing to read non-regular file: ${filePath}`);
    err.code = 'EINVAL';
    throw err;
  }
  if (lst.size > limit) {
    const err = new Error(`File exceeds ${limit} bytes: ${filePath}`);
    err.code = 'EFBIG';
    throw err;
  }

  const openFlags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  let fd = null;
  try {
    fd = fs.openSync(filePath, openFlags);
    const fst = fs.fstatSync(fd);
    if (!fst.isFile()) {
      const err = new Error(`Refusing to read non-regular file: ${filePath}`);
      err.code = 'EINVAL';
      throw err;
    }
    if (fst.size > limit) {
      const err = new Error(`File exceeds ${limit} bytes: ${filePath}`);
      err.code = 'EFBIG';
      throw err;
    }
    const chunks = [];
    let total = 0;
    const chunkSize = Math.min(64 * 1024, Math.max(1, limit + 1));
    const buf = Buffer.allocUnsafe(chunkSize);
    while (true) {
      const toRead = Math.min(buf.length, limit + 1 - total);
      const bytesRead = fs.readSync(fd, buf, 0, toRead, null);
      if (bytesRead === 0) break;
      total += bytesRead;
      if (total > limit) {
        const err = new Error(`File exceeds ${limit} bytes: ${filePath}`);
        err.code = 'EFBIG';
        throw err;
      }
      chunks.push(Buffer.from(buf.subarray(0, bytesRead)));
    }
    return Buffer.concat(chunks, total).toString('utf8');
  } finally {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        // Ignore close error
      }
    }
  }
}

function normalizeLevel(value) {
  const v = String(value || '').trim().toLowerCase();
  if (v === 'ultra') return 'paranoid';
  return v === 'off' || LEVELS.includes(v) ? v : null;
}

function normalizePersona(value) {
  const v = String(value || '').trim().toLowerCase();
  if (v === 'ray' || v === 'rescue-ray' || v === 'rescue_ray' || v === 'rescue ray') {
    return 'ray';
  }
  if (v === 'rae' || v === 'rescue-rae' || v === 'rescue_rae' || v === 'rescue rae') {
    return 'rae';
  }
  return null;
}

function personaLabel(persona) {
  return normalizePersona(persona) === 'rae'
    ? 'Rescue Rae (UserChamp)'
    : 'Rescue Ray (UserChamp)';
}

function configBase(env = process.env) {
  return env.XDG_CONFIG_HOME || path.join(getHomeDir(env), '.config');
}

// Canonical root for all unified Crew 3-Tier Memory & GRPO files (~/.config/crew default).
function crewConfigDir(env = process.env) {
  return env.CREW_CONFIG_DIR || path.join(configBase(env), 'crew');
}

function claudeDir(env = process.env) {
  const safeEnv = env || process.env;
  const raw = typeof safeEnv.CLAUDE_CONFIG_DIR === 'string' ? safeEnv.CLAUDE_CONFIG_DIR.trim() : '';
  return raw ? path.resolve(raw) : path.join(getHomeDir(safeEnv), '.claude');
}

function claudeConfigRoots(env = process.env) {
  const safeEnv = env || process.env;
  const defaultRoot = path.resolve(path.join(getHomeDir(safeEnv), '.claude'));
  const activeRoot = path.resolve(claudeDir(safeEnv));
  return activeRoot !== defaultRoot ? [activeRoot, defaultRoot] : [defaultRoot];
}

function telemetryDir(env = process.env) {
  return path.join(configBase(env), 'userchamp', 'telemetry');
}

function readUserchampConfig(env = process.env) {
  try {
    const raw = readRegularFileBounded(path.join(configBase(env), 'userchamp', 'config.json'));
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
  } catch {
    return {};
  }
}

// USERCHAMP_LEVEL > <configBase>/userchamp/config.json > full
function defaultLevel(env = process.env) {
  const fromEnv = normalizeLevel(env.USERCHAMP_LEVEL);
  if (fromEnv) return fromEnv;
  const cfg = readUserchampConfig(env);
  return normalizeLevel(cfg.defaultLevel || cfg.level) || DEFAULT_LEVEL;
}

// USERCHAMP_PERSONA > <configBase>/userchamp/config.json > ray
function defaultPersona(env = process.env) {
  const fromEnv = normalizePersona(env.USERCHAMP_PERSONA);
  if (fromEnv) return fromEnv;
  const cfg = readUserchampConfig(env);
  return normalizePersona(cfg.persona || cfg.defaultPersona) || DEFAULT_PERSONA;
}

// One hashed file per session so parallel agents never flip each other's level.
function stateDir(env = process.env) {
  const uid = typeof process.getuid === 'function' ? process.getuid() : 'u';
  return env.USERCHAMP_STATE_DIR || path.join(os.tmpdir(), `userchamp-${uid}`);
}

function statePath(sessionId, env = process.env) {
  if (!sessionId) return null;
  const key = createHash('sha256').update(String(sessionId)).digest('hex').slice(0, 32);
  return path.join(stateDir(env), key);
}

function assertDirNotSymlinkIfExists(dirPath) {
  let st = null;
  try {
    st = fs.lstatSync(dirPath);
  } catch (err) {
    if (err && err.code === 'ENOENT') return null;
    throw err;
  }
  if (st.isSymbolicLink() || !st.isDirectory()) {
    const err = new Error(`Refusing symlink or non-directory parent dir: ${dirPath}`);
    err.code = 'ELOOP';
    throw err;
  }
  return st;
}

function writeAtomic(filePath, content) {
  const dir = path.dirname(filePath);
  assertDirNotSymlinkIfExists(dir);

  let existingStat = null;
  try {
    existingStat = fs.lstatSync(filePath);
  } catch (err) {
    if (!err || err.code !== 'ENOENT') throw err;
  }
  if (existingStat && existingStat.isSymbolicLink()) {
    const err = new Error(`Refusing atomic write to symlink target: ${filePath}`);
    err.code = 'ELOOP';
    throw err;
  }

  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  assertDirNotSymlinkIfExists(dir);
  const tmpFile = `${filePath}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`;
  const openFlags =
    fs.constants.O_WRONLY |
    fs.constants.O_CREAT |
    fs.constants.O_EXCL |
    (fs.constants.O_NOFOLLOW || 0);
  let fd = null;
  let createdTmp = false;
  try {
    fd = fs.openSync(tmpFile, openFlags, 0o600);
    createdTmp = true;
    const buf = Buffer.isBuffer(content) ? content : Buffer.from(String(content), 'utf8');
    let written = 0;
    while (written < buf.length) {
      written += fs.writeSync(fd, buf, written, buf.length - written);
    }
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = null;
    fs.renameSync(tmpFile, filePath);
  } catch (err) {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        // Ignore close error
      }
      fd = null;
    }
    if (createdTmp) {
      try {
        fs.unlinkSync(tmpFile);
      } catch {
        // Ignore cleanup error
      }
    }
    throw err;
  }
}

function readLevel(sessionId, env = process.env) {
  const file = statePath(sessionId, env);
  if (file) {
    try {
      const value = normalizeLevel(readRegularFileBounded(file, 4096));
      if (value) return value;
    } catch {
      // No session state yet
    }
  }
  return defaultLevel(env);
}

function writeLevel(sessionId, level, env = process.env) {
  const normalized = normalizeLevel(level);
  if (!normalized) return;
  const file = statePath(sessionId, env);
  if (file) {
    writeAtomic(file, normalized);
  }
  try {
    writeAtomic(path.join(stateDir(env), '.userchamp-active'), normalized);
  } catch {
    // Best-effort marker update
  }
}

function guardStatsPath(env = process.env) {
  return path.join(stateDir(env), 'guard-stats.json');
}

function recordGuardBlock(sessionId, kind, cwd = process.cwd(), env = process.env) {
  try {
    const file = guardStatsPath(env);
    let data = { total: 0, sessions: {}, projects: {} };
    try {
      const parsed = JSON.parse(readRegularFileBounded(file));
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        data = parsed;
      }
    } catch {
      // Fresh telemetry file
    }
    data.total = (Number(data.total) || 0) + 1;
    const sid = String(sessionId || 'default');
    const proj = path.basename(path.resolve(cwd || process.cwd())) || 'default';
    if (!data.sessions || typeof data.sessions !== 'object' || Array.isArray(data.sessions)) {
      data.sessions = {};
    }
    if (!data.projects || typeof data.projects !== 'object' || Array.isArray(data.projects)) {
      data.projects = {};
    }
    data.sessions[sid] = (Number(data.sessions[sid]) || 0) + 1;
    if (!data.projects[proj]) data.projects[proj] = { blocks: 0, byKind: {} };
    if (!data.projects[proj].byKind || typeof data.projects[proj].byKind !== 'object') {
      data.projects[proj].byKind = {};
    }
    data.projects[proj].blocks = (Number(data.projects[proj].blocks) || 0) + 1;
    const blockKind = String(kind || 'unknown');
    data.projects[proj].byKind[blockKind] = (Number(data.projects[proj].byKind[blockKind]) || 0) + 1;
    writeAtomic(file, JSON.stringify(data));
  } catch {
    // Best-effort local guard telemetry
  }
}

function readGuardStats(env = process.env) {
  try {
    const parsed = JSON.parse(readRegularFileBounded(guardStatsPath(env)));
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed;
    }
  } catch {
    // Missing or unreadable stats file
  }
  return { total: 0, sessions: {}, projects: {} };
}

// Bounded stdin JSON reader: never hangs on an open pipe or unbounded input.
function readInput(timeoutMs = 1000) {
  return new Promise((resolve) => {
    const chunks = [];
    let totalBytes = 0;
    let done = false;
    let timer = null;

    const cleanup = () => {
      if (timer) clearTimeout(timer);
      process.stdin.removeListener('data', onData);
      process.stdin.removeListener('end', finish);
      process.stdin.removeListener('error', finish);
    };

    const finish = () => {
      if (done) return;
      done = true;
      cleanup();
      const raw = Buffer.concat(chunks, totalBytes).toString('utf8').replace(/^\uFEFF/, '');
      try {
        const parsed = JSON.parse(raw || '{}');
        resolve(parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {});
      } catch {
        resolve({});
      }
    };

    const onData = (chunk) => {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), 'utf8');
      const remaining = MAX_INPUT - totalBytes;
      if (remaining > 0) {
        const slice = buf.length > remaining ? buf.subarray(0, remaining) : buf;
        chunks.push(slice);
        totalBytes += slice.length;
      }
      if (totalBytes >= MAX_INPUT) finish();
    };

    process.stdin.on('data', onData);
    process.stdin.on('end', finish);
    process.stdin.on('error', finish);
    timer = setTimeout(finish, timeoutMs);
    timer.unref();
  });
}

function emitContext(event, text) {
  if (!text) return;
  process.stdout.write(
    JSON.stringify({
      hookSpecificOutput: {
        hookEventName: event,
        additionalContext: text,
      },
    })
  );
}

function emitDeny(reason) {
  process.stdout.write(
    JSON.stringify({
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        permissionDecision: 'deny',
        permissionDecisionReason: reason,
      },
    })
  );
}

const SKILL_PATH = path.join(__dirname, '..', 'skills', 'userchamp', 'SKILL.md');
const AGENTS_PATH = path.join(__dirname, '..', 'AGENTS.md');
const FALLBACK_PITCH =
  'Live frontline customer support, verified bug reproduction, living Help Center docs, churn prevention, and closed-loop user-pain intake into the Crew—empathetic, repro-verified, and protected on the external-human trust boundary.';

function rules(level = DEFAULT_LEVEL, persona = DEFAULT_PERSONA) {
  const normalizedLevel = normalizeLevel(level) || DEFAULT_LEVEL;
  let body = '';
  try {
    body = fs.readFileSync(SKILL_PATH, 'utf8').replace(/^---[\s\S]{0,16384}?---\s*/, '');
  } catch {
    try {
      body = fs.readFileSync(AGENTS_PATH, 'utf8');
    } catch {
      body = FALLBACK_PITCH;
    }
  }
  return (
    `USERCHAMP MODE ACTIVE (${personaLabel(persona)}), level: ${normalizedLevel}. ` +
    'Switch with /userchamp, /ray, /rae, $userchamp, or @userchamp, then lite, full, paranoid, or off.\n\n' +
    body.trim()
  );
}

module.exports = {
  LEVELS,
  DEFAULT_LEVEL,
  PERSONAS,
  DEFAULT_PERSONA,
  MAX_INPUT,
  normalizeLevel,
  normalizePersona,
  personaLabel,
  getHomeDir,
  configBase,
  crewConfigDir,
  claudeDir,
  claudeConfigRoots,
  telemetryDir,
  readRegularFileBounded,
  readUserchampConfig,
  defaultLevel,
  defaultPersona,
  stateDir,
  statePath,
  writeAtomic,
  readLevel,
  writeLevel,
  guardStatsPath,
  recordGuardBlock,
  readGuardStats,
  readInput,
  emitContext,
  emitDeny,
  rules,
  CORE_UNIVERSAL_PRIORITIES,
  CORE_UNIVERSAL_IDS,
  CREW_PIPELINE_ORDER,
  CREW_STORE_FILES,
  RESERVED_PERSONA_IDS,
  PERSONA_ID_RE,
  MAX_DESCRIPTOR_BYTES,
  DOMAINCRAFT_PRIORITY_MIN,
  clampPipelinePriority,
  comparePersonaOrder,
  validatePersonaDescriptorFile,
  loadDynamicPersonaRegistry,
  getCrewStoreFiles,
  getDynamicSiblingStoreMap,
  detectCrewEnsemble,
  formatEnsembleRules,
};
