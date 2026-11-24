'use strict';
// Shared runtime helpers for every UserChamp (Rescue Ray / Rae) hook:
// levels, personas (ray|rae), unified $CREW_CONFIG_DIR resolver, per-session atomic state,
// guard telemetry counters, bounded stdin I/O, and canonical rules loading.
// Zero external dependencies, Node >=18, no network calls.

const fs = require('fs');
const os = require('os');
const path = require('path');
const { createHash } = require('crypto');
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

let atomicNonce = 0;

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
  return env.CLAUDE_CONFIG_DIR || path.join(getHomeDir(env), '.claude');
}

function telemetryDir(env = process.env) {
  return path.join(configBase(env), 'userchamp', 'telemetry');
}

function readUserchampConfig(env = process.env) {
  try {
    return JSON.parse(
      fs.readFileSync(path.join(configBase(env), 'userchamp', 'config.json'), 'utf8')
    );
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

function writeAtomic(filePath, content) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
  const tmpFile = `${filePath}.${process.pid}.${Date.now()}-${++atomicNonce}.tmp`;
  fs.writeFileSync(tmpFile, content, { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(tmpFile, filePath);
}

function readLevel(sessionId, env = process.env) {
  const file = statePath(sessionId, env);
  if (file) {
    try {
      const value = normalizeLevel(fs.readFileSync(file, 'utf8'));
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
      const parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        data = parsed;
      }
    } catch {
      // Fresh telemetry file
    }
    data.total = (Number(data.total) || 0) + 1;
    const sid = String(sessionId || 'default');
    const proj = path.basename(path.resolve(cwd || process.cwd())) || 'default';
    if (!data.sessions || typeof data.sessions !== 'object') data.sessions = {};
    if (!data.projects || typeof data.projects !== 'object') data.projects = {};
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
    const parsed = JSON.parse(fs.readFileSync(guardStatsPath(env), 'utf8'));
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
        resolve(JSON.parse(raw || '{}'));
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
    body = fs.readFileSync(SKILL_PATH, 'utf8').replace(/^---[\s\S]*?---\s*/, '');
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
  telemetryDir,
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
