'use strict';
// Dynamic §4.5 Crew Universe Ensemble Coexistence & Registry Helper (`hooks/ensemble.js`).
//
// 1. Dynamic Drop-In Registry (`$CREW_CONFIG_DIR/registry/personas/*.json`) merged with the
//    built-in 13-persona Universal fallback:
//    - Enforces all §4.5 anti-hijack invariants on load: rejects symlinks (`lstatSync`),
//      oversized files (> 32 KiB), prototype-pollution keys, secrets/URLs/local paths,
//      invalid `id` (`!/^[a-z][a-z0-9-]{1,47}$/`), reserved IDs (`crew`, `ai-audit`,
//      `maestro`, `all`, `coordinator`, etc.), filename/id mismatch, and
//      `storeFile !== '.' + id + '.json'`.
//    - Clamps any non-core/unsigned `pipelinePriority < 200` to `200` so DomainCraft or
//      community packs can never hijack Ensemble leadership from the 13 core personas.
//    - Sorts deterministically by `(pipelinePriority ASC, id ASC)`.
// 2. Singleton / Solo Persona (1 persona detected, or CREW_SOLO_PERSONA=userchamp):
//    - Emits the full solo UserChamp ruleset and mandatory 3-line footer unchanged.
// 3. Multi-Peer Ensemble (2+ Crew personas installed, registered, or active in workspace):
//    - Elects a single deterministic Ensemble Leader in `(pipelinePriority ASC, id ASC)` order.
//    - Adapts "End every reply with ..." to domain-routed Ensemble mode.
//    - Gates the shared "Crew Peers [active]" summary to `isEnsembleLeader === true`.
// Zero external dependencies, Node >=18.

const fs = require('fs');
const os = require('os');
const path = require('path');

const SUPPORTED_ENSEMBLE_HARNESSES = [
  'claude',
  'codex',
  'copilot',
  'grok',
  'antigravity',
  'cursor',
  'gemini',
  'pi',
  'opencode',
];

const HARNESS_ALIASES = Object.freeze({
  claude: 'claude',
  'claude-code': 'claude',
  claudecode: 'claude',
  codex: 'codex',
  'openai-codex': 'codex',
  grok: 'grok',
  'grok-cli': 'grok',
  antigravity: 'antigravity',
  agy: 'antigravity',
  'antigravity-cli': 'antigravity',
  cursor: 'cursor',
  'cursor-agent': 'cursor',
  copilot: 'copilot',
  'github-copilot': 'copilot',
  gemini: 'gemini',
  'gemini-cli': 'gemini',
  pi: 'pi',
  omp: 'pi',
  'oh-my-pi': 'pi',
  opencode: 'opencode',
  kilo: 'opencode',
  kilocode: 'opencode',
  crew: 'crew',
  'crew-app': 'crew',
});

/**
 * Layer 2 (<1 ms, zero I/O) runtime harness detection matching Crew/scripts/crew-ensemble.js.
 */
function detectHarness(env = process.env) {
  const safe = env || {};
  if (typeof safe.CREW_HARNESS === 'string' && safe.CREW_HARNESS.trim()) {
    const key = safe.CREW_HARNESS.trim().toLowerCase().replace(/[_\s]+/g, '-');
    return HARNESS_ALIASES[key] || key || null;
  }
  if (safe.CLAUDE_PLUGIN_ROOT || safe.CLAUDECODE || safe.CLAUDE_CODE_ENTRYPOINT) return 'claude';
  if (safe.CODEX_THREAD_ID || safe.CODEX_SANDBOX || safe.CODEX_CI) return 'codex';
  if (safe.GROK_SESSION_ID || safe.GROK_WORKSPACE_ROOT || safe.GROK_HOOK_EVENT) return 'grok';
  if (safe.ANTIGRAVITY_CLI || safe.ANTIGRAVITY_AGENT || safe.AGY_SESSION_ID) return 'antigravity';
  if (safe.CURSOR_PLUGIN_ROOT || safe.CURSOR_TRACE_ID) return 'cursor';
  if (safe.COPILOT_CLI || safe.GITHUB_COPILOT_CLI) return 'copilot';
  if (safe.GEMINI_CLI || safe.GEMINI_EXTENSION_ROOT) return 'gemini';
  if (safe.PI_CODING_AGENT_DIR || safe.OMP_SESSION_ID) return 'pi';
  if (safe.OPENCODE_SESSION_ID || safe.KILO_SESSION_ID) return 'opencode';
  if (safe.CREW_APP || safe.CREW_RUN_ID) return 'crew';
  return null;
}

const CORE_UNIVERSAL_PRIORITIES = Object.freeze({
  headhoncho: 10,
  rainmaker: 20,
  propellerhead: 30,
  neckbeard: 40,
  hipster: 50,
  edgelord: 60,
  infrasmith: 70,
  storyteller: 80,
  cloutchaser: 90,
  userchamp: 100,
  redline: 110,
  measureup: 120,
  dealmaker: 130,
});

const CREW_PIPELINE_ORDER = [
  'headhoncho',
  'rainmaker',
  'propellerhead',
  'neckbeard',
  'hipster',
  'edgelord',
  'infrasmith',
  'storyteller',
  'cloutchaser',
  'userchamp',
  'redline',
  'measureup',
  'dealmaker',
];

const CORE_UNIVERSAL_IDS = new Set(CREW_PIPELINE_ORDER);

const CREW_STORE_FILES = {
  headhoncho: '.headhoncho.json',
  rainmaker: '.rainmaker.json',
  propellerhead: '.propellerhead.json',
  neckbeard: '.neckbeard.json',
  hipster: '.hipster.json',
  edgelord: '.edgelord.json',
  infrasmith: '.infrasmith.json',
  storyteller: '.storyteller.json',
  cloutchaser: '.cloutchaser.json',
  userchamp: '.userchamp.json',
  redline: '.redline.json',
  measureup: '.measureup.json',
  dealmaker: '.dealmaker.json',
};

const CORE_PRIORITY_MIN = 10;
const CORE_PRIORITY_MAX = 130;
const DOMAINCRAFT_PRIORITY_MIN = 200;
const MAX_DESCRIPTOR_BYTES = 32768;
const PERSONA_ID_RE = /^[a-z][a-z0-9-]{1,47}$/;

const RESERVED_PERSONA_IDS = new Set([
  'crew',
  'ai-audit',
  'maestro',
  'all',
  'coordinator',
  'rainmaker-inbox',
  'git',
  'env',
]);

const VALID_KINDS = new Set(['universal', 'domaincraft', 'community']);
const VALID_THEME_POSTURES = new Set(['dark-only', 'dual-adaptive', 'multi-theme', 'light-only']);
const SEMVER_RE = /^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const SLUG_RE = /^[a-z][a-z0-9_-]{0,63}$/;
const SKILL_SLUG_RE = /^[a-z][a-z0-9-]{0,63}$/;
const WIRE_ENVELOPE_RE = /^\[[A-Z0-9][A-Z0-9_-]{1,63}\]$/;
const CONTROL_CHAR_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/;
const FORBIDDEN_PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const DESCRIPTOR_SENSITIVE_RE = new RegExp(
  [
    '-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----',
    '\\b(?:https?|file|ftp):\\/\\/',
    '(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\\.[A-Za-z0-9-]{1,63})*\\.[A-Za-z]{2,63}\\b',
    '(?<![A-Za-z0-9.\\-/])\\/{1,3}(?:Users|home|private|var\\/folders|tmp|etc|root|Volumes)\\/[^\\s"\'<>\\)\\],;]+',
    '(?<![A-Za-z0-9])[A-Za-z]:(?:\\\\|\\/)[^\\s"\'<>\\)\\],;]+',
    '\\b(?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AIPA|ANPA|ANVA|APKA|AROA|ASCA)[A-Z0-9]{16}\\b',
    '(?<![A-Za-z0-9_-])(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-ant-(?:api\\d{2}-)?[A-Za-z0-9_-]{16,}|(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{20,}|sk-(?:(?:proj|svcacct|admin)-)?[A-Za-z0-9_-]{0,128}T3BlbkFJ[A-Za-z0-9_-]+|xox[abpors]-[A-Za-z0-9-]{10,}|xapp-\\d-[A-Za-z0-9-]{10,}|npm_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{35})\\b',
  ].join('|'),
  'i'
);

const DEFAULT_MAX_SETTINGS_BYTES = 2 * 1024 * 1024;

function readRegularFileBounded(filePath, maxBytes = DEFAULT_MAX_SETTINGS_BYTES) {
  if (!filePath || typeof filePath !== 'string') {
    const err = new Error('Invalid file path');
    err.code = 'EINVAL';
    throw err;
  }
  const limit =
    Number.isFinite(maxBytes) && maxBytes >= 0 ? Math.floor(maxBytes) : DEFAULT_MAX_SETTINGS_BYTES;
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

function getHomeDir(env = process.env) {
  return (env && (env.HOME || env.USERPROFILE)) || os.homedir();
}

function getCrewConfigDir(env = process.env) {
  if (env && env.CREW_CONFIG_DIR) return env.CREW_CONFIG_DIR;
  const xdg = (env && env.XDG_CONFIG_HOME) || path.join(getHomeDir(env), '.config');
  return path.join(xdg, 'crew');
}

function isContainedPath(baseDir, candidatePath) {
  const rel = path.relative(baseDir, candidatePath);
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
}

const MAX_PROTO_CHECK_DEPTH = 64;
const MAX_PROTO_CHECK_NODES = 10000;

function hasForbiddenProtoKey(value, seen = new WeakSet(), depth = 0, budget = { count: 0 }) {
  if (!value || typeof value !== 'object') return false;
  if (depth > MAX_PROTO_CHECK_DEPTH) return true;
  if (seen.has(value)) return false;
  budget.count += 1;
  if (budget.count > MAX_PROTO_CHECK_NODES) return true;
  seen.add(value);
  if (Array.isArray(value)) {
    return value.some((item) => hasForbiddenProtoKey(item, seen, depth + 1, budget));
  }
  for (const key of Object.keys(value)) {
    if (FORBIDDEN_PROTO_KEYS.has(key)) return true;
    if (hasForbiddenProtoKey(value[key], seen, depth + 1, budget)) return true;
  }
  return false;
}

/**
 * §4.5 Anti-Hijack priority clamp:
 * - Official 13 core universal personas are pinned to their canonical priority (10..130).
 * - Any non-core or non-universal persona declaring pipelinePriority < 200 is clamped to 200.
 */
function clampPipelinePriority(id, kind, rawPriority) {
  const normId = String(id || '').trim().toLowerCase();
  const isOfficialCore = kind === 'universal' && CORE_UNIVERSAL_IDS.has(normId);
  if (isOfficialCore) {
    return CORE_UNIVERSAL_PRIORITIES[normId];
  }
  if (typeof rawPriority !== 'number' || !Number.isFinite(rawPriority)) {
    return DOMAINCRAFT_PRIORITY_MIN;
  }
  const rounded = Math.trunc(rawPriority);
  return rounded < DOMAINCRAFT_PRIORITY_MIN ? DOMAINCRAFT_PRIORITY_MIN : rounded;
}

/**
 * Deterministic §4.5 ordering: `(pipelinePriority ASC, id ASC)`.
 */
function comparePersonaOrder(a, b) {
  if (a.pipelinePriority !== b.pipelinePriority) {
    return a.pipelinePriority - b.pipelinePriority;
  }
  if (a.id < b.id) return -1;
  if (a.id > b.id) return 1;
  return 0;
}

function checkRelativeScriptPath(raw) {
  if (!raw || typeof raw !== 'string') {
    return 'installerScript must be a non-empty relative path string.';
  }
  if (CONTROL_CHAR_RE.test(raw) || raw.includes('\r') || raw.includes('\n')) {
    return 'installerScript contains forbidden control characters.';
  }
  if (raw.startsWith('/') || raw.startsWith('\\') || /^[A-Za-z]:/.test(raw)) {
    return 'installerScript must be a relative path (absolute paths are forbidden).';
  }
  const normalized = path.posix.normalize(raw.replace(/\\/g, '/'));
  if (normalized === '.' || normalized === '..' || normalized.startsWith('../')) {
    return 'installerScript must not escape the repository root via "..".';
  }
  return null;
}

/**
 * Validates a `crew-persona.json` (mode: 'repo-root') or
 * `$CREW_CONFIG_DIR/registry/personas/<id>.json` (mode: 'registry-dropin') file
 * enforcing all §4.5 schema and anti-hijack invariants.
 */
function validatePersonaDescriptorFile(filePath, options = {}) {
  const mode = options.mode || 'registry-dropin';
  const errors = [];

  let lst;
  try {
    lst = fs.lstatSync(filePath);
  } catch {
    return {
      valid: false,
      descriptor: null,
      effectivePriority: null,
      priorityClamped: false,
      errors: [`Descriptor file not found: ${path.basename(String(filePath || ''))}`],
    };
  }

  if (lst.isSymbolicLink()) {
    return {
      valid: false,
      descriptor: null,
      effectivePriority: null,
      priorityClamped: false,
      errors: ['Anti-hijack violation: descriptor file is a symlink.'],
    };
  }

  if (!lst.isFile()) {
    return {
      valid: false,
      descriptor: null,
      effectivePriority: null,
      priorityClamped: false,
      errors: ['Descriptor path is not a regular file.'],
    };
  }

  if (lst.size > MAX_DESCRIPTOR_BYTES) {
    return {
      valid: false,
      descriptor: null,
      effectivePriority: null,
      priorityClamped: false,
      errors: [`Anti-hijack violation: descriptor exceeds ${MAX_DESCRIPTOR_BYTES} bytes (${lst.size}B).`],
    };
  }

  if (options.baseDir) {
    try {
      const realBase = fs.realpathSync(options.baseDir);
      const realFile = fs.realpathSync(filePath);
      if (!isContainedPath(realBase, realFile)) {
        return {
          valid: false,
          descriptor: null,
          effectivePriority: null,
          priorityClamped: false,
          errors: ['Anti-hijack violation: descriptor realpath escapes containing directory.'],
        };
      }
    } catch {
      return {
        valid: false,
        descriptor: null,
        effectivePriority: null,
        priorityClamped: false,
        errors: ['Could not verify descriptor realpath containment.'],
      };
    }
  }

  let raw;
  try {
    raw = readRegularFileBounded(filePath, MAX_DESCRIPTOR_BYTES);
  } catch (err) {
    const msg =
      err && err.code === 'ELOOP'
        ? 'Anti-hijack violation: descriptor file is a symlink.'
        : err && err.code === 'EFBIG'
          ? `Anti-hijack violation: descriptor exceeds ${MAX_DESCRIPTOR_BYTES} bytes.`
          : 'Failed to read descriptor file.';
    return {
      valid: false,
      descriptor: null,
      effectivePriority: null,
      priorityClamped: false,
      errors: [msg],
    };
  }

  if (Buffer.byteLength(raw, 'utf8') > MAX_DESCRIPTOR_BYTES) {
    return {
      valid: false,
      descriptor: null,
      effectivePriority: null,
      priorityClamped: false,
      errors: [`Anti-hijack violation: descriptor exceeds ${MAX_DESCRIPTOR_BYTES} bytes.`],
    };
  }

  if (DESCRIPTOR_SENSITIVE_RE.test(raw)) {
    errors.push('Anti-hijack hygiene violation: descriptor contains secrets, URLs, emails, or local paths.');
  }

  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return {
      valid: false,
      descriptor: null,
      effectivePriority: null,
      priorityClamped: false,
      errors: [...errors, 'Invalid JSON in persona descriptor.'],
    };
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return {
      valid: false,
      descriptor: null,
      effectivePriority: null,
      priorityClamped: false,
      errors: [...errors, 'Descriptor root must be a JSON object.'],
    };
  }

  if (/"(?:__proto__|constructor|prototype)"\s*:/.test(raw) || hasForbiddenProtoKey(parsed)) {
    errors.push('Anti-hijack violation: descriptor contains prototype-pollution keys.');
  }

  if (parsed.schemaVersion !== 1) {
    errors.push(`schemaVersion must equal 1 (got ${JSON.stringify(parsed.schemaVersion)}).`);
  }

  const id = typeof parsed.id === 'string' ? parsed.id : '';
  if (!PERSONA_ID_RE.test(id)) {
    errors.push('Invalid id: must match ^[a-z][a-z0-9-]{1,47}$.');
  } else if (RESERVED_PERSONA_IDS.has(id)) {
    errors.push(`Anti-hijack violation: id "${id}" is reserved.`);
  }

  if (options.expectedFilenameId && id && id !== options.expectedFilenameId) {
    errors.push(`Filename/id mismatch: expected "${options.expectedFilenameId}", got "${id}".`);
  }

  const storeFile = typeof parsed.storeFile === 'string' ? parsed.storeFile : '';
  const expectedStoreFile = id ? `.${id}.json` : '';
  if (
    storeFile === '.crew.json' ||
    storeFile === '.ai-audit' ||
    storeFile.includes('.ai-audit') ||
    storeFile.includes('/') ||
    storeFile.includes('\\') ||
    storeFile.includes('..') ||
    !expectedStoreFile ||
    storeFile !== expectedStoreFile
  ) {
    errors.push(`Anti-hijack violation: storeFile must strictly equal "${expectedStoreFile || '.<id>.json'}".`);
  }

  const kind = typeof parsed.kind === 'string' ? parsed.kind : '';
  if (!VALID_KINDS.has(kind)) {
    errors.push('Invalid kind: expected universal, domaincraft, or community.');
  }

  const rawPriority = parsed.pipelinePriority;
  let effectivePriority = null;
  let priorityClamped = false;

  if (
    typeof rawPriority !== 'number' ||
    !Number.isInteger(rawPriority) ||
    rawPriority < 1 ||
    rawPriority > 10000
  ) {
    errors.push('Invalid pipelinePriority: expected integer in 1..10000.');
  } else {
    const isCoreId = CORE_UNIVERSAL_IDS.has(id);
    if (isCoreId && mode === 'repo-root') {
      if (kind !== 'universal') {
        errors.push(`Core persona "${id}" must declare kind="universal".`);
      }
      const canonicalPriority = CORE_UNIVERSAL_PRIORITIES[id];
      if (
        rawPriority < CORE_PRIORITY_MIN ||
        rawPriority > CORE_PRIORITY_MAX ||
        rawPriority !== canonicalPriority
      ) {
        errors.push(
          `Core persona "${id}" must use canonical pipelinePriority ${canonicalPriority} (got ${rawPriority}).`
        );
      }
      effectivePriority = canonicalPriority;
    } else if (isCoreId) {
      effectivePriority = clampPipelinePriority(id, kind, rawPriority);
      priorityClamped = effectivePriority !== rawPriority;
    } else {
      effectivePriority = clampPipelinePriority(id, kind, rawPriority);
      priorityClamped = effectivePriority !== rawPriority;
      if (mode === 'repo-root' && rawPriority < DOMAINCRAFT_PRIORITY_MIN) {
        errors.push(
          `Non-core persona "${id || '(unknown)'}" must declare pipelinePriority >= ${DOMAINCRAFT_PRIORITY_MIN}.`
        );
      }
    }
  }

  if (mode === 'repo-root') {
    const handle = typeof parsed.handle === 'string' ? parsed.handle.trim() : '';
    if (!handle || handle.length > 64 || CONTROL_CHAR_RE.test(handle)) {
      errors.push('handle must be a clean non-empty string (1..64 chars).');
    }

    const version = typeof parsed.version === 'string' ? parsed.version.trim() : '';
    if (!SEMVER_RE.test(version)) {
      errors.push('version must be valid semver (e.g. 0.1.0).');
    }

    const squad = typeof parsed.squad === 'string' ? parsed.squad.trim() : '';
    if (!SLUG_RE.test(squad)) {
      errors.push('squad must be a valid lowercase slug.');
    }

    const wireEnvelope = typeof parsed.wireEnvelope === 'string' ? parsed.wireEnvelope.trim() : '';
    if (!WIRE_ENVELOPE_RE.test(wireEnvelope)) {
      errors.push('wireEnvelope must be a bracketed uppercase tag (e.g. [USERCHAMP-RESOLUTION]).');
    }

    if (!Array.isArray(parsed.alterEgos) || parsed.alterEgos.length === 0) {
      errors.push('alterEgos must be a non-empty array of { id, name } objects.');
    } else {
      const seenAlt = new Set();
      for (const alt of parsed.alterEgos) {
        if (!alt || typeof alt !== 'object' || Array.isArray(alt)) {
          errors.push('alterEgos entries must be objects.');
          continue;
        }
        const altId = typeof alt.id === 'string' ? alt.id.trim() : '';
        const altName = typeof alt.name === 'string' ? alt.name.trim() : '';
        if (!SKILL_SLUG_RE.test(altId) || seenAlt.has(altId)) {
          errors.push('alterEgos entries must have unique valid slug ids.');
        } else {
          seenAlt.add(altId);
        }
        if (!altName || altName.length > 80 || CONTROL_CHAR_RE.test(altName)) {
          errors.push('alterEgos entries must have clean non-empty names.');
        }
      }
    }

    const themePosture = typeof parsed.themePosture === 'string' ? parsed.themePosture : '';
    if (!VALID_THEME_POSTURES.has(themePosture)) {
      errors.push('Invalid themePosture.');
    }

    if (
      !Array.isArray(parsed.gates) ||
      parsed.gates.length !== 3 ||
      !parsed.gates.every(
        (g) => typeof g === 'string' && g.trim().length > 0 && g.trim().length <= 80 && !CONTROL_CHAR_RE.test(g)
      )
    ) {
      errors.push('gates must be an array of exactly 3 non-empty strings.');
    }

    const pushbackDomain = typeof parsed.pushbackDomain === 'string' ? parsed.pushbackDomain.trim() : '';
    if (!pushbackDomain || pushbackDomain.length > 320 || CONTROL_CHAR_RE.test(pushbackDomain)) {
      errors.push('pushbackDomain must be a clean non-empty string (1..320 chars).');
    }

    if (!Array.isArray(parsed.skills) || parsed.skills.length === 0) {
      errors.push('skills must be a non-empty array of skill slugs.');
    } else {
      const seenSkills = new Set();
      for (const s of parsed.skills) {
        if (typeof s !== 'string' || !SKILL_SLUG_RE.test(s) || seenSkills.has(s)) {
          errors.push('skills must contain unique lowercase kebab-case slugs.');
        } else {
          seenSkills.add(s);
        }
      }
      if (id && !seenSkills.has(id)) {
        errors.push(`skills must include primary persona skill "${id}".`);
      }
    }

    const expectedMemNs = id ? `memory/agents/${id}` : '';
    if (typeof parsed.memoryNamespace !== 'string' || parsed.memoryNamespace.trim() !== expectedMemNs) {
      errors.push(`memoryNamespace must equal "${expectedMemNs || 'memory/agents/<id>'}".`);
    }

    if (typeof parsed.enclaveAware !== 'boolean') {
      errors.push('enclaveAware must be a boolean.');
    }

    const installerScript = typeof parsed.installerScript === 'string' ? parsed.installerScript.trim() : '';
    const scriptErr = checkRelativeScriptPath(installerScript);
    if (scriptErr) {
      errors.push(scriptErr);
    } else if (options.checkInstallerExists && options.baseDir) {
      const absInstaller = path.resolve(options.baseDir, installerScript);
      try {
        const instStat = fs.lstatSync(absInstaller);
        if (instStat.isSymbolicLink() || !instStat.isFile()) {
          errors.push('installerScript must be a regular non-symlink file.');
        } else if (!isContainedPath(fs.realpathSync(options.baseDir), fs.realpathSync(absInstaller))) {
          errors.push('installerScript escapes repository root.');
        }
      } catch {
        errors.push(`installerScript "${installerScript}" does not exist.`);
      }
    }
  }

  if (errors.length > 0 || effectivePriority === null) {
    return {
      valid: false,
      descriptor: null,
      effectivePriority,
      priorityClamped,
      errors,
    };
  }

  return {
    valid: true,
    descriptor: parsed,
    effectivePriority,
    priorityClamped,
    errors: [],
  };
}

/**
 * Loads all valid drop-in persona descriptors from `$CREW_CONFIG_DIR/registry/personas/*.json`
 * while enforcing all §4.5 anti-hijack invariants.
 */
function loadDynamicPersonaRegistry(env = process.env) {
  const crewDir = getCrewConfigDir(env);
  const registryDir = path.join(crewDir, 'registry');
  const personasDir = path.join(registryDir, 'personas');
  const peers = new Map();

  try {
    if (!fs.existsSync(registryDir) || !fs.existsSync(personasDir)) {
      return peers;
    }
    const regStat = fs.lstatSync(registryDir);
    const dirStat = fs.lstatSync(personasDir);
    if (regStat.isSymbolicLink() || !regStat.isDirectory() || dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
      return peers;
    }
    const entries = fs.readdirSync(personasDir).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    for (const entry of entries) {
      if (!entry.endsWith('.json')) continue;
      const expectedFilenameId = entry.slice(0, -'.json'.length);
      const fullPath = path.join(personasDir, entry);
      const res = validatePersonaDescriptorFile(fullPath, {
        baseDir: personasDir,
        mode: 'registry-dropin',
        expectedFilenameId,
      });
      if (!res.valid || !res.descriptor || res.effectivePriority === null) {
        continue;
      }
      const id = res.descriptor.id;
      if (peers.has(id)) continue;
      peers.set(id, {
        id,
        handle: typeof res.descriptor.handle === 'string' ? res.descriptor.handle : id,
        kind: res.descriptor.kind,
        pipelinePriority: res.effectivePriority,
        rawPriority: res.descriptor.pipelinePriority,
        priorityClamped: res.priorityClamped,
        storeFile: res.descriptor.storeFile,
        descriptor: res.descriptor,
      });
    }
  } catch {
    // Fail-safe: return whatever valid peers were loaded
  }

  return peers;
}

/**
 * Returns the merged persona store-file map (`{ [id]: '.<id>.json' }`), combining
 * the built-in 13-persona Universal fallback with valid dynamic drop-in descriptors.
 */
function getCrewStoreFiles(env = process.env) {
  const merged = { ...CREW_STORE_FILES };
  const dynamicPeers = loadDynamicPersonaRegistry(env);
  for (const [id, info] of dynamicPeers.entries()) {
    merged[id] = info.storeFile;
  }
  return merged;
}

/**
 * Returns the dynamic sibling-store map (`{ '.<id>.json': id }`) for all personas
 * OTHER than `selfId`, merged from the 13-persona fallback and valid dynamic registry entries.
 */
function getDynamicSiblingStoreMap(selfId = 'userchamp', env = process.env) {
  const normalizedSelf = String(selfId || 'userchamp').toLowerCase().trim();
  const merged = getCrewStoreFiles(env);
  const siblings = Object.create(null);
  for (const [id, fileName] of Object.entries(merged)) {
    if (id === normalizedSelf) continue;
    siblings[String(fileName).toLowerCase()] = id;
  }
  return siblings;
}

function isRealDirNoSymlink(dirPath) {
  try {
    const st = fs.lstatSync(dirPath);
    return !st.isSymbolicLink() && st.isDirectory();
  } catch {
    return false;
  }
}

function resolveClaudeConfigRoots(env = process.env) {
  const home = getHomeDir(env);
  const defaultRoot = path.resolve(path.join(home, '.claude'));
  const rawExplicit =
    env && typeof env.CLAUDE_CONFIG_DIR === 'string' ? env.CLAUDE_CONFIG_DIR.trim() : '';
  const activeRoot = rawExplicit ? path.resolve(rawExplicit) : defaultRoot;
  return activeRoot !== defaultRoot ? [activeRoot, defaultRoot] : [defaultRoot];
}

function detectCrewEnsemble(selfId = 'userchamp', cwd = process.cwd(), env = process.env) {
  const normalizedSelf = String(selfId || 'userchamp').toLowerCase().trim();

  if (env && env.CREW_SOLO_PERSONA && String(env.CREW_SOLO_PERSONA).toLowerCase().trim() === normalizedSelf) {
    return {
      selfId: normalizedSelf,
      installedPeers: [normalizedSelf],
      isEnsemble: false,
      isEnsembleLeader: true,
      leaderId: normalizedSelf,
    };
  }

  const home = getHomeDir(env);
  const claudeRoots = resolveClaudeConfigRoots(env);
  const claudeRoot = claudeRoots[0];
  const codexRoot = (env && env.CODEX_HOME) || path.join(home, '.codex');
  const xdgConfig = (env && env.XDG_CONFIG_HOME) || path.join(home, '.config');
  const cursorRoot = (env && env.CURSOR_CONFIG_DIR)
    ? path.resolve(String(env.CURSOR_CONFIG_DIR))
    : path.join(home, '.cursor');
  const copilotRoot = path.join(home, '.copilot');
  const grokRoot = path.join(home, '.grok');
  const piExtDir = path.join(home, '.pi', 'agent', 'extensions');
  const piSkillsDir = path.join(home, '.pi', 'agent', 'skills');
  const ompExtDir = path.join(home, '.omp', 'agent', 'extensions');
  const openCodeXdgPlugins = path.join(xdgConfig, 'opencode', 'plugins');
  const openCodeHomePlugins = path.join(home, '.config', 'opencode', 'plugins');

  // Layer 2 (<1 ms) harness scoping: when running inside a known harness, scan ONLY that
  // harness's config/plugin dir (+ current workspace stores) instead of stat'ing all harnesses.
  // If CREW_HARNESS is not explicitly forced and the ambient harness root doesn't exist in this
  // HOME (e.g., running cross-harness tests from inside an Antigravity/Claude shell), fall back.
  const activeHarness = detectHarness(env);
  const explicitOverride = Boolean(env && typeof env.CREW_HARNESS === 'string' && env.CREW_HARNESS.trim());
  const harnessRootFor = {
    claude: claudeRoots.find((r) => isRealDirNoSymlink(r)) || claudeRoot,
    codex: codexRoot,
    copilot: copilotRoot,
    grok: grokRoot,
    antigravity: path.join(home, '.gemini', 'config', 'plugins'),
    cursor: cursorRoot,
    gemini: path.join(home, '.gemini', 'extensions'),
    pi: path.join(home, '.pi'),
    opencode: fs.existsSync(openCodeXdgPlugins) ? openCodeXdgPlugins : openCodeHomePlugins,
  };
  const scopedHarness =
    activeHarness &&
    SUPPORTED_ENSEMBLE_HARNESSES.includes(activeHarness) &&
    (explicitOverride || (harnessRootFor[activeHarness] && fs.existsSync(harnessRootFor[activeHarness])))
      ? activeHarness
      : null;
  const shouldScan = (h) => !scopedHarness || scopedHarness === h;

  // Build merged catalog of known personas: built-in 13 fallback + dynamic §4.5 registry
  const catalog = new Map();
  for (const id of CREW_PIPELINE_ORDER) {
    catalog.set(id, {
      id,
      pipelinePriority: CORE_UNIVERSAL_PRIORITIES[id],
      storeFile: CREW_STORE_FILES[id],
      fromRegistry: false,
    });
  }

  const dynamicPeers = loadDynamicPersonaRegistry(env);
  for (const [id, info] of dynamicPeers.entries()) {
    catalog.set(id, {
      id,
      pipelinePriority: info.pipelinePriority,
      storeFile: info.storeFile,
      fromRegistry: true,
    });
  }

  const detected = new Set();

  if (catalog.has(normalizedSelf)) {
    detected.add(normalizedSelf);
  } else if (PERSONA_ID_RE.test(normalizedSelf) && !RESERVED_PERSONA_IDS.has(normalizedSelf)) {
    catalog.set(normalizedSelf, {
      id: normalizedSelf,
      pipelinePriority: DOMAINCRAFT_PRIORITY_MIN,
      storeFile: `.${normalizedSelf}.json`,
      fromRegistry: false,
    });
    detected.add(normalizedSelf);
  }

  // Every valid persona registered in $CREW_CONFIG_DIR/registry/personas/*.json is active/installed
  for (const id of dynamicPeers.keys()) {
    detected.add(id);
  }

  const claudeRootStates = [];
  if (shouldScan('claude')) {
    for (const root of claudeRoots) {
      if (!isRealDirNoSymlink(root)) continue;
      let enabled = null;
      const claudeSettingsPath = path.join(root, 'settings.json');
      try {
        const rawSettings = readRegularFileBounded(claudeSettingsPath, DEFAULT_MAX_SETTINGS_BYTES);
        const settings = JSON.parse(rawSettings);
        if (
          settings &&
          typeof settings === 'object' &&
          !Array.isArray(settings) &&
          settings.enabledPlugins &&
          typeof settings.enabledPlugins === 'object' &&
          !Array.isArray(settings.enabledPlugins)
        ) {
          enabled = settings.enabledPlugins;
        }
      } catch {
        // Ignore missing, symlinked, oversized, or malformed settings.json
      }
      claudeRootStates.push({ root, enabled });
    }
  }

  let grokEntries = null;
  if (shouldScan('grok')) {
    const grokInstalledDir = path.join(grokRoot, 'installed-plugins');
    if (fs.existsSync(grokInstalledDir)) {
      try {
        grokEntries = fs.readdirSync(grokInstalledDir).map((entry) => entry.toLowerCase());
      } catch {
        grokEntries = [];
      }
    }
  }

  for (const [id, info] of catalog.entries()) {
    if (detected.has(id)) continue;
    if (shouldScan('claude')) {
      const primaryState = claudeRootStates[0];
      const explicitlyDisabledInPrimary = Boolean(
        primaryState &&
        primaryState.root === claudeRoot &&
        primaryState.enabled &&
        primaryState.enabled[`${id}@${id}`] === false
      );
      if (!explicitlyDisabledInPrimary) {
        let foundInClaude = false;
        for (const state of claudeRootStates) {
          if (state.enabled && state.enabled[`${id}@${id}`] === true) {
            foundInClaude = true;
            break;
          }
          if (
            isRealDirNoSymlink(path.join(state.root, 'plugins', 'marketplaces', id)) ||
            isRealDirNoSymlink(path.join(state.root, 'plugins', 'cache', id))
          ) {
            if (!state.enabled || state.enabled[`${id}@${id}`] !== false) {
              foundInClaude = true;
              break;
            }
          }
        }
        if (foundInClaude) {
          detected.add(id);
          continue;
        }
      }
    }
    if (shouldScan('codex') && fs.existsSync(path.join(codexRoot, 'plugins', 'cache', id))) {
      detected.add(id);
      continue;
    }
    if (
      shouldScan('copilot') &&
      (fs.existsSync(path.join(copilotRoot, 'plugins', id)) ||
        fs.existsSync(path.join(copilotRoot, 'skills', id)) ||
        fs.existsSync(path.join(copilotRoot, 'agents', `${id}.md`)) ||
        fs.existsSync(path.join(copilotRoot, 'agents', `${id}.agent.md`)))
    ) {
      detected.add(id);
      continue;
    }
    if (shouldScan('antigravity') && fs.existsSync(path.join(home, '.gemini', 'config', 'plugins', id))) {
      detected.add(id);
      continue;
    }
    if (shouldScan('gemini') && fs.existsSync(path.join(home, '.gemini', 'extensions', id))) {
      detected.add(id);
      continue;
    }
    // Cursor IDE / CLI (.cursor/plugins/<id> & .cursor/skills/<id>)
    if (
      shouldScan('cursor') &&
      (fs.existsSync(path.join(cursorRoot, 'plugins', id)) ||
        fs.existsSync(path.join(cursorRoot, 'skills', id)))
    ) {
      detected.add(id);
      continue;
    }
    if (
      shouldScan('pi') &&
      (fs.existsSync(path.join(piExtDir, id)) ||
        fs.existsSync(path.join(piExtDir, `${id}.ts`)) ||
        fs.existsSync(path.join(piExtDir, `${id}.js`)) ||
        fs.existsSync(path.join(piExtDir, `${id}.mjs`)) ||
        fs.existsSync(path.join(piSkillsDir, id)) ||
        fs.existsSync(path.join(ompExtDir, id)))
    ) {
      detected.add(id);
      continue;
    }
    if (
      shouldScan('opencode') &&
      (fs.existsSync(path.join(openCodeXdgPlugins, `${id}.mjs`)) ||
        fs.existsSync(path.join(openCodeHomePlugins, `${id}.mjs`)))
    ) {
      detected.add(id);
      continue;
    }
    if (
      shouldScan('grok') &&
      (fs.existsSync(path.join(grokRoot, 'plugins', id)) ||
        (grokEntries && grokEntries.some((entry) => entry === id || entry.startsWith(`${id}-`))))
    ) {
      detected.add(id);
      continue;
    }
    if (cwd && info.storeFile && fs.existsSync(path.join(cwd, info.storeFile))) {
      detected.add(id);
    }
  }

  const orderedPeers = Array.from(detected)
    .map((id) => catalog.get(id))
    .filter(Boolean)
    .sort(comparePersonaOrder);

  const installedPeers = orderedPeers.map((p) => p.id);
  const leaderId = installedPeers[0] || normalizedSelf;
  const isEnsemble = installedPeers.length >= 2;
  const isEnsembleLeader = leaderId === normalizedSelf;

  return {
    selfId: normalizedSelf,
    installedPeers,
    isEnsemble,
    isEnsembleLeader,
    leaderId,
  };
}

function formatEnsembleRules(rawRulesText, ensembleInfo) {
  const text = String(rawRulesText || '');
  if (!ensembleInfo || !ensembleInfo.isEnsemble) {
    return text;
  }

  const adapted = text.replace(
    /End every reply with ([^.\n]+)\./i,
    'When acting as the lead specialist for this domain (or when invoked directly via its slash command / subagent), end your reply with $1.'
  );

  if (ensembleInfo.isEnsembleLeader) {
    const header =
      `[Crew Ensemble Active: ${ensembleInfo.installedPeers.join(' -> ')}]\n` +
      'Multiple Crew Universe personas are active in unison on this harness. Apply each active persona\'s 3 Gates to its domain ' +
      '(HeadHoncho for governance/charter, RainMaker for scope/cutline/ROI, PropellerHead for DAG decomposition & root-cause invariants, ' +
      'NeckBeard for Safe/Fast@Load/Done implementation, Hipster for <5s UX/DX & live-glass verification, EdgeLord for red-team & chaos testing, ' +
      'InfraSmith for cloud/SRE/FinOps, StoryTeller for positioning/proof, CloutChaser for social/community voice, ' +
      'UserChamp for customer support/repro/living KB/churn prevention, RedLine for legal/privacy/policy readiness, ' +
      'MeasureUp for analytics/unit economics, DealMaker for sales/ICP qualification, plus any registered DomainCraft specialists). ' +
      'Use the 3-line footer of the persona owning the primary task domain rather than stacking competing footers on one reply.\n\n';
    return header + adapted;
  }

  return adapted;
}

module.exports = {
  CORE_UNIVERSAL_PRIORITIES,
  CORE_UNIVERSAL_IDS,
  CREW_PIPELINE_ORDER,
  CREW_STORE_FILES,
  CORE_PRIORITY_MIN,
  CORE_PRIORITY_MAX,
  DOMAINCRAFT_PRIORITY_MIN,
  MAX_DESCRIPTOR_BYTES,
  PERSONA_ID_RE,
  RESERVED_PERSONA_IDS,
  getHomeDir,
  getCrewConfigDir,
  clampPipelinePriority,
  comparePersonaOrder,
  validatePersonaDescriptorFile,
  loadDynamicPersonaRegistry,
  getCrewStoreFiles,
  getDynamicSiblingStoreMap,
  SUPPORTED_ENSEMBLE_HARNESSES,
  resolveClaudeConfigRoots,
  detectHarness,
  detectCrewEnsemble,
  formatEnsembleRules,
};
