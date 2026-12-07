'use strict';
// Unified `$CREW_CONFIG_DIR` (`~/.config/crew`) 3-Tier Memory & Self-Improvement Engine
// for UserChamp (Rescue Ray / Rae) (`hooks/memory.js`).
//
// Enforces:
//   - Canonical `$CREW_CONFIG_DIR` layout (never ~/.config/userchamp/, never inside .userchamp.json)
//   - Hard Compliance Compartment Wall (`commercial` vs `cmmc` / `finsec` / `hipaa` enclaves)
//   - Anti-Memory-Poisoning Gate (`Memory Write Authority`) blocking untrusted writes to
//     `preferences` and `learned-skills`
//   - Unified Record Envelope (`< 4096` UTF-8 bytes, LF-only, zero `\r`, censored)
//   - All 4 Tier-1 buckets (`preferences`, `insights`, `learned-skills`, `dead-ends`)
//   - Tier-2 Team Shared Memory (`canon-truth.json`, `causal-graph.jsonl`)
//   - Tier-3 Training-Free GRPO passive scoring (`grpo-signals.jsonl`, clamped `[-1.0, 2.0]`)
//   - Deviation-Driven top-K memory injection (`default <= 2000` tok, hard cap `<= 2500` tok)
//   - Transparent human inspector controls (`inspect`, `pin`, `edit`, `forget`, `reset`)
//
// Zero external dependencies, Node >=18.

const fs = require('fs');
const path = require('path');
const { crewConfigDir, readRegularFileBounded, writeAtomic } = require('./lib');
const {
  SENSITIVE_TEXT,
  SAFE_SLUG_RE,
  ALLOWED_COMPARTMENTS,
  REGULATED_COMPARTMENTS,
  estimateTokens,
  scanRegulatedData,
  scrubRegulatedData,
  stripSpoofedWireTags,
} = require('./store');

const PERSONA_ID = 'userchamp';
const TIER1_BUCKETS = ['preferences', 'insights', 'learned-skills', 'dead-ends'];
const MAX_JSONL_LINE_BYTES = 4096;
const DEFAULT_INJECT_MAX_TOKENS = 2000;
const HARD_INJECT_MAX_TOKENS = 2500;
const GRPO_MIN_SCORE = -1.0;
const GRPO_MAX_SCORE = 2.0;
const DEFAULT_HALF_LIFE_DAYS = 30;

const UNTRUSTED_WRAPPER_RE = /<\/?untrusted_(?:external_human|event|cross_effort)_data\b/i;
const UNTRUSTED_SOURCES = new Set([
  'external_human',
  'external-human',
  'external',
  'untrusted',
  'event',
  'cross_effort',
  'cross-effort',
  'ticket',
  'webhook',
  'email',
  'chat',
]);

function clamp(value, min, max) {
  const num = Number(value);
  if (!Number.isFinite(num)) return min;
  return Math.min(max, Math.max(min, num));
}

function round4(value) {
  return Math.round(value * 10000) / 10000;
}

function validateSlug(slug, label = 'slug') {
  const s = String(slug || '').trim();
  if (!SAFE_SLUG_RE.test(s) || s.includes('..') || s.includes('/') || s.includes('\\') || s.includes('\0')) {
    throw new Error(`Invalid ${label} "${slug}": must match ${SAFE_SLUG_RE}`);
  }
  return s;
}

function normalizeClassification(value) {
  const v = String(value || 'commercial').trim().toLowerCase();
  if (!ALLOWED_COMPARTMENTS.includes(v)) {
    throw new Error(`Invalid classification "${value}". Allowed: ${ALLOWED_COMPARTMENTS.join(', ')}`);
  }
  return v;
}

function normalizeBucketName(bucket) {
  const b = String(bucket || '').trim().toLowerCase();
  if (b === 'pref' || b === 'prefs') return 'preferences';
  if (b === 'insight') return 'insights';
  if (b === 'learned_skills' || b === 'learnedskill' || b === 'skills' || b === 'skill') {
    return 'learned-skills';
  }
  if (b === 'dead_ends' || b === 'deadends' || b === 'deadend' || b === 'dead-end') {
    return 'dead-ends';
  }
  if (b === 'causal_graph') return 'causal-graph';
  if (b === 'grpo' || b === 'grpo_signals') return 'grpo-signals';
  if (b === 'canon_truth') return 'canon-truth';
  return b;
}

function scrubMemoryText(text, { preserveNewlines = false, maxLen = 2000 } = {}) {
  let out = String(text == null ? '' : text);
  out = out.replace(/<\/?untrusted_(?:external_human|event|cross_effort)_data\b[^<>\r\n]{0,256}>/gi, '');
  out = stripSpoofedWireTags(out);
  SENSITIVE_TEXT.lastIndex = 0;
  out = out.replace(SENSITIVE_TEXT, '[redacted]');
  SENSITIVE_TEXT.lastIndex = 0;
  out = scrubRegulatedData(out);
  out = out.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  if (!preserveNewlines) {
    out = out.replace(/\n+/g, ' ').replace(/\s{2,}/g, ' ').trim();
  } else {
    out = out.trim();
  }
  return out.slice(0, maxLen);
}

function sanitizeTags(tags) {
  if (!Array.isArray(tags)) return [];
  const seen = new Set();
  const out = [];
  for (const tag of tags) {
    const clean = scrubMemoryText(String(tag || ''), { maxLen: 48 })
      .toLowerCase()
      .replace(/[^a-z0-9._:-]+/g, '-')
      .replace(/^-+/, '')
      .replace(/(?<!-)-+$/, '')
      .slice(0, 48);
    if (clean && !seen.has(clean)) {
      seen.add(clean);
      out.push(clean);
    }
    if (out.length >= 16) break;
  }
  return out;
}

// Canonical `$CREW_CONFIG_DIR` (`~/.config/crew`) path resolution.
function resolveMemoryPaths(options = {}) {
  const opts = options || {};
  const env = opts.env || process.env;
  const crewRoot = path.resolve(crewConfigDir(env));

  const rawClassInput = opts.classification !== undefined ? opts.classification : opts.compartment;
  const rawClass = rawClassInput ? normalizeClassification(rawClassInput) : 'commercial';
  const rawEnclave = opts.enclaveId != null && String(opts.enclaveId).trim() !== ''
    ? String(opts.enclaveId).trim()
    : null;

  const isRegulated = REGULATED_COMPARTMENTS.includes(rawClass) || Boolean(rawEnclave);
  let resolvedEnclaveId = null;
  let resolvedClassification = rawClass;

  if (isRegulated) {
    resolvedEnclaveId = validateSlug(rawEnclave || rawClass, 'enclaveId');
    if (resolvedClassification === 'commercial') {
      const inferred = REGULATED_COMPARTMENTS.find(
        (c) => resolvedEnclaveId === c || resolvedEnclaveId.startsWith(`${c}-`)
      );
      resolvedClassification = inferred || 'cmmc';
    }
  }

  const resolvedTeamSlug = validateSlug(opts.teamSlug || 'default', 'teamSlug');

  if (isRegulated) {
    const enclaveRoot = path.join(crewRoot, 'enclaves', resolvedEnclaveId);
    const agentDir = path.join(enclaveRoot, 'memory', 'agents', PERSONA_ID);
    const teamDir = path.join(enclaveRoot, 'team-memory');
    const grpoSignalsFile = path.join(enclaveRoot, 'grpo-signals.jsonl');
    return {
      crewRoot,
      classification: resolvedClassification,
      compartment: resolvedClassification,
      isRegulated: true,
      enclaveId: resolvedEnclaveId,
      teamSlug: resolvedTeamSlug,
      scopeRoot: enclaveRoot,
      agentDir,
      preferencesFile: path.join(agentDir, 'preferences.jsonl'),
      insightsFile: path.join(agentDir, 'insights.jsonl'),
      learnedSkillsDir: path.join(agentDir, 'learned-skills'),
      deadEndsFile: path.join(agentDir, 'dead-ends.jsonl'),
      teamDir,
      canonTruthFile: path.join(teamDir, 'canon-truth.json'),
      causalGraphFile: path.join(teamDir, 'causal-graph.jsonl'),
      grpoSignalsFile,
      grpoFile: grpoSignalsFile,
    };
  }

  const memoryRoot = path.join(crewRoot, 'memory');
  const agentDir = path.join(memoryRoot, 'agents', PERSONA_ID);
  const teamDir = path.join(memoryRoot, 'teams', resolvedTeamSlug);
  const grpoSignalsFile = path.join(memoryRoot, 'grpo-signals.jsonl');
  return {
    crewRoot,
    classification: 'commercial',
    compartment: 'commercial',
    isRegulated: false,
    enclaveId: null,
    teamSlug: resolvedTeamSlug,
    scopeRoot: memoryRoot,
    agentDir,
    preferencesFile: path.join(agentDir, 'preferences.jsonl'),
    insightsFile: path.join(agentDir, 'insights.jsonl'),
    learnedSkillsDir: path.join(agentDir, 'learned-skills'),
    deadEndsFile: path.join(agentDir, 'dead-ends.jsonl'),
    teamDir,
    canonTruthFile: path.join(teamDir, 'canon-truth.json'),
    causalGraphFile: path.join(teamDir, 'causal-graph.jsonl'),
    grpoSignalsFile,
    grpoFile: grpoSignalsFile,
  };
}

function normalizeScopeDescriptor(scopeOrRecord) {
  if (typeof scopeOrRecord === 'string') {
    const cls = normalizeClassification(scopeOrRecord);
    return {
      classification: cls,
      enclaveId: REGULATED_COMPARTMENTS.includes(cls) ? cls : null,
      scope: REGULATED_COMPARTMENTS.includes(cls) ? 'enclave' : 'agent',
    };
  }
  const obj = scopeOrRecord && typeof scopeOrRecord === 'object' ? scopeOrRecord : {};
  const rawCls = obj.classification !== undefined ? obj.classification : obj.compartment;
  const rawEnc = obj.enclaveId != null && String(obj.enclaveId).trim() !== ''
    ? String(obj.enclaveId).trim()
    : null;
  let classification = rawCls ? normalizeClassification(rawCls) : 'commercial';
  if (classification === 'commercial' && rawEnc) {
    const inferred = REGULATED_COMPARTMENTS.find((c) => rawEnc === c || rawEnc.startsWith(`${c}-`));
    classification = inferred || 'cmmc';
  }
  const enclaveId = REGULATED_COMPARTMENTS.includes(classification)
    ? (rawEnc || classification)
    : rawEnc;
  return {
    classification,
    enclaveId,
    scope: obj.scope || (enclaveId ? 'enclave' : 'agent'),
  };
}

// Hard Compliance Compartment Wall: strict 1-to-1 compartment & enclave isolation.
function canReadCompartment(activeScope, candidateRecord) {
  try {
    const active = normalizeScopeDescriptor(activeScope);
    const candidate = normalizeScopeDescriptor(candidateRecord);

    const activeIsRegulated = REGULATED_COMPARTMENTS.includes(active.classification) || Boolean(active.enclaveId);
    const candIsRegulated =
      REGULATED_COMPARTMENTS.includes(candidate.classification) ||
      Boolean(candidate.enclaveId) ||
      candidate.scope === 'enclave';

    if (!activeIsRegulated && !candIsRegulated) {
      return active.classification === 'commercial' && candidate.classification === 'commercial';
    }
    if (activeIsRegulated !== candIsRegulated) {
      return false;
    }
    if (active.classification !== candidate.classification) {
      return false;
    }
    return (active.enclaveId || active.classification) === (candidate.enclaveId || candidate.classification);
  } catch {
    return false;
  }
}

function assertCompartmentBoundary(activeScope, candidateRecord) {
  if (!canReadCompartment(activeScope, candidateRecord)) {
    const a = typeof activeScope === 'string'
      ? activeScope
      : `${(activeScope && (activeScope.classification || activeScope.compartment)) || 'commercial'}${activeScope && activeScope.enclaveId ? `:${activeScope.enclaveId}` : ''}`;
    const b = typeof candidateRecord === 'string'
      ? candidateRecord
      : `${(candidateRecord && (candidateRecord.classification || candidateRecord.compartment)) || 'commercial'}${candidateRecord && candidateRecord.enclaveId ? `:${candidateRecord.enclaveId}` : ''}`;
    throw new Error(
      `Hard Compliance Compartment Wall violation: "${b}" cannot cross into "${a}" compartment boundary.`
    );
  }
  return true;
}

// Anti-Memory-Poisoning Gate (`Memory Write Authority`).
function assertMemoryWriteAuthority(bucket, provenance = {}, payload = null, opts = {}) {
  const normalizedBucket = normalizeBucketName(bucket);
  const prov = (provenance && typeof provenance === 'object')
    ? provenance
    : (typeof provenance === 'string' ? { source: provenance } : {});

  const source = String(prov.source || (payload && typeof payload === 'object' && payload.source) || '')
    .trim()
    .toLowerCase();
  const trustTier = String(prov.trustTier || (payload && typeof payload === 'object' && payload.trustTier) || '')
    .trim()
    .toLowerCase();

  const wrappedTagStr = Array.isArray(prov.wrappedTags)
    ? prov.wrappedTags.join(' ')
    : String(prov.wrappedTags || '');
  const rawText = String(prov.rawText || '');
  const payloadStr = payload == null
    ? ''
    : (typeof payload === 'string' ? payload : JSON.stringify(payload));
  const combinedText = `${wrappedTagStr}\n${rawText}\n${payloadStr}`;

  const isTier1Protected = normalizedBucket === 'preferences' || normalizedBucket === 'learned-skills';
  if (isTier1Protected) {
    if (UNTRUSTED_SOURCES.has(source) || trustTier === 'untrusted') {
      return {
        allowed: false,
        reason: `Anti-Memory-Poisoning Gate blocked: untrusted source "${source || trustTier}" cannot mutate "${normalizedBucket}".`,
      };
    }
    if (UNTRUSTED_WRAPPER_RE.test(combinedText)) {
      return {
        allowed: false,
        reason: `Anti-Memory-Poisoning Gate blocked: untrusted wrapper tag detected; external/event/cross-effort payloads cannot mutate "${normalizedBucket}".`,
      };
    }
  }

  // Enforce Compliance Compartment Wall: regulated markings/classifications cannot enter commercial paths.
  const targetClassInput = opts.classification !== undefined
    ? opts.classification
    : (opts.compartment !== undefined ? opts.compartment : prov.targetClassification);
  const targetIsCommercial =
    (!targetClassInput || String(targetClassInput).trim().toLowerCase() === 'commercial') &&
    !opts.enclaveId;

  if (targetIsCommercial) {
    const payloadClass = payload && typeof payload === 'object' && (payload.classification || payload.compartment);
    if (payloadClass && REGULATED_COMPARTMENTS.includes(String(payloadClass).trim().toLowerCase())) {
      return {
        allowed: false,
        reason: `Hard Compliance Compartment Wall blocked: regulated classification "${payloadClass}" cannot enter commercial memory.`,
      };
    }
    if (payload && typeof payload === 'object' && payload.enclaveId) {
      return {
        allowed: false,
        reason: `Hard Compliance Compartment Wall blocked: enclaveId "${payload.enclaveId}" cannot enter commercial memory.`,
      };
    }
    const regScan = scanRegulatedData(combinedText);
    if (regScan.detected) {
      return {
        allowed: false,
        reason: `Hard Compliance Compartment Wall blocked: regulated data (${regScan.domains.join(', ')}) cannot enter commercial memory.`,
      };
    }
  }

  return { allowed: true, reason: null };
}

function serializeJsonlRecord(record) {
  const clone = Object.assign({}, record);
  const fits = (obj) => {
    const s = JSON.stringify(obj);
    return !s.includes('\r') && !s.includes('\n') && Buffer.byteLength(`${s}\n`, 'utf8') < MAX_JSONL_LINE_BYTES;
  };

  if (fits(clone)) {
    return JSON.stringify(clone);
  }

  const trimFields = ['verifiedOutcome', 'action', 'hypothesis', 'context', 'reason', 'failedAction', 'value', 'summary'];
  for (const field of trimFields) {
    if (typeof clone[field] === 'string' && clone[field].length > 64) {
      const original = clone[field];
      let lo = 0;
      let hi = original.length;
      while (lo < hi) {
        const mid = Math.ceil((lo + hi) / 2);
        clone[field] = mid > 3 ? `${original.slice(0, mid - 3)}...` : original.slice(0, mid);
        if (fits(clone)) {
          lo = mid;
        } else {
          hi = mid - 1;
        }
      }
      clone[field] = lo > 3 ? `${original.slice(0, lo - 3)}...` : original.slice(0, lo);
      if (fits(clone)) return JSON.stringify(clone);
    }
  }

  if (Array.isArray(clone.tags) && clone.tags.length > 4) {
    clone.tags = clone.tags.slice(0, 4);
    if (fits(clone)) return JSON.stringify(clone);
  }

  const finalLine = JSON.stringify(clone);
  const byteLen = Buffer.byteLength(`${finalLine}\n`, 'utf8');
  if (finalLine.includes('\r') || finalLine.includes('\n') || byteLen >= MAX_JSONL_LINE_BYTES) {
    throw new Error(`Memory record "${clone.id}" exceeds strict < ${MAX_JSONL_LINE_BYTES}-byte LF-only limit (${byteLen} bytes)`);
  }
  return finalLine;
}

function appendJsonlLineSafe(filePath, line) {
  if (line.includes('\r') || line.includes('\n')) {
    throw new Error('JSONL line must be single-line LF-only with zero CR');
  }
  const payload = `${line}\n`;
  const byteLen = Buffer.byteLength(payload, 'utf8');
  if (byteLen >= MAX_JSONL_LINE_BYTES) {
    throw new Error(`JSONL line size ${byteLen} bytes violates strict < ${MAX_JSONL_LINE_BYTES}-byte cap`);
  }
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
  fs.appendFileSync(filePath, payload, { encoding: 'utf8', mode: 0o600 });
}

function readJsonlRaw(filePath) {
  if (!fs.existsSync(filePath)) return [];
  const records = [];
  try {
    const raw = readRegularFileBounded(filePath);
    for (const line of raw.split('\n')) {
      const t = line.trim();
      if (!t.startsWith('{')) continue;
      try {
        const parsed = JSON.parse(t);
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          records.push(parsed);
        }
      } catch {
        // Defensively skip malformed JSONL line
      }
    }
  } catch {
    // Unreadable file
  }
  return records;
}

function writeJsonlAtomic(filePath, records) {
  const lines = records.map((rec) => serializeJsonlRecord(rec));
  const payload = lines.length > 0 ? `${lines.join('\n')}\n` : '';
  writeAtomic(filePath, payload);
}

function bucketFilePath(bucket, paths) {
  const b = normalizeBucketName(bucket);
  if (b === 'preferences') return paths.preferencesFile;
  if (b === 'insights') return paths.insightsFile;
  if (b === 'dead-ends') return paths.deadEndsFile;
  if (b === 'causal-graph') return paths.causalGraphFile;
  if (b === 'grpo-signals') return paths.grpoSignalsFile;
  throw new Error(`Unsupported JSONL bucket "${bucket}"`);
}

function defaultIdPrefix(bucket) {
  const b = normalizeBucketName(bucket);
  if (b === 'preferences') return 'uc-pref';
  if (b === 'insights') return 'uc-ins';
  if (b === 'dead-ends') return 'uc-de';
  if (b === 'causal-graph') return 'uc-edge';
  if (b === 'grpo-signals') return 'uc-grpo';
  return 'uc-mem';
}

function buildUnifiedRecord(bucket, input, paths, existingCount = 0) {
  const normalizedBucket = normalizeBucketName(bucket);
  const rec = typeof input === 'string' ? { summary: input } : Object.assign({}, input || {});
  const nowIso = new Date().toISOString();

  const classification = rec.classification
    ? normalizeClassification(rec.classification)
    : paths.classification;
  const enclaveId = rec.enclaveId !== undefined ? rec.enclaveId : paths.enclaveId;

  assertCompartmentBoundary(
    { classification: paths.classification, enclaveId: paths.enclaveId },
    { classification, enclaveId }
  );

  const id = scrubMemoryText(
    rec.id || `${defaultIdPrefix(normalizedBucket)}-${String(existingCount + 1).padStart(2, '0')}-${Date.now().toString(36).slice(-4)}`,
    { maxLen: 64 }
  );

  const scope = rec.scope || (
    paths.isRegulated
      ? 'enclave'
      : (normalizedBucket === 'causal-graph' ? 'team' : 'agent')
  );

  const trustTier = scrubMemoryText(rec.trustTier || 'verified_human', { maxLen: 32 }).toLowerCase() || 'verified_human';
  const confidence = round4(clamp(rec.confidence !== undefined ? rec.confidence : 0.85, 0, 1));
  const grpoScore = round4(clamp(rec.grpoScore !== undefined ? rec.grpoScore : 0.0, GRPO_MIN_SCORE, GRPO_MAX_SCORE));
  const supersedes = rec.supersedes ? scrubMemoryText(String(rec.supersedes), { maxLen: 64 }) : null;
  const createdAtIso = rec.createdAtIso ? String(rec.createdAtIso).trim() : nowIso;
  const lastConfirmedIso = rec.lastConfirmedIso ? String(rec.lastConfirmedIso).trim() : nowIso;
  const summary = scrubMemoryText(rec.summary || rec.title || rec.value || rec.reason || '', { maxLen: 1500 });
  const tags = sanitizeTags(rec.tags);
  const pinned = Boolean(rec.pinned);

  const envelope = {
    id,
    personaId: PERSONA_ID,
    bucket: normalizedBucket,
    scope,
    trustTier,
    classification,
    confidence,
    grpoScore,
    supersedes,
    createdAtIso,
    lastConfirmedIso,
    summary,
    tags,
    pinned,
  };

  if (paths.isRegulated || enclaveId) {
    envelope.enclaveId = paths.enclaveId || enclaveId;
  }

  return envelope;
}

// Smooth exponential staleness decay for unpinned preferences; pinned entries never decay.
function applyStalenessDecay(entry, nowMs = Date.now()) {
  const baseConfidence = clamp(entry && entry.confidence !== undefined ? entry.confidence : 0.85, 0, 1);
  if (entry && entry.pinned === true) {
    return round4(baseConfidence);
  }
  const halfLifeDays = Number(entry && entry.halfLifeDays) > 0
    ? Number(entry.halfLifeDays)
    : DEFAULT_HALF_LIFE_DAYS;
  const tsStr = entry && (entry.lastConfirmedIso || entry.createdAtIso);
  const ts = tsStr ? Date.parse(tsStr) : nowMs;
  if (!Number.isFinite(ts) || nowMs <= ts) {
    return round4(baseConfidence);
  }
  const elapsedDays = (nowMs - ts) / (24 * 60 * 60 * 1000);
  const decayed = baseConfidence * Math.pow(0.5, elapsedDays / halfLifeDays);
  return round4(clamp(decayed, 0.05, baseConfidence));
}

function readBucket(bucket, opts = {}) {
  const normalizedBucket = normalizeBucketName(bucket);
  if (normalizedBucket === 'learned-skills') {
    return readLearnedSkills(opts);
  }
  const paths = resolveMemoryPaths(opts);
  const filePath = bucketFilePath(normalizedBucket, paths);
  const raw = readJsonlRaw(filePath);
  return raw.filter((rec) =>
    canReadCompartment(
      { classification: paths.classification, enclaveId: paths.enclaveId },
      rec
    )
  );
}

function readPreferences(opts = {}) {
  const nowMs = opts.nowMs !== undefined ? opts.nowMs : Date.now();
  return readBucket('preferences', opts).map((entry) =>
    Object.assign({}, entry, { effectiveConfidence: applyStalenessDecay(entry, nowMs) })
  );
}

function writePreference(prefInput, provenance = { source: 'verified_human', trustTier: 'verified_human' }, opts = {}) {
  const gate = assertMemoryWriteAuthority('preferences', provenance, prefInput, opts);
  if (!gate.allowed) {
    throw new Error(gate.reason);
  }
  const paths = resolveMemoryPaths(opts);
  const existing = readBucket('preferences', opts);
  const input = typeof prefInput === 'string' ? { summary: prefInput } : Object.assign({}, prefInput || {});
  const envelope = buildUnifiedRecord('preferences', input, paths, existing.length);
  envelope.key = scrubMemoryText(input.key || envelope.id, { maxLen: 80 });
  envelope.value = scrubMemoryText(input.value || envelope.summary, { maxLen: 400 });
  envelope.halfLifeDays = Number(input.halfLifeDays) > 0 ? Number(input.halfLifeDays) : DEFAULT_HALF_LIFE_DAYS;
  if (!envelope.summary) envelope.summary = `${envelope.key}: ${envelope.value}`.slice(0, 400);

  const matchIdx = existing.findIndex((e) => e.id === envelope.id || (input.key && e.key === envelope.key));
  if (matchIdx >= 0) {
    const prev = existing[matchIdx];
    const merged = Object.assign({}, prev, envelope, {
      id: prev.id,
      createdAtIso: prev.createdAtIso || envelope.createdAtIso,
      pinned: input.pinned !== undefined ? Boolean(input.pinned) : Boolean(prev.pinned),
      grpoScore: input.grpoScore !== undefined ? envelope.grpoScore : (Number(prev.grpoScore) || 0),
    });
    const next = existing.slice();
    next[matchIdx] = merged;
    writeJsonlAtomic(paths.preferencesFile, next);
    return merged;
  }

  appendJsonlLineSafe(paths.preferencesFile, serializeJsonlRecord(envelope));
  return envelope;
}

function readInsights(opts = {}) {
  const all = readBucket('insights', opts);
  const supersededIds = new Set(all.map((i) => i.supersedes).filter(Boolean));
  const mapped = all.map((entry) =>
    Object.assign({}, entry, {
      superseded: supersededIds.has(entry.id),
      active: !supersededIds.has(entry.id),
    })
  );
  if (opts.includeSuperseded === true) return mapped;
  return mapped.filter((e) => e.active);
}

function writeInsight(insightInput, provenance = { source: 'verified_code', trustTier: 'verified_code' }, opts = {}) {
  const gate = assertMemoryWriteAuthority('insights', provenance, insightInput, opts);
  if (!gate.allowed) {
    throw new Error(gate.reason);
  }
  const paths = resolveMemoryPaths(opts);
  const existing = readBucket('insights', opts);
  const input = typeof insightInput === 'string' ? { summary: insightInput } : Object.assign({}, insightInput || {});
  const envelope = buildUnifiedRecord('insights', input, paths, existing.length);
  envelope.context = scrubMemoryText(input.context || '', { maxLen: 400 });
  envelope.hypothesis = scrubMemoryText(input.hypothesis || '', { maxLen: 400 });
  envelope.action = scrubMemoryText(input.action || '', { maxLen: 400 });
  envelope.verifiedOutcome = scrubMemoryText(input.verifiedOutcome || '', { maxLen: 400 });
  if (!envelope.summary) {
    envelope.summary = scrubMemoryText(
      [envelope.context, envelope.action, envelope.verifiedOutcome].filter(Boolean).join(' -> '),
      { maxLen: 400 }
    );
  }

  appendJsonlLineSafe(paths.insightsFile, serializeJsonlRecord(envelope));
  return envelope;
}

function parseFrontmatterMd(rawText, slug, filePath) {
  const normalized = String(rawText || '').replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  const match = normalized.match(/^---\n([\s\S]{0,16384}?)\n---\n?([\s\S]*)$/);
  const meta = {};
  let body = normalized.trim();
  if (match) {
    for (const line of match[1].split('\n')) {
      const kv = line.match(/^([A-Za-z0-9_-]+):\s*(.*)$/);
      if (!kv) continue;
      const key = kv[1].trim();
      const val = kv[2].trim();
      if (val === 'true') meta[key] = true;
      else if (val === 'false') meta[key] = false;
      else if (val === 'null' || val === '') meta[key] = null;
      else if (val.startsWith('[') && val.endsWith(']')) {
        meta[key] = val
          .slice(1, -1)
          .split(',')
          .map((s) => s.trim().replace(/^["']|["']$/g, ''))
          .filter(Boolean);
      } else if (/^-?\d+(?:\.\d+)?$/.test(val)) {
        meta[key] = Number(val);
      } else {
        meta[key] = val.replace(/^["']|["']$/g, '');
      }
    }
    body = match[2].trim();
  }

  const headingMatch = body.match(/^#\s+(.+)$/m);
  const title = meta.title || (headingMatch ? headingMatch[1].trim() : slug);
  const firstLine = body.split('\n').map((l) => l.trim()).find((l) => l && !l.startsWith('#'));

  return {
    id: meta.id || slug,
    slug,
    personaId: PERSONA_ID,
    bucket: 'learned-skills',
    scope: meta.scope || (meta.enclaveId ? 'enclave' : 'agent'),
    trustTier: meta.trustTier || 'verified_human',
    classification: meta.classification || 'commercial',
    enclaveId: meta.enclaveId || null,
    confidence: round4(clamp(meta.confidence !== undefined ? meta.confidence : 0.85, 0, 1)),
    grpoScore: round4(clamp(meta.grpoScore !== undefined ? meta.grpoScore : 0.0, GRPO_MIN_SCORE, GRPO_MAX_SCORE)),
    supersedes: meta.supersedes || null,
    pinned: Boolean(meta.pinned),
    createdAtIso: meta.createdAtIso || new Date(0).toISOString(),
    lastConfirmedIso: meta.lastConfirmedIso || meta.createdAtIso || new Date(0).toISOString(),
    title,
    summary: meta.summary || firstLine || title,
    tags: Array.isArray(meta.tags) ? meta.tags : [],
    body,
    filePath,
  };
}

function readLearnedSkills(opts = {}) {
  const paths = resolveMemoryPaths(opts);
  if (!fs.existsSync(paths.learnedSkillsDir)) return [];
  let files = [];
  try {
    files = fs.readdirSync(paths.learnedSkillsDir).sort();
  } catch {
    return [];
  }
  const out = [];
  for (const name of files) {
    if (!name.endsWith('.md')) continue;
    const slug = name.slice(0, -3);
    if (!SAFE_SLUG_RE.test(slug)) continue;
    const fp = path.join(paths.learnedSkillsDir, name);
    try {
      const parsed = parseFrontmatterMd(readRegularFileBounded(fp), slug, fp);
      if (canReadCompartment({ classification: paths.classification, enclaveId: paths.enclaveId }, parsed)) {
        out.push(parsed);
      }
    } catch {
      // Skip unreadable markdown skill
    }
  }
  return out;
}

function writeLearnedSkill(slug, skillInput, provenance = { source: 'verified_human', trustTier: 'verified_human' }, opts = {}) {
  const safeSlug = validateSlug(slug, 'learned-skill slug');
  const gate = assertMemoryWriteAuthority('learned-skills', provenance, skillInput, opts);
  if (!gate.allowed) {
    throw new Error(gate.reason);
  }

  const paths = resolveMemoryPaths(opts);
  const input = typeof skillInput === 'string'
    ? { body: skillInput, summary: skillInput.split('\n')[0] || safeSlug }
    : Object.assign({}, skillInput || {});

  const classification = input.classification
    ? normalizeClassification(input.classification)
    : paths.classification;
  const enclaveId = input.enclaveId !== undefined ? input.enclaveId : paths.enclaveId;
  assertCompartmentBoundary(
    { classification: paths.classification, enclaveId: paths.enclaveId },
    { classification, enclaveId }
  );

  const resolvedDir = path.resolve(paths.learnedSkillsDir);
  const targetFile = path.resolve(resolvedDir, `${safeSlug}.md`);
  if (!targetFile.startsWith(resolvedDir + path.sep)) {
    throw new Error(`Path traversal blocked for learned-skill slug "${slug}"`);
  }

  const existing = readLearnedSkills(opts).find((s) => s.slug === safeSlug);
  const nowIso = new Date().toISOString();
  const title = scrubMemoryText(input.title || (existing && existing.title) || safeSlug, { maxLen: 120 });
  const rawBody = input.body !== undefined ? input.body : (input.checklist || input.summary || '');
  const body = scrubMemoryText(rawBody, { preserveNewlines: true, maxLen: 3000 });
  const summary = scrubMemoryText(
    input.summary || body.split('\n').find((l) => l.trim() && !l.trim().startsWith('#')) || title,
    { maxLen: 280 }
  );
  const tags = sanitizeTags(input.tags !== undefined ? input.tags : (existing && existing.tags) || []);
  const confidence = round4(
    clamp(input.confidence !== undefined ? input.confidence : (existing ? existing.confidence : 0.85), 0, 1)
  );
  const grpoScore = round4(
    clamp(
      input.grpoScore !== undefined ? input.grpoScore : (existing ? existing.grpoScore : 0.0),
      GRPO_MIN_SCORE,
      GRPO_MAX_SCORE
    )
  );
  const pinned = input.pinned !== undefined ? Boolean(input.pinned) : Boolean(existing && existing.pinned);
  const supersedes = input.supersedes !== undefined
    ? (input.supersedes ? scrubMemoryText(String(input.supersedes), { maxLen: 64 }) : null)
    : (existing && existing.supersedes) || null;
  const trustTier = scrubMemoryText(input.trustTier || (existing && existing.trustTier) || 'verified_human', { maxLen: 32 }).toLowerCase();
  const createdAtIso = (existing && existing.createdAtIso) || input.createdAtIso || nowIso;
  const lastConfirmedIso = input.lastConfirmedIso || nowIso;
  const scope = paths.isRegulated ? 'enclave' : 'agent';

  const bodySection = body.startsWith('#') ? body : `# ${title}\n\n${body}`;
  const md = [
    '---',
    `id: ${safeSlug}`,
    `slug: ${safeSlug}`,
    `personaId: ${PERSONA_ID}`,
    'bucket: learned-skills',
    `scope: ${scope}`,
    `trustTier: ${trustTier}`,
    `classification: ${classification}`,
    `enclaveId: ${paths.enclaveId || 'null'}`,
    `confidence: ${confidence}`,
    `grpoScore: ${grpoScore}`,
    `supersedes: ${supersedes || 'null'}`,
    `pinned: ${pinned}`,
    `createdAtIso: ${createdAtIso}`,
    `lastConfirmedIso: ${lastConfirmedIso}`,
    `summary: "${summary.replace(/"/g, '\\"')}"`,
    `tags: [${tags.join(', ')}]`,
    '---',
    '',
    bodySection,
    '',
  ].join('\n');

  writeAtomic(targetFile, md);
  return parseFrontmatterMd(md, safeSlug, targetFile);
}

function readDeadEnds(opts = {}) {
  return readBucket('dead-ends', opts).map((entry) =>
    Object.assign({}, entry, {
      hits: Math.max(1, Math.floor(Number(entry.hits) || 1)),
      repeatedFailure: Math.max(1, Math.floor(Number(entry.hits) || 1)) >= 2,
    })
  );
}

function recordDeadEnd(deadEndInput, provenance = { source: 'verified_code', trustTier: 'verified_code' }, opts = {}) {
  const gate = assertMemoryWriteAuthority('dead-ends', provenance, deadEndInput, opts);
  if (!gate.allowed) {
    throw new Error(gate.reason);
  }
  const paths = resolveMemoryPaths(opts);
  const existing = readBucket('dead-ends', opts);
  const input = typeof deadEndInput === 'string' ? { signature: deadEndInput, summary: deadEndInput } : Object.assign({}, deadEndInput || {});
  const signature = scrubMemoryText(input.signature || input.failedAction || input.summary || 'unknown-dead-end', { maxLen: 160 });
  const normSig = signature.toLowerCase();

  const matchIdx = existing.findIndex((e) => String(e.signature || '').toLowerCase() === normSig || (input.id && e.id === input.id));
  if (matchIdx >= 0) {
    const prev = existing[matchIdx];
    const nextHits = (Math.max(1, Math.floor(Number(prev.hits) || 1))) + 1;
    const updated = Object.assign({}, prev, {
      signature,
      failedAction: scrubMemoryText(input.failedAction || prev.failedAction || '', { maxLen: 300 }),
      reason: scrubMemoryText(input.reason || prev.reason || '', { maxLen: 300 }),
      hits: nextHits,
      repeatedFailure: nextHits >= 2,
      lastConfirmedIso: new Date().toISOString(),
      tags: Array.from(new Set([...(prev.tags || []), ...sanitizeTags(input.tags)])).slice(0, 16),
    });
    const next = existing.slice();
    next[matchIdx] = updated;
    writeJsonlAtomic(paths.deadEndsFile, next);
    return updated;
  }

  const envelope = buildUnifiedRecord('dead-ends', input, paths, existing.length);
  const hits = Math.max(1, Math.floor(Number(input.hits) || 1));
  envelope.signature = signature;
  envelope.failedAction = scrubMemoryText(input.failedAction || '', { maxLen: 300 });
  envelope.reason = scrubMemoryText(input.reason || '', { maxLen: 300 });
  envelope.hits = hits;
  envelope.repeatedFailure = hits >= 2;
  if (!envelope.summary) {
    envelope.summary = scrubMemoryText(`INV-15 dead-end [${signature}]: ${envelope.reason || envelope.failedAction}`, { maxLen: 300 });
  }

  appendJsonlLineSafe(paths.deadEndsFile, serializeJsonlRecord(envelope));
  return envelope;
}

// Tier-2 Team Shared Memory & Causal Graph.
function readTeamMemory(opts = {}) {
  const paths = resolveMemoryPaths(opts);
  let canonTruth = {
    teamSlug: paths.teamSlug,
    classification: paths.classification,
    enclaveId: paths.enclaveId,
    brandVoice: '',
    supportPolicy: [],
    canonicalFacts: [],
    updatedAtIso: null,
  };
  if (fs.existsSync(paths.canonTruthFile)) {
    try {
      const parsed = JSON.parse(readRegularFileBounded(paths.canonTruthFile));
      if (
        parsed &&
        typeof parsed === 'object' &&
        !Array.isArray(parsed) &&
        canReadCompartment({ classification: paths.classification, enclaveId: paths.enclaveId }, parsed)
      ) {
        canonTruth = Object.assign(canonTruth, parsed);
      }
    } catch {
      // Ignore malformed canon-truth.json
    }
  }
  const causalGraph = readBucket('causal-graph', opts);
  return {
    teamSlug: paths.teamSlug,
    classification: paths.classification,
    enclaveId: paths.enclaveId,
    canonTruth,
    causalGraph,
  };
}

function writeTeamCanonTruth(patch = {}, opts = {}) {
  const gate = assertMemoryWriteAuthority('canon-truth', { source: 'verified_human' }, patch, opts);
  if (!gate.allowed) {
    throw new Error(gate.reason);
  }
  const paths = resolveMemoryPaths(opts);
  const current = readTeamMemory(opts).canonTruth;
  const cleanList = (arr) =>
    Array.isArray(arr)
      ? arr.map((x) => scrubMemoryText(String(x || ''), { maxLen: 240 })).filter(Boolean).slice(0, 32)
      : [];

  const next = {
    teamSlug: paths.teamSlug,
    classification: paths.classification,
    enclaveId: paths.enclaveId,
    brandVoice: patch.brandVoice !== undefined
      ? scrubMemoryText(String(patch.brandVoice), { maxLen: 320 })
      : current.brandVoice,
    supportPolicy: patch.supportPolicy !== undefined ? cleanList(patch.supportPolicy) : current.supportPolicy,
    canonicalFacts: patch.canonicalFacts !== undefined ? cleanList(patch.canonicalFacts) : current.canonicalFacts,
    updatedAtIso: new Date().toISOString(),
  };

  writeAtomic(paths.canonTruthFile, JSON.stringify(next, null, 2) + '\n');
  return next;
}

function appendCausalGraphEdge(edgeInput = {}, opts = {}) {
  const gate = assertMemoryWriteAuthority('causal-graph', { source: 'crew_peer' }, edgeInput, opts);
  if (!gate.allowed) {
    throw new Error(gate.reason);
  }
  const paths = resolveMemoryPaths(opts);
  const existing = readBucket('causal-graph', opts);
  const fromPersona = scrubMemoryText(String(edgeInput.fromPersona || PERSONA_ID).toLowerCase(), { maxLen: 32 }) || PERSONA_ID;
  const toPersona = scrubMemoryText(String(edgeInput.toPersona || 'propellerhead').toLowerCase(), { maxLen: 32 }) || 'propellerhead';
  const ticketId = scrubMemoryText(String(edgeInput.ticketId || ''), { maxLen: 48 });
  const invariantId = scrubMemoryText(String(edgeInput.invariantId || ''), { maxLen: 48 });
  const postmortemRequested = Boolean(edgeInput.postmortemRequested);
  const summary = scrubMemoryText(
    edgeInput.summary || `${fromPersona} -> ${toPersona}${ticketId ? ` (${ticketId})` : ''}`,
    { maxLen: 400 }
  );

  const envelope = buildUnifiedRecord(
    'causal-graph',
    Object.assign({}, edgeInput, {
      scope: paths.isRegulated ? 'enclave' : 'team',
      trustTier: edgeInput.trustTier || 'crew_peer',
      summary,
      tags: Array.isArray(edgeInput.tags) ? edgeInput.tags : [fromPersona, toPersona],
    }),
    paths,
    existing.length
  );

  envelope.fromPersona = fromPersona;
  envelope.toPersona = toPersona;
  envelope.ticketId = ticketId || null;
  envelope.postmortemRequested = postmortemRequested;
  envelope.invariantId = invariantId || null;

  appendJsonlLineSafe(paths.causalGraphFile, serializeJsonlRecord(envelope));
  return envelope;
}

// Tier-3 Training-Free GRPO Passive Scoring.
function computeGrpoDelta(signal = {}) {
  let delta = 0;
  let matched = false;

  if (signal.ticketReopened === true) {
    delta -= 0.25;
    matched = true;
  } else if (signal.ticketReopened === false || signal.resolvedWithoutReopen === true) {
    delta += 0.1;
    matched = true;
  }

  if (signal.draftEditedByHuman === 'heavy' || signal.draftEditedByHuman === true) {
    delta -= 0.15;
    matched = true;
  } else if (signal.draftEditedByHuman === 'light') {
    delta -= 0.05;
    matched = true;
  } else if (signal.draftEditedByHuman === 'none' || signal.draftEditedByHuman === false) {
    delta += 0.08;
    matched = true;
  }

  if (signal.vvAccepted === true) {
    delta += 0.18;
    matched = true;
  } else if (signal.vvAccepted === false) {
    delta -= 0.1;
    matched = true;
  }

  if (signal.edgelordSurvived === true) {
    delta += 0.15;
    matched = true;
  } else if (signal.edgelordSurvived === false) {
    delta -= 0.25;
    matched = true;
  }

  if (signal.prismRiskDelta !== undefined && Number.isFinite(Number(signal.prismRiskDelta))) {
    const p = Number(signal.prismRiskDelta);
    // Lower PRISM risk delta (negative) is good; higher risk delta (positive) penalizes score.
    delta += clamp(-p * 0.5, -0.3, 0.25);
    matched = true;
  }

  if (!matched && signal.delta !== undefined && Number.isFinite(Number(signal.delta))) {
    delta = clamp(Number(signal.delta), -0.5, 0.5);
  }

  return round4(delta);
}

function recordGrpoSignal(signal = {}, opts = {}) {
  const gate = assertMemoryWriteAuthority('grpo-signals', { source: 'passive_grpo' }, signal, opts);
  if (!gate.allowed) {
    throw new Error(gate.reason);
  }
  const paths = resolveMemoryPaths(opts);
  const existing = readBucket('grpo-signals', opts);
  const delta = computeGrpoDelta(signal);

  const envelope = buildUnifiedRecord(
    'grpo-signals',
    Object.assign({}, signal, {
      scope: paths.isRegulated ? 'enclave' : 'agent',
      trustTier: 'passive_grpo',
      summary: scrubMemoryText(
        signal.summary || `GRPO passive signal (delta=${delta >= 0 ? '+' : ''}${delta})`,
        { maxLen: 240 }
      ),
      tags: Array.isArray(signal.tags) ? signal.tags : ['grpo', 'passive'],
    }),
    paths,
    existing.length
  );

  envelope.delta = delta;
  if (signal.targetBucket) envelope.targetBucket = normalizeBucketName(signal.targetBucket);
  if (signal.targetId) envelope.targetId = scrubMemoryText(String(signal.targetId), { maxLen: 64 });
  if (signal.ticketReopened !== undefined) envelope.ticketReopened = Boolean(signal.ticketReopened);
  if (signal.draftEditedByHuman !== undefined) envelope.draftEditedByHuman = signal.draftEditedByHuman;
  if (signal.vvAccepted !== undefined) envelope.vvAccepted = Boolean(signal.vvAccepted);
  if (signal.prismRiskDelta !== undefined && Number.isFinite(Number(signal.prismRiskDelta))) {
    envelope.prismRiskDelta = Number(signal.prismRiskDelta);
  }
  if (signal.edgelordSurvived !== undefined) envelope.edgelordSurvived = Boolean(signal.edgelordSurvived);

  appendJsonlLineSafe(paths.grpoSignalsFile, serializeJsonlRecord(envelope));
  return envelope;
}

function scoreMemoryPassive(bucket, entryId, signal = {}, opts = {}) {
  const normalizedBucket = normalizeBucketName(bucket);
  const paths = resolveMemoryPaths(opts);
  const delta = computeGrpoDelta(signal);

  if (normalizedBucket === 'learned-skills') {
    const skills = readLearnedSkills(opts);
    const found = skills.find((s) => s.id === entryId || s.slug === entryId);
    if (!found) {
      return { updated: false, reason: 'not_found', bucket: normalizedBucket, id: entryId };
    }
    const previousScore = Number(found.grpoScore) || 0;
    const newScore = round4(clamp(previousScore + delta, GRPO_MIN_SCORE, GRPO_MAX_SCORE));
    writeLearnedSkill(
      found.slug,
      Object.assign({}, found, { grpoScore: newScore, lastConfirmedIso: new Date().toISOString() }),
      { source: 'passive_grpo', trustTier: found.trustTier },
      opts
    );
    const signalRecord = recordGrpoSignal(
      Object.assign({}, signal, { targetBucket: normalizedBucket, targetId: found.slug }),
      opts
    );
    return { updated: true, bucket: normalizedBucket, id: found.slug, previousScore, newScore, delta, signalRecord };
  }

  const filePath = bucketFilePath(normalizedBucket, paths);
  const records = readBucket(normalizedBucket, opts);
  const idx = records.findIndex((r) => r.id === entryId);
  if (idx < 0) {
    return { updated: false, reason: 'not_found', bucket: normalizedBucket, id: entryId };
  }

  const prev = records[idx];
  const previousScore = Number(prev.grpoScore) || 0;
  const newScore = round4(clamp(previousScore + delta, GRPO_MIN_SCORE, GRPO_MAX_SCORE));
  const updatedEntry = Object.assign({}, prev, {
    grpoScore: newScore,
    lastConfirmedIso: new Date().toISOString(),
  });
  const next = records.slice();
  next[idx] = updatedEntry;
  writeJsonlAtomic(filePath, next);

  const signalRecord = recordGrpoSignal(
    Object.assign({}, signal, { targetBucket: normalizedBucket, targetId: entryId }),
    opts
  );

  return {
    updated: true,
    bucket: normalizedBucket,
    id: entryId,
    previousScore,
    newScore,
    delta,
    entry: updatedEntry,
    signalRecord,
  };
}

// Deviation-Driven Memory Injection (`default <= 2000` tok, hard cap `<= 2500` tok).
function tokenizeQuery(queryContext) {
  const ctx = typeof queryContext === 'string' ? { text: queryContext } : (queryContext || {});
  const explicitTags = new Set(
    []
      .concat(Array.isArray(ctx.tags) ? ctx.tags : [])
      .concat(ctx.domain ? [ctx.domain] : [])
      .concat(ctx.boundary ? [ctx.boundary] : [])
      .concat(ctx.ticketCategory ? [ctx.ticketCategory] : [])
      .map((t) => String(t || '').trim().toLowerCase())
      .filter(Boolean)
  );

  const rawWords = [ctx.text, ctx.prompt, ctx.domain, ctx.boundary, ctx.failureSignature, ctx.ticketCategory]
    .filter(Boolean)
    .join(' ')
    .toLowerCase()
    .split(/[^a-z0-9._:-]+/)
    .filter((w) => w.length >= 3);

  return {
    explicitTags,
    words: new Set(rawWords),
    failureSignature: String(ctx.failureSignature || '').trim().toLowerCase(),
  };
}

function scoreEntryRelevance(entry, queryTokens, nowMs) {
  let score = 0;
  const entryTags = Array.isArray(entry.tags) ? entry.tags.map((t) => String(t).toLowerCase()) : [];

  for (const tag of entryTags) {
    if (queryTokens.explicitTags.has(tag)) score += 2.5;
    else if (queryTokens.words.has(tag)) score += 1.5;
  }

  const haystack = [
    entry.summary,
    entry.key,
    entry.value,
    entry.context,
    entry.hypothesis,
    entry.action,
    entry.signature,
    entry.title,
  ]
    .filter(Boolean)
    .join(' ')
    .toLowerCase();

  if (queryTokens.failureSignature && entry.signature) {
    const sig = String(entry.signature).toLowerCase();
    if (sig === queryTokens.failureSignature || sig.includes(queryTokens.failureSignature) || queryTokens.failureSignature.includes(sig)) {
      score += 4.0;
    }
  }

  let wordHits = 0;
  for (const w of queryTokens.words) {
    if (haystack.includes(w)) {
      wordHits++;
      if (wordHits <= 8) score += 0.6;
    }
  }

  const effectiveConfidence = entry.bucket === 'preferences'
    ? applyStalenessDecay(entry, nowMs)
    : clamp(entry.confidence !== undefined ? entry.confidence : 0.8, 0, 1);

  score += effectiveConfidence * 1.2;
  score += clamp(entry.grpoScore !== undefined ? entry.grpoScore : 0, GRPO_MIN_SCORE, GRPO_MAX_SCORE) * 0.8;
  if (entry.pinned === true) score += 2.5;
  if (entry.bucket === 'dead-ends' && Number(entry.hits) >= 2) score += 1.2;

  return round4(score);
}

function formatSingleMemoryLine(item) {
  const flags = [];
  if (item.pinned) flags.push('pinned');
  if (item.bucket === 'dead-ends' && Number(item.hits) >= 2) {
    flags.push(`INV-15 REPEAT x${item.hits}`);
  }
  const conf = item.effectiveConfidence !== undefined ? item.effectiveConfidence : item.confidence;
  const flagPrefix = flags.length > 0 ? `[${flags.join(' · ')}] ` : '';
  const summary = String(item.summary || item.title || item.signature || '').slice(0, 220);
  return `- (${item.bucket}:${item.id}) ${flagPrefix}${summary} [conf=${conf}, grpo=${item.grpoScore}]`;
}

function formatMemoryInjection(selected) {
  if (!selected || (!Array.isArray(selected.items) || selected.items.length === 0) && !selected.canonTruth) {
    return '';
  }
  const lines = [];
  const scopeLabel = selected.enclaveId
    ? `${selected.compartment} (enclave:${selected.enclaveId})`
    : (selected.compartment || 'commercial');
  lines.push(`UserChamp Memory [compartment=${scopeLabel}, items=${selected.items.length}]:`);

  if (selected.canonTruth) {
    const ct = selected.canonTruth;
    const parts = [];
    if (ct.brandVoice) parts.push(`voice="${ct.brandVoice.slice(0, 120)}"`);
    if (Array.isArray(ct.supportPolicy) && ct.supportPolicy.length > 0) {
      parts.push(`policy=${ct.supportPolicy.slice(0, 3).join('; ').slice(0, 180)}`);
    }
    if (Array.isArray(ct.canonicalFacts) && ct.canonicalFacts.length > 0) {
      parts.push(`facts=${ct.canonicalFacts.slice(0, 3).join('; ').slice(0, 180)}`);
    }
    if (parts.length > 0) {
      lines.push(`- (team:canon-truth) ${parts.join(' | ')}`);
    }
  }

  for (const item of selected.items) {
    lines.push(formatSingleMemoryLine(item));
  }

  let out = lines.join('\n');
  const maxTokens = Math.min(HARD_INJECT_MAX_TOKENS, Number(selected.maxTokens) || DEFAULT_INJECT_MAX_TOKENS);
  const maxChars = maxTokens * 4;
  if (estimateTokens(out) > maxTokens || out.length > maxChars) {
    out = out.slice(0, Math.max(0, maxChars - 3)).trimEnd() + '...';
  }
  return out;
}

function selectMemoriesForTurn(queryContext = {}, options = {}) {
  const opts = options || {};
  const nowMs = opts.nowMs !== undefined ? opts.nowMs : Date.now();
  const maxTokens = Math.min(
    HARD_INJECT_MAX_TOKENS,
    Math.max(100, Math.floor(Number(opts.maxTokens) || DEFAULT_INJECT_MAX_TOKENS))
  );
  const maxK = Math.max(1, Math.min(40, Math.floor(Number(opts.topK || opts.maxK) || 12)));
  const paths = resolveMemoryPaths(opts);

  const prefs = readPreferences(Object.assign({}, opts, { nowMs }));
  const insights = readInsights(opts); // active only (superseded insights skipped)
  const skills = readLearnedSkills(opts);
  const deadEnds = readDeadEnds(opts);
  const team = readTeamMemory(opts);

  const queryTokens = tokenizeQuery(queryContext);
  const candidates = [...prefs, ...insights, ...skills, ...deadEnds]
    .filter((entry) =>
      canReadCompartment(
        { classification: paths.classification, enclaveId: paths.enclaveId },
        entry
      )
    )
    .map((entry) =>
      Object.assign({}, entry, {
        relevanceScore: scoreEntryRelevance(entry, queryTokens, nowMs),
      })
    );

  candidates.sort((a, b) => {
    if (b.relevanceScore !== a.relevanceScore) return b.relevanceScore - a.relevanceScore;
    const tA = Date.parse(a.lastConfirmedIso || a.createdAtIso || 0) || 0;
    const tB = Date.parse(b.lastConfirmedIso || b.createdAtIso || 0) || 0;
    if (tB !== tA) return tB - tA;
    return String(a.id).localeCompare(String(b.id));
  });

  const hasCanonTruth = Boolean(
    team.canonTruth &&
      (team.canonTruth.brandVoice ||
        (team.canonTruth.supportPolicy && team.canonTruth.supportPolicy.length > 0) ||
        (team.canonTruth.canonicalFacts && team.canonTruth.canonicalFacts.length > 0))
  );

  const selectedItems = [];
  let includedCanonTruth = hasCanonTruth ? team.canonTruth : null;

  for (const cand of candidates) {
    if (selectedItems.length >= maxK) break;
    const trial = {
      compartment: paths.classification,
      enclaveId: paths.enclaveId,
      items: [...selectedItems, cand],
      canonTruth: includedCanonTruth,
      maxTokens,
    };
    const trialText = formatMemoryInjection(trial);
    if (estimateTokens(trialText) <= maxTokens && trialText.length <= maxTokens * 4) {
      selectedItems.push(cand);
    } else if (selectedItems.length === 0 && includedCanonTruth) {
      includedCanonTruth = null;
      const retryText = formatMemoryInjection({
        compartment: paths.classification,
        enclaveId: paths.enclaveId,
        items: [cand],
        canonTruth: null,
        maxTokens,
      });
      if (estimateTokens(retryText) <= maxTokens) {
        selectedItems.push(cand);
      }
    }
  }

  const result = {
    compartment: paths.classification,
    classification: paths.classification,
    enclaveId: paths.enclaveId,
    items: selectedItems,
    canonTruth: includedCanonTruth,
    maxTokens,
    droppedCount: Math.max(0, candidates.length - selectedItems.length),
  };
  const formatted = formatMemoryInjection(result);
  result.formatted = formatted;
  result.estimatedTokens = estimateTokens(formatted);
  return result;
}

// Transparent Human Control Inspector API (`inspect`, `pin`, `edit`, `forget`, `reset`).
function inspectMemory(opts = {}) {
  const paths = resolveMemoryPaths(opts);
  const preferences = readPreferences(opts);
  const insightsAll = readInsights(Object.assign({}, opts, { includeSuperseded: true }));
  const learnedSkills = readLearnedSkills(opts);
  const deadEnds = readDeadEnds(opts);
  const team = readTeamMemory(opts);
  const grpoSignals = readBucket('grpo-signals', opts);

  const activeInsights = insightsAll.filter((i) => i.active);
  const repeatedDeadEnds = deadEnds.filter((d) => d.repeatedFailure);
  const scopeLabel = paths.enclaveId
    ? `${paths.classification} (enclave:${paths.enclaveId})`
    : paths.classification;

  const reportLines = [
    `UserChamp 3-Tier Memory [compartment=${scopeLabel}, root=${paths.isRegulated ? `enclaves/${paths.enclaveId}` : 'memory'}]:`,
    `- preferences: ${preferences.length} (${preferences.filter((p) => p.pinned).length} pinned)`,
    `- insights: ${activeInsights.length} active / ${insightsAll.length} total`,
    `- learned-skills: ${learnedSkills.length} (${learnedSkills.filter((s) => s.pinned).length} pinned)`,
    `- dead-ends: ${deadEnds.length} (${repeatedDeadEnds.length} repeated INV-15)`,
    `- team causal-graph: ${team.causalGraph.length} edge(s) · grpo-signals: ${grpoSignals.length}`,
  ];

  return {
    compartment: paths.classification,
    classification: paths.classification,
    enclaveId: paths.enclaveId,
    teamSlug: paths.teamSlug,
    paths,
    buckets: {
      preferences,
      insights: insightsAll,
      'learned-skills': learnedSkills,
      'dead-ends': deadEnds,
    },
    team,
    grpoSignals,
    counts: {
      preferences: preferences.length,
      insightsActive: activeInsights.length,
      insightsTotal: insightsAll.length,
      learnedSkills: learnedSkills.length,
      deadEnds: deadEnds.length,
      repeatedDeadEnds: repeatedDeadEnds.length,
      causalGraphEdges: team.causalGraph.length,
      grpoSignals: grpoSignals.length,
    },
    report: reportLines.join('\n'),
  };
}

function pinMemory(bucket, id, pinned = true, opts = {}) {
  const normalizedBucket = normalizeBucketName(bucket);
  const paths = resolveMemoryPaths(opts);

  if (normalizedBucket === 'learned-skills') {
    const skills = readLearnedSkills(opts);
    const found = skills.find((s) => s.id === id || s.slug === id);
    if (!found) return { updated: false, reason: 'not_found', bucket: normalizedBucket, id };
    const entry = writeLearnedSkill(
      found.slug,
      Object.assign({}, found, { pinned: Boolean(pinned), lastConfirmedIso: new Date().toISOString() }),
      { source: 'verified_human', trustTier: 'verified_human' },
      opts
    );
    return { updated: true, bucket: normalizedBucket, id: found.slug, entry };
  }

  const filePath = bucketFilePath(normalizedBucket, paths);
  const records = readBucket(normalizedBucket, opts);
  const idx = records.findIndex((r) => r.id === id);
  if (idx < 0) return { updated: false, reason: 'not_found', bucket: normalizedBucket, id };

  const entry = Object.assign({}, records[idx], {
    pinned: Boolean(pinned),
    lastConfirmedIso: new Date().toISOString(),
  });
  const next = records.slice();
  next[idx] = entry;
  writeJsonlAtomic(filePath, next);
  return { updated: true, bucket: normalizedBucket, id, entry };
}

function editMemory(
  bucket,
  id,
  patch = {},
  provenance = { source: 'verified_human', trustTier: 'verified_human' },
  opts = {}
) {
  const normalizedBucket = normalizeBucketName(bucket);
  const patchObj = typeof patch === 'string' ? { summary: patch } : Object.assign({}, patch || {});
  const gate = assertMemoryWriteAuthority(normalizedBucket, provenance, patchObj, opts);
  if (!gate.allowed) {
    throw new Error(gate.reason);
  }

  const paths = resolveMemoryPaths(opts);

  if (normalizedBucket === 'learned-skills') {
    const skills = readLearnedSkills(opts);
    const found = skills.find((s) => s.id === id || s.slug === id);
    if (!found) return { updated: false, reason: 'not_found', bucket: normalizedBucket, id };
    const merged = Object.assign({}, found, patchObj, {
      id: found.slug,
      slug: found.slug,
      createdAtIso: found.createdAtIso,
      lastConfirmedIso: new Date().toISOString(),
    });
    const entry = writeLearnedSkill(found.slug, merged, provenance, opts);
    return { updated: true, bucket: normalizedBucket, id: found.slug, entry };
  }

  const filePath = bucketFilePath(normalizedBucket, paths);
  const records = readBucket(normalizedBucket, opts);
  const idx = records.findIndex((r) => r.id === id);
  if (idx < 0) return { updated: false, reason: 'not_found', bucket: normalizedBucket, id };

  const prev = records[idx];
  const updated = Object.assign({}, prev);
  if (patchObj.summary !== undefined) updated.summary = scrubMemoryText(patchObj.summary, { maxLen: 1500 });
  if (patchObj.value !== undefined) updated.value = scrubMemoryText(patchObj.value, { maxLen: 400 });
  if (patchObj.key !== undefined) updated.key = scrubMemoryText(patchObj.key, { maxLen: 80 });
  if (patchObj.context !== undefined) updated.context = scrubMemoryText(patchObj.context, { maxLen: 400 });
  if (patchObj.hypothesis !== undefined) updated.hypothesis = scrubMemoryText(patchObj.hypothesis, { maxLen: 400 });
  if (patchObj.action !== undefined) updated.action = scrubMemoryText(patchObj.action, { maxLen: 400 });
  if (patchObj.verifiedOutcome !== undefined) updated.verifiedOutcome = scrubMemoryText(patchObj.verifiedOutcome, { maxLen: 400 });
  if (patchObj.reason !== undefined) updated.reason = scrubMemoryText(patchObj.reason, { maxLen: 300 });
  if (patchObj.failedAction !== undefined) updated.failedAction = scrubMemoryText(patchObj.failedAction, { maxLen: 300 });
  if (patchObj.confidence !== undefined) updated.confidence = round4(clamp(patchObj.confidence, 0, 1));
  if (patchObj.pinned !== undefined) updated.pinned = Boolean(patchObj.pinned);
  if (patchObj.tags !== undefined) updated.tags = sanitizeTags(patchObj.tags);
  updated.lastConfirmedIso = new Date().toISOString();
  if (provenance && provenance.trustTier) {
    updated.trustTier = scrubMemoryText(provenance.trustTier, { maxLen: 32 }).toLowerCase();
  }

  const next = records.slice();
  next[idx] = updated;
  writeJsonlAtomic(filePath, next);
  return { updated: true, bucket: normalizedBucket, id, entry: updated };
}

function forgetMemory(bucket, id, opts = {}) {
  const normalizedBucket = normalizeBucketName(bucket);
  const paths = resolveMemoryPaths(opts);

  if (normalizedBucket === 'learned-skills') {
    const skills = readLearnedSkills(opts);
    const found = skills.find((s) => s.id === id || s.slug === id);
    if (!found) return { removed: false, reason: 'not_found', bucket: normalizedBucket, id };
    try {
      fs.unlinkSync(found.filePath);
    } catch {
      return { removed: false, reason: 'unlink_failed', bucket: normalizedBucket, id };
    }
    return { removed: true, bucket: normalizedBucket, id: found.slug };
  }

  const filePath = bucketFilePath(normalizedBucket, paths);
  const records = readBucket(normalizedBucket, opts);
  const next = records.filter((r) => r.id !== id);
  if (next.length === records.length) {
    return { removed: false, reason: 'not_found', bucket: normalizedBucket, id };
  }
  writeJsonlAtomic(filePath, next);
  return { removed: true, bucket: normalizedBucket, id };
}

function resetMemory(bucketOrAll = 'all', opts = {}) {
  const includePinned = Boolean(opts && opts.includePinned === true);
  const target = String(bucketOrAll || 'all').trim().toLowerCase();
  const paths = resolveMemoryPaths(opts);
  const targets = target === 'all' ? TIER1_BUCKETS.slice() : [normalizeBucketName(target)];

  let preservedPinnedCount = 0;
  let removedCount = 0;

  for (const b of targets) {
    if (b === 'learned-skills') {
      const skills = readLearnedSkills(opts);
      for (const s of skills) {
        if (s.pinned && !includePinned) {
          preservedPinnedCount++;
          continue;
        }
        try {
          fs.unlinkSync(s.filePath);
          removedCount++;
        } catch {
          // Ignore unlink error
        }
      }
      continue;
    }

    if (b === 'canon-truth') {
      if (fs.existsSync(paths.canonTruthFile)) {
        try {
          fs.unlinkSync(paths.canonTruthFile);
          removedCount++;
        } catch {
          // Ignore unlink error
        }
      }
      continue;
    }

    const filePath = bucketFilePath(b, paths);
    const records = readBucket(b, opts);
    if (records.length === 0) continue;
    const kept = includePinned ? [] : records.filter((r) => r.pinned === true);
    preservedPinnedCount += kept.length;
    removedCount += records.length - kept.length;
    writeJsonlAtomic(filePath, kept);
  }

  return {
    reset: true,
    bucketsAffected: targets,
    includePinned,
    preservedPinnedCount,
    removedCount,
  };
}

module.exports = {
  PERSONA_ID,
  TIER1_BUCKETS,
  ALLOWED_COMPARTMENTS,
  REGULATED_COMPARTMENTS,
  MAX_JSONL_LINE_BYTES,
  DEFAULT_INJECT_MAX_TOKENS,
  HARD_INJECT_MAX_TOKENS,
  GRPO_MIN_SCORE,
  GRPO_MAX_SCORE,
  DEFAULT_HALF_LIFE_DAYS,
  SAFE_SLUG_RE,
  validateSlug,
  normalizeClassification,
  normalizeBucketName,
  resolveMemoryPaths,
  canReadCompartment,
  assertCompartmentBoundary,
  assertMemoryWriteAuthority,
  serializeJsonlRecord,
  applyStalenessDecay,
  readBucket,
  readPreferences,
  writePreference,
  readInsights,
  writeInsight,
  readLearnedSkills,
  writeLearnedSkill,
  readDeadEnds,
  recordDeadEnd,
  readTeamMemory,
  writeTeamCanonTruth,
  appendCausalGraphEdge,
  computeGrpoDelta,
  recordGrpoSignal,
  scoreMemoryPassive,
  selectMemoriesForTurn,
  formatMemoryInjection,
  inspectMemory,
  pinMemory,
  editMemory,
  forgetMemory,
  resetMemory,
};
