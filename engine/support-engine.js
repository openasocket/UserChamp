#!/usr/bin/env node
'use strict';

// UserChamp Unified Deterministic Support Engine CLI (`engine/support-engine.js`).
//
// Unites all three UserChamp Gates and supporting offline utilities behind one
// deterministic, zero-external-dependency CLI (Node >= 18):
//   - `kb-drift`         KB-vs-Code drift & INV-DC-10 copy-lock verifier (`engine/kb-drift.js`)
//   - `cluster-tickets`  PII-redacted SQLite FTS5 / BM25 ticket clustering & churn scoring (`engine/ticket-cluster.js`)
//   - `lint-reply`       Gate 1 outbound empathy, slop, copy-lock, leak & breaker linter (`engine/reply-lint.js`)
//   - `correlate-repro`  Gate 2 PII-scrubbed log/stack-trace & read-only `.ai-audit/` correlator (`engine/repro-correlator.js`)
//   - `loop-audit`       Gate 3 strictly read-only closed-loop & Crisis Circuit Breaker reconciliation
//   - `datasets`         Enclave-safe SHA-256-verified offline dataset store (`engine/datasets.js`)
//   - `mcp`              Read-only MCP connector templates, INV-16 validator & payload fencer (`engine/mcp-connectors.js`)
//   - `doctor`           Local CLI tools, `$CREW_CONFIG_DIR/datasets/`, and Crew/Foundry readiness check
//
// Hard invariants:
//   - Every `--json` stdout output passes through `formatBoundedJsonOutput(payload, { maxBytes: 8192, outPath })`
//     and NEVER exceeds 8192 UTF-8 bytes.
//   - Strictly read-only on `.userchamp.json`, `.rainmaker-inbox.jsonl`, `.ai-audit/`,
//     `.crew.json`, `.rainmaker.json`, and all sibling Crew stores in `loop-audit` and `doctor`.
//   - Zero shell interpolation (`shell: false` + `scrubChildEnv` everywhere) and symlink-safe I/O via `lib/fs-safe.js`.

const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const {
  assertNoSymlinksInAncestors,
  assertNotSymlinkIfExists,
  assertPathWithinRoot,
  isPathWithin,
  isPlainObject,
  parseJsonPlainObject,
  readRegularFileBounded,
  writeFileAtomicSafe,
} = require('../lib/fs-safe');

const {
  USERCHAMP_FILE,
  RAINMAKER_INBOX_FILE,
  INBOX_MAX_LINE_BYTES,
  DEFAULT_KB_PATHS,
  DEFAULT_OUTBOUND_TRUST_STEP,
  defaultStore,
  readStore,
  readInbox,
  evaluateCrisisCircuitBreaker,
  readVibesContext,
  readCrewPeerStores,
  checkCrewStoreJson,
  detectSparkConfig,
  sanitizeText,
  formatTicketEnvelope,
  formatPushbackEnvelope,
  isSafeRepoRelativePath,
  sharedStoreFile,
  localStoreFile,
  getProtectedStoreBasenames,
  assertSafeEngineOutputPath,
} = require('../hooks/store');

const {
  resolveEffectiveGraphOwnership,
} = require('../lib/graph-owner');
const {
  MAX_JSON_OUTPUT_BYTES,
  buildInstallPlan,
  findExecutable,
  resolveWindowsSafeInvocation,
  scrubChildEnv,
} = require('../scripts/install-tools');

const {
  runKbDrift,
  toToonKbDriftPayload,
  parseCliArgs: parseKbDriftArgs,
} = require('./kb-drift');

const {
  runTicketCluster,
  toToonTicketClusterPayload,
  parseCliArgs: parseTicketClusterArgs,
} = require('./ticket-cluster');

const {
  lintReply,
  readStdinBounded: readReplyStdinBounded,
  parseCliArgs: parseReplyLintArgs,
  MAX_INPUT_BYTES: MAX_REPLY_INPUT_BYTES,
} = require('./reply-lint');

const {
  correlateRepro,
  toToonReproPayload,
  readStdinBounded: readReproStdinBounded,
  parseCliArgs: parseReproArgs,
  MAX_LOG_BYTES: MAX_REPRO_LOG_BYTES,
} = require('./repro-correlator');

const {
  MAX_TOON_OUTPUT_BYTES,
  capToonPayload,
  resolveCliOutputFormat,
} = require('./toon-format');

const {
  getDatasetsStatus,
  isEnclaveMode,
  runDatasetsCli,
  parseCliArgs: parseDatasetsArgs,
  resolveDatasetsRoot,
} = require('./datasets');

const {
  runMcpCli,
  parseMcpArgs,
  formatMcpHelp,
} = require('./mcp-connectors');

const { crewConfigDir } = require('../hooks/lib');

const MIN_OUTPUT_BYTES = 128;
const CLI_MIN_OUTPUT_BYTES = 512;
const DEFAULT_LOOP_AUDIT_REPORT_REL_PATH = '.local/loop-audit-report.json';
const MAX_STORE_READ_BYTES = 2 * 1024 * 1024;
const MAX_INBOX_READ_BYTES = 4 * 1024 * 1024;
const MAX_KB_WALK_FILES = 500;
const MAX_KB_WALK_DEPTH = 8;

const VALID_SUBCOMMANDS = Object.freeze([
  'kb-drift',
  'cluster-tickets',
  'lint-reply',
  'correlate-repro',
  'loop-audit',
  'datasets',
  'mcp',
  'doctor',
]);

const CLOSED_TICKET_STATUSES = Object.freeze(
  new Set(['closed', 'loop_closed', 'resolved', 'done', 'fixed'])
);

const PROTECTED_STORE_BASENAMES = Object.freeze(getProtectedStoreBasenames());

const SECURITY_OR_LOSS_RE = /\b(?:security|breach|leak|data[-_ ]?loss|corruption|safe[-_ ]?gate|exfil|credential|compromise|pii)\b/i;
const OUTAGE_OR_SPIKE_RE = /\b(?:outage|downtime|service[-_ ]?down|incident|spike|503|502|500|degraded)\b/i;
const SYSTEMIC_CATEGORY_RE = /\b(?:verified[-_ ]?bug|safe[-_ ]?gate|security|outage|data[-_ ]?loss|regression|billing[-_ ]?lockout|auth[-_ ]?lockout)\b/i;

function makeEngineError(code, message) {
  const err = new Error(message);
  err.code = code;
  return err;
}

function toPosixRel(root, absPath) {
  return path.relative(root, absPath).split(path.sep).join('/');
}

/**
 * Truncates `value` so its UTF-8 byte length is strictly `<= maxBytes` without
 * splitting surrogate pairs or multi-byte UTF-8 sequences.
 */
function truncateUtf8(value, maxBytes) {
  const str = String(value == null ? '' : value);
  const limit = Math.max(0, Math.floor(Number(maxBytes) || 0));
  if (limit === 0) return '';
  if (Buffer.byteLength(str, 'utf8') <= limit) return str;

  const ellipsis = limit >= 3 ? '...' : '';
  const target = Math.max(0, limit - Buffer.byteLength(ellipsis, 'utf8'));

  let out = '';
  let used = 0;
  for (const ch of str) {
    const chBytes = Buffer.byteLength(ch, 'utf8');
    if (used + chBytes > target) break;
    out += ch;
    used += chBytes;
  }
  return out + ellipsis;
}

function assertSafeReportOutPath(outRaw, resolvedRoot, env = process.env) {
  return assertSafeEngineOutputPath(outRaw, resolvedRoot, {
    env,
    flagName: '--out',
    label: 'output path',
    invalidCode: 'ENGINE_INVALID_OUT',
    protectedCode: 'ENGINE_PROTECTED_OUT',
  });
}

function cloneJsonSafe(value) {
  try {
    return JSON.parse(JSON.stringify(value));
  } catch {
    return { ok: false, error: 'Failed to serialize payload' };
  }
}

const MAX_OBJECT_WALK_NODES = 10000;
const KB_WALK_TIMEOUT_MS = 10000;

function collectArrayRefs(rootObj, maxDepth = 3) {
  const refs = [];
  const seen = new WeakSet();
  let nodeCount = 0;
  const visit = (node, prefix, depth) => {
    if (!node || typeof node !== 'object' || depth > maxDepth) return;
    if (seen.has(node)) return;
    nodeCount += 1;
    if (nodeCount > MAX_OBJECT_WALK_NODES) return;
    seen.add(node);
    if (Array.isArray(node)) {
      refs.push({ path: prefix, arr: node });
      return;
    }
    const keys = Object.keys(node).sort();
    for (const k of keys) {
      const child = node[k];
      const nextPath = prefix ? `${prefix}.${k}` : k;
      if (Array.isArray(child)) {
        refs.push({ path: nextPath, arr: child });
      } else if (isPlainObject(child) && depth < maxDepth) {
        visit(child, nextPath, depth + 1);
      }
    }
  };
  visit(rootObj, '', 0);
  refs.sort((a, b) => a.path.localeCompare(b.path));
  return refs;
}

function shortenStringsInPlace(node, maxStrBytes, protectedKeys, depth = 0, seen = new WeakSet(), budget = { count: 0 }) {
  if (!node || typeof node !== 'object' || depth > 5) return false;
  if (seen.has(node)) return false;
  budget.count += 1;
  if (budget.count > MAX_OBJECT_WALK_NODES) return false;
  seen.add(node);
  let changed = false;
  if (Array.isArray(node)) {
    for (let i = 0; i < node.length; i++) {
      if (typeof node[i] === 'string' && Buffer.byteLength(node[i], 'utf8') > maxStrBytes) {
        node[i] = truncateUtf8(node[i], maxStrBytes);
        changed = true;
      } else if (node[i] && typeof node[i] === 'object') {
        if (shortenStringsInPlace(node[i], maxStrBytes, protectedKeys, depth + 1, seen, budget)) {
          changed = true;
        }
      }
    }
    return changed;
  }

  for (const key of Object.keys(node)) {
    if (protectedKeys.has(key)) continue;
    const val = node[key];
    if (typeof val === 'string' && Buffer.byteLength(val, 'utf8') > maxStrBytes) {
      node[key] = truncateUtf8(val, maxStrBytes);
      changed = true;
    } else if (val && typeof val === 'object') {
      if (shortenStringsInPlace(val, maxStrBytes, protectedKeys, depth + 1, seen, budget)) {
        changed = true;
      }
    }
  }
  return changed;
}

/**
 * Shared bounded JSON serializer guaranteeing stdout NEVER exceeds `maxBytes`
 * (default and hard upper ceiling: 8192 UTF-8 bytes).
 *
 * When a payload exceeds `maxBytes`, deterministically trims detail arrays
 * (longest-first with deterministic key tie-breaking), sets `truncated: true`,
 * and sets `artifactPath` whenever `outPath` (or an existing report path on
 * `payload`) is available.
 *
 * Optionally writes the full untruncated `payload` atomically when `writeOut: true`
 * and `outPath` is supplied.
 */
function formatBoundedJsonOutput(payload, options = {}) {
  const opts = isPlainObject(options) ? options : {};
  const requestedCap = Number(opts.maxBytes);
  const cap = Math.min(
    MAX_JSON_OUTPUT_BYTES,
    Math.max(MIN_OUTPUT_BYTES, Number.isFinite(requestedCap) ? Math.floor(requestedCap) : MAX_JSON_OUTPUT_BYTES)
  );

  const outPath = typeof opts.outPath === 'string' && opts.outPath.trim() ? opts.outPath.trim() : null;

  if (opts.writeOut === true && outPath) {
    const baseRoot = opts.root ? path.resolve(opts.root) : process.cwd();
    const resolvedOut = assertSafeReportOutPath(outPath, baseRoot);
    writeFileAtomicSafe(resolvedOut, `${JSON.stringify(payload, null, 2)}\n`, {
      mode: 0o600,
      label: 'support-engine output artifact',
    });
  }

  const out = isPlainObject(payload)
    ? cloneJsonSafe(payload)
    : { ok: true, value: cloneJsonSafe(payload) };

  const effectiveArtifactPath =
    outPath ||
    (typeof out.artifactPath === 'string' && out.artifactPath.trim() ? out.artifactPath.trim() : null) ||
    (typeof out.fullReportPath === 'string' && out.fullReportPath.trim() ? out.fullReportPath.trim() : null) ||
    (typeof out.fullOutputPath === 'string' && out.fullOutputPath.trim() ? out.fullOutputPath.trim() : null);

  const measure = () => Buffer.byteLength(JSON.stringify(out), 'utf8');

  // If payload already fits within cap, preserve it (attaching artifactPath if already truncated).
  if (measure() <= cap) {
    if (out.truncated === true && effectiveArtifactPath && !out.artifactPath) {
      out.artifactPath = effectiveArtifactPath;
      if (measure() > cap) {
        delete out.artifactPath;
      }
    }
    return JSON.stringify(out);
  }

  // Overflow path: mark truncated + record artifactPath before deterministic trimming.
  out.truncated = true;
  if (effectiveArtifactPath) {
    out.artifactPath = effectiveArtifactPath;
  }

  // Stage 1: Deterministically trim detail arrays via O(log N) binary search (alphabetical tie-break).
  const arrayRefs = collectArrayRefs(out, 3);
  const origArrays = arrayRefs.map((ref) => ref.arr.slice());
  const maxArrLen = Math.max(0, ...origArrays.map((a) => a.length));
  if (maxArrLen > 0 && measure() > cap) {
    const applyUniformCap = (limit) => {
      for (let i = 0; i < arrayRefs.length; i++) {
        const arr = arrayRefs[i].arr;
        const orig = origArrays[i];
        const nextLen = Math.min(orig.length, limit);
        arr.length = 0;
        for (let j = 0; j < nextLen; j++) arr.push(orig[j]);
      }
    };
    let lo = 0;
    let hi = maxArrLen;
    while (lo < hi) {
      const mid = Math.ceil((lo + hi) / 2);
      applyUniformCap(mid);
      if (measure() <= cap) lo = mid;
      else hi = mid - 1;
    }
    applyUniformCap(lo);
    if (lo < maxArrLen && measure() <= cap) {
      for (let i = 0; i < arrayRefs.length; i++) {
        if (origArrays[i].length > lo) {
          arrayRefs[i].arr.push(origArrays[i][lo]);
          if (measure() > cap) {
            arrayRefs[i].arr.pop();
          }
        }
      }
    }
  }

  if (measure() <= cap) {
    return JSON.stringify(out);
  }

  // Stage 2: Shorten long non-essential string fields progressively.
  const protectedKeys = new Set(['ok', 'command', 'truncated', 'artifactPath']);
  for (const strCap of [200, 96, 48]) {
    if (shortenStringsInPlace(out, strCap, protectedKeys)) {
      if (measure() <= cap) return JSON.stringify(out);
    }
  }

  // Stage 3: Drop optional verbose top-level sections deterministically if still over cap.
  const droppableKeys = [
    'recommendedActions',
    'warnings',
    'details',
    'crewPeers',
    'rubricSources',
    'readability',
    'vibesContext',
    'vibesCorrelation',
    'scrubbedSignals',
    'kbStatus',
    'inboxStatus',
    'storeIntegrity',
    'ollama',
    'inbox',
    'clusters',
    'findings',
    'matchedFiles',
    'errorHints',
    'recentCommits',
    'driftedFlags',
    'missingErrors',
    'staleLabels',
    'falseCertHits',
    'brokenLinks',
    'versionSkew',
    'unclosedTickets',
    'unlinkedChurnSignals',
    'datasets',
    'tools',
    'matches',
  ];
  for (const key of droppableKeys) {
    if (Object.prototype.hasOwnProperty.call(out, key)) {
      delete out[key];
      if (measure() <= cap) return JSON.stringify(out);
    }
  }

  // Stage 4: Ultimate guaranteed <= cap minimal envelope.
  const minimal = {
    ok: out.ok !== false,
    ...(typeof out.command === 'string' ? { command: truncateUtf8(out.command, 40) } : {}),
    truncated: true,
  };
  if (effectiveArtifactPath) {
    const budgetForPath = Math.max(0, cap - Buffer.byteLength(JSON.stringify({ ...minimal, artifactPath: '' }), 'utf8'));
    if (budgetForPath >= 8) {
      minimal.artifactPath = truncateUtf8(effectiveArtifactPath, budgetForPath);
    }
  }
  const minimalJson = JSON.stringify(minimal);
  if (Buffer.byteLength(minimalJson, 'utf8') <= cap) {
    return minimalJson;
  }

  return JSON.stringify({ ok: out.ok !== false, truncated: true });
}

function formatBoundedToonOutput(payload, options = {}) {
  const opts = isPlainObject(options) ? options : {};
  const requestedCap = Number(opts.maxBytes);
  const cap = Math.min(
    MAX_TOON_OUTPUT_BYTES,
    Math.max(64, Number.isFinite(requestedCap) ? Math.floor(requestedCap) : MAX_TOON_OUTPUT_BYTES - 1)
  );
  return capToonPayload(payload, cap, { minTabularRows: opts.minTabularRows ?? 1 });
}

function toToonLoopAuditPayload(payload) {
  const joinVals = (arr) => (Array.isArray(arr) ? arr.join(' ') : '');
  const unclosedTickets = Array.isArray(payload.unclosedTickets)
    ? payload.unclosedTickets.map((t) => ({
        id: t.id || '',
        severity: t.severity || '',
        category: t.category || '',
        status: t.status || '',
        reopened: Boolean(t.reopened),
        reproVerified: Boolean(t.reproVerified),
        kbUpdated: Boolean(t.kbUpdated),
        inboxProposalId: t.inboxProposalId || '',
        missingLoopClosure: Boolean(t.missingLoopClosure),
        missingActions: joinVals(t.missingActions),
        recommendedRoute: joinVals(t.recommendedRoute),
        summary: t.summary || '',
      }))
    : [];
  const orphanedInboxRefs = Array.isArray(payload.orphanedInboxRefs)
    ? payload.orphanedInboxRefs.map((r) => ({
        source: r.source || '',
        id: r.id || '',
        inboxProposalId: r.inboxProposalId || '',
      }))
    : [];
  const unlinkedChurnSignals = Array.isArray(payload.unlinkedChurnSignals)
    ? payload.unlinkedChurnSignals.map((c) => ({
        id: c.id || '',
        severity: c.severity || '',
        occurrences: Number(c.occurrences) || 0,
        theme: c.theme || '',
        inboxProposalId: c.inboxProposalId || '',
        reason: c.reason || '',
      }))
    : [];
  const warnings = Array.isArray(payload.warnings)
    ? payload.warnings.map((w) => ({
        kind: (w && w.kind) || 'warning',
        detail: (w && w.detail) || '',
      }))
    : [];

  return {
    ok: Boolean(payload.ok),
    command: payload.command || 'loop-audit',
    enclave: Boolean(payload.enclave),
    readOnly: payload.readOnly !== false,
    storePresent: Boolean(payload.storePresent),
    healthy: Boolean(payload.healthy),
    summary: payload.summary || {},
    crisisBreaker: payload.crisisBreaker || {},
    unclosedTickets,
    orphanedInboxRefs,
    unlinkedChurnSignals,
    kbStatus: payload.kbStatus || {},
    inboxStatus: payload.inboxStatus || {},
    storeIntegrity: payload.storeIntegrity || {},
    vibesContext: payload.vibesContext || {},
    ...(warnings.length > 0 ? { warnings } : {}),
    fullReportPath: payload.fullReportPath || null,
    truncated: Boolean(payload.truncated),
  };
}

// ---------------------------------------------------------------------------
// Gate 3: Strictly Read-Only Closed-Loop & Crisis Breaker Audit (`loop-audit`)
// ---------------------------------------------------------------------------

function readStoreRawSafe(resolvedRoot, env) {
  const localPath = localStoreFile(resolvedRoot, env);
  const sharedPath = sharedStoreFile(resolvedRoot);

  const inspectCandidate = (filePath, mode) => {
    let st;
    try {
      st = fs.lstatSync(filePath);
    } catch (err) {
      if (err && err.code === 'ENOENT') return { exists: false };
      return { exists: false, error: String(err.message || err) };
    }
    if (st.isSymbolicLink()) {
      return {
        exists: true,
        symlinkRejected: true,
        mode,
        error: `Anti-hijack violation: ${USERCHAMP_FILE} must not be a symlink`,
      };
    }
    if (!st.isFile()) {
      return {
        exists: true,
        mode,
        error: `${USERCHAMP_FILE} is not a regular file`,
      };
    }
    try {
      const rawText = readRegularFileBounded(filePath, {
        encoding: 'utf8',
        maxBytes: MAX_STORE_READ_BYTES,
        label: USERCHAMP_FILE,
      });
      const validationError = checkCrewStoreJson(rawText, USERCHAMP_FILE);
      let parsed = null;
      try {
        parsed = parseJsonPlainObject(rawText, USERCHAMP_FILE);
      } catch {
        parsed = null;
      }
      return {
        exists: true,
        mode,
        rawText,
        parsed,
        validationError,
      };
    } catch (err) {
      return {
        exists: true,
        mode,
        error: String(err && err.message ? err.message : err),
      };
    }
  };

  const localRes = inspectCandidate(localPath, 'local');
  if (localRes.exists && localRes.parsed && localRes.parsed.shared === false) {
    return localRes;
  }
  const sharedRes = inspectCandidate(sharedPath, 'shared');
  if (sharedRes.exists) return sharedRes;
  return localRes.exists ? localRes : { exists: false, mode: 'none', parsed: null, validationError: null };
}

function readInboxIntegritySafe(resolvedRoot) {
  const inboxPath = path.join(resolvedRoot, RAINMAKER_INBOX_FILE);
  let st;
  try {
    st = fs.lstatSync(inboxPath);
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      return {
        present: false,
        valid: true,
        validationError: null,
        symlinkRejected: false,
        oversizedLineCount: 0,
        items: [],
      };
    }
    return {
      present: false,
      valid: false,
      validationError: String(err.message || err),
      symlinkRejected: false,
      oversizedLineCount: 0,
      items: [],
    };
  }

  if (st.isSymbolicLink()) {
    return {
      present: true,
      valid: false,
      validationError: `Anti-hijack violation: ${RAINMAKER_INBOX_FILE} must not be a symlink`,
      symlinkRejected: true,
      oversizedLineCount: 0,
      items: [],
    };
  }

  if (!st.isFile()) {
    return {
      present: true,
      valid: false,
      validationError: `${RAINMAKER_INBOX_FILE} is not a regular file`,
      symlinkRejected: false,
      oversizedLineCount: 0,
      items: [],
    };
  }

  let rawText = '';
  let validationError = null;
  let oversizedLineCount = 0;
  try {
    rawText = readRegularFileBounded(inboxPath, {
      encoding: 'utf8',
      maxBytes: MAX_INBOX_READ_BYTES,
      baseDir: resolvedRoot,
      label: RAINMAKER_INBOX_FILE,
    });
    validationError = checkCrewStoreJson(rawText, RAINMAKER_INBOX_FILE);
    for (const line of rawText.split('\n')) {
      if (!line.length) continue;
      if (Buffer.byteLength(`${line}\n`, 'utf8') >= INBOX_MAX_LINE_BYTES) {
        oversizedLineCount += 1;
      }
    }
  } catch (err) {
    validationError = String(err && err.message ? err.message : err);
  }

  const items = readInbox(resolvedRoot);
  return {
    present: true,
    valid: validationError === null,
    validationError,
    symlinkRejected: false,
    oversizedLineCount,
    items,
  };
}

function countMarkdownFilesReadOnly(dirPath, resolvedRoot) {
  let count = 0;
  let capped = false;
  const visitedDirs = new Set();
  const deadlineMs = Date.now() + KB_WALK_TIMEOUT_MS;
  try {
    const rootSt = fs.lstatSync(dirPath);
    if (typeof rootSt.dev === 'number' && typeof rootSt.ino === 'number') {
      visitedDirs.add(`${rootSt.dev}:${rootSt.ino}`);
    }
  } catch {
    return { count: 0, capped: false };
  }
  const stack = [{ dir: dirPath, depth: 0 }];

  while (stack.length > 0) {
    if (Date.now() > deadlineMs) {
      capped = true;
      break;
    }
    const { dir, depth } = stack.pop();
    if (depth > MAX_KB_WALK_DEPTH) continue;
    let entries;
    try {
      entries = fs.readdirSync(dir);
    } catch {
      continue;
    }
    entries.sort();
    for (const name of entries) {
      if (name.startsWith('.')) continue;
      const full = path.join(dir, name);
      if (!isPathWithin(resolvedRoot, full)) continue;
      let st;
      try {
        st = fs.lstatSync(full);
      } catch {
        continue;
      }
      if (st.isSymbolicLink()) continue;
      if (st.isDirectory()) {
        const key =
          typeof st.dev === 'number' && typeof st.ino === 'number'
            ? `${st.dev}:${st.ino}`
            : null;
        if (key && visitedDirs.has(key)) continue;
        if (key) visitedDirs.add(key);
        stack.push({ dir: full, depth: depth + 1 });
      } else if (st.isFile() && /\.(?:md|mdx)$/i.test(name)) {
        count += 1;
        if (count >= MAX_KB_WALK_FILES) {
          capped = true;
          return { count, capped };
        }
      }
    }
  }
  return { count, capped };
}

function auditKbPathsReadOnly(resolvedRoot, configuredKbPaths, kbUpdates) {
  const pathsList = Array.isArray(configuredKbPaths) && configuredKbPaths.length > 0
    ? configuredKbPaths
    : DEFAULT_KB_PATHS.slice();

  const existingPaths = [];
  const missingPaths = [];
  const warnings = [];
  let markdownFileCount = 0;
  let walkCapped = false;

  for (const rel of pathsList) {
    if (!isSafeRepoRelativePath(rel)) {
      missingPaths.push(String(rel));
      warnings.push({ kind: 'unsafe-kb-path', path: sanitizeText(String(rel), 80) });
      continue;
    }
    let resolvedKb;
    try {
      resolvedKb = assertPathWithinRoot(resolvedRoot, rel, 'KB path');
    } catch (err) {
      missingPaths.push(rel);
      warnings.push({
        kind: 'kb-path-rejected',
        path: rel,
        detail: sanitizeText(String(err && err.message ? err.message : err), 160),
      });
      continue;
    }

    let st;
    try {
      st = fs.lstatSync(resolvedKb);
    } catch (err) {
      if (err && err.code === 'ENOENT') {
        missingPaths.push(rel);
        continue;
      }
      missingPaths.push(rel);
      warnings.push({
        kind: 'kb-path-error',
        path: rel,
        detail: sanitizeText(String(err && err.message ? err.message : err), 160),
      });
      continue;
    }

    if (st.isSymbolicLink()) {
      missingPaths.push(rel);
      warnings.push({ kind: 'kb-symlink-rejected', path: rel });
      continue;
    }

    existingPaths.push(rel);
    if (st.isFile() && /\.(?:md|mdx)$/i.test(resolvedKb)) {
      markdownFileCount += 1;
    } else if (st.isDirectory()) {
      const walked = countMarkdownFilesReadOnly(resolvedKb, resolvedRoot);
      markdownFileCount += walked.count;
      if (walked.capped) walkCapped = true;
    }
  }

  return {
    kbStatus: {
      configuredPaths: pathsList,
      existingPaths,
      missingPaths,
      markdownFileCount,
      walkCapped,
      kbUpdatesCount: Array.isArray(kbUpdates) ? kbUpdates.length : 0,
      healthy: existingPaths.length > 0 && missingPaths.length === 0,
    },
    warnings,
  };
}

function readVibesSafeReadOnly(resolvedRoot) {
  const warnings = [];
  const vibesDir = path.join(resolvedRoot, '.ai-audit');
  const annFile = path.join(vibesDir, 'annotations.jsonl');
  const incDir = path.join(vibesDir, 'incidents');

  try {
    const dirStat = assertNotSymlinkIfExists(vibesDir, '.ai-audit directory');
    if (!dirStat) {
      return {
        vibesContext: {
          present: false,
          readOnly: true,
          annotationsCount: 0,
          verifiedCount: 0,
          latestPrismRiskDelta: null,
          latestAnnotationId: null,
          incidentsCount: 0,
          elevatedRisk: false,
        },
        warnings,
      };
    }
    assertNotSymlinkIfExists(annFile, '.ai-audit/annotations.jsonl');
    assertNotSymlinkIfExists(incDir, '.ai-audit/incidents');
  } catch (err) {
    warnings.push({
      kind: 'vibes-symlink-rejected',
      detail: sanitizeText(String(err && err.message ? err.message : err), 160),
    });
    return {
      vibesContext: {
        present: false,
        readOnly: true,
        annotationsCount: 0,
        verifiedCount: 0,
        latestPrismRiskDelta: null,
        latestAnnotationId: null,
        incidentsCount: 0,
        elevatedRisk: false,
      },
      warnings,
    };
  }

  const rawVibes = readVibesContext(resolvedRoot);
  if (!rawVibes) {
    return {
      vibesContext: {
        present: false,
        readOnly: true,
        annotationsCount: 0,
        verifiedCount: 0,
        latestPrismRiskDelta: null,
        latestAnnotationId: null,
        incidentsCount: 0,
        elevatedRisk: false,
      },
      warnings,
    };
  }

  const elevatedRisk = Boolean(
    (typeof rawVibes.latestPrismRiskDelta === 'number' && rawVibes.latestPrismRiskDelta >= 0.3) ||
      (Number(rawVibes.incidentsCount) || 0) > 0
  );

  return {
    vibesContext: {
      present: true,
      readOnly: true,
      annotationsCount: rawVibes.annotationsCount || 0,
      verifiedCount: rawVibes.verifiedCount || 0,
      latestPrismRiskDelta: rawVibes.latestPrismRiskDelta,
      latestAnnotationId: rawVibes.latestAnnotationId || null,
      incidentsCount: rawVibes.incidentsCount || 0,
      elevatedRisk,
    },
    warnings,
  };
}

/**
 * Gate 3 Closed-Loop & Crisis Breaker Reconciliation (`loop-audit`).
 *
 * Strictly read-only across `.userchamp.json`, `.rainmaker-inbox.jsonl`,
 * `.ai-audit/`, and all sibling Crew stores.
 */
function runLoopAudit(options = {}) {
  const env = options.env || process.env;
  const resolvedRoot = path.resolve(options.root || process.cwd());
  assertNoSymlinksInAncestors(resolvedRoot);

  const enclave = Boolean(options.enclave) || isEnclaveMode(undefined, env);
  const maxBytes = options.maxBytes || MAX_JSON_OUTPUT_BYTES;
  const warnings = [];

  // 1. Read `.userchamp.json` strictly read-only via `hooks/store.js` `readStore` + bounded raw check
  const rawStoreInfo = readStoreRawSafe(resolvedRoot, env);
  if (rawStoreInfo.symlinkRejected) {
    warnings.push({ kind: 'store-symlink-rejected', detail: rawStoreInfo.error });
  } else if (rawStoreInfo.error) {
    warnings.push({ kind: 'store-read-warning', detail: rawStoreInfo.error });
  }

  const storeCfg = rawStoreInfo.symlinkRejected ? null : readStore(resolvedRoot, env);
  const storePresent = Boolean(storeCfg);
  const effectiveStore = storeCfg || defaultStore(env);

  const rawTicketsById = new Map();
  if (rawStoreInfo.parsed && Array.isArray(rawStoreInfo.parsed.activeTickets)) {
    for (let i = 0; i < rawStoreInfo.parsed.activeTickets.length; i++) {
      const rt = rawStoreInfo.parsed.activeTickets[i];
      if (!isPlainObject(rt)) continue;
      const tid = sanitizeText(String(rt.id || `UC-${String(i + 1).padStart(3, '0')}`), 32);
      rawTicketsById.set(tid, rt);
    }
  }
  const rawMetrics = rawStoreInfo.parsed && isPlainObject(rawStoreInfo.parsed.metrics)
    ? rawStoreInfo.parsed.metrics
    : {};

  // 2. Read `.rainmaker-inbox.jsonl` strictly read-only via `hooks/store.js` `readInbox`
  const inboxCheck = readInboxIntegritySafe(resolvedRoot);
  if (inboxCheck.symlinkRejected) {
    warnings.push({ kind: 'inbox-symlink-rejected', detail: inboxCheck.validationError });
  } else if (inboxCheck.validationError) {
    warnings.push({ kind: 'inbox-integrity-issue', detail: inboxCheck.validationError });
  }

  const inboxItems = inboxCheck.items;
  const inboxById = new Map();
  const inboxByKind = {};
  let inboxPending = 0;
  let safeGatePending = 0;

  for (const row of inboxItems) {
    if (row && typeof row.id === 'string' && row.id.trim()) {
      inboxById.set(row.id.trim(), row);
    }
    const kind = String((row && row.kind) || 'unknown').trim().toLowerCase() || 'unknown';
    inboxByKind[kind] = (inboxByKind[kind] || 0) + 1;
    const st = String((row && row.status) || 'pending').trim().toLowerCase();
    if (st === 'pending' || st === 'proposed') {
      inboxPending += 1;
      if (kind === 'safe-gate' || kind === 'security-gate' || (row && row.isSafeGateFailure === true)) {
        safeGatePending += 1;
      }
    }
  }

  // 3. Check KB path existence strictly read-only
  const kbAudit = auditKbPathsReadOnly(resolvedRoot, effectiveStore.kbPaths, effectiveStore.kbUpdates);
  for (const w of kbAudit.warnings) warnings.push(w);

  // 4. Read `.ai-audit/` strictly read-only via `readVibesContext`
  const vibesAudit = readVibesSafeReadOnly(resolvedRoot);
  for (const w of vibesAudit.warnings) warnings.push(w);

  // 5. Read sibling Crew peer stores & Spark config (strictly read-only)
  let crewPeersSummary = { activePeers: [], inboxPending, inboxTotal: inboxItems.length, spark: { present: false, path: null, mode: 'none' } };
  try {
    const peerRes = readCrewPeerStores(resolvedRoot, env);
    const spark = detectSparkConfig(resolvedRoot);
    crewPeersSummary = {
      activePeers: Object.keys(peerRes.peers || {}).sort(),
      inboxPending: peerRes.inboxPending,
      inboxTotal: peerRes.inboxTotal,
      spark,
    };
  } catch (err) {
    warnings.push({
      kind: 'crew-peers-read-warning',
      detail: sanitizeText(String(err && err.message ? err.message : err), 160),
    });
  }

  // 6. Inspect active tickets for unclosed loop gaps, reopen anomalies, and crisis signals
  const activeTickets = Array.isArray(effectiveStore.activeTickets) ? effectiveStore.activeTickets : [];
  const kbUpdatesList = Array.isArray(effectiveStore.kbUpdates) ? effectiveStore.kbUpdates : [];
  const kbUpdatesJoined = kbUpdatesList.join(' ').toLowerCase();

  const unclosedTickets = [];
  const orphanedInboxRefs = [];
  let reopenedCount = 0;
  let negativeSentimentTickets = 0;
  let securityOrDataLossTickets = 0;
  let outageTickets = 0;
  let unclosedHighSevCount = 0;

  for (const ticket of activeTickets) {
    const rawTicket = rawTicketsById.get(ticket.id) || {};
    const statusLower = String(ticket.status || 'open').trim().toLowerCase();
    const isClosed = CLOSED_TICKET_STATUSES.has(statusLower);

    const isReopened =
      /reopen/i.test(statusLower) ||
      rawTicket.reopened === true ||
      (Number.isFinite(Number(rawTicket.reopenCount)) && Number(rawTicket.reopenCount) > 0);
    if (isReopened) reopenedCount += 1;

    const isNegative =
      rawTicket.negativeSentiment === true ||
      String(rawTicket.sentiment || '').trim().toLowerCase() === 'negative' ||
      String(rawTicket.sentiment || '').trim().toLowerCase() === 'angry';
    if (isNegative) negativeSentimentTickets += 1;

    const combinedText = `${ticket.category} ${ticket.summary} ${ticket.reproRef}`;
    const isSecOrLoss =
      !isClosed &&
      (SECURITY_OR_LOSS_RE.test(combinedText) ||
        (ticket.severity === 'P0' && /\b(?:breach|leak|loss|corrupt|pii|secret|hipaa|pci|cui)\b/i.test(combinedText)));
    if (isSecOrLoss) securityOrDataLossTickets += 1;

    const isOutage = !isClosed && OUTAGE_OR_SPIKE_RE.test(combinedText);
    if (isOutage) outageTickets += 1;

    const hasInboxId = Boolean(ticket.inboxProposalId);
    const inboxProposalFound = hasInboxId && inboxById.has(ticket.inboxProposalId);
    const hasKbMention = Boolean(ticket.kbUpdated) || (ticket.id && kbUpdatesJoined.includes(ticket.id.toLowerCase()));
    const hasInboxFollowUp = inboxProposalFound;

    if (hasInboxId && !inboxProposalFound) {
      orphanedInboxRefs.push({
        source: 'ticket',
        id: ticket.id,
        inboxProposalId: ticket.inboxProposalId,
      });
    }

    if (!isClosed) {
      if (ticket.severity === 'P0' || ticket.severity === 'P1') {
        unclosedHighSevCount += 1;
      }

      const missingActions = [];
      if (!hasKbMention && !hasInboxFollowUp) {
        missingActions.push('missing_kb_and_inbox');
      } else {
        if (!hasKbMention) missingActions.push('missing_kb_update');
        if (!hasInboxFollowUp && !hasInboxId && (ticket.severity === 'P0' || ticket.severity === 'P1' || SYSTEMIC_CATEGORY_RE.test(ticket.category))) {
          missingActions.push('missing_inbox_proposal');
        }
      }
      if (hasInboxId && !inboxProposalFound) {
        missingActions.push('orphaned_inbox_ref');
      }
      if (!ticket.reproVerified && (ticket.severity === 'P0' || ticket.severity === 'P1' || ticket.category === 'verified-bug')) {
        missingActions.push('unverified_repro');
      }
      if (
        !ticket.postmortemRouted &&
        (ticket.severity === 'P0' ||
          ticket.severity === 'P1' ||
          SYSTEMIC_CATEGORY_RE.test(ticket.category))
      ) {
        missingActions.push('missing_postmortem_route');
      }

      const recommendedRoute = [];
      if (isSecOrLoss || ticket.severity === 'P0') {
        recommendedRoute.push('headhoncho', 'edgelord', 'propellerhead');
      } else if (SYSTEMIC_CATEGORY_RE.test(ticket.category) || ticket.severity === 'P1') {
        recommendedRoute.push('propellerhead', 'rainmaker');
      } else {
        recommendedRoute.push('rainmaker');
      }

      unclosedTickets.push({
        id: ticket.id,
        severity: ticket.severity,
        category: ticket.category,
        status: ticket.status,
        reopened: isReopened,
        reproVerified: ticket.reproVerified,
        kbUpdated: hasKbMention,
        inboxProposalId: ticket.inboxProposalId || null,
        inboxProposalFound,
        postmortemRouted: ticket.postmortemRouted,
        missingLoopClosure: !hasKbMention && !hasInboxFollowUp,
        missingActions,
        recommendedRoute,
        summary: ticket.summary,
      });
    }
  }

  // 7. Inspect churn signals for unlinked high/critical items and sentiment spikes
  const churnSignals = Array.isArray(effectiveStore.churnSignals) ? effectiveStore.churnSignals : [];
  const unlinkedChurnSignals = [];
  const sentimentThreshold =
    effectiveStore.crisisBreaker && Number(effectiveStore.crisisBreaker.sentimentSpikeThreshold) >= 1
      ? Number(effectiveStore.crisisBreaker.sentimentSpikeThreshold)
      : 3;
  let criticalChurnOccurrences = 0;

  for (const sig of churnSignals) {
    const hasInboxId = Boolean(sig.inboxProposalId);
    const linked = hasInboxId && inboxById.has(sig.inboxProposalId);
    if (hasInboxId && !linked) {
      orphanedInboxRefs.push({
        source: 'churnSignal',
        id: sig.id,
        inboxProposalId: sig.inboxProposalId,
      });
    }
    const isHighOrCritical = sig.severity === 'high' || sig.severity === 'critical';
    if (sig.severity === 'critical' && sig.occurrences >= sentimentThreshold) {
      criticalChurnOccurrences += sig.occurrences;
    }
    if ((isHighOrCritical || sig.occurrences >= 3) && !linked) {
      unlinkedChurnSignals.push({
        id: sig.id,
        severity: sig.severity,
        occurrences: sig.occurrences,
        theme: sig.theme,
        inboxProposalId: sig.inboxProposalId || null,
        reason: hasInboxId ? 'orphaned_inbox_ref' : 'missing_inbox_proposal',
      });
    }
  }

  // 8. Reopen-rate anomaly & Crisis Circuit Breaker evaluation via `hooks/store.js`
  const totalTickets = activeTickets.length;
  const computedReopenRate = totalTickets > 0 ? reopenedCount / totalTickets : 0;
  const explicitReopenRate =
    rawMetrics.reopenRate !== undefined && Number.isFinite(Number(rawMetrics.reopenRate))
      ? Number(rawMetrics.reopenRate)
      : null;
  const reopenRate =
    explicitReopenRate !== null ? Math.max(computedReopenRate, explicitReopenRate) : computedReopenRate;
  const reopenRateRounded = Math.round(reopenRate * 1000) / 1000;

  const reopenRateThreshold =
    effectiveStore.crisisBreaker && Number(effectiveStore.crisisBreaker.reopenRateThreshold) > 0
      ? Number(effectiveStore.crisisBreaker.reopenRateThreshold)
      : 0.2;
  const reopenAnomaly =
    reopenRate >= reopenRateThreshold &&
    (reopenedCount > 0 || (explicitReopenRate !== null && explicitReopenRate >= reopenRateThreshold));

  const explicitSentimentCount =
    rawMetrics.sentimentSpikeCount !== undefined && Number.isFinite(Number(rawMetrics.sentimentSpikeCount))
      ? Number(rawMetrics.sentimentSpikeCount)
      : 0;
  const sentimentSpikeCount = Math.max(
    negativeSentimentTickets + criticalChurnOccurrences,
    explicitSentimentCount
  );

  const securityOrDataLoss =
    securityOrDataLossTickets > 0 ||
    safeGatePending > 0 ||
    rawMetrics.securityOrDataLoss === true;
  const outageSpike =
    outageTickets >= 2 ||
    unclosedHighSevCount >= 3 ||
    rawMetrics.outageSpike === true;
  const regulatedDataDetected =
    rawMetrics.regulatedDataDetected === true ||
    Boolean(rawStoreInfo.validationError && /regulated data/i.test(rawStoreInfo.validationError)) ||
    Boolean(inboxCheck.validationError && /regulated data/i.test(inboxCheck.validationError));

  const breakerEval = evaluateCrisisCircuitBreaker(effectiveStore, {
    securityOrDataLoss,
    regulatedDataDetected,
    outageSpike,
    reopenRate,
    sentimentSpikeCount,
  });

  // 9. Build recommended `[CREW-PUSHBACK]` & `[USERCHAMP-TICKET]` actions
  const pushbacks = [];
  if (breakerEval.tripped) {
    pushbacks.push({
      type: 'CREW-PUSHBACK',
      id: 'PB-UC-LOOP-01',
      severity: 'hard-block',
      escalateTo: breakerEval.escalateTo,
      reasons: breakerEval.reasons,
      envelope: formatPushbackEnvelope({
        id: 'PB-UC-LOOP-01',
        severity: 'hard-block',
        askChallenged: 'Continuing outbound automation or closing support cycle while Crisis Circuit Breaker is active',
        why: breakerEval.reason || 'Crisis Circuit Breaker threshold exceeded during Gate 3 closed-loop audit',
        recommendedCall: 'Hold Step 1 Draft-Only, quarantine unsafe outbound replies, and resolve verified root cause with HeadHoncho and PropellerHead',
        impactDelta: 'Prevents cascading customer regression, repeat reopens, and trust-boundary exposure',
      }),
    });
  } else if (unlinkedChurnSignals.length > 0 || orphanedInboxRefs.length > 0) {
    const severity = unlinkedChurnSignals.some((c) => c.severity === 'critical') ? 'critical' : 'strategic';
    pushbacks.push({
      type: 'CREW-PUSHBACK',
      id: 'PB-UC-LOOP-02',
      severity,
      escalateTo: ['rainmaker', 'propellerhead'],
      reasons: [
        ...(unlinkedChurnSignals.length > 0
          ? [`${unlinkedChurnSignals.length} high/critical churn signal(s) lack linked .rainmaker-inbox.jsonl proposals`]
          : []),
        ...(orphanedInboxRefs.length > 0
          ? [`${orphanedInboxRefs.length} orphaned inboxProposalId reference(s) missing from .rainmaker-inbox.jsonl`]
          : []),
      ],
      envelope: formatPushbackEnvelope({
        id: 'PB-UC-LOOP-02',
        severity,
        askChallenged: 'Closing support loop without durable .rainmaker-inbox.jsonl tracking for recurring churn signals',
        why: 'Gate 3 Closed-Loop requires every verified systemic bug or churn spike to map to a valid <4096B LF inbox proposal',
        recommendedCall: 'File deduplicated repro-verified proposals to .rainmaker-inbox.jsonl and reconcile orphaned IDs before closing',
        impactDelta: 'Prevents repeat ticket reopen loops and silent churn erosion',
      }),
    });
  }

  const ticketsMissingClosure = unclosedTickets.filter((t) => t.missingLoopClosure || t.missingActions.length > 0);
  const recommendedTickets = ticketsMissingClosure.map((t) => {
    const kbAction = t.missingActions.includes('missing_kb_and_inbox')
      ? 'Update living Help Center KB and append repro-verified <4096B LF proposal to .rainmaker-inbox.jsonl'
      : t.missingActions.includes('missing_kb_update')
        ? 'Patch living Help Center KB with verified fix/workaround'
        : t.missingActions.includes('orphaned_inbox_ref')
          ? `Reconcile orphaned inboxProposalId (${t.inboxProposalId}) in .rainmaker-inbox.jsonl`
          : `Complete remaining Gate 3 follow-up: ${t.missingActions.join(', ')}`;
    return {
      type: 'USERCHAMP-TICKET',
      ticketId: t.id,
      severity: t.severity,
      missingActions: t.missingActions,
      recommendedRoute: t.recommendedRoute,
      envelope: formatTicketEnvelope({
        id: t.id,
        severity: t.severity,
        trustStep: breakerEval.effectiveStep,
        reproVerified: t.reproVerified,
        route: t.recommendedRoute,
        summary: t.summary,
        reproEvidence: t.reproVerified
          ? 'Repro verified in repository code/logs'
          : 'Pending deterministic code/log repro verification (run support-engine correlate-repro)',
        customerResolution: breakerEval.tripped
          ? 'Held in Step 1 Draft-Only while Crisis Circuit Breaker is active'
          : 'Maintain Step 1 Draft-Only until KB and Crew loop follow-up complete',
        kbAction,
      }),
    };
  });

  const storeIntegrity = {
    present: storePresent || rawStoreInfo.exists,
    mode: rawStoreInfo.mode || 'none',
    valid: !rawStoreInfo.symlinkRejected && !rawStoreInfo.error && !rawStoreInfo.validationError,
    validationError: rawStoreInfo.validationError || rawStoreInfo.error || null,
  };

  const inboxStatus = {
    present: inboxCheck.present,
    valid: inboxCheck.valid,
    validationError: inboxCheck.validationError,
    total: inboxItems.length,
    pending: inboxPending,
    safeGatePending,
    oversizedLineCount: inboxCheck.oversizedLineCount,
    byKind: inboxByKind,
  };

  const healthy =
    !breakerEval.tripped &&
    !reopenAnomaly &&
    ticketsMissingClosure.length === 0 &&
    orphanedInboxRefs.length === 0 &&
    unlinkedChurnSignals.length === 0 &&
    storeIntegrity.valid &&
    inboxStatus.valid;

  const summary = {
    totalTickets,
    unclosedCount: unclosedTickets.length,
    missingLoopClosureCount: unclosedTickets.filter((t) => t.missingLoopClosure).length,
    missingActionsTicketsCount: ticketsMissingClosure.length,
    orphanedInboxRefCount: orphanedInboxRefs.length,
    reopenedCount,
    reopenRate: reopenRateRounded,
    reopenRateThreshold,
    reopenAnomaly,
    churnSignalsCount: churnSignals.length,
    unlinkedHighChurnCount: unlinkedChurnSignals.length,
    inboxTotal: inboxItems.length,
    inboxPending,
    kbPathsConfigured: kbAudit.kbStatus.configuredPaths.length,
    kbPathsExisting: kbAudit.kbStatus.existingPaths.length,
    kbPathsMissing: kbAudit.kbStatus.missingPaths.length,
    breakerTripped: breakerEval.tripped,
    effectiveTrustStep: breakerEval.effectiveStep,
    recommendedPushbacksCount: pushbacks.length,
    recommendedTicketsCount: recommendedTickets.length,
  };

  const crisisBreaker = {
    tripped: breakerEval.tripped,
    storedTripped: Boolean(effectiveStore.crisisBreaker && effectiveStore.crisisBreaker.tripped),
    reasons: breakerEval.reasons,
    effectiveStep: breakerEval.effectiveStep,
    escalateTo: breakerEval.escalateTo,
    pushbackSeverity: breakerEval.pushbackSeverity,
    reopenRate: reopenRateRounded,
    reopenRateThreshold,
    reopenAnomaly,
    sentimentSpikeCount,
    sentimentSpikeThreshold: sentimentThreshold,
  };

  const basePayload = {
    ok: true,
    command: 'loop-audit',
    enclave,
    readOnly: true,
    storePresent,
    healthy,
    summary,
    crisisBreaker,
    unclosedTickets,
    orphanedInboxRefs,
    unlinkedChurnSignals,
    kbStatus: kbAudit.kbStatus,
    inboxStatus,
    storeIntegrity,
    vibesContext: vibesAudit.vibesContext,
    crewPeers: crewPeersSummary,
    recommendedActions: {
      pushbacks,
      tickets: recommendedTickets,
    },
    warnings,
    fullReportPath: null,
    truncated: false,
  };

  const preCapBytes = Buffer.byteLength(JSON.stringify(basePayload), 'utf8');
  const needsReportWrite =
    Boolean(options.out) ||
    options.writeReport === true ||
    (options.writeReport !== false && preCapBytes > Math.min(MAX_JSON_OUTPUT_BYTES, maxBytes));

  let fullReportPath = null;
  if (needsReportWrite) {
    const resolvedOut = options.out
      ? assertSafeReportOutPath(options.out, resolvedRoot, env)
      : assertPathWithinRoot(resolvedRoot, DEFAULT_LOOP_AUDIT_REPORT_REL_PATH, 'loop-audit report path');

    const fullReport = {
      ...basePayload,
      generatedAt: new Date().toISOString(),
    };
    delete fullReport.fullReportPath;
    delete fullReport.truncated;

    writeFileAtomicSafe(resolvedOut, `${JSON.stringify(fullReport, null, 2)}\n`, {
      mode: 0o600,
      label: 'loop-audit report',
    });

    fullReportPath = isPathWithin(resolvedRoot, resolvedOut)
      ? toPosixRel(resolvedRoot, resolvedOut)
      : resolvedOut;
  }

  basePayload.fullReportPath = fullReportPath;
  if (options.skipByteCap === true) {
    return basePayload;
  }
  const boundedJson = formatBoundedJsonOutput(basePayload, {
    maxBytes,
    outPath: fullReportPath || options.out || null,
  });
  return JSON.parse(boundedJson);
}

// ---------------------------------------------------------------------------
// Local Tooling, Dataset & Foundry Readiness (`doctor`)
// ---------------------------------------------------------------------------

function probeCrewFoundry(env, options = {}) {
  const findExecutableFn = options.findExecutableFn || findExecutable;
  const spawnFn = options.spawnFn || spawnSync;
  const crewPath = findExecutableFn('crew', env);
  const configDir = crewConfigDir(env);
  let configDirExists = false;
  try {
    const st = fs.lstatSync(configDir);
    configDirExists = st.isDirectory();
  } catch {
    configDirExists = false;
  }

  if (!crewPath) {
    return {
      installed: false,
      path: null,
      version: null,
      foundryAvailable: false,
      foundryFallback: 'local-deterministic',
      crewConfigDir: configDir,
      crewConfigDirExists: configDirExists,
    };
  }

  let version = null;
  if (options.probeCrew !== false) {
    const cleanEnv = scrubChildEnv(env);
    const inv = resolveWindowsSafeInvocation(crewPath, ['--version'], cleanEnv);
    const res = spawnFn(inv.binary, inv.args, {
      env: cleanEnv,
      encoding: 'utf8',
      timeout: 3000,
      maxBuffer: 64 * 1024,
      shell: false,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    if (!res.error && res.status === 0 && res.stdout) {
      const firstLine = String(res.stdout).trim().split(/\r?\n/)[0] || '';
      version = truncateUtf8(firstLine.trim(), 80) || null;
    }
  }

  return {
    installed: true,
    path: crewPath,
    version,
    foundryAvailable: true,
    foundryFallback: 'local-deterministic',
    crewConfigDir: configDir,
    crewConfigDirExists: configDirExists,
  };
}

function runDoctor(options = {}) {
  const env = options.env || process.env;
  const resolvedRoot = path.resolve(options.root || process.cwd());
  assertNoSymlinksInAncestors(resolvedRoot);

  const enclave = Boolean(options.enclave) || isEnclaveMode(undefined, env);
  const maxBytes = options.maxBytes || MAX_JSON_OUTPUT_BYTES;
  const findExecutableFn = options.findExecutableFn || findExecutable;

  // 1. Local CLI readiness via `scripts/install-tools.js` `buildInstallPlan`
  const installPlan = buildInstallPlan({
    platform: options.platform || process.platform,
    env,
    findExecutableFn,
    noSudo: Boolean(options.noSudo),
  });

  const fallbackNotes = {
    'crew-graph': 'bounded pure-Node / rg symbol correlation fallback',
    sqlite3: 'pure-JS Okapi BM25 / token-Jaccard clustering fallback',
    jq: 'native Node JSON parsing fallback',
    rg: 'bounded pure-Node directory scanner fallback',
    lychee: 'local Markdown link-check fallback',
  };

  const tools = (installPlan.items || []).map((item) => ({
    id: item.id,
    category: item.category,
    installed: Boolean(item.installed),
    path: item.installedPath || null,
    managedBy: item.managedBy || null,
    recommendedInstall: item.installed ? null : item.command || item.note || null,
    fallback: fallbackNotes[item.id] || 'deterministic Node fallback',
  }));

  const installedToolsCount = tools.filter((t) => t.installed).length;

  // 2. `$CREW_CONFIG_DIR/datasets/` status via `engine/datasets.js`
  let datasetsStatus;
  try {
    const rawDs = getDatasetsStatus({
      env,
      enclave,
      crewConfigDir: options.crewConfigDir,
    });
    const dsItems = Array.isArray(rawDs.datasets) ? rawDs.datasets : [];
    datasetsStatus = {
      ok: Boolean(rawDs.ok),
      datasetsRoot: rawDs.datasetsRoot || resolveDatasetsRoot(env, options.crewConfigDir),
      enclave: Boolean(rawDs.enclave),
      totalCount: Number(rawDs.totalCount) || dsItems.length,
      syncedCount:
        rawDs.syncedCount !== undefined
          ? Number(rawDs.syncedCount)
          : dsItems.filter((d) => d.source === 'synced').length,
      readyCount:
        rawDs.readyCount !== undefined
          ? Number(rawDs.readyCount)
          : dsItems.filter((d) => d.verified === true).length,
      seedFallbackCount: dsItems.filter((d) => d.source === 'local-seed').length,
      allVerified: dsItems.length > 0 && dsItems.every((d) => d.verified === true),
      datasets: dsItems.map((d) => ({
        id: d.id,
        version: d.version,
        source: d.source,
        status: d.status,
        verified: Boolean(d.verified),
      })),
    };
  } catch (err) {
    datasetsStatus = {
      ok: false,
      datasetsRoot: resolveDatasetsRoot(env, options.crewConfigDir),
      enclave,
      error: truncateUtf8(String(err && err.message ? err.message : err), 200),
      datasets: [],
    };
  }

  // 3. Crew / Foundry availability
  const crew = probeCrewFoundry(env, {
    findExecutableFn,
    spawnFn: options.spawnFn,
    probeCrew: options.probeCrew,
  });

  // 4. Read-only workspace signals (`.userchamp.json`, `.ai-audit/`, `.crew/graph.json` + ownership)
  const storeCfg = readStore(resolvedRoot, env);
  const vibes = readVibesSafeReadOnly(resolvedRoot).vibesContext;
  let graphPresent = false;
  let graphPath = null;
  let graphSource = 'none';
  let graphOwner = 'userchamp';
  let graphOwnedByFlashmob = false;
  let graphRefreshCommand = 'crew-graph build --json --owner userchamp --respect-owner';
  try {
    const ownership = resolveEffectiveGraphOwnership({
      cwd: resolvedRoot,
      env,
      crewConfigDir: options.crewConfigDir,
    });
    graphPresent = Boolean(ownership.repoGraph && ownership.repoGraph.present);
    graphPath = graphPresent ? ownership.repoGraph.path : null;
    graphSource = ownership.repoGraph ? ownership.repoGraph.source : 'none';
    graphOwner = ownership.effectiveOwner;
    graphOwnedByFlashmob = Boolean(ownership.ownedByFlashmob);
    graphRefreshCommand = ownership.recommendedRefreshCommand;
  } catch {
    graphPresent = false;
  }

  const nodeMajor = Number(String(process.versions.node || '0').split('.')[0]) || 0;
  const payload = {
    ok: nodeMajor >= 18 && datasetsStatus.ok !== false,
    command: 'doctor',
    enclave,
    readOnly: true,
    runtime: {
      nodeVersion: process.version,
      nodeSupported: nodeMajor >= 18,
      platform: installPlan.platform,
      packageManagers: installPlan.managers,
    },
    tools: {
      total: tools.length,
      installed: installedToolsCount,
      missing: tools.length - installedToolsCount,
      allOptionalWithFallback: true,
      items: tools,
    },
    datasets: datasetsStatus,
    crew,
    workspace: {
      storePresent: Boolean(storeCfg),
      outboundTrustStep: (storeCfg && storeCfg.outboundTrustStep) || DEFAULT_OUTBOUND_TRUST_STEP,
      complianceCompartment: (storeCfg && storeCfg.complianceCompartment) || 'commercial',
      vibesAuditPresent: vibes.present,
      graphPresent,
      graphPath,
      graphSource,
      graphOwner,
      graphOwnedByFlashmob,
      graphRefreshCommand,
    },
    subcommands: [...VALID_SUBCOMMANDS],
    fullReportPath: null,
    truncated: false,
  };

  if (options.out) {
    const resolvedOut = assertSafeReportOutPath(options.out, resolvedRoot, env);
    writeFileAtomicSafe(
      resolvedOut,
      `${JSON.stringify({ ...payload, generatedAt: new Date().toISOString() }, null, 2)}\n`,
      { mode: 0o600, label: 'doctor report' }
    );
    payload.fullReportPath = isPathWithin(resolvedRoot, resolvedOut)
      ? toPosixRel(resolvedRoot, resolvedOut)
      : resolvedOut;
  }

  if (options.skipByteCap === true) {
    return payload;
  }
  const boundedJson = formatBoundedJsonOutput(payload, {
    maxBytes,
    outPath: payload.fullReportPath || options.out || null,
  });
  return JSON.parse(boundedJson);
}

// ---------------------------------------------------------------------------
// CLI Argument Parsers for `loop-audit`, `doctor`, and Unified Entrypoint
// ---------------------------------------------------------------------------

function parseLoopAuditArgs(argv = []) {
  const args = Array.isArray(argv) ? argv : [];
  const opts = {
    root: process.cwd(),
    enclave: false,
    out: null,
    maxBytes: MAX_JSON_OUTPUT_BYTES,
    json: false,
    toon: false,
    format: undefined,
    outputFormat: 'human',
    help: false,
  };

  const requireValue = (flag, idx) => {
    const val = args[idx + 1];
    if (val === undefined || val === '' || val.startsWith('--')) {
      throw makeEngineError('ENGINE_CLI_INVALID', `Missing value for ${flag}`);
    }
    return val;
  };

  for (let i = 0; i < args.length; i++) {
    const arg = String(args[i]);
    if (arg === '-h' || arg === '--help') {
      opts.help = true;
    } else if (arg === '--json') {
      opts.json = true;
    } else if (arg === '--toon') {
      opts.toon = true;
    } else if (arg === '--format') {
      opts.format = requireValue(arg, i);
      i += 1;
    } else if (arg.startsWith('--format=')) {
      opts.format = arg.slice('--format='.length);
    } else if (arg === '--enclave') {
      opts.enclave = true;
    } else if (arg === '--root') {
      opts.root = requireValue(arg, i);
      i += 1;
    } else if (arg.startsWith('--root=')) {
      opts.root = arg.slice('--root='.length);
      if (!opts.root) throw makeEngineError('ENGINE_CLI_INVALID', 'Missing value for --root');
    } else if (arg === '--out') {
      opts.out = requireValue(arg, i);
      i += 1;
    } else if (arg.startsWith('--out=')) {
      opts.out = arg.slice('--out='.length);
      if (!opts.out) throw makeEngineError('ENGINE_CLI_INVALID', 'Missing value for --out');
    } else if (arg === '--max-bytes') {
      const parsed = Number(requireValue(arg, i));
      if (!Number.isFinite(parsed) || parsed < CLI_MIN_OUTPUT_BYTES || parsed > MAX_JSON_OUTPUT_BYTES) {
        throw makeEngineError(
          'ENGINE_CLI_INVALID',
          `Invalid --max-bytes: expected ${CLI_MIN_OUTPUT_BYTES}..${MAX_JSON_OUTPUT_BYTES}`
        );
      }
      opts.maxBytes = Math.floor(parsed);
      i += 1;
    } else if (arg.startsWith('--max-bytes=')) {
      const parsed = Number(arg.slice('--max-bytes='.length));
      if (!Number.isFinite(parsed) || parsed < CLI_MIN_OUTPUT_BYTES || parsed > MAX_JSON_OUTPUT_BYTES) {
        throw makeEngineError(
          'ENGINE_CLI_INVALID',
          `Invalid --max-bytes: expected ${CLI_MIN_OUTPUT_BYTES}..${MAX_JSON_OUTPUT_BYTES}`
        );
      }
      opts.maxBytes = Math.floor(parsed);
    } else {
      throw makeEngineError('ENGINE_CLI_INVALID', `Unknown argument for loop-audit: ${arg}`);
    }
  }
  if (!opts.help) {
    try {
      opts.outputFormat = resolveCliOutputFormat({
        json: opts.json,
        toon: opts.toon,
        format: opts.format,
      });
    } catch (err) {
      throw makeEngineError('ENGINE_CLI_INVALID', err.message || String(err));
    }
    opts.json = opts.outputFormat === 'json';
    opts.toon = opts.outputFormat === 'toon';
  }
  return opts;
}

function parseDoctorArgs(argv = []) {
  const args = Array.isArray(argv) ? argv : [];
  const opts = {
    root: process.cwd(),
    enclave: false,
    out: null,
    maxBytes: MAX_JSON_OUTPUT_BYTES,
    json: false,
    toon: false,
    format: undefined,
    outputFormat: 'human',
    help: false,
  };

  const requireValue = (flag, idx) => {
    const val = args[idx + 1];
    if (val === undefined || val === '' || val.startsWith('--')) {
      throw makeEngineError('ENGINE_CLI_INVALID', `Missing value for ${flag}`);
    }
    return val;
  };

  for (let i = 0; i < args.length; i++) {
    const arg = String(args[i]);
    if (arg === '-h' || arg === '--help') {
      opts.help = true;
    } else if (arg === '--json') {
      opts.json = true;
    } else if (arg === '--toon') {
      opts.toon = true;
    } else if (arg === '--format') {
      opts.format = requireValue(arg, i);
      i += 1;
    } else if (arg.startsWith('--format=')) {
      opts.format = arg.slice('--format='.length);
    } else if (arg === '--enclave') {
      opts.enclave = true;
    } else if (arg === '--root') {
      opts.root = requireValue(arg, i);
      i += 1;
    } else if (arg.startsWith('--root=')) {
      opts.root = arg.slice('--root='.length);
      if (!opts.root) throw makeEngineError('ENGINE_CLI_INVALID', 'Missing value for --root');
    } else if (arg === '--out') {
      opts.out = requireValue(arg, i);
      i += 1;
    } else if (arg.startsWith('--out=')) {
      opts.out = arg.slice('--out='.length);
      if (!opts.out) throw makeEngineError('ENGINE_CLI_INVALID', 'Missing value for --out');
    } else if (arg === '--max-bytes') {
      const parsed = Number(requireValue(arg, i));
      if (!Number.isFinite(parsed) || parsed < CLI_MIN_OUTPUT_BYTES || parsed > MAX_JSON_OUTPUT_BYTES) {
        throw makeEngineError(
          'ENGINE_CLI_INVALID',
          `Invalid --max-bytes: expected ${CLI_MIN_OUTPUT_BYTES}..${MAX_JSON_OUTPUT_BYTES}`
        );
      }
      opts.maxBytes = Math.floor(parsed);
      i += 1;
    } else if (arg.startsWith('--max-bytes=')) {
      const parsed = Number(arg.slice('--max-bytes='.length));
      if (!Number.isFinite(parsed) || parsed < CLI_MIN_OUTPUT_BYTES || parsed > MAX_JSON_OUTPUT_BYTES) {
        throw makeEngineError(
          'ENGINE_CLI_INVALID',
          `Invalid --max-bytes: expected ${CLI_MIN_OUTPUT_BYTES}..${MAX_JSON_OUTPUT_BYTES}`
        );
      }
      opts.maxBytes = Math.floor(parsed);
    } else {
      throw makeEngineError('ENGINE_CLI_INVALID', `Unknown argument for doctor: ${arg}`);
    }
  }
  if (!opts.help) {
    try {
      opts.outputFormat = resolveCliOutputFormat({
        json: opts.json,
        toon: opts.toon,
        format: opts.format,
      });
    } catch (err) {
      throw makeEngineError('ENGINE_CLI_INVALID', err.message || String(err));
    }
    opts.json = opts.outputFormat === 'json';
    opts.toon = opts.outputFormat === 'toon';
  }
  return opts;
}

function formatMainHelp() {
  return [
    'UserChamp Deterministic Support Engine (<= 8 KiB bounded JSON stdout)',
    '',
    'Usage: node engine/support-engine.js <subcommand> [options]',
    '   or: npm run support:engine -- <subcommand> [options]',
    '',
    'Subcommands:',
    '  kb-drift          Check KB Markdown vs. repository code drift & INV-DC-10 copy-lock',
    '  cluster-tickets   Scrub & cluster ticket batches (SQLite FTS5 / BM25) + churn & inbox drafts',
    '  lint-reply        Gate 1 outbound reply leak, slop, copy-lock, readability & breaker linter',
    '  correlate-repro   Gate 2 PII-scrubbed stack-trace/log & read-only .ai-audit/ repro correlator',
    '  loop-audit        Gate 3 read-only closed-loop & Crisis Circuit Breaker reconciliation',
    '  datasets          Manage & query SHA-256-verified offline support datasets',
    '  mcp               List/validate read-only MCP connectors & fence untrusted external payloads',
    '  doctor            Report local CLI readiness, $CREW_CONFIG_DIR/datasets/, and Crew/Foundry status',
    '',
    'Run `node engine/support-engine.js <subcommand> --help` for subcommand options.',
  ].join('\n');
}

function formatSubcommandHelp(subcommand) {
  if (subcommand === 'kb-drift') {
    return [
      'Usage: node engine/support-engine.js kb-drift [options]',
      '',
      'Options:',
      '  --kb-paths <csv>    Comma-separated repo-relative KB paths (default: .userchamp.json kbPaths)',
      '  --src <csv>         Comma-separated repo-relative source roots to verify against',
      '  --check-links       Verify KB links via lychee (or local fallback when absent)',
      '  --offline           Local-only link check when --check-links is enabled',
      '  --enclave           Refuse remote URL checks; enforce offline-only verification',
      '  --no-rg             Force pure-Node bounded scanner fallback instead of rg',
      '  --root <dir>        Repository root directory (default: cwd)',
      '  --out <path>        Write full report JSON (default: .local/kb-drift-report.json)',
      '  --max-bytes <n>       Cap compact stdout at 512..8192 UTF-8 bytes (default: 8192)',
      '  --json                Emit compact bounded JSON (<= 8192 UTF-8 bytes)',
      '  --format <json|toon>  Emit compact JSON or encode-only TOON (<= 8192 UTF-8 bytes)',
      '  --toon                Shorthand for --format toon',
      '  -h, --help            Show this help text',
    ].join('\n');
  }
  if (subcommand === 'cluster-tickets') {
    return [
      'Usage: node engine/support-engine.js cluster-tickets --input <path> [options]',
      '',
      'Options:',
      '  --input <path>           Local ticket batch file (JSON or JSONL, bounded)',
      '  --db <path>              SQLite FTS5 index path (default: .local/support-index.sqlite)',
      '  --no-sqlite              Force deterministic pure-JS BM25/Jaccard fallback',
      '  --ollama                 Opt in to local loopback Ollama embeddings (commercial only)',
      '  --ollama-url <url>       Loopback Ollama URL (default: http://127.0.0.1:11434)',
      '  --ollama-model <name>    Ollama embedding model (default: nomic-embed-text)',
      '  --ollama-timeout <ms>    Ollama timeout 200..5000 ms (default: 3000)',
      '  --enclave                Enforce zero-network enclave posture (blocks --ollama)',
      '  --emit-inbox             Include/print drafted <4096B LF .rainmaker-inbox.jsonl proposals',
      '  --write-inbox            Append validated repro-verified/safe-gate proposals to .rainmaker-inbox.jsonl',
      '  --paranoid               Apply paranoid Repro-Verified validation to inbox proposals',
      '  --root <dir>             Repository root directory (default: cwd)',
      '  --out <path>             Write full scrubbed cluster report JSON (default: .local/ticket-clusters.json)',
      '  --max-bytes <n>          Cap compact stdout at 512..8192 UTF-8 bytes (default: 8192)',
      '  --json                   Emit compact bounded JSON (<= 8192 UTF-8 bytes)',
      '  --format <json|toon>     Emit compact JSON or encode-only TOON (<= 8192 UTF-8 bytes)',
      '  --toon                   Shorthand for --format toon',
      '  -h, --help               Show this help text',
    ].join('\n');
  }
  if (subcommand === 'lint-reply') {
    return [
      'Usage: node engine/support-engine.js lint-reply [--input <path>] [options]',
      '',
      'Options:',
      '  -i, --input <path>    Path to drafted reply file (omit or "-" to read stdin)',
      '  --repro-verified      Mark bug repro as verified (allows verified concrete ETAs)',
      '  --trust-step <step>   draft_only|supervised_auto_reply|autonomous_circuit_breaker',
      '  --topic <topic>       Safe-topic slug for supervised_auto_reply evaluation',
      '  --category <cat>      Ticket category for supervised_auto_reply evaluation',
      '  --level <level>       UserChamp level (paranoid locks to draft_only)',
      '  --enclave             Record enclave posture',
      '  --no-foundry          Skip optional Crew Foundry copy_readability_slop_lint call',
      '  --root <dir>          Repository root for read-only .userchamp.json lookup (default: cwd)',
      '  --out <path>          Write full redacted report JSON to <path>',
      '  --max-bytes <n>       Cap compact JSON stdout at 512..8192 UTF-8 bytes (default: 8192)',
      '  --json                Emit compact bounded JSON (<= 8192 UTF-8 bytes)',
      '  -h, --help            Show this help text',
    ].join('\n');
  }
  if (subcommand === 'correlate-repro') {
    return [
      'Usage: node engine/support-engine.js correlate-repro --log <path> [options]',
      '',
      'Options:',
      '  -l, --log <path>      Path to raw customer log/stack trace (or "-" for stdin)',
      '  --src <csv>           Comma-separated repo-relative source roots to search',
      '  --enclave             Enforce offline-only enclave dataset posture',
      '  --no-rg               Force pure-Node bounded scanner fallback instead of rg',
      '  --no-graph            Skip read-only code-graph lookup (.crew/graph.json / legacy fallbacks)',
      '  --no-git              Skip read-only git log correlation',
      '  --root <dir>          Repository root directory (default: cwd)',
      '  --out <path>          Write full scrubbed repro dossier JSON to <path>',
      '  --max-bytes <n>       Cap compact stdout at 512..8192 UTF-8 bytes (default: 8192)',
      '  --json                Emit compact bounded JSON (<= 8192 UTF-8 bytes)',
      '  --format <json|toon>  Emit compact JSON or encode-only TOON (<= 8192 UTF-8 bytes)',
      '  --toon                Shorthand for --format toon',
      '  -h, --help            Show this help text',
    ].join('\n');
  }
  if (subcommand === 'loop-audit') {
    return [
      'Usage: node engine/support-engine.js loop-audit [options]',
      '',
      'Gate 3 strictly read-only closed-loop & Crisis Circuit Breaker reconciliation.',
      '',
      'Options:',
      '  --enclave             Enforce offline-only enclave posture',
      '  --root <dir>          Repository root directory (default: cwd)',
      '  --out <path>          Write full read-only audit report JSON to <path>',
      '  --max-bytes <n>       Cap compact stdout at 512..8192 UTF-8 bytes (default: 8192)',
      '  --json                Emit compact bounded JSON (<= 8192 UTF-8 bytes)',
      '  --format <json|toon>  Emit compact JSON or encode-only TOON (<= 8192 UTF-8 bytes)',
      '  --toon                Shorthand for --format toon',
      '  -h, --help            Show this help text',
    ].join('\n');
  }
  if (subcommand === 'mcp') {
    return formatMcpHelp();
  }
  if (subcommand === 'doctor') {
    return [
      'Usage: node engine/support-engine.js doctor [options]',
      '',
      'Reports local CLI readiness (crew-graph, sqlite3, jq, rg, lychee), $CREW_CONFIG_DIR/datasets/ status,',
      'graph ownership handoff, and Crew / Foundry availability.',
      '',
      'Options:',
      '  --enclave             Evaluate dataset readiness under enclave posture',
      '  --root <dir>          Repository root directory (default: cwd)',
      '  --out <path>          Write full doctor report JSON to <path>',
      '  --max-bytes <n>       Cap compact stdout at 512..8192 UTF-8 bytes (default: 8192)',
      '  --json                Emit compact bounded JSON (<= 8192 UTF-8 bytes)',
      '  --format <json|toon>  Emit compact JSON or encode-only TOON (<= 8192 UTF-8 bytes)',
      '  --toon                Shorthand for --format toon',
      '  -h, --help            Show this help text',
    ].join('\n');
  }
  return formatMainHelp();
}

function formatLoopAuditHuman(result) {
  const s = result.summary || {};
  const cb = result.crisisBreaker || {};
  const kb = result.kbStatus || {};
  const vibes = result.vibesContext || {};
  const lines = [
    `Gate 3 Closed-Loop Audit (${result.healthy ? 'HEALTHY' : 'ACTION REQUIRED'}, read-only)`,
    `  Store present:    ${result.storePresent} (integrity=${result.storeIntegrity ? result.storeIntegrity.valid : true})`,
    `  Tickets:          total=${s.totalTickets || 0} unclosed=${s.unclosedCount || 0} missingLoop=${s.missingLoopClosureCount || 0} reopened=${s.reopenedCount || 0} (${Math.round((s.reopenRate || 0) * 100)}%)`,
    `  Crisis Breaker:   ${cb.tripped ? `TRIPPED (${(cb.reasons || []).join('; ')})` : 'armed'} -> ${cb.effectiveStep || 'draft_only'}`,
    `  KB Paths:         ${kb.existingPaths ? kb.existingPaths.length : 0}/${kb.configuredPaths ? kb.configuredPaths.length : 0} present (${kb.markdownFileCount || 0} md files)`,
    `  Inbox:            total=${s.inboxTotal || 0} pending=${s.inboxPending || 0} orphanedRefs=${s.orphanedInboxRefCount || 0}`,
    `  VIBES (.ai-audit): present=${Boolean(vibes.present)} annotations=${vibes.annotationsCount || 0} incidents=${vibes.incidentsCount || 0} (read-only)`,
    `  Recommendations:  pushbacks=${s.recommendedPushbacksCount || 0} tickets=${s.recommendedTicketsCount || 0}`,
  ];
  if (result.fullReportPath) {
    lines.push(`  Full report:      ${result.fullReportPath}`);
  }
  return lines.join('\n');
}

function formatDoctorHuman(result) {
  const lines = [
    `UserChamp Support Engine Doctor (${result.ok ? 'READY' : 'DEGRADED'})`,
    `  Runtime:   Node ${result.runtime.nodeVersion} on ${result.runtime.platform} (managers: ${result.runtime.packageManagers.join(', ') || 'none'})`,
    `  CLI Tools: ${result.tools.installed}/${result.tools.total} installed (all optional with deterministic Node fallbacks)`,
  ];
  for (const t of result.tools.items || []) {
    lines.push(
      `    - ${t.id.padEnd(15)} [${t.installed ? 'installed' : 'missing  '}] ${t.installed ? t.path : `fallback: ${t.fallback}`}`
    );
  }
  const ds = result.datasets || {};
  lines.push(
    `  Datasets:  root=${ds.datasetsRoot || 'n/a'} verified=${Boolean(ds.allVerified)} synced=${ds.syncedCount || 0}/${ds.totalCount || 0} seedFallback=${ds.seedFallbackCount || 0} enclave=${Boolean(ds.enclave)}`
  );
  const crew = result.crew || {};
  lines.push(
    `  Crew/Foundry: ${crew.installed ? `installed (${crew.path}${crew.version ? `, ${crew.version}` : ''})` : 'not installed (using local deterministic fallbacks)'}`
  );
  const ws = result.workspace || {};
  lines.push(
    `  Workspace: store=${ws.storePresent} trust=${ws.outboundTrustStep} compartment=${ws.complianceCompartment} vibes=${ws.vibesAuditPresent} graph=${ws.graphPresent} (${ws.graphSource || 'none'}, owner=${ws.graphOwner || 'userchamp'})`
  );
  return lines.join('\n');
}

function formatKbDriftHuman(result) {
  const s = result.summary || {};
  return [
    `KB Drift Check (${s.clean ? 'CLEAN' : 'DRIFT DETECTED'})`,
    `  KB files scanned:     ${s.kbFilesScanned || 0}`,
    `  Source files scanned: ${s.sourceFilesScanned || 0} (engine: ${s.searchEngine || 'n/a'})`,
    `  Drifted flags:        ${s.driftedFlagsCount || 0}`,
    `  Missing errors:       ${s.missingErrorsCount || 0}`,
    `  Stale labels/keys:    ${s.staleLabelsCount || 0}`,
    `  False cert hits:      ${s.falseCertHitsCount || 0}`,
    `  Broken links:         ${s.brokenLinksCount || 0} (engine: ${s.linkEngine || 'n/a'})`,
    `  Full report:          ${result.fullReportPath || 'none'}`,
  ].join('\n');
}

function formatClusterHuman(result, emitInbox) {
  const s = result.summary || {};
  const lines = [
    `Ticket Clustering (${s.totalTickets || 0} ticket(s) -> ${s.clusterCount || 0} cluster(s), engine=${s.indexEngine || 'n/a'})`,
    `  Severity bands: critical=${(s.severityCounts && s.severityCounts.critical) || 0} high=${(s.severityCounts && s.severityCounts.high) || 0} medium=${(s.severityCounts && s.severityCounts.medium) || 0} low=${(s.severityCounts && s.severityCounts.low) || 0}`,
    `  Redaction:      sensitive=${(s.redaction && s.redaction.sensitiveRedactedCount) || 0} regulated=${(s.redaction && s.redaction.regulatedDetectedCount) || 0} injection=${(s.redaction && s.redaction.promptInjectionCount) || 0}`,
    `  Crisis Breaker: ${result.crisisBreaker && result.crisisBreaker.tripped ? `TRIPPED (${(result.crisisBreaker.reasons || []).join('; ')})` : 'healthy'} -> ${(result.crisisBreaker && result.crisisBreaker.effectiveStep) || 'draft_only'}`,
    `  Inbox (${(result.inbox && result.inbox.mode) || 'dry-run'}): proposals=${(result.inbox && result.inbox.totalProposals) || 0} written=${(result.inbox && result.inbox.writtenCount) || 0} skipped=${(result.inbox && result.inbox.skippedCount) || 0}`,
    `  Full report:    ${result.fullReportPath || 'none'}`,
  ];
  if (emitInbox && result.inbox && Array.isArray(result.inbox.proposals) && result.inbox.proposals.length > 0) {
    lines.push('  Drafted Inbox Proposals:');
    for (const p of result.inbox.proposals.slice(0, 10)) {
      lines.push(`    - [${p.kind}] ${p.id} (${p.byteLength}B, valid=${p.valid}, written=${p.written}): ${p.summary}`);
    }
  }
  return lines.join('\n');
}

function formatReplyLintHuman(result) {
  const s = result.summary || {};
  const lines = [
    `Reply Lint (${result.passed ? 'PASS' : (result.blocked ? 'BLOCKED' : 'NEEDS REVISION')})`,
    `  Trust step:       ${result.trustStep} (outboundAllowed=${result.outboundAllowed}, breakerHeld=${result.breakerHeld})`,
    `  Findings:         total=${s.totalFindings || 0} block=${s.blockCount || 0} error=${s.errorCount || 0} warn=${s.warnCount || 0}`,
    `  Readability:      FK grade=${(result.readability && result.readability.fkGrade) || 0} passive=${(result.readability && result.readability.passiveVoiceCount) || 0} words=${(result.readability && result.readability.wordCount) || 0} (foundry=${Boolean(result.foundryUsed)})`,
  ];
  for (const f of (result.findings || []).slice(0, 10)) {
    const loc = f.line ? ` (line ${f.line})` : '';
    lines.push(`  - [${String(f.severity || 'info').toUpperCase()}] ${f.category}/${f.rule}${loc}: ${f.message}`);
  }
  if (result.fullReportPath) {
    lines.push(`  Full report:      ${result.fullReportPath}`);
  }
  return lines.join('\n');
}

function formatReproHuman(result) {
  const route = result.recommendedRoute || {};
  const vibes = result.vibesCorrelation || {};
  const sig = result.scrubbedSignals || {};
  const lines = [
    `Repro Correlator (${result.reproVerified ? 'REPRO VERIFIED' : 'UNVERIFIED'})`,
    `  Route:            ${route.primary || 'Draft-Only'} [${route.severity || 'P2'}]${route.crisisAdvisory ? ' (CRISIS ADVISORY)' : ''}`,
    `  Matched files:    ${(result.matchedFiles || []).length} (engine=${result.searchEngine || 'n/a'}, graph=${Boolean(result.graphUsed)})`,
    `  Error hints:      ${(result.errorHints || []).length}`,
    `  Recent commits:   ${(result.recentCommits || []).length}`,
    `  VIBES (.ai-audit): present=${Boolean(vibes.present)} matched=${vibes.matchedAnnotationsCount || 0} maxDelta=${vibes.maxMatchedPrismRiskDelta ?? 'n/a'} (read-only)`,
    `  Scrubbed signals: frames=${sig.frameCount || 0} codes=${(sig.errorCodes || []).length} redacted=${Boolean(sig.sensitiveRedacted)} regulated=${Boolean(sig.regulatedDetected)}`,
  ];
  for (const mf of (result.matchedFiles || []).slice(0, 6)) {
    lines.push(`  - ${mf.file} [${mf.confidence}] (${(mf.sources || []).join(', ')})`);
  }
  if (result.fullReportPath) {
    lines.push(`  Full report:      ${result.fullReportPath}`);
  }
  return lines.join('\n');
}

function buildErrorResult(code, message, wantJson, exitCode = 1) {
  if (wantJson) {
    return {
      exitCode,
      isJson: true,
      output: formatBoundedJsonOutput({
        ok: false,
        errorCode: code,
        error: truncateUtf8(message, 512),
      }),
    };
  }
  return {
    exitCode,
    isJson: false,
    stderr: `Error: ${message}`,
    output: '',
  };
}

/**
 * Executes a unified `support-engine` CLI invocation and returns
 * `{ exitCode, output, stderr?, isJson }`.
 */
async function runSupportEngine(argv = [], runtimeOptions = {}) {
  const args = Array.isArray(argv) ? argv.map(String) : [];
  const env = runtimeOptions.env || process.env;
  const stdinStream = runtimeOptions.stdin || process.stdin;
  const hasToonOrFormat =
    args.includes('--toon') || args.some((a) => a === '--format' || a.startsWith('--format='));
  const wantJsonGlobal = args.includes('--json') && !hasToonOrFormat;

  if (args.length === 0 || args[0] === '-h' || args[0] === '--help') {
    return {
      exitCode: args.length === 0 ? 2 : 0,
      isJson: false,
      output: formatMainHelp(),
    };
  }

  const subcommand = args[0];
  const subArgs = args.slice(1);

  if (!VALID_SUBCOMMANDS.includes(subcommand)) {
    return buildErrorResult(
      'ENGINE_UNKNOWN_SUBCOMMAND',
      `Unknown subcommand "${subcommand}". Expected one of: ${VALID_SUBCOMMANDS.join(', ')}`,
      wantJsonGlobal,
      2
    );
  }

  // 1. `datasets` delegates to `engine/datasets.js` + `formatBoundedJsonOutput`
  if (subcommand === 'datasets') {
    try {
      const preParsed = parseDatasetsArgs(subArgs);
      if (preParsed && preParsed.out) {
        assertSafeReportOutPath(preParsed.out, process.cwd(), env);
      }
    } catch (err) {
      if (err && err.code === 'ENGINE_PROTECTED_OUT') {
        return buildErrorResult(err.code, err.message || String(err), wantJsonGlobal, 1);
      }
      // Let runDatasetsCli report ordinary CLI parse errors
    }
    const res = runDatasetsCli(subArgs, {
      env,
      crewConfigDir: runtimeOptions.crewConfigDir,
    });
    if (res.isJson && res.result) {
      let parsedMaxBytes = MAX_JSON_OUTPUT_BYTES;
      let parsedOut = null;
      try {
        const parsed = parseDatasetsArgs(subArgs);
        parsedMaxBytes = parsed.maxBytes || MAX_JSON_OUTPUT_BYTES;
        parsedOut = parsed.out || null;
      } catch {
        // Keep defaults for error responses
      }
      return {
        exitCode: res.exitCode,
        isJson: true,
        output: formatBoundedJsonOutput(res.result, {
          maxBytes: parsedMaxBytes,
          outPath: res.result.fullOutputPath || parsedOut,
        }),
      };
    }
    return {
      exitCode: res.exitCode,
      isJson: Boolean(res.isJson),
      output: res.output,
    };
  }

  // 2. `kb-drift`
  if (subcommand === 'kb-drift') {
    let opts;
    try {
      opts = parseKbDriftArgs(subArgs);
    } catch (err) {
      return buildErrorResult('ENGINE_CLI_INVALID', err.message || String(err), wantJsonGlobal, 2);
    }
    if (opts.help) {
      return { exitCode: 0, isJson: false, output: formatSubcommandHelp('kb-drift') };
    }
    try {
      const result = runKbDrift({
        ...opts,
        skipByteCap: opts.toon === true,
        enclave: opts.enclave === true ? true : undefined,
        env,
        ...(runtimeOptions.spawnFn ? { spawnFn: runtimeOptions.spawnFn } : {}),
        ...(runtimeOptions.findExecutableFn ? { findExecutableFn: runtimeOptions.findExecutableFn } : {}),
      });
      if (opts.toon) {
        const cap = Math.min(MAX_TOON_OUTPUT_BYTES, opts.maxBytes || MAX_TOON_OUTPUT_BYTES) - 1;
        return {
          exitCode: 0,
          isJson: false,
          isToon: true,
          output: formatBoundedToonOutput(toToonKbDriftPayload(result), { maxBytes: cap }),
        };
      }
      if (opts.json) {
        return {
          exitCode: 0,
          isJson: true,
          output: formatBoundedJsonOutput(result, {
            maxBytes: opts.maxBytes,
            outPath: result.fullReportPath || opts.out,
          }),
        };
      }
      return { exitCode: 0, isJson: false, output: formatKbDriftHuman(result) };
    } catch (err) {
      return buildErrorResult(err.code || 'KB_DRIFT_ERROR', err.message || String(err), opts.json, 1);
    }
  }

  // 3. `cluster-tickets`
  if (subcommand === 'cluster-tickets') {
    let opts;
    try {
      opts = parseTicketClusterArgs(subArgs);
    } catch (err) {
      return buildErrorResult(err.code || 'ENGINE_CLI_INVALID', err.message || String(err), wantJsonGlobal, 2);
    }
    if (opts.help) {
      return { exitCode: 0, isJson: false, output: formatSubcommandHelp('cluster-tickets') };
    }
    if (!opts.input) {
      return buildErrorResult(
        'TICKET_MISSING_INPUT',
        'Missing required --input <json|jsonl> argument',
        opts.json,
        2
      );
    }
    try {
      const result = await runTicketCluster({
        ...opts,
        skipByteCap: opts.toon === true,
        env,
        crewConfigDir: runtimeOptions.crewConfigDir,
        ...(runtimeOptions.spawnFn ? { spawnFn: runtimeOptions.spawnFn } : {}),
        ...(runtimeOptions.findExecutableFn ? { findExecutableFn: runtimeOptions.findExecutableFn } : {}),
      });
      if (opts.toon) {
        const cap = Math.min(MAX_TOON_OUTPUT_BYTES, opts.maxBytes || MAX_TOON_OUTPUT_BYTES) - 1;
        return {
          exitCode: 0,
          isJson: false,
          isToon: true,
          output: formatBoundedToonOutput(toToonTicketClusterPayload(result), { maxBytes: cap }),
        };
      }
      if (opts.json) {
        return {
          exitCode: 0,
          isJson: true,
          output: formatBoundedJsonOutput(result, {
            maxBytes: opts.maxBytes,
            outPath: result.fullReportPath || opts.out,
          }),
        };
      }
      return { exitCode: 0, isJson: false, output: formatClusterHuman(result, opts.emitInbox) };
    } catch (err) {
      return buildErrorResult(err.code || 'TICKET_CLUSTER_ERROR', err.message || String(err), opts.json, 1);
    }
  }

  // 4. `lint-reply`
  if (subcommand === 'lint-reply') {
    let opts;
    try {
      opts = parseReplyLintArgs(subArgs);
    } catch (err) {
      return buildErrorResult('ENGINE_CLI_INVALID', err.message || String(err), wantJsonGlobal, 2);
    }
    if (opts.help) {
      return { exitCode: 0, isJson: false, output: formatSubcommandHelp('lint-reply') };
    }
    try {
      const runOpts = {
        ...opts,
        enclave: opts.enclave === true ? true : undefined,
        env,
        ...(runtimeOptions.spawnFn ? { spawnFn: runtimeOptions.spawnFn } : {}),
        ...(runtimeOptions.findExecutableFn ? { findExecutableFn: runtimeOptions.findExecutableFn } : {}),
      };
      if (!runOpts.input || runOpts.input === '-') {
        if (stdinStream.isTTY) {
          return buildErrorResult(
            'REPLY_MISSING_INPUT',
            'Missing reply draft: pass --input <path> or pipe reply text on stdin',
            opts.json,
            2
          );
        }
        runOpts.text = await readReplyStdinBounded(stdinStream, MAX_REPLY_INPUT_BYTES);
        delete runOpts.input;
      }
      const result = lintReply(runOpts);
      if (opts.json) {
        return {
          exitCode: 0,
          isJson: true,
          output: formatBoundedJsonOutput(result, {
            maxBytes: opts.maxBytes,
            outPath: result.fullReportPath || opts.out,
          }),
        };
      }
      return { exitCode: 0, isJson: false, output: formatReplyLintHuman(result) };
    } catch (err) {
      return buildErrorResult(err.code || 'REPLY_LINT_ERROR', err.message || String(err), opts.json, 1);
    }
  }

  // 5. `correlate-repro`
  if (subcommand === 'correlate-repro') {
    let opts;
    try {
      opts = parseReproArgs(subArgs);
    } catch (err) {
      return buildErrorResult(err.code || 'ENGINE_CLI_INVALID', err.message || String(err), wantJsonGlobal, 2);
    }
    if (opts.help) {
      return { exitCode: 0, isJson: false, output: formatSubcommandHelp('correlate-repro') };
    }
    try {
      const runOpts = {
        ...opts,
        enclave: opts.enclave === true ? true : undefined,
        env,
        crewConfigDir: runtimeOptions.crewConfigDir,
        ...(runtimeOptions.spawnFn ? { spawnFn: runtimeOptions.spawnFn } : {}),
        ...(runtimeOptions.findExecutableFn ? { findExecutableFn: runtimeOptions.findExecutableFn } : {}),
      };
      if (!runOpts.log || runOpts.log === '-') {
        if (stdinStream.isTTY) {
          return buildErrorResult(
            'REPRO_MISSING_LOG',
            'Missing customer log input: pass --log <path> or pipe log text on stdin',
            opts.json,
            2
          );
        }
        runOpts.text = await readReproStdinBounded(stdinStream, MAX_REPRO_LOG_BYTES);
        delete runOpts.log;
      }
      const result = correlateRepro({
        ...runOpts,
        skipByteCap: opts.toon === true,
      });
      if (opts.toon) {
        const cap = Math.min(MAX_TOON_OUTPUT_BYTES, opts.maxBytes || MAX_TOON_OUTPUT_BYTES) - 1;
        return {
          exitCode: 0,
          isJson: false,
          isToon: true,
          output: formatBoundedToonOutput(toToonReproPayload(result), { maxBytes: cap }),
        };
      }
      if (opts.json) {
        return {
          exitCode: 0,
          isJson: true,
          output: formatBoundedJsonOutput(result, {
            maxBytes: opts.maxBytes,
            outPath: result.fullReportPath || opts.out,
          }),
        };
      }
      return { exitCode: 0, isJson: false, output: formatReproHuman(result) };
    } catch (err) {
      return buildErrorResult(err.code || 'REPRO_CORRELATE_ERROR', err.message || String(err), opts.json, 1);
    }
  }

  // 6. `loop-audit`
  if (subcommand === 'loop-audit') {
    let opts;
    try {
      opts = parseLoopAuditArgs(subArgs);
    } catch (err) {
      return buildErrorResult(err.code || 'ENGINE_CLI_INVALID', err.message || String(err), wantJsonGlobal, 2);
    }
    if (opts.help) {
      return { exitCode: 0, isJson: false, output: formatSubcommandHelp('loop-audit') };
    }
    try {
      const result = runLoopAudit({
        ...opts,
        skipByteCap: opts.toon === true,
        env,
      });
      if (opts.toon) {
        const cap = Math.min(MAX_TOON_OUTPUT_BYTES, opts.maxBytes || MAX_TOON_OUTPUT_BYTES) - 1;
        return {
          exitCode: 0,
          isJson: false,
          isToon: true,
          output: formatBoundedToonOutput(toToonLoopAuditPayload(result), { maxBytes: cap }),
        };
      }
      if (opts.json) {
        return {
          exitCode: 0,
          isJson: true,
          output: formatBoundedJsonOutput(result, {
            maxBytes: opts.maxBytes,
            outPath: result.fullReportPath || opts.out,
          }),
        };
      }
      return { exitCode: 0, isJson: false, output: formatLoopAuditHuman(result) };
    } catch (err) {
      return buildErrorResult(err.code || 'LOOP_AUDIT_ERROR', err.message || String(err), opts.json, 1);
    }
  }

  // 7. `mcp` (read-only MCP connector templates, INV-16 validation & untrusted payload fencing)
  if (subcommand === 'mcp') {
    let parsedMaxBytes = MAX_JSON_OUTPUT_BYTES - 1;
    try {
      const preParsed = parseMcpArgs(subArgs);
      if (preParsed && preParsed.help) {
        return { exitCode: 0, isJson: false, output: formatSubcommandHelp('mcp') };
      }
      if (preParsed && preParsed.maxBytesSpecified) {
        parsedMaxBytes = Math.min(MAX_JSON_OUTPUT_BYTES, preParsed.maxBytes) - 1;
      }
    } catch {
      // Let runMcpCli emit structured CLI parse errors
    }
    try {
      const res = await runMcpCli(subArgs, {
        env,
        stdin: stdinStream,
      });
      if (res.isJson && res.result) {
        return {
          exitCode: res.exitCode,
          isJson: true,
          output: formatBoundedJsonOutput(res.result, {
            maxBytes: parsedMaxBytes,
          }),
        };
      }
      return {
        exitCode: res.exitCode,
        isJson: Boolean(res.isJson),
        stderr: res.stderr,
        output: res.output,
      };
    } catch (err) {
      return buildErrorResult(err.code || 'MCP_ERROR', err.message || String(err), wantJsonGlobal, 1);
    }
  }

  // 8. `doctor`
  if (subcommand === 'doctor') {
    let opts;
    try {
      opts = parseDoctorArgs(subArgs);
    } catch (err) {
      return buildErrorResult(err.code || 'ENGINE_CLI_INVALID', err.message || String(err), wantJsonGlobal, 2);
    }
    if (opts.help) {
      return { exitCode: 0, isJson: false, output: formatSubcommandHelp('doctor') };
    }
    try {
      const result = runDoctor({
        ...opts,
        skipByteCap: opts.toon === true,
        env,
        crewConfigDir: runtimeOptions.crewConfigDir,
        ...(runtimeOptions.spawnFn ? { spawnFn: runtimeOptions.spawnFn } : {}),
        ...(runtimeOptions.findExecutableFn ? { findExecutableFn: runtimeOptions.findExecutableFn } : {}),
      });
      if (opts.toon) {
        const cap = Math.min(MAX_TOON_OUTPUT_BYTES, opts.maxBytes || MAX_TOON_OUTPUT_BYTES) - 1;
        return {
          exitCode: 0,
          isJson: false,
          isToon: true,
          output: formatBoundedToonOutput(result, { maxBytes: cap }),
        };
      }
      if (opts.json) {
        return {
          exitCode: 0,
          isJson: true,
          output: formatBoundedJsonOutput(result, {
            maxBytes: opts.maxBytes,
            outPath: result.fullReportPath || opts.out,
          }),
        };
      }
      return { exitCode: 0, isJson: false, output: formatDoctorHuman(result) };
    } catch (err) {
      return buildErrorResult(err.code || 'DOCTOR_ERROR', err.message || String(err), opts.json, 1);
    }
  }

  return buildErrorResult('ENGINE_UNKNOWN_SUBCOMMAND', `Unknown subcommand: ${subcommand}`, wantJsonGlobal, 2);
}

async function main(argv = process.argv.slice(2)) {
  const res = await runSupportEngine(argv);
  if (res.stderr) {
    process.stderr.write(`${res.stderr}\n`);
  }
  if (res.output) {
    let out = res.output;
    if (res.isJson && Buffer.byteLength(`${out}\n`, 'utf8') > MAX_JSON_OUTPUT_BYTES) {
      try {
        out = formatBoundedJsonOutput(JSON.parse(out), {
          maxBytes: MAX_JSON_OUTPUT_BYTES - 1,
        });
      } catch {
        // Keep original output if not parseable JSON
      }
    }
    process.stdout.write(`${out}\n`);
  }
  process.exit(res.exitCode);
}

if (require.main === module) {
  main();
}

module.exports = {
  MAX_JSON_OUTPUT_BYTES,
  MIN_OUTPUT_BYTES,
  DEFAULT_LOOP_AUDIT_REPORT_REL_PATH,
  VALID_SUBCOMMANDS,
  CLOSED_TICKET_STATUSES,
  PROTECTED_STORE_BASENAMES,
  truncateUtf8,
  assertSafeReportOutPath,
  formatBoundedJsonOutput,
  formatBoundedToonOutput,
  toToonLoopAuditPayload,
  runLoopAudit,
  runDoctor,
  probeCrewFoundry,
  parseLoopAuditArgs,
  parseDoctorArgs,
  formatMainHelp,
  formatSubcommandHelp,
  runSupportEngine,
};
