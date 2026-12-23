#!/usr/bin/env node
'use strict';
// UserChamp PII-Redacted Local Ticket Clustering & Churn-Signal Scorer (`engine/ticket-cluster.js`).
// Deterministic local clustering & churn-intelligence engine uniting:
//   - Bounded, symlink-safe ticket batch ingestion (`--input <json|jsonl>`) via `lib/fs-safe.js`
//   - Mandatory external-human trust-boundary wrapping & PII/secret/regulated-data scrubbing via
//     `hooks/store.js` BEFORE any storage, SQLite indexing, tokenization, embedding, or scoring
//   - Primary SQLite FTS5 indexing (`.local/support-index.sqlite` via `sqlite3` CLI with
//     `shell: false`, scrubbed env, strict SQL escaping, stdin SQL, zero shell interpolation)
//   - Deterministic pure-JS Okapi BM25 + token-Jaccard clustering fallback with identical schema
//   - Optional loopback-only `--ollama` embeddings (explicit opt-in; fails closed in `--enclave`
//     mode, regulated compartments `cmmc`/`finsec`/`hipaa`, or non-loopback URLs; <= 5000ms timeout)
//   - Offline dataset rubric scoring via `engine/datasets.js` (`userchamp-support-taxonomy`,
//     `userchamp-churn-checklists`, `userchamp-error-codes`) + Crisis Circuit Breaker detection
//   - Deduped `< 4096B` LF-only `.rainmaker-inbox.jsonl` proposal drafting validated via
//     `hooks/store.js` `checkCrewStoreJson` (dry-run preview default; `--write-inbox` gated)
//   - Strict `<= 8192` UTF-8 byte compact JSON output; full scrubbed report to `.local/ticket-clusters.json` or `--out`
//
// Zero external runtime dependencies, Node >= 18.

const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const {
  assertPathWithinRoot,
  assertNoSymlinksInAncestors,
  assertNotSymlinkIfExists,
  readRegularFileBounded,
  writeFileAtomicSafe,
  isPathWithin,
  isPlainObject,
} = require('../lib/fs-safe');
const store = require('../hooks/store');
const {
  INBOX_MAX_LINE_BYTES,
  RAINMAKER_INBOX_FILE,
  REGULATED_COMPARTMENTS,
  stripInvisibleChars,
  normalizeUnicodeForScan,
  findSensitiveMatchDetailed,
  scanRegulatedData,
  detectPromptInjection,
  stripSpoofedWireTags,
  wrapUntrustedExternalHumanData,
  sanitizeText,
  evaluateCrisisCircuitBreaker,
  checkCrewStoreJson,
  readStore,
  readInbox,
  appendDeduplicatedInboxProposal,
  assertSafeEngineOutputPath,
} = store;
const {
  MAX_JSON_OUTPUT_BYTES,
  scrubChildEnv,
  findExecutable,
  resolveWindowsSafeInvocation,
} = require('../scripts/install-tools');
const { loadDataset, isEnclaveMode } = require('./datasets');
const {
  MAX_TOON_OUTPUT_BYTES,
  capToonPayload,
  resolveCliOutputFormat,
} = require('./toon-format');

const DEFAULT_DB_REL_PATH = path.join('.local', 'support-index.sqlite');
const DEFAULT_REPORT_REL_PATH = path.join('.local', 'ticket-clusters.json');
const DEFAULT_OLLAMA_URL = 'http://127.0.0.1:11434';
const DEFAULT_OLLAMA_MODEL = 'nomic-embed-text';
const DEFAULT_OLLAMA_TIMEOUT_MS = 3000;
const MAX_OLLAMA_TIMEOUT_MS = 5000;
const MIN_OLLAMA_TIMEOUT_MS = 200;
const MAX_INPUT_FILE_BYTES = 4 * 1024 * 1024; // 4 MiB
const MAX_TICKETS_PER_BATCH = 2000;
const MAX_TICKET_BODY_CHARS = 4000;
const MAX_TICKET_SUBJECT_CHARS = 240;
const MIN_OUTPUT_BYTES = 512;
const SIMILARITY_THRESHOLD = 0.28;
const ERROR_CODE_PAIR_MIN_OVERLAP = 0.12;
const OLLAMA_MODEL_RE = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,95}$/;

const LOOPBACK_HOSTS = Object.freeze(new Set(['127.0.0.1', 'localhost', '[::1]', '::1']));
const ALLOWED_INBOX_KINDS = Object.freeze(new Set(['verified-bug', 'user-pain', 'churn-risk', 'safe-gate']));
const SEVERITY_ORDER = Object.freeze({ critical: 4, high: 3, medium: 2, low: 1 });
const PRIORITY_ORDER = Object.freeze({ P0: 4, P1: 3, P2: 2, P3: 1 });

const STOPWORDS = Object.freeze(new Set([
  'a', 'an', 'and', 'are', 'as', 'at', 'be', 'been', 'being', 'but', 'by',
  'can', 'could', 'did', 'do', 'does', 'doing', 'done', 'for', 'from', 'get',
  'got', 'had', 'has', 'have', 'having', 'he', 'her', 'here', 'hers', 'him',
  'his', 'how', 'i', 'if', 'in', 'into', 'is', 'it', 'its', 'just', 'may',
  'me', 'might', 'more', 'most', 'my', 'no', 'not', 'now', 'of', 'on', 'or',
  'other', 'our', 'ours', 'out', 'over', 'please', 'same', 'see', 'she',
  'should', 'so', 'some', 'such', 'than', 'that', 'the', 'their', 'theirs',
  'them', 'then', 'there', 'these', 'they', 'this', 'those', 'through', 'to',
  'too', 'under', 'until', 'up', 'us', 'very', 'was', 'we', 'were', 'what',
  'when', 'where', 'which', 'while', 'who', 'why', 'will', 'with', 'would',
  'you', 'your', 'yours', 'hello', 'hi', 'hey', 'thanks', 'thank', 'regards',
  'redacted', 'neutralized', 'wire', 'tag', 'boundary',
]));

const NEGATIVE_SENTIMENT_PATTERNS = Object.freeze([
  /\b(?:furious|angry|unacceptable|ridiculous|terrible|horrible|frustrated|frustrating|broken|unusable)\b/i,
  /\b(?:cancel(?:ing|lation)?|not\s+renewing|switching\s+to|moving\s+away|evaluating\s+alternatives|churn)\b/i,
  /\b(?:still\s+broken|happening\s+again|nobody\s+replied|waiting\s+days|urgent\s+escalation|completely\s+blocked)\b/i,
]);

const POSIX_AND_KNOWN_ERROR_CODES = Object.freeze(new Set([
  'EACCES', 'ENOENT', 'ECONNREFUSED', 'ETIMEDOUT', 'ENOSPC', 'EMFILE', 'ELOOP',
  'EPERM', 'EADDRINUSE', 'ECONNRESET', 'EPIPE', 'EISDIR', 'ENOTDIR', 'EBUSY',
  'EROFS', 'EFBIG', 'EINVAL', 'ENOTFOUND', 'EAI_AGAIN',
  'ERR_MODULE_NOT_FOUND', 'ERR_INVALID_ARG_TYPE', 'ERR_HTTP_HEADERS_SENT',
  'ERR_TLS_CERT_ALTNAME_INVALID', 'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
  'CERT_HAS_EXPIRED', 'ERR_STREAM_DESTROYED', 'ERR_FS_EISDIR',
  'ERROR_ACCESS_DENIED', 'ERROR_FILE_NOT_FOUND', 'ERROR_PATH_NOT_FOUND',
  'ERROR_SHARING_VIOLATION',
]));

function makeClusterError(code, message) {
  const err = new Error(message);
  err.code = code;
  return err;
}

function toPosixRel(rootDir, targetPath) {
  const rel = path.relative(rootDir, targetPath);
  return rel.split(path.sep).join('/') || '.';
}

function truncateUtf8(str, maxBytes) {
  const s = String(str == null ? '' : str);
  if (maxBytes <= 0) return '';
  if (Buffer.byteLength(s, 'utf8') <= maxBytes) return s;
  let lo = 0;
  let hi = s.length;
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    if (Buffer.byteLength(s.slice(0, mid), 'utf8') <= maxBytes) {
      lo = mid;
    } else {
      hi = mid - 1;
    }
  }
  return s.slice(0, lo);
}

function sqlQuote(value) {
  const cleaned = String(value == null ? '' : value).replace(/\0/g, '');
  // Encode multiline strings as single-line SQLite hex blobs cast to TEXT so stdin SQL
  // stays strictly single-line and immune to sqlite3 dot-command (.shell/.system/.load) injection.
  if (cleaned.includes('\n') || cleaned.includes('\r')) {
    return `CAST(X'${Buffer.from(cleaned, 'utf8').toString('hex')}' AS TEXT)`;
  }
  return `'${cleaned.replace(/'/g, "''")}'`;
}

// ---------------------------------------------------------------------------
// 1. Trust-Boundary Wrapping & PII / Secret / Regulated-Data Scrubbing
// ---------------------------------------------------------------------------

/**
 * Unwraps the scrubbed inner body produced by `hooks/store.js`
 * `wrapUntrustedExternalHumanData` (or calls `scrubUntrustedBody` directly if exported).
 */
function runStoreScrub(rawText, source = 'ticket') {
  if (typeof store.scrubUntrustedBody === 'function') {
    return store.scrubUntrustedBody(rawText);
  }
  const wrapped = wrapUntrustedExternalHumanData(rawText, source);
  const firstNl = wrapped.indexOf('\n');
  const lastNl = wrapped.lastIndexOf('\n');
  if (firstNl >= 0 && lastNl > firstNl) {
    return wrapped.slice(firstNl + 1, lastNl);
  }
  return '';
}

function isPureBase64LikeLine(line) {
  const trimmed = String(line || '').trim();
  if (trimmed.length < 12) return false;
  return /^[A-Za-z0-9+/_-]+={0,2}$/.test(trimmed);
}

/**
 * Scrubs an untrusted external-human string through `hooks/store.js` BEFORE any
 * storage, SQLite write, tokenization, embedding, or scoring.
 *
 * Guarantees post-condition:
 *   `findSensitiveMatchDetailed(scrubbed) === null && !scanRegulatedData(scrubbed).detected`
 * even against zero-width obfuscation, confusable separators, URL encoding, JSON
 * unicode escapes, or single/multi-line Base64 smuggling.
 */
function scrubExternalField(rawText, options = {}) {
  const source = options.source || 'ticket';
  const maxChars = options.maxChars || MAX_TICKET_BODY_CHARS;
  const singleLine = Boolean(options.singleLine);
  const raw = String(rawText == null ? '' : rawText).slice(0, Math.max(maxChars * 4, 16384));

  // Inspect raw input for safety metadata ONLY (never retain raw matched substrings)
  const rawSensitive = findSensitiveMatchDetailed(raw);
  const rawRegulated = scanRegulatedData(raw);
  const rawInjection = detectPromptInjection(raw);

  // Strip invisible obfuscation characters first so zero-width/bidi tricks cannot evade scrubbers
  const deInvis = stripInvisibleChars(raw);
  let scrubbed = runStoreScrub(deInvis, source);

  // Defense-in-depth post-scrub pass: eliminate any surviving obfuscated/encoded sensitive payloads
  const stillFlagged = (text) =>
    Boolean(findSensitiveMatchDetailed(text)) || scanRegulatedData(text).detected;

  if (stillFlagged(scrubbed)) {
    // Re-scrub normalized Unicode confusable separators line by line
    const lines = scrubbed.split('\n');
    const cleanLines = lines.map((line) => {
      if (!stillFlagged(line)) return line;
      const normLine = runStoreScrub(normalizeUnicodeForScan(line), source);
      if (!stillFlagged(normLine)) return normLine;

      // Redact individual whitespace tokens that still carry encoded secrets/PII (e.g. Base64/URL-encoded)
      const tokens = normLine.split(/(\s+)/);
      const cleanTokens = tokens.map((tok) => {
        if (!tok || /^\s+$/.test(tok)) return tok;
        return stillFlagged(tok) ? '[redacted]' : tok;
      });
      const rejoined = cleanTokens.join('');
      if (!stillFlagged(rejoined)) return rejoined;
      return '[redacted]';
    });
    scrubbed = cleanLines.join('\n');

    // Catch multiline Base64 blocks or cross-line spans
    if (stillFlagged(scrubbed)) {
      scrubbed = scrubbed
        .split('\n')
        .map((line) => (isPureBase64LikeLine(line) ? '[redacted]' : line))
        .join('\n');
    }
    if (stillFlagged(scrubbed)) {
      scrubbed = '[redacted]';
    }
  }

  scrubbed = stripSpoofedWireTags(scrubbed);
  if (singleLine) {
    scrubbed = sanitizeText(scrubbed, maxChars);
  } else {
    scrubbed = scrubbed.replace(/\r\n/g, '\n').replace(/\r/g, '\n').trim().slice(0, maxChars);
  }

  // Final post-condition assertion
  if (stillFlagged(scrubbed)) {
    scrubbed = '[redacted]';
  }

  return {
    text: scrubbed,
    wrapped: wrapUntrustedExternalHumanData(scrubbed, source),
    sensitiveRedacted: Boolean(rawSensitive),
    regulatedDetected: rawRegulated.detected,
    regulatedDomains: rawRegulated.domains.slice(),
    promptInjectionDetected: rawInjection.detected,
    promptInjectionSignals: rawInjection.signals.slice(),
  };
}

// ---------------------------------------------------------------------------
// 2. Bounded Ticket Ingestion & Normalization
// ---------------------------------------------------------------------------

function parseRawTicketBatch(rawText, label = 'ticket batch') {
  const normalized = String(rawText || '').replace(/^\uFEFF/, '').trim();
  if (!normalized) {
    return [];
  }

  // Try JSON first (array, wrapper object, or single ticket object)
  if (normalized.startsWith('[') || normalized.startsWith('{')) {
    let parsed = null;
    try {
      parsed = JSON.parse(normalized);
    } catch {
      // May be JSONL where each line starts with '{'
      parsed = null;
    }
    if (parsed !== null) {
      if (Array.isArray(parsed)) {
        return parsed;
      }
      if (isPlainObject(parsed)) {
        if (Array.isArray(parsed.tickets)) return parsed.tickets;
        if (Array.isArray(parsed.items)) return parsed.items;
        if (Array.isArray(parsed.records)) return parsed.records;
        return [parsed];
      }
      throw makeClusterError('TICKET_INVALID_FORMAT', `Invalid ${label}: expected JSON array, object, or JSONL`);
    }
  }

  // Parse as JSONL (LF/CRLF tolerant on input; all output/storage is strictly LF-only)
  const lines = normalized.split(/\r?\n/);
  const rows = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line) continue;
    let obj;
    try {
      obj = JSON.parse(line);
    } catch (err) {
      throw makeClusterError(
        'TICKET_INVALID_JSONL',
        `Invalid JSONL on line ${i + 1} of ${label}: ${err.message}`
      );
    }
    if (!isPlainObject(obj)) {
      throw makeClusterError(
        'TICKET_INVALID_JSONL',
        `Line ${i + 1} of ${label} must be a JSON object`
      );
    }
    rows.push(obj);
  }
  return rows;
}

function loadRawTicketsFromPath(inputPath, resolvedRoot) {
  if (typeof inputPath !== 'string' || !inputPath.trim() || inputPath.includes('\0')) {
    throw makeClusterError('TICKET_INVALID_INPUT', 'Invalid --input path: expected non-empty file path');
  }
  const resolvedInput = path.resolve(resolvedRoot, inputPath.trim());
  assertNoSymlinksInAncestors(resolvedInput);
  const st = assertNotSymlinkIfExists(resolvedInput, 'ticket input file');
  if (!st) {
    throw makeClusterError('TICKET_INPUT_MISSING', `Ticket input file not found: ${inputPath}`);
  }
  if (!st.isFile()) {
    throw makeClusterError('TICKET_INPUT_NOT_FILE', `Ticket input path must be a regular file: ${inputPath}`);
  }
  const raw = readRegularFileBounded(resolvedInput, {
    encoding: 'utf8',
    maxBytes: MAX_INPUT_FILE_BYTES,
    label: 'ticket batch input',
  });
  return {
    resolvedInput,
    rawTickets: parseRawTicketBatch(raw, path.basename(resolvedInput)),
  };
}

function normalizeTicketTimestamp(rawTs) {
  if (typeof rawTs !== 'string' || !rawTs.trim()) return '';
  const ts = Date.parse(rawTs.trim());
  if (!Number.isFinite(ts)) return '';
  return new Date(ts).toISOString();
}

function detectNegativeSentiment(rawSentiment, scrubbedText) {
  if (typeof rawSentiment === 'number' && Number.isFinite(rawSentiment)) {
    return rawSentiment <= -0.3;
  }
  const s = String(rawSentiment || '').trim().toLowerCase();
  if (['negative', 'angry', 'frustrated', 'hostile', 'critical', 'escalated', 'urgent'].includes(s)) {
    return true;
  }
  for (const re of NEGATIVE_SENTIMENT_PATTERNS) {
    if (re.test(scrubbedText)) return true;
  }
  return false;
}

/**
 * Scrubs and normalizes raw untrusted ticket records using an explicit safe field
 * allowlist so zero raw PII/secrets/regulated metadata survive ingestion.
 */
function ingestAndScrubTickets(rawTickets) {
  if (!Array.isArray(rawTickets)) {
    throw makeClusterError('TICKET_INVALID_FORMAT', 'Expected an array of ticket objects');
  }

  const capped = rawTickets.length > MAX_TICKETS_PER_BATCH;
  const slice = rawTickets.slice(0, MAX_TICKETS_PER_BATCH);
  const scrubbedTickets = [];
  const seenIds = new Set();

  let sensitiveRedactedCount = 0;
  let regulatedDetectedCount = 0;
  let promptInjectionCount = 0;
  const regulatedDomainsSet = new Set();

  const ALLOWED_TICKET_STATUSES = new Set([
    'open',
    'new',
    'pending',
    'triaged',
    'in_progress',
    'in-progress',
    'waiting',
    'escalated',
    'reopened',
    'resolved',
    'closed',
    'loop_closed',
    'done',
    'fixed',
    'hold',
    'on_hold',
    'blocked',
  ]);

  for (let idx = 0; idx < slice.length; idx++) {
    const raw = isPlainObject(slice[idx]) ? slice[idx] : { body: String(slice[idx] == null ? '' : slice[idx]) };

    const rawId = raw.id ?? raw.ticketId ?? raw.ticket_id ?? `TKT-${String(idx + 1).padStart(4, '0')}`;
    const idRes = scrubExternalField(String(rawId), {
      source: `ticket:idx-${idx + 1}:id`,
      maxChars: 48,
      singleLine: true,
    });
    let safeId =
      idRes.sensitiveRedacted || idRes.regulatedDetected || idRes.promptInjectionDetected
        ? ''
        : sanitizeText(idRes.text, 48).replace(/[^A-Za-z0-9_.:-]/g, '-');
    if (!safeId || safeId === '[redacted]' || seenIds.has(safeId)) {
      safeId = `TKT-${String(idx + 1).padStart(4, '0')}`;
    }
    while (seenIds.has(safeId)) {
      safeId = `${safeId}-${idx + 1}`;
    }
    seenIds.add(safeId);

    const rawSubject = raw.subject ?? raw.title ?? raw.summary ?? '';
    const rawBody = raw.body ?? raw.description ?? raw.message ?? raw.text ?? raw.content ?? '';

    const subjectRes = scrubExternalField(rawSubject, {
      source: `ticket:${safeId}:subject`,
      maxChars: MAX_TICKET_SUBJECT_CHARS,
      singleLine: true,
    });
    const bodyRes = scrubExternalField(rawBody, {
      source: `ticket:${safeId}:body`,
      maxChars: MAX_TICKET_BODY_CHARS,
      singleLine: false,
    });

    const allFieldResults = [idRes, subjectRes, bodyRes];

    const rawTags = Array.isArray(raw.tags)
      ? raw.tags
      : Array.isArray(raw.labels)
      ? raw.labels
      : [];
    const safeTags = [];
    for (const tag of rawTags.slice(0, 12)) {
      const scrubbedTag = scrubExternalField(String(tag || ''), {
        source: `ticket:${safeId}:tag`,
        maxChars: 48,
        singleLine: true,
      });
      allFieldResults.push(scrubbedTag);
      if (scrubbedTag.text && scrubbedTag.text !== '[redacted]' && !safeTags.includes(scrubbedTag.text.toLowerCase())) {
        safeTags.push(scrubbedTag.text.toLowerCase());
      }
    }

    const rawCategory = raw.category ?? raw.topic ?? '';
    const categoryRes = rawCategory
      ? scrubExternalField(String(rawCategory), {
          source: `ticket:${safeId}:category`,
          maxChars: 48,
          singleLine: true,
        })
      : null;
    if (categoryRes) allFieldResults.push(categoryRes);
    const safeCategory = categoryRes ? categoryRes.text.toLowerCase() : '';

    const rawErrorCode = raw.errorCode ?? raw.error_code ?? '';
    const errorCodeRes = rawErrorCode
      ? scrubExternalField(String(rawErrorCode), {
          source: `ticket:${safeId}:error-code`,
          maxChars: 48,
          singleLine: true,
        })
      : null;
    if (errorCodeRes) allFieldResults.push(errorCodeRes);
    const safeErrorCode = errorCodeRes ? errorCodeRes.text : '';

    const rawStatusStr = raw.status == null ? '' : String(raw.status);
    const statusRes = rawStatusStr
      ? scrubExternalField(rawStatusStr, {
          source: `ticket:${safeId}:status`,
          maxChars: 24,
          singleLine: true,
        })
      : null;
    if (statusRes) allFieldResults.push(statusRes);
    const statusCandidate = statusRes ? sanitizeText(statusRes.text, 24).toLowerCase() : 'open';
    const status = ALLOWED_TICKET_STATUSES.has(statusCandidate) ? statusCandidate : 'open';

    const sensitiveRedacted = allFieldResults.some((r) => r.sensitiveRedacted);
    const regulatedDetected = allFieldResults.some((r) => r.regulatedDetected);
    const regulatedDomains = [...new Set(allFieldResults.flatMap((r) => r.regulatedDomains || []))];
    const promptInjectionDetected = allFieldResults.some((r) => r.promptInjectionDetected);
    const promptInjectionSignals = [...new Set(allFieldResults.flatMap((r) => r.promptInjectionSignals || []))];

    if (sensitiveRedacted) sensitiveRedactedCount += 1;
    if (regulatedDetected) {
      regulatedDetectedCount += 1;
      for (const d of regulatedDomains) regulatedDomainsSet.add(d);
    }
    if (promptInjectionDetected) promptInjectionCount += 1;

    const reopenCountRaw = Number(raw.reopenCount ?? raw.reopen_count ?? (raw.reopened || status === 'reopened' ? 1 : 0));
    const reopenCount = Number.isFinite(reopenCountRaw) && reopenCountRaw > 0 ? Math.floor(reopenCountRaw) : 0;
    const reopened = Boolean(raw.reopened || status === 'reopened' || reopenCount > 0);

    // Never trust reproVerified on a ticket flagged for prompt injection
    const reproVerified = promptInjectionDetected ? false : Boolean(raw.reproVerified ?? raw.repro_verified);

    const combinedScrubbed = [subjectRes.text, bodyRes.text, safeErrorCode, ...safeTags].filter(Boolean).join('\n');
    const negativeSentiment = detectNegativeSentiment(raw.sentiment, combinedScrubbed);
    const createdAt = normalizeTicketTimestamp(raw.createdAt ?? raw.created_at ?? raw.timestamp ?? raw.timestampIso);

    const rawSev = String(raw.severity ?? raw.priority ?? '').trim().toUpperCase();
    const declaredPriority = Object.prototype.hasOwnProperty.call(PRIORITY_ORDER, rawSev) ? rawSev : null;

    scrubbedTickets.push({
      id: safeId,
      subject: subjectRes.text || '(scrubbed subject)',
      body: bodyRes.text,
      tags: safeTags,
      declaredCategory: safeCategory,
      declaredErrorCode: safeErrorCode,
      declaredPriority,
      status,
      reopened,
      reopenCount,
      reproVerified,
      negativeSentiment,
      createdAt,
      sensitiveRedacted,
      regulatedDetected,
      regulatedDomains,
      promptInjectionDetected,
      promptInjectionSignals,
    });
  }

  return {
    tickets: scrubbedTickets,
    capped,
    totalInputCount: rawTickets.length,
    redactionStats: {
      sensitiveRedactedCount,
      regulatedDetectedCount,
      regulatedDomains: [...regulatedDomainsSet].sort(),
      promptInjectionCount,
    },
  };
}

// ---------------------------------------------------------------------------
// 3. Tokenization & Error-Code Extraction (Strictly on Scrubbed Text)
// ---------------------------------------------------------------------------

function extractErrorCodesFromText(text) {
  const s = String(text || '');
  const found = new Set();

  // HTTP 4xx/5xx (explicit HTTP prefix or error/status code context)
  const httpRe = /\b(?:HTTP(?:\/[12](?:\.\d)?)?\s+|(?:status|error)\s*(?:code)?\s*[:=]?\s*)([45]\d{2})\b/gi;
  let m;
  while ((m = httpRe.exec(s)) !== null) {
    found.add(`HTTP ${m[1]}`);
  }

  // Known POSIX / Node / Windows uppercase error codes
  const codeRe = /\b([A-Z][A-Z0-9_]{3,40})\b/g;
  while ((m = codeRe.exec(s)) !== null) {
    const cand = m[1];
    if (POSIX_AND_KNOWN_ERROR_CODES.has(cand) || cand.startsWith('ERR_') || cand.startsWith('ERROR_')) {
      found.add(cand);
    }
  }

  return [...found].sort();
}

function tokenizeScrubbedText(text) {
  const cleaned = String(text || '')
    .replace(/\[redacted\]/gi, ' ')
    .replace(/\(neutralized-(?:wire|boundary)-tag\)/gi, ' ')
    .toLowerCase();
  const rawMatches = cleaned.match(/[a-z0-9][a-z0-9_-]{1,31}/g) || [];
  const tokens = [];
  for (const tok of rawMatches) {
    if (STOPWORDS.has(tok)) continue;
    // Skip pure long numbers (IDs/timestamps) except HTTP 4xx/5xx status codes
    if (/^\d+$/.test(tok) && !/^[45]\d{2}$/.test(tok)) continue;
    tokens.push(tok);
    if (tok.includes('_') || tok.includes('-')) {
      for (const part of tok.split(/[_-]+/)) {
        if (part.length >= 2 && !STOPWORDS.has(part) && (!/^\d+$/.test(part) || /^[45]\d{2}$/.test(part))) {
          tokens.push(part);
        }
      }
    }
  }
  return tokens;
}

function prepareTicketFeatures(tickets) {
  const df = new Map();
  const prepared = tickets.map((t) => {
    const subjectTokens = tokenizeScrubbedText(t.subject);
    const bodyTokens = tokenizeScrubbedText(t.body);
    const tagTokens = t.tags.flatMap((tag) => tokenizeScrubbedText(tag));
    const errorCodes = extractErrorCodesFromText(
      [t.subject, t.body, t.declaredErrorCode].filter(Boolean).join(' ')
    );
    const errorTokens = errorCodes.map((c) => c.toLowerCase().replace(/\s+/g, '_'));

    // Weighted term frequency map (subject 2x, error codes 2x, body/tags 1x)
    const tf = new Map();
    const addTf = (tok, weight) => {
      tf.set(tok, (tf.get(tok) || 0) + weight);
    };
    for (const tok of subjectTokens) addTf(tok, 2);
    for (const tok of bodyTokens) addTf(tok, 1);
    for (const tok of tagTokens) addTf(tok, 1.5);
    for (const tok of errorTokens) addTf(tok, 2);

    const tokenSet = new Set(tf.keys());
    for (const tok of tokenSet) {
      df.set(tok, (df.get(tok) || 0) + 1);
    }

    const docLength = Array.from(tf.values()).reduce((sum, v) => sum + v, 0) || 1;
    return {
      ticket: t,
      tf,
      tokenSet,
      errorCodes,
      docLength,
      ftsTokens: [...tokenSet].slice(0, 64).join(' '),
    };
  });

  const N = Math.max(1, prepared.length);
  const idf = new Map();
  for (const [tok, freq] of df.entries()) {
    idf.set(tok, Math.log(1 + (N - freq + 0.5) / (freq + 0.5)));
  }

  // Compute top distinctive query tokens per ticket (sorted by tf * idf)
  for (const feat of prepared) {
    const ranked = [...feat.tf.entries()]
      .map(([tok, freq]) => ({ tok, score: freq * (idf.get(tok) || 1) }))
      .sort((a, b) => (b.score !== a.score ? b.score - a.score : a.tok.localeCompare(b.tok)));
    feat.topTokens = ranked.slice(0, 10).map((r) => r.tok);
  }

  return { prepared, idf };
}

function jaccardSimilarity(setA, setB) {
  if (!setA || !setB || setA.size === 0 || setB.size === 0) return 0;
  let inter = 0;
  const [small, large] = setA.size <= setB.size ? [setA, setB] : [setB, setA];
  for (const tok of small) {
    if (large.has(tok)) inter += 1;
  }
  const union = setA.size + setB.size - inter;
  return union > 0 ? inter / union : 0;
}

function sharedErrorCodeBoost(codesA, codesB) {
  if (!codesA || !codesB || codesA.length === 0 || codesB.length === 0) return 0;
  for (const c of codesA) {
    if (codesB.includes(c)) return 0.15;
  }
  return 0;
}

// ---------------------------------------------------------------------------
// 4. SQLite FTS5 Primary Indexer & Similarity Engine (shell: false, scrubbed env)
// ---------------------------------------------------------------------------

function resolveSqliteDbPath(resolvedRoot, dbOption, env = process.env) {
  if (typeof dbOption === 'string' && dbOption.trim()) {
    const raw = dbOption.trim();
    if (raw.includes('\0')) {
      throw makeClusterError('DB_INVALID_PATH', 'Invalid --db path: contains NUL byte');
    }
    if (/^(?:file:|:\w+:)/i.test(raw)) {
      throw makeClusterError('DB_INVALID_PATH', 'Refusing SQLite URI or special identifier in --db');
    }
    return assertSafeEngineOutputPath(raw, resolvedRoot, {
      env,
      flagName: '--db',
      label: 'sqlite database',
      invalidCode: 'DB_INVALID_PATH',
      protectedCode: 'ENGINE_PROTECTED_OUT',
    });
  }
  const resolvedDb = assertPathWithinRoot(resolvedRoot, DEFAULT_DB_REL_PATH, 'sqlite database');
  const existing = assertNotSymlinkIfExists(resolvedDb, 'sqlite database');
  if (existing && existing.isDirectory()) {
    throw makeClusterError('DB_INVALID_PATH', `Refusing directory as default sqlite database: ${DEFAULT_DB_REL_PATH}`);
  }
  return resolvedDb;
}

function runSqliteScript(sqlitePath, resolvedDb, sqlScript, options = {}) {
  const env = scrubChildEnv(options.env || process.env);
  const spawnFn = options.spawnFn || spawnSync;
  const args = ['-batch', '-noheader', resolvedDb];
  const inv = resolveWindowsSafeInvocation(sqlitePath, args, env);
  return spawnFn(inv.binary, inv.args, {
    cwd: options.resolvedRoot || process.cwd(),
    env,
    input: sqlScript,
    encoding: 'utf8',
    timeout: 15000,
    maxBuffer: 8 * 1024 * 1024,
    shell: false,
    stdio: ['pipe', 'pipe', 'pipe'],
  });
}

function buildFtsMatchExpression(tokens) {
  const safeTerms = [];
  const seen = new Set();
  for (const tok of tokens) {
    const parts = String(tok || '').toLowerCase().split(/[^a-z0-9_]+/);
    for (const part of parts) {
      if (part.length >= 2 && !seen.has(part)) {
        seen.add(part);
        safeTerms.push(`"${part}"`);
        if (safeTerms.length >= 10) break;
      }
    }
    if (safeTerms.length >= 10) break;
  }
  return safeTerms.join(' OR ');
}

/**
 * Indexes scrubbed tickets into SQLite FTS5 (`tickets_fts`) and queries BM25
 * neighbor similarities using strictly escaped stdin SQL and `shell: false`.
 */
function indexAndScoreWithSqliteFts5(prepared, options = {}) {
  const { resolvedRoot, dbOption, env, spawnFn, findExecutableFn, batchId } = options;
  const sqlitePath = findExecutableFn('sqlite3', env);
  if (!sqlitePath) {
    return { ok: false, reason: 'sqlite3-not-found', dbPath: null, neighborScores: null };
  }

  const resolvedDb = resolveSqliteDbPath(resolvedRoot, dbOption, env);
  const dbDir = path.dirname(resolvedDb);
  assertNoSymlinksInAncestors(dbDir);
  fs.mkdirSync(dbDir, { recursive: true, mode: 0o700 });
  const dirStat = assertNotSymlinkIfExists(dbDir, 'sqlite parent directory');
  if (!dirStat || !dirStat.isDirectory()) {
    throw makeClusterError('DB_INVALID_PATH', `SQLite parent directory unavailable: ${dbDir}`);
  }

  const ddlAndUpsert = [
    'PRAGMA journal_mode = DELETE;',
    'PRAGMA synchronous = NORMAL;',
    'CREATE TABLE IF NOT EXISTS tickets_meta (',
    '  ticket_id TEXT PRIMARY KEY,',
    '  batch_id TEXT NOT NULL,',
    '  subject TEXT NOT NULL,',
    '  body TEXT NOT NULL,',
    '  status TEXT NOT NULL,',
    '  reopened INTEGER NOT NULL,',
    '  reopen_count INTEGER NOT NULL,',
    '  repro_verified INTEGER NOT NULL,',
    '  regulated_detected INTEGER NOT NULL,',
    '  injection_detected INTEGER NOT NULL,',
    '  created_at TEXT NOT NULL',
    ');',
    'CREATE VIRTUAL TABLE IF NOT EXISTS tickets_fts USING fts5(',
    '  ticket_id UNINDEXED,',
    '  subject,',
    '  body,',
    '  tokens,',
    "  tokenize = 'unicode61 remove_diacritics 2'",
    ');',
    'BEGIN IMMEDIATE;',
  ];

  for (const feat of prepared) {
    const t = feat.ticket;
    ddlAndUpsert.push(
      `DELETE FROM tickets_fts WHERE ticket_id = ${sqlQuote(t.id)};`,
      `INSERT OR REPLACE INTO tickets_meta (ticket_id, batch_id, subject, body, status, reopened, reopen_count, repro_verified, regulated_detected, injection_detected, created_at) VALUES (${[
        sqlQuote(t.id),
        sqlQuote(batchId),
        sqlQuote(t.subject),
        sqlQuote(t.body),
        sqlQuote(t.status),
        t.reopened ? 1 : 0,
        t.reopenCount,
        t.reproVerified ? 1 : 0,
        t.regulatedDetected ? 1 : 0,
        t.promptInjectionDetected ? 1 : 0,
        sqlQuote(t.createdAt),
      ].join(', ')});`,
      `INSERT INTO tickets_fts (ticket_id, subject, body, tokens) VALUES (${[
        sqlQuote(t.id),
        sqlQuote(t.subject),
        sqlQuote(t.body),
        sqlQuote(feat.ftsTokens),
      ].join(', ')});`
    );
  }
  ddlAndUpsert.push('COMMIT;');

  const upsertRes = runSqliteScript(sqlitePath, resolvedDb, `${ddlAndUpsert.join('\n')}\n`, {
    env,
    spawnFn,
    resolvedRoot,
  });
  if (upsertRes.error || upsertRes.status !== 0) {
    const errMsg = upsertRes.error
      ? String(upsertRes.error.message || upsertRes.error)
      : String(upsertRes.stderr || `exit ${upsertRes.status}`).trim();
    return {
      ok: false,
      reason: `sqlite3-index-failed: ${errMsg.slice(0, 160)}`,
      dbPath: null,
      neighborScores: null,
    };
  }

  try {
    fs.chmodSync(resolvedDb, 0o600);
  } catch {
    // Best-effort chmod (ignored on platforms where unsupported)
  }

  // Query FTS5 bm25 candidate similarities in one batched stdin invocation
  const batchIdSet = new Set(prepared.map((f) => f.ticket.id));
  const idToIndex = new Map(prepared.map((f, idx) => [f.ticket.id, idx]));
  const queryLines = ['.separator "\t"'];

  for (let i = 0; i < prepared.length; i++) {
    const matchExpr = buildFtsMatchExpression(prepared[i].topTokens);
    if (!matchExpr) continue;
    queryLines.push(
      `SELECT ${sqlQuote(String(i))}, ticket_id, bm25(tickets_fts, 0.0, 2.0, 1.0, 1.5) AS score ` +
        `FROM tickets_fts WHERE tickets_fts MATCH ${sqlQuote(matchExpr)} ORDER BY score ASC LIMIT 64;`
    );
  }

  const neighborMaps = prepared.map(() => new Map());
  if (queryLines.length > 1) {
    const queryRes = runSqliteScript(sqlitePath, resolvedDb, `${queryLines.join('\n')}\n`, {
      env,
      spawnFn,
      resolvedRoot,
    });
    if (queryRes.error || queryRes.status !== 0) {
      const errMsg = queryRes.error
        ? String(queryRes.error.message || queryRes.error)
        : String(queryRes.stderr || `exit ${queryRes.status}`).trim();
      return {
        ok: false,
        reason: `sqlite3-query-failed: ${errMsg.slice(0, 160)}`,
        dbPath: resolvedDb,
        neighborScores: null,
      };
    }

    const rawScoresPerIdx = prepared.map(() => new Map());
    for (const line of String(queryRes.stdout || '').split(/\r?\n/)) {
      if (!line.trim()) continue;
      const parts = line.split('\t');
      if (parts.length < 3) continue;
      const srcIdx = Number(parts[0]);
      const targetId = parts[1];
      const rawBm25 = Number(parts[2]);
      if (!Number.isInteger(srcIdx) || srcIdx < 0 || srcIdx >= prepared.length) continue;
      if (!batchIdSet.has(targetId) || !Number.isFinite(rawBm25)) continue;
      const dstIdx = idToIndex.get(targetId);
      rawScoresPerIdx[srcIdx].set(dstIdx, Math.abs(rawBm25));
    }

    for (let i = 0; i < prepared.length; i++) {
      const scoreMap = rawScoresPerIdx[i];
      if (scoreMap.size === 0) continue;
      let normBase = scoreMap.get(i) || 0;
      for (const val of scoreMap.values()) {
        if (val > normBase) normBase = val;
      }
      if (normBase <= 0) normBase = 1;
      for (const [j, val] of scoreMap.entries()) {
        if (i === j) continue;
        const bm25Norm = Math.min(1, val / normBase);
        const jacc = jaccardSimilarity(prepared[i].tokenSet, prepared[j].tokenSet);
        const errBoost = sharedErrorCodeBoost(prepared[i].errorCodes, prepared[j].errorCodes);
        const combined = Math.min(1, 0.55 * bm25Norm + 0.45 * jacc + errBoost);
        neighborMaps[i].set(j, combined);
      }
    }
  }

  return {
    ok: true,
    engine: 'sqlite-fts5',
    dbPath: resolvedDb,
    neighborScores: neighborMaps,
  };
}

// ---------------------------------------------------------------------------
// 5. Pure-JS Deterministic Okapi BM25 + Jaccard Fallback
// ---------------------------------------------------------------------------

function computePureJsBm25Neighbors(prepared, idf) {
  const N = prepared.length;
  const neighborMaps = prepared.map(() => new Map());
  if (N <= 1) return neighborMaps;

  const avgdl = prepared.reduce((acc, f) => acc + f.docLength, 0) / N || 1;
  const k1 = 1.5;
  const b = 0.75;

  // Build inverted index so candidate lookup stays sparse and fast for 200+ tickets
  const postings = new Map();
  for (let i = 0; i < N; i++) {
    for (const tok of prepared[i].tokenSet) {
      let list = postings.get(tok);
      if (!list) {
        list = [];
        postings.set(tok, list);
      }
      list.push(i);
    }
  }

  const bm25Score = (queryTokens, docFeat) => {
    let total = 0;
    for (const tok of queryTokens) {
      const freq = docFeat.tf.get(tok) || 0;
      if (freq <= 0) continue;
      const termIdf = idf.get(tok) || 0.5;
      const denom = freq + k1 * (1 - b + (b * docFeat.docLength) / avgdl);
      total += termIdf * ((freq * (k1 + 1)) / denom);
    }
    return total;
  };

  for (let i = 0; i < N; i++) {
    const qTokens = prepared[i].topTokens;
    if (qTokens.length === 0) continue;
    const candidates = new Set();
    for (const tok of qTokens) {
      const list = postings.get(tok);
      if (!list) continue;
      for (const docIdx of list) {
        if (docIdx !== i) candidates.add(docIdx);
      }
    }
    if (candidates.size === 0) continue;

    const selfScore = bm25Score(qTokens, prepared[i]) || 1;
    for (const j of candidates) {
      const raw = bm25Score(qTokens, prepared[j]);
      const bm25Norm = Math.min(1, raw / selfScore);
      const jacc = jaccardSimilarity(prepared[i].tokenSet, prepared[j].tokenSet);
      const errBoost = sharedErrorCodeBoost(prepared[i].errorCodes, prepared[j].errorCodes);
      const combined = Math.min(1, 0.55 * bm25Norm + 0.45 * jacc + errBoost);
      neighborMaps[i].set(j, combined);
    }
  }

  return neighborMaps;
}

// ---------------------------------------------------------------------------
// 6. Optional Loopback-Only Local Ollama Embeddings (Fail-Closed Policy)
// ---------------------------------------------------------------------------

/**
 * Validates that an Ollama endpoint URL is strictly loopback (`127.0.0.1`, `[::1]`, or `localhost`),
 * uses plain `http:` without credentials, and cannot target remote or private non-loopback hosts.
 */
function validateOllamaLoopbackUrl(rawUrl) {
  const input = String(rawUrl || DEFAULT_OLLAMA_URL).trim();
  if (!input || input.includes('\0') || input.length > 256) {
    throw makeClusterError('OLLAMA_NON_LOOPBACK_URL', 'Invalid --ollama-url: expected loopback http://127.0.0.1:11434');
  }
  let parsed;
  try {
    parsed = new URL(input);
  } catch {
    throw makeClusterError('OLLAMA_NON_LOOPBACK_URL', `Malformed --ollama-url: ${input.slice(0, 80)}`);
  }
  if (parsed.protocol !== 'http:') {
    throw makeClusterError(
      'OLLAMA_NON_LOOPBACK_URL',
      `Refusing non-http protocol "${parsed.protocol}" for local --ollama-url (must be http://127.0.0.1 or http://[::1])`
    );
  }
  if (parsed.username || parsed.password) {
    throw makeClusterError('OLLAMA_NON_LOOPBACK_URL', 'Refusing credentials in --ollama-url');
  }
  const host = parsed.hostname.toLowerCase();
  if (!LOOPBACK_HOSTS.has(host)) {
    throw makeClusterError(
      'OLLAMA_NON_LOOPBACK_URL',
      `Refusing non-loopback --ollama-url host "${host}" (allowed: 127.0.0.1, [::1], localhost)`
    );
  }
  const port = parsed.port ? Number(parsed.port) : 11434;
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw makeClusterError('OLLAMA_NON_LOOPBACK_URL', `Invalid port in --ollama-url: ${parsed.port}`);
  }
  return {
    origin: `${parsed.protocol}//${parsed.host}`,
    hostname: host === '[::1]' ? '::1' : host,
    port,
  };
}

/**
 * Fail-closed policy check for `--ollama` embeddings:
 *   - Must be explicitly opted in (`options.ollama === true`)
 *   - Must NOT be in `--enclave` / `CREW_ENCLAVE=1` mode
 *   - `.userchamp.json` `complianceCompartment` MUST be `'commercial'` (rejects `cmmc`, `finsec`, `hipaa`)
 *   - Endpoint MUST pass `validateOllamaLoopbackUrl`
 */
function validateOllamaPolicy(options = {}, storeCfg = null) {
  if (!options.ollama) {
    return { requested: false, allowed: false, url: null, model: null, timeoutMs: DEFAULT_OLLAMA_TIMEOUT_MS };
  }

  const enclave = isEnclaveMode(options, options.env);
  if (enclave) {
    throw makeClusterError(
      'OLLAMA_BLOCKED_ENCLAVE',
      'Refusing --ollama embeddings in --enclave mode (fail-closed zero-network policy)'
    );
  }

  const compartment = String(
    (storeCfg && storeCfg.complianceCompartment) || options.complianceCompartment || 'commercial'
  )
    .trim()
    .toLowerCase();
  if (compartment !== 'commercial' || REGULATED_COMPARTMENTS.includes(compartment)) {
    throw makeClusterError(
      'OLLAMA_BLOCKED_COMPARTMENT',
      `Refusing --ollama embeddings in complianceCompartment="${compartment}" (allowed only in "commercial")`
    );
  }

  const validatedUrl = validateOllamaLoopbackUrl(options.ollamaUrl || DEFAULT_OLLAMA_URL);
  const model = String(options.ollamaModel || DEFAULT_OLLAMA_MODEL).trim();
  if (!OLLAMA_MODEL_RE.test(model)) {
    throw makeClusterError('OLLAMA_INVALID_MODEL', `Invalid --ollama-model: ${model.slice(0, 64)}`);
  }
  const rawTimeout = Number(options.ollamaTimeoutMs ?? DEFAULT_OLLAMA_TIMEOUT_MS);
  const timeoutMs = Number.isFinite(rawTimeout)
    ? Math.max(MIN_OLLAMA_TIMEOUT_MS, Math.min(MAX_OLLAMA_TIMEOUT_MS, Math.floor(rawTimeout)))
    : DEFAULT_OLLAMA_TIMEOUT_MS;

  return {
    requested: true,
    allowed: true,
    url: validatedUrl,
    model,
    timeoutMs,
  };
}

function postLoopbackJson(urlInfo, endpointPath, bodyObj, timeoutMs) {
  return new Promise((resolve, reject) => {
    const payload = Buffer.from(JSON.stringify(bodyObj), 'utf8');
    let settled = false;
    let deadlineTimer = null;
    const finish = (err, res) => {
      if (settled) return;
      settled = true;
      if (deadlineTimer) {
        clearTimeout(deadlineTimer);
        deadlineTimer = null;
      }
      if (err) reject(err);
      else resolve(res);
    };

    const req = http.request(
      {
        hostname: urlInfo.hostname,
        port: urlInfo.port,
        path: endpointPath,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': payload.length,
        },
        timeout: timeoutMs,
      },
      (res) => {
        const chunks = [];
        let total = 0;
        const maxRespBytes = 8 * 1024 * 1024;
        res.on('data', (chunk) => {
          total += chunk.length;
          if (total > maxRespBytes) {
            req.destroy();
            finish(new Error('Ollama response exceeded 8 MiB safety cap'));
            return;
          }
          chunks.push(chunk);
        });
        res.on('end', () => {
          const text = Buffer.concat(chunks, total).toString('utf8');
          finish(null, { statusCode: res.statusCode || 0, body: text });
        });
        res.on('error', (err) => finish(err));
      }
    );

    deadlineTimer = setTimeout(() => {
      req.destroy();
      finish(new Error(`Ollama loopback request exceeded ${timeoutMs}ms wall-clock deadline`));
    }, timeoutMs);
    if (typeof deadlineTimer.unref === 'function') deadlineTimer.unref();

    req.on('timeout', () => {
      req.destroy();
      finish(new Error(`Ollama loopback request timed out after ${timeoutMs}ms`));
    });
    req.on('error', (err) => finish(err));
    req.write(payload);
    req.end();
  });
}

function cosineSimilarity(vecA, vecB) {
  if (!Array.isArray(vecA) || !Array.isArray(vecB) || vecA.length === 0 || vecA.length !== vecB.length) {
    return 0;
  }
  let dot = 0;
  let normA = 0;
  let normB = 0;
  for (let i = 0; i < vecA.length; i++) {
    const a = Number(vecA[i]) || 0;
    const b = Number(vecB[i]) || 0;
    dot += a * b;
    normA += a * a;
    normB += b * b;
  }
  const denom = Math.sqrt(normA) * Math.sqrt(normB);
  return denom > 0 ? dot / denom : 0;
}

/**
 * Fetches embeddings from local loopback Ollama for already-scrubbed ticket texts.
 * Times out cleanly (`<= 5000ms`) and returns `{ used: false, fallbackReason }` on
 * connection/HTTP errors without failing the run.
 */
async function tryComputeOllamaEmbeddings(prepared, ollamaPolicy, options = {}) {
  if (!ollamaPolicy.requested || !ollamaPolicy.allowed || prepared.length === 0) {
    return { requested: Boolean(ollamaPolicy.requested), used: false, vectors: null, fallbackReason: null };
  }

  const inputs = prepared.map((f) => `${f.ticket.subject}\n${f.ticket.body}`.slice(0, 1200));

  try {
    let vectors = null;
    if (typeof options.ollamaEmbedFn === 'function') {
      const timer = new Promise((_, reject) => {
        const handle = setTimeout(
          () => reject(new Error(`Ollama embedFn timed out after ${ollamaPolicy.timeoutMs}ms`)),
          ollamaPolicy.timeoutMs
        );
        if (typeof handle.unref === 'function') handle.unref();
      });
      vectors = await Promise.race([
        Promise.resolve(
          options.ollamaEmbedFn({
            url: ollamaPolicy.url.origin,
            model: ollamaPolicy.model,
            inputs,
            timeoutMs: ollamaPolicy.timeoutMs,
          })
        ),
        timer,
      ]);
    } else {
      const resp = await postLoopbackJson(
        ollamaPolicy.url,
        '/api/embed',
        { model: ollamaPolicy.model, input: inputs },
        ollamaPolicy.timeoutMs
      );
      if (resp.statusCode < 200 || resp.statusCode >= 300) {
        return {
          requested: true,
          used: false,
          vectors: null,
          fallbackReason: `ollama-http-${resp.statusCode}`,
        };
      }
      const parsed = JSON.parse(resp.body);
      vectors = Array.isArray(parsed && parsed.embeddings) ? parsed.embeddings : null;
    }

    if (
      !Array.isArray(vectors) ||
      vectors.length !== prepared.length ||
      !vectors.every((v) => Array.isArray(v) && v.length > 0 && v.every((n) => typeof n === 'number' && Number.isFinite(n)))
    ) {
      return {
        requested: true,
        used: false,
        vectors: null,
        fallbackReason: 'ollama-invalid-embeddings-shape',
      };
    }

    return {
      requested: true,
      used: true,
      model: ollamaPolicy.model,
      url: ollamaPolicy.url.origin,
      vectors,
      fallbackReason: null,
    };
  } catch (err) {
    const msg = String((err && err.message) || err || 'unreachable');
    return {
      requested: true,
      used: false,
      vectors: null,
      fallbackReason: sanitizeText(msg, 120) || 'ollama-unreachable',
    };
  }
}

// ---------------------------------------------------------------------------
// 7. Deterministic Seed-Centroid Clustering
// ---------------------------------------------------------------------------

function clusterPreparedTickets(prepared, neighborMaps, ollamaVectors = null) {
  const clusters = [];

  const pairSimilarity = (i, j) => {
    const lex = Math.max(
      (neighborMaps[i] && neighborMaps[i].get(j)) || 0,
      (neighborMaps[j] && neighborMaps[j].get(i)) || 0
    );
    if (ollamaVectors) {
      const cos = Math.max(0, cosineSimilarity(ollamaVectors[i], ollamaVectors[j]));
      return 0.5 * lex + 0.5 * cos;
    }
    return lex;
  };

  for (let i = 0; i < prepared.length; i++) {
    const feat = prepared[i];
    let bestCluster = null;
    let bestScore = 0;

    for (const cluster of clusters) {
      const seedSim = pairSimilarity(i, cluster.seedIdx);
      const coreJacc = jaccardSimilarity(feat.tokenSet, cluster.coreTokens);
      const sharedErr = sharedErrorCodeBoost(feat.errorCodes, cluster.errorCodes);
      const candidateScore = Math.max(seedSim, coreJacc + sharedErr);

      const qualifies =
        candidateScore >= SIMILARITY_THRESHOLD ||
        (sharedErr > 0 && coreJacc >= ERROR_CODE_PAIR_MIN_OVERLAP);

      if (qualifies && candidateScore > bestScore) {
        bestScore = candidateScore;
        bestCluster = cluster;
      }
    }

    if (bestCluster) {
      bestCluster.memberIndices.push(i);
      for (const tok of feat.topTokens.slice(0, 6)) {
        bestCluster.coreTokens.add(tok);
      }
      for (const code of feat.errorCodes) {
        if (!bestCluster.errorCodes.includes(code)) bestCluster.errorCodes.push(code);
      }
    } else {
      clusters.push({
        seedIdx: i,
        memberIndices: [i],
        coreTokens: new Set(feat.topTokens.slice(0, 8)),
        errorCodes: feat.errorCodes.slice(),
      });
    }
  }

  return clusters;
}

// ---------------------------------------------------------------------------
// 8. Offline Dataset Rubric Scoring (Taxonomy, Churn Checklists, Error Codes)
// ---------------------------------------------------------------------------

function loadScoringRubrics(options = {}) {
  const dsOpts = {
    env: options.env || process.env,
    enclave: isEnclaveMode(options, options.env),
    crewConfigDir: options.crewConfigDir,
    seedDir: options.seedDir,
  };
  const taxonomy = loadDataset('userchamp-support-taxonomy', dsOpts);
  const churn = loadDataset('userchamp-churn-checklists', dsOpts);
  const errorCodes = loadDataset('userchamp-error-codes', dsOpts);

  // Build lookup index for error codes by canonical code and uppercase aliases
  const errorCodeMap = new Map();
  for (const entry of (errorCodes.data && errorCodes.data.entries) || []) {
    const canonical = String(entry.code || '').toUpperCase();
    if (canonical) errorCodeMap.set(canonical, entry);
    for (const alias of entry.aliases || []) {
      const norm = String(alias || '').toUpperCase();
      if (norm && !/^\d{1,2}$/.test(norm)) {
        errorCodeMap.set(norm, entry);
      }
    }
  }

  return {
    taxonomy: taxonomy.data,
    churn: churn.data,
    errorCodes: errorCodes.data,
    errorCodeMap,
    sources: {
      'userchamp-support-taxonomy': taxonomy.source,
      'userchamp-churn-checklists': churn.source,
      'userchamp-error-codes': errorCodes.source,
    },
  };
}

function keywordMatchesText(keyword, textLower) {
  const kw = String(keyword || '').trim().toLowerCase();
  if (!kw) return false;
  if (kw.includes(' ')) {
    return textLower.includes(kw);
  }
  const escaped = kw.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return new RegExp(`(?<![a-z0-9])${escaped}(?![a-z0-9])`, 'i').test(textLower);
}

function isClusterBurstWithinWindow(members, burstCount, windowHours) {
  if (members.length < burstCount) return false;
  const timestamps = members
    .map((m) => (m.ticket.createdAt ? Date.parse(m.ticket.createdAt) : NaN))
    .filter((ms) => Number.isFinite(ms))
    .sort((a, b) => a - b);
  if (timestamps.length < burstCount) {
    // When batch lacks timestamps, treat >= burstCount identical-cluster tickets as a burst
    return true;
  }
  const windowMs = windowHours * 60 * 60 * 1000;
  for (let i = 0; i <= timestamps.length - burstCount; i++) {
    if (timestamps[i + burstCount - 1] - timestamps[i] <= windowMs) {
      return true;
    }
  }
  return false;
}

function scoreClusterWithRubrics(rawCluster, prepared, rubrics) {
  const members = rawCluster.memberIndices.map((idx) => prepared[idx]);
  const tickets = members.map((m) => m.ticket);
  const size = tickets.length;

  const combinedText = tickets
    .map((t) => [t.subject, t.body, t.declaredCategory, t.declaredErrorCode, ...t.tags].filter(Boolean).join(' '))
    .join('\n')
    .toLowerCase();

  // Top cluster keywords aggregated across members
  const kwCounts = new Map();
  for (const m of members) {
    for (const tok of m.topTokens.slice(0, 6)) {
      kwCounts.set(tok, (kwCounts.get(tok) || 0) + 1);
    }
  }
  const topKeywords = [...kwCounts.entries()]
    .sort((a, b) => (b[1] !== a[1] ? b[1] - a[1] : a[0].localeCompare(b[0])))
    .slice(0, 8)
    .map(([tok]) => tok);

  // 1. Error-code rubric lookup (`userchamp-error-codes`)
  const matchedErrorHints = [];
  const seenErrCodes = new Set();
  for (const code of rawCluster.errorCodes) {
    const entry = rubrics.errorCodeMap.get(code.toUpperCase());
    if (entry && !seenErrCodes.has(entry.code)) {
      seenErrCodes.add(entry.code);
      matchedErrorHints.push({
        code: entry.code,
        name: entry.name,
        severity: entry.severity,
        retryable: Boolean(entry.retryable),
        triageHint: entry.triageHint,
        crewRoute: Array.isArray(entry.crewRoute) ? entry.crewRoute.slice() : [],
      });
    }
  }

  const regulatedCount = tickets.filter((t) => t.regulatedDetected).length;
  const injectionCount = tickets.filter((t) => t.promptInjectionDetected).length;
  const reopenedCount = tickets.filter((t) => t.reopened).length;
  const multiReopenCount = tickets.filter((t) => t.reopenCount >= 2).length;
  const negativeCount = tickets.filter((t) => t.negativeSentiment).length;
  const reproVerifiedCount = tickets.filter((t) => t.reproVerified).length;

  const reopenRate = size > 0 ? reopenedCount / size : 0;
  const negativeRatio = size > 0 ? negativeCount / size : 0;

  // 2. Taxonomy classification (`userchamp-support-taxonomy`)
  const categories = Array.isArray(rubrics.taxonomy.categories) ? rubrics.taxonomy.categories : [];
  let bestCategory = null;
  let bestCatScore = 0;

  for (const cat of categories) {
    let score = 0;
    for (const kw of cat.keywords || []) {
      if (keywordMatchesText(kw, combinedText)) {
        score += kw.includes(' ') ? 3 : 2;
      }
    }
    if (cat.id === 'security-breach-or-leak' && regulatedCount > 0) {
      score += 6;
    }
    if (
      cat.id === 'service-outage-or-spike' &&
      matchedErrorHints.some((e) => e.code === 'HTTP 502' || e.code === 'HTTP 503' || e.code === 'HTTP 504')
    ) {
      score += 5;
    }
    if (
      cat.id === 'auth-or-billing-lockout' &&
      matchedErrorHints.some((e) => e.code === 'HTTP 401' || e.code === 'HTTP 403')
    ) {
      score += 4;
    }
    if (
      cat.id === 'repro-verified-bug' &&
      (reproVerifiedCount > 0 || matchedErrorHints.some((e) => e.code === 'HTTP 500' || e.severity === 'P1'))
    ) {
      score += 3;
    }

    if (
      score > bestCatScore ||
      (score > 0 &&
        score === bestCatScore &&
        bestCategory &&
        ((PRIORITY_ORDER[cat.severity] || 0) > (PRIORITY_ORDER[bestCategory.severity] || 0) ||
          ((PRIORITY_ORDER[cat.severity] || 0) === (PRIORITY_ORDER[bestCategory.severity] || 0) &&
            cat.id.localeCompare(bestCategory.id) < 0)))
    ) {
      bestCatScore = score;
      bestCategory = cat;
    }
  }

  if (!bestCategory) {
    bestCategory =
      categories.find((c) => c.id === 'ux-friction-or-onboarding') || {
        id: 'general-support',
        name: 'General Support Triage',
        severity: 'P3',
        trustStep: 'draft_only',
        inboxKind: 'user-pain',
        crewRoute: ['RainMaker'],
        guidance: 'Verify issue directly and unblock warmly.',
      };
  }

  // Upgrade priority if error codes or declared P0/P1 indicate higher severity
  let priority = bestCategory.severity || 'P2';
  for (const errHint of matchedErrorHints) {
    if ((PRIORITY_ORDER[errHint.severity] || 0) > (PRIORITY_ORDER[priority] || 0)) {
      priority = errHint.severity;
    }
  }
  for (const t of tickets) {
    if (t.declaredPriority && (PRIORITY_ORDER[t.declaredPriority] || 0) > (PRIORITY_ORDER[priority] || 0)) {
      priority = t.declaredPriority;
    }
  }
  if (regulatedCount > 0) {
    priority = 'P0';
  }

  // 3. Churn indicator matching & weighted scoring (`userchamp-churn-checklists`)
  const thresholds = (rubrics.churn && rubrics.churn.thresholds) || {};
  const breakerRules = thresholds.breakerRules || {
    reopenRateThreshold: 0.25,
    clusterBurstCount: 5,
    clusterWindowHours: 24,
    p0InstantTrip: true,
    negativeSentimentSpikeRatio: 0.4,
  };
  const maxScore = Number(thresholds.maxScore) || 100;
  const indicators = Array.isArray(rubrics.churn.indicators) ? rubrics.churn.indicators : [];

  const matchedIndicators = [];
  let rawChurnScore = 0;

  for (const ind of indicators) {
    let matched = false;
    const hitReasons = [];
    for (const kw of ind.keywords || []) {
      if (keywordMatchesText(kw, combinedText)) {
        matched = true;
        hitReasons.push(`kw:${kw}`);
        if (hitReasons.length >= 2) break;
      }
    }

    if (ind.id === 'reopen-spike' && (multiReopenCount > 0 || reopenRate >= (breakerRules.reopenRateThreshold || 0.25))) {
      matched = true;
      hitReasons.push(`reopenRate:${reopenRate.toFixed(2)}`);
    }
    if (
      ind.id === 'safety-trust-incident' &&
      (regulatedCount > 0 || bestCategory.id === 'security-breach-or-leak' || bestCategory.id === 'data-loss-or-corruption')
    ) {
      matched = true;
      hitReasons.push(regulatedCount > 0 ? 'regulated-data' : `category:${bestCategory.id}`);
    }
    if (ind.id === 'auth-lockout' && matchedErrorHints.some((e) => e.code === 'HTTP 401' || e.code === 'HTTP 403')) {
      matched = true;
      hitReasons.push('http-auth-error');
    }
    if (ind.id === 'kb-repeat-friction' && bestCategory.id === 'kb-drift-or-docs-gap' && size >= 3) {
      matched = true;
      hitReasons.push(`kb-cluster:${size}`);
    }

    if (matched) {
      rawChurnScore += Number(ind.weight) || 0;
      matchedIndicators.push({
        id: ind.id,
        name: ind.name,
        weight: Number(ind.weight) || 0,
        severityHint: ind.severityHint,
        inboxKind: ind.inboxKind,
        crewRoute: Array.isArray(ind.crewRoute) ? ind.crewRoute.slice() : [],
        reasons: hitReasons.slice(0, 3),
        mitigation: ind.mitigation,
      });
    }
  }

  // Volume / burst & sentiment spike modifiers
  const burstCount = Number(breakerRules.clusterBurstCount) || 5;
  const windowHours = Number(breakerRules.clusterWindowHours) || 24;
  const isBurst = isClusterBurstWithinWindow(members, burstCount, windowHours);
  if (isBurst) {
    rawChurnScore += 15;
  } else if (size >= 3) {
    rawChurnScore += 8;
  }
  if (negativeRatio >= (breakerRules.negativeSentimentSpikeRatio || 0.4) && negativeCount > 0) {
    rawChurnScore += 10;
  }

  let churnScore = Math.max(0, Math.min(maxScore, Math.round(rawChurnScore)));

  // P0 safety/crisis floor
  const isP0Crisis =
    priority === 'P0' ||
    regulatedCount > 0 ||
    bestCategory.id === 'security-breach-or-leak' ||
    bestCategory.id === 'data-loss-or-corruption' ||
    (bestCategory.id === 'service-outage-or-spike' && (isBurst || size >= 2));
  if (isP0Crisis && churnScore < 75) {
    churnScore = 75;
  }

  // Map churnScore -> severity band (`low|medium|high|critical`)
  const bands = thresholds.severityBands || {
    low: { minScore: 0, maxScore: 24, emitInbox: false, inboxKind: null, action: 'unblock-and-monitor' },
    medium: { minScore: 25, maxScore: 49, emitInbox: true, inboxKind: 'user-pain', action: 'patch-kb-and-log-user-pain' },
    high: { minScore: 50, maxScore: 74, emitInbox: true, inboxKind: 'churn-risk', action: 'draft-only-and-escalate-churn-risk' },
    critical: { minScore: 75, maxScore: 100, emitInbox: true, inboxKind: 'safe-gate', action: 'trip-breaker-and-exec-save' },
  };
  let churnSeverity = 'low';
  let bandSpec = bands.low;
  for (const bandName of ['critical', 'high', 'medium', 'low']) {
    const spec = bands[bandName];
    if (spec && churnScore >= Number(spec.minScore) && churnScore <= Number(spec.maxScore)) {
      churnSeverity = bandName;
      bandSpec = spec;
      break;
    }
  }

  // 4. Crew routing (`PropellerHead` vs `RainMaker` + supporting peers)
  const routeScores = new Map();
  const bumpRoute = (name, pts) => {
    if (!name) return;
    routeScores.set(name, (routeScores.get(name) || 0) + pts);
  };
  for (const r of bestCategory.crewRoute || []) bumpRoute(r, 3);
  for (const ind of matchedIndicators) {
    for (const r of ind.crewRoute || []) bumpRoute(r, 2);
  }
  for (const errHint of matchedErrorHints) {
    for (const r of errHint.crewRoute || []) bumpRoute(r, 2);
  }
  if (reproVerifiedCount > 0 || matchedErrorHints.length > 0 || isP0Crisis) {
    bumpRoute('PropellerHead', 3);
  }
  if (churnSeverity === 'high' || churnSeverity === 'critical') {
    bumpRoute('RainMaker', 2);
  }
  if (routeScores.size === 0) {
    bumpRoute('RainMaker', 1);
  }

  const crewRoutes = [...routeScores.entries()]
    .sort((a, b) => (b[1] !== a[1] ? b[1] - a[1] : a[0].localeCompare(b[0])))
    .map(([name]) => name);

  // Systemic primary route maps cleanly to PropellerHead (engineering/bugs/outage/security) or RainMaker (product/churn/user-pain)
  const engineeringCategory = new Set([
    'security-breach-or-leak',
    'data-loss-or-corruption',
    'service-outage-or-spike',
    'repro-verified-bug',
    'workflow-regression',
  ]);
  const primaryRoute =
    engineeringCategory.has(bestCategory.id) ||
    reproVerifiedCount > 0 ||
    matchedErrorHints.some((e) => e.severity === 'P0' || e.severity === 'P1')
      ? 'PropellerHead'
      : crewRoutes.includes('RainMaker')
      ? 'RainMaker'
      : crewRoutes[0];

  const seedSubject = prepared[rawCluster.seedIdx].ticket.subject;
  const slugWords = (topKeywords.slice(0, 3).join('-') || 'cluster')
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, '-')
    .replace(/^-+/, '')
    .replace(/(?<!-)-+$/, '')
    .slice(0, 36);
  const clusterKey = `${bestCategory.id}:${slugWords || 'triage'}`;

  const checklists = (rubrics.churn && rubrics.churn.checklists) || {};
  const recommendedChecklist = Array.isArray(checklists[churnSeverity]) ? checklists[churnSeverity] : [];

  return {
    clusterKey,
    size,
    ticketIds: tickets.map((t) => t.id),
    sampleSubject: sanitizeText(seedSubject, 140),
    topKeywords,
    categoryId: bestCategory.id,
    categoryName: bestCategory.name,
    priority,
    churnScore,
    churnSeverity,
    recommendedAction: (bandSpec && bandSpec.action) || 'unblock-and-monitor',
    recommendedTrustStep:
      isP0Crisis || injectionCount > 0 || churnSeverity === 'high' || churnSeverity === 'critical'
        ? 'draft_only'
        : bestCategory.trustStep || 'draft_only',
    primaryRoute,
    crewRoutes,
    errorCodes: rawCluster.errorCodes.slice(0, 8),
    errorHints: matchedErrorHints.slice(0, 6),
    matchedIndicators: matchedIndicators.map((ind) => ({
      id: ind.id,
      name: ind.name,
      weight: ind.weight,
      severityHint: ind.severityHint,
      inboxKind: ind.inboxKind,
      reasons: ind.reasons,
    })),
    metrics: {
      reopenedCount,
      reopenRate: Math.round(reopenRate * 1000) / 1000,
      negativeSentimentCount: negativeCount,
      negativeSentimentRatio: Math.round(negativeRatio * 1000) / 1000,
      reproVerifiedCount,
      regulatedCount,
      injectionCount,
      isBurst,
    },
    isP0Crisis,
    emitInboxRecommended: Boolean(
      (bandSpec && bandSpec.emitInbox) ||
        isP0Crisis ||
        priority === 'P0' ||
        priority === 'P1' ||
        reproVerifiedCount > 0
    ),
    mitigation: matchedIndicators[0]
      ? matchedIndicators[0].mitigation
      : bestCategory.guidance || recommendedChecklist[0] || 'Verify repro and close loop.',
  };
}

// ---------------------------------------------------------------------------
// 9. `.rainmaker-inbox.jsonl` Proposal Drafting & Gated Write
// ---------------------------------------------------------------------------

function determineInboxKind(cluster) {
  if (
    cluster.isP0Crisis ||
    cluster.metrics.regulatedCount > 0 ||
    cluster.categoryId === 'security-breach-or-leak' ||
    cluster.categoryId === 'data-loss-or-corruption' ||
    cluster.categoryId === 'service-outage-or-spike'
  ) {
    return 'safe-gate';
  }
  if (
    cluster.categoryId === 'repro-verified-bug' ||
    cluster.categoryId === 'workflow-regression' ||
    (cluster.metrics.reproVerifiedCount > 0 && cluster.primaryRoute === 'PropellerHead')
  ) {
    return 'verified-bug';
  }
  if (
    cluster.churnSeverity === 'high' ||
    cluster.churnSeverity === 'critical' ||
    cluster.matchedIndicators.some((i) => i.inboxKind === 'churn-risk')
  ) {
    return 'churn-risk';
  }
  return 'user-pain';
}

function serializeBoundedInboxLine(record) {
  const serialize = (obj) => JSON.stringify(obj).replace(/\r/g, '');
  let line = serialize(record);
  if (Buffer.byteLength(`${line}\n`, 'utf8') >= INBOX_MAX_LINE_BYTES) {
    const original = String(record.summary || '');
    let lo = 0;
    let hi = original.length;
    while (lo < hi) {
      const mid = Math.ceil((lo + hi) / 2);
      record.summary = mid > 3 ? `${original.slice(0, mid - 3)}...` : original.slice(0, mid);
      const candidate = serialize(record);
      if (Buffer.byteLength(`${candidate}\n`, 'utf8') < INBOX_MAX_LINE_BYTES) {
        lo = mid;
      } else {
        hi = mid - 1;
      }
    }
    record.summary = lo > 3 ? `${original.slice(0, lo - 3)}...` : original.slice(0, lo);
    line = serialize(record);
  }
  return {
    line,
    byteLength: Buffer.byteLength(`${line}\n`, 'utf8'),
  };
}

function normalizeProposalDedupeKey(from, boundary, summary) {
  const f = sanitizeText(String(from || 'userchamp').toLowerCase(), 32);
  const b = sanitizeText(String(boundary || ''), 80).toLowerCase();
  const s = sanitizeText(String(summary || ''), 240).toLowerCase().replace(/\s+/g, ' ').trim();
  return `${f}::${b}::${s}`;
}

function buildAndMaybeWriteInboxProposals(clusters, options = {}) {
  const { resolvedRoot, storeCfg, writeInbox = false, paranoid = false } = options;
  const existingRows = readInbox(resolvedRoot);
  const existingSummaryKeys = new Set();
  const existingClusterKeys = new Set();

  for (const row of existingRows) {
    const st = String(row.status || 'pending').toLowerCase();
    if (st !== 'pending' && st !== 'proposed' && st !== 'approved') continue;
    existingSummaryKeys.add(normalizeProposalDedupeKey(row.from, row.boundary, row.summary || row.title || ''));
    if (row.kind && row.clusterKey) {
      existingClusterKeys.add(`${String(row.kind).toLowerCase()}::${String(row.clusterKey).toLowerCase()}`);
    }
  }

  const personaDisplay =
    storeCfg && String(storeCfg.persona || '').toLowerCase() === 'rae' ? 'Rescue Rae' : 'Rescue Ray';

  const proposals = [];
  const written = [];
  const skipped = [];
  const batchDedupeKeys = new Set();
  const nowIso = new Date().toISOString();

  // Fail-closed symlink verification BEFORE any write when --write-inbox is requested
  if (writeInbox) {
    const inboxPath = assertPathWithinRoot(resolvedRoot, RAINMAKER_INBOX_FILE, 'rainmaker inbox');
    assertNotSymlinkIfExists(inboxPath, 'rainmaker inbox');
  }

  for (const cluster of clusters) {
    if (!cluster.emitInboxRecommended) continue;

    const kind = determineInboxKind(cluster);
    if (!ALLOWED_INBOX_KINDS.has(kind)) continue;

    const isSafeGate = kind === 'safe-gate';
    const clusterDedupeKey = `${kind}::${cluster.clusterKey.toLowerCase()}`;
    if (batchDedupeKeys.has(clusterDedupeKey)) {
      skipped.push({ clusterId: cluster.clusterId, kind, reason: 'duplicate-in-batch' });
      continue;
    }

    const boundary = cluster.primaryRoute === 'PropellerHead' ? 'support->engineering' : 'support->product';
    const errPart = cluster.errorCodes.length > 0 ? ` [codes: ${cluster.errorCodes.slice(0, 3).join(', ')}]` : '';
    const indPart =
      cluster.matchedIndicators.length > 0
        ? ` [signals: ${cluster.matchedIndicators.slice(0, 3).map((i) => i.id).join(', ')}]`
        : '';
    const rawSummary =
      `[${cluster.priority}/${cluster.churnSeverity}] ${cluster.categoryName} (${cluster.size} ticket(s)): ` +
      `${cluster.sampleSubject}${errPart}${indPart}`;
    const safeSummary = sanitizeText(stripSpoofedWireTags(rawSummary), 480);

    const summaryDedupeKey = normalizeProposalDedupeKey('userchamp', boundary, safeSummary);
    const alreadyInInbox = existingClusterKeys.has(clusterDedupeKey) || existingSummaryKeys.has(summaryDedupeKey);

    const idHash = crypto
      .createHash('sha256')
      .update(`${kind}|${cluster.clusterKey}|${cluster.priority}`)
      .digest('hex')
      .slice(0, 10);

    const reproVerified = Boolean(cluster.metrics.reproVerifiedCount > 0 || isSafeGate);
    const userImpact = isSafeGate
      ? 10
      : cluster.churnSeverity === 'critical'
      ? 10
      : cluster.churnSeverity === 'high'
      ? 8
      : cluster.churnSeverity === 'medium'
      ? 6
      : 4;
    const urgency = isSafeGate
      ? 10
      : cluster.priority === 'P0'
      ? 10
      : cluster.priority === 'P1'
      ? 8
      : cluster.churnSeverity === 'high'
      ? 8
      : 6;

    const record = {
      id: `uc-${idHash}`,
      timestampIso: nowIso,
      from: 'userchamp',
      persona: personaDisplay,
      kind,
      boundary,
      clusterKey: sanitizeText(cluster.clusterKey, 80),
      ePatch: isSafeGate ? 'immediate-triage' : cluster.priority === 'P1' ? '30m (25 LOC)' : '20m (15 LOC)',
      summary: safeSummary,
      userImpact,
      urgency,
      reproVerified,
      ticketCount: cluster.size,
      postmortemRoute: sanitizeText(cluster.primaryRoute.toLowerCase(), 32),
      ...(isSafeGate ? { isSafeGateFailure: true } : {}),
      status: 'pending',
    };

    const { line, byteLength } = serializeBoundedInboxLine(record);
    const validationErr = checkCrewStoreJson(`${line}\n`, RAINMAKER_INBOX_FILE, { paranoid });
    const valid = validationErr === null && byteLength < INBOX_MAX_LINE_BYTES && !line.includes('\r') && !line.includes('\n');

    batchDedupeKeys.add(clusterDedupeKey);

    const proposalMeta = {
      clusterId: cluster.clusterId,
      record,
      byteLength,
      valid,
      validationError: validationErr,
      duplicate: alreadyInInbox,
      written: false,
      writeSkippedReason: null,
    };

    if (!valid) {
      proposalMeta.writeSkippedReason = `validation-failed: ${validationErr || 'invalid-framing'}`;
      skipped.push({ clusterId: cluster.clusterId, kind, reason: proposalMeta.writeSkippedReason });
    } else if (alreadyInInbox) {
      proposalMeta.writeSkippedReason = 'duplicate-existing-inbox';
      skipped.push({ clusterId: cluster.clusterId, kind, reason: 'duplicate-existing-inbox' });
    } else if (writeInbox) {
      if (!isSafeGate && record.reproVerified !== true) {
        proposalMeta.writeSkippedReason = 'repro-not-verified';
        skipped.push({ clusterId: cluster.clusterId, kind, reason: 'repro-not-verified' });
      } else {
        const res = appendDeduplicatedInboxProposal(resolvedRoot, record);
        if (res.appended) {
          proposalMeta.written = true;
          written.push(record.id);
          existingSummaryKeys.add(summaryDedupeKey);
          existingClusterKeys.add(clusterDedupeKey);
        } else {
          proposalMeta.duplicate = true;
          proposalMeta.writeSkippedReason = 'duplicate-existing-inbox';
          skipped.push({ clusterId: cluster.clusterId, kind, reason: 'duplicate-existing-inbox' });
        }
      }
    }

    proposals.push(proposalMeta);
  }

  return {
    mode: writeInbox ? 'write' : 'dry-run',
    totalProposals: proposals.length,
    validCount: proposals.filter((p) => p.valid).length,
    writtenCount: written.length,
    writtenIds: written,
    skippedCount: skipped.length,
    skipped,
    proposals,
  };
}

// ---------------------------------------------------------------------------
// 10. <= 8192 UTF-8 Byte Context-Budget Cap
// ---------------------------------------------------------------------------

function compactClusterItem(c, opts = {}) {
  const maxTickets = opts.maxTickets ?? 5;
  const maxKeywords = opts.maxKeywords ?? 6;
  const maxIndicators = opts.maxIndicators ?? 4;
  const maxErrorHints = opts.maxErrorHints ?? 3;
  const maxSummary = opts.maxSummary ?? 120;
  const maxMitigation = opts.maxMitigation ?? 140;

  return {
    clusterId: c.clusterId,
    clusterKey: c.clusterKey,
    size: c.size,
    sampleTicketIds: c.ticketIds.slice(0, maxTickets),
    sampleSubject: truncateUtf8(c.sampleSubject, maxSummary),
    categoryId: c.categoryId,
    priority: c.priority,
    churnScore: c.churnScore,
    churnSeverity: c.churnSeverity,
    recommendedAction: c.recommendedAction,
    recommendedTrustStep: c.recommendedTrustStep,
    primaryRoute: c.primaryRoute,
    crewRoutes: c.crewRoutes.slice(0, 3),
    topKeywords: c.topKeywords.slice(0, maxKeywords),
    errorCodes: c.errorCodes.slice(0, 4),
    errorHints: c.errorHints.slice(0, maxErrorHints).map((h) => ({
      code: h.code,
      severity: h.severity,
      retryable: h.retryable,
    })),
    matchedIndicators: c.matchedIndicators.slice(0, maxIndicators).map((i) => ({
      id: i.id,
      weight: i.weight,
    })),
    metrics: c.metrics,
    mitigation: truncateUtf8(c.mitigation, maxMitigation),
  };
}

function compactInboxProposal(p, maxSummary = 200) {
  return {
    clusterId: p.clusterId,
    id: p.record.id,
    kind: p.record.kind,
    boundary: p.record.boundary,
    clusterKey: p.record.clusterKey,
    summary: truncateUtf8(p.record.summary, maxSummary),
    reproVerified: p.record.reproVerified,
    ticketCount: p.record.ticketCount,
    postmortemRoute: p.record.postmortemRoute,
    byteLength: p.byteLength,
    valid: p.valid,
    duplicate: p.duplicate,
    written: p.written,
    ...(p.writeSkippedReason ? { writeSkippedReason: p.writeSkippedReason } : {}),
  };
}

function toToonTicketClusterPayload(payload) {
  const clusters = Array.isArray(payload.clusters)
    ? payload.clusters.map((c) => ({
        clusterId: c.clusterId || '',
        clusterKey: c.clusterKey || '',
        size: Number(c.size) || 0,
        priority: c.priority || '',
        churnScore: Number(c.churnScore) || 0,
        churnSeverity: c.churnSeverity || '',
        categoryId: c.categoryId || '',
        primaryRoute: c.primaryRoute || '',
        recommendedAction: c.recommendedAction || '',
        sampleTicketIds: Array.isArray(c.sampleTicketIds) ? c.sampleTicketIds.join(' ') : '',
        errorCodes: Array.isArray(c.errorCodes) ? c.errorCodes.join(' ') : '',
        topKeywords: Array.isArray(c.topKeywords) ? c.topKeywords.join(' ') : '',
        sampleSubject: c.sampleSubject || '',
      }))
    : [];
  const rawProposals = payload.inbox && Array.isArray(payload.inbox.proposals) ? payload.inbox.proposals : [];
  const proposals = rawProposals.map((p) => ({
    clusterId: p.clusterId || '',
    id: p.id || '',
    kind: p.kind || '',
    boundary: p.boundary || '',
    clusterKey: p.clusterKey || '',
    ticketCount: Number(p.ticketCount) || 0,
    reproVerified: Boolean(p.reproVerified),
    valid: Boolean(p.valid),
    written: Boolean(p.written),
    byteLength: Number(p.byteLength) || 0,
    summary: p.summary || '',
  }));
  const warnings = Array.isArray(payload.warnings)
    ? payload.warnings.map((w) => ({
        kind: (w && w.kind) || 'warning',
        detail: (w && w.detail) || '',
      }))
    : [];

  return {
    ok: Boolean(payload.ok),
    summary: payload.summary || {},
    crisisBreaker: payload.crisisBreaker || {},
    ollama: payload.ollama || {},
    clusters,
    inbox: {
      mode: (payload.inbox && payload.inbox.mode) || 'dry-run',
      totalProposals: Number(payload.inbox && payload.inbox.totalProposals) || 0,
      validCount: Number(payload.inbox && payload.inbox.validCount) || 0,
      writtenCount: Number(payload.inbox && payload.inbox.writtenCount) || 0,
      skippedCount: Number(payload.inbox && payload.inbox.skippedCount) || 0,
      proposals,
    },
    ...(warnings.length > 0 ? { warnings } : {}),
    fullReportPath: payload.fullReportPath || null,
    truncated: Boolean(payload.truncated),
  };
}

/**
 * Enforces the hard `<= 8192` UTF-8 byte ceiling on stdout JSON payloads.
 */
function enforceTicketClusterByteCap(payload, maxBytes = MAX_JSON_OUTPUT_BYTES) {
  const cap = Math.max(
    MIN_OUTPUT_BYTES,
    Math.min(MAX_JSON_OUTPUT_BYTES, Math.floor(Number(maxBytes) || MAX_JSON_OUTPUT_BYTES))
  );

  const out = {
    ...payload,
    summary: payload.summary ? { ...payload.summary } : {},
    crisisBreaker: payload.crisisBreaker ? { ...payload.crisisBreaker } : {},
    ollama: payload.ollama ? { ...payload.ollama } : {},
    clusters: Array.isArray(payload.clusters) ? payload.clusters.slice() : [],
    inbox: payload.inbox
      ? {
          ...payload.inbox,
          proposals: Array.isArray(payload.inbox.proposals) ? payload.inbox.proposals.slice() : [],
          skipped: Array.isArray(payload.inbox.skipped) ? payload.inbox.skipped.slice() : [],
        }
      : { mode: 'dry-run', totalProposals: 0, writtenCount: 0, proposals: [] },
    warnings: Array.isArray(payload.warnings) ? payload.warnings.slice() : [],
  };

  const measure = () => Buffer.byteLength(JSON.stringify(out), 'utf8');
  if (measure() <= cap) {
    return out;
  }

  out.truncated = true;

  // Step 1: Trim warnings and skipped detail arrays
  if (out.warnings.length > 4) {
    out.warnings = out.warnings.slice(0, 4);
    if (measure() <= cap) return out;
  }
  if (out.inbox.skipped && out.inbox.skipped.length > 0) {
    out.inbox.skipped = [];
    if (measure() <= cap) return out;
  }

  // Step 2: Compact cluster objects further
  out.clusters = out.clusters.map((c) => ({
    clusterId: c.clusterId,
    clusterKey: c.clusterKey,
    size: c.size,
    categoryId: c.categoryId,
    priority: c.priority,
    churnScore: c.churnScore,
    churnSeverity: c.churnSeverity,
    primaryRoute: c.primaryRoute,
    sampleSubject: truncateUtf8(c.sampleSubject || '', 72),
    topKeywords: Array.isArray(c.topKeywords) ? c.topKeywords.slice(0, 3) : [],
    errorCodes: Array.isArray(c.errorCodes) ? c.errorCodes.slice(0, 2) : [],
  }));
  if (measure() <= cap) return out;

  // Step 3: Compact inbox proposals
  out.inbox.proposals = out.inbox.proposals.map((p) => ({
    clusterId: p.clusterId,
    id: p.id,
    kind: p.kind,
    clusterKey: p.clusterKey,
    summary: truncateUtf8(p.summary || '', 96),
    reproVerified: p.reproVerified,
    ticketCount: p.ticketCount,
    byteLength: p.byteLength,
    valid: p.valid,
    written: p.written,
  }));
  if (measure() <= cap) return out;

  // Step 4: Evenly trim proposals and clusters via O(log N) binary search
  const origClusters = out.clusters;
  const origProposals = out.inbox.proposals;
  const maxPairLen = Math.max(origClusters.length, origProposals.length);
  if (maxPairLen > 0 && measure() > cap) {
    let lo = 0;
    let hi = maxPairLen;
    while (lo < hi) {
      const mid = Math.ceil((lo + hi) / 2);
      out.clusters = origClusters.slice(0, mid);
      out.inbox.proposals = origProposals.slice(0, mid);
      if (measure() <= cap) lo = mid;
      else hi = mid - 1;
    }
    out.clusters = origClusters.slice(0, lo);
    out.inbox.proposals = origProposals.slice(0, lo);
    if (lo < origClusters.length && measure() <= cap) {
      out.clusters = origClusters.slice(0, lo + 1);
      if (measure() > cap) out.clusters = origClusters.slice(0, lo);
    }
    if (lo < origProposals.length && measure() <= cap) {
      out.inbox.proposals = origProposals.slice(0, lo + 1);
      if (measure() > cap) out.inbox.proposals = origProposals.slice(0, lo);
    }
  }
  if (measure() <= cap) return out;

  // Step 5: Drop optional metadata lists
  delete out.warnings;
  delete out.rubricSources;
  if (measure() <= cap) return out;

  // Ultimate guaranteed <= cap envelope
  const minimal = {
    ok: Boolean(out.ok),
    summary: {
      totalTickets: Number(out.summary.totalTickets) || 0,
      clusterCount: Number(out.summary.clusterCount) || 0,
      indexEngine: out.summary.indexEngine || 'js-bm25-fallback',
      enclave: Boolean(out.summary.enclave),
    },
    crisisBreaker: {
      tripped: Boolean(out.crisisBreaker.tripped),
      effectiveStep: out.crisisBreaker.effectiveStep || 'draft_only',
    },
    clusters: [],
    inbox: {
      mode: out.inbox.mode || 'dry-run',
      totalProposals: Number(out.inbox.totalProposals) || 0,
      writtenCount: Number(out.inbox.writtenCount) || 0,
      proposals: [],
    },
    fullReportPath: out.fullReportPath ? truncateUtf8(String(out.fullReportPath), 120) : null,
    truncated: true,
  };
  if (Buffer.byteLength(JSON.stringify(minimal), 'utf8') > cap) {
    minimal.fullReportPath = null;
  }
  return minimal;
}

// ---------------------------------------------------------------------------
// 11. Main Entrypoint (`runTicketCluster`) & CLI
// ---------------------------------------------------------------------------

/**
 * Runs end-to-end PII-redacted ticket clustering, churn-signal scoring, Crisis Circuit
 * Breaker evaluation, and `.rainmaker-inbox.jsonl` proposal drafting/gated writing.
 */
async function runTicketCluster(options = {}) {
  const env = options.env || process.env;
  const resolvedRoot = path.resolve(options.root || process.cwd());
  assertNoSymlinksInAncestors(resolvedRoot);

  const spawnFn = options.spawnFn || spawnSync;
  const findExecutableFn = options.findExecutableFn || findExecutable;
  const enclave = isEnclaveMode(options, env);
  const noSqlite = Boolean(options.noSqlite || options.preferPureJs);
  const writeInbox = Boolean(options.writeInbox);
  const paranoid = Boolean(options.paranoid);
  const maxBytes = options.maxBytes || MAX_JSON_OUTPUT_BYTES;

  // Read .userchamp.json store read-only for compartment / breaker / persona settings
  const storeCfg = readStore(resolvedRoot, env);

  // Fail-closed Ollama policy validation BEFORE any work or network access
  const ollamaPolicy = validateOllamaPolicy({ ...options, env, enclave }, storeCfg);

  // Ingest raw tickets (either direct array or bounded file read)
  let rawTickets;
  let inputSource = 'memory';
  if (Array.isArray(options.tickets)) {
    rawTickets = options.tickets;
  } else if (options.input) {
    const loaded = loadRawTicketsFromPath(options.input, resolvedRoot);
    rawTickets = loaded.rawTickets;
    inputSource = isPathWithin(resolvedRoot, loaded.resolvedInput)
      ? toPosixRel(resolvedRoot, loaded.resolvedInput)
      : path.basename(loaded.resolvedInput);
  } else {
    throw makeClusterError('TICKET_MISSING_INPUT', 'Missing required --input <json|jsonl> file path');
  }

  const warnings = [];

  // Step 1: Scrub EVERY ticket BEFORE storage, tokenization, embedding, or scoring
  const ingested = ingestAndScrubTickets(rawTickets);
  if (ingested.capped) {
    warnings.push({
      kind: 'ticket-batch-capped',
      detail: `Capped batch ingestion at ${MAX_TICKETS_PER_BATCH} tickets (input had ${ingested.totalInputCount})`,
    });
  }

  // Step 2: Load verified offline dataset rubrics
  const rubrics = loadScoringRubrics({
    env,
    enclave,
    crewConfigDir: options.crewConfigDir,
    seedDir: options.seedDir,
  });

  // Step 3: Extract lexical features on scrubbed tickets
  const { prepared, idf } = prepareTicketFeatures(ingested.tickets);
  const batchId = `batch-${Date.now().toString(36)}-${crypto.randomBytes(4).toString('hex')}`;

  // Step 4: Index & score neighbors (SQLite FTS5 primary, deterministic pure-JS BM25 fallback)
  let indexEngine = 'js-bm25-fallback';
  let dbPath = null;
  let neighborMaps = null;

  if (!noSqlite && prepared.length > 0) {
    const sqliteRes = indexAndScoreWithSqliteFts5(prepared, {
      resolvedRoot,
      dbOption: options.db,
      env,
      spawnFn,
      findExecutableFn,
      batchId,
    });
    if (sqliteRes.ok) {
      indexEngine = sqliteRes.engine;
      dbPath = isPathWithin(resolvedRoot, sqliteRes.dbPath)
        ? toPosixRel(resolvedRoot, sqliteRes.dbPath)
        : sqliteRes.dbPath;
      neighborMaps = sqliteRes.neighborScores;
    } else {
      warnings.push({
        kind: 'sqlite-fallback',
        detail: `SQLite FTS5 unavailable (${sqliteRes.reason}); using deterministic pure-JS BM25/Jaccard fallback`,
      });
    }
  } else if (!noSqlite && prepared.length === 0) {
    const sqlitePath = findExecutableFn('sqlite3', env);
    indexEngine = sqlitePath ? 'sqlite-fts5' : 'js-bm25-fallback';
  }

  if (!neighborMaps) {
    neighborMaps = computePureJsBm25Neighbors(prepared, idf);
  }

  // Step 5: Optional loopback-only Ollama embeddings (graceful fallback if unreachable)
  const ollamaRes = await tryComputeOllamaEmbeddings(prepared, ollamaPolicy, options);
  if (ollamaRes.requested && !ollamaRes.used && ollamaRes.fallbackReason) {
    warnings.push({
      kind: 'ollama-fallback',
      detail: `Local Ollama embeddings unavailable (${ollamaRes.fallbackReason}); fell back to ${indexEngine}`,
    });
  }

  // Step 6: Deterministic clustering
  const rawClusters = clusterPreparedTickets(prepared, neighborMaps, ollamaRes.vectors);

  // Step 7: Score every cluster against verified offline rubrics
  const scoredClusters = rawClusters.map((rc) => scoreClusterWithRubrics(rc, prepared, rubrics));
  scoredClusters.sort((a, b) => {
    const sevDiff = (SEVERITY_ORDER[b.churnSeverity] || 0) - (SEVERITY_ORDER[a.churnSeverity] || 0);
    if (sevDiff !== 0) return sevDiff;
    if (b.churnScore !== a.churnScore) return b.churnScore - a.churnScore;
    if (b.size !== a.size) return b.size - a.size;
    return a.clusterKey.localeCompare(b.clusterKey);
  });
  for (let i = 0; i < scoredClusters.length; i++) {
    scoredClusters[i].clusterId = `CL-${String(i + 1).padStart(3, '0')}`;
  }

  // Step 8: Evaluate Crisis Circuit Breaker via `hooks/store.js`
  const totalTickets = ingested.tickets.length;
  const totalReopened = ingested.tickets.filter((t) => t.reopened).length;
  const totalNegative = ingested.tickets.filter((t) => t.negativeSentiment).length;
  const batchReopenRate = totalTickets > 0 ? totalReopened / totalTickets : 0;
  const securityOrDataLoss = scoredClusters.some(
    (c) =>
      c.categoryId === 'security-breach-or-leak' ||
      c.categoryId === 'data-loss-or-corruption' ||
      c.matchedIndicators.some((ind) => ind.id === 'safety-trust-incident')
  );
  const outageSpike = scoredClusters.some(
    (c) =>
      (c.categoryId === 'service-outage-or-spike' && (c.metrics.isBurst || c.size >= 2)) ||
      ((c.priority === 'P0' || c.priority === 'P1') && c.metrics.isBurst)
  );
  const regulatedDataDetected = ingested.redactionStats.regulatedDetectedCount > 0;

  const breakerEval = evaluateCrisisCircuitBreaker(storeCfg || {}, {
    securityOrDataLoss,
    regulatedDataDetected,
    outageSpike,
    reopenRate: totalTickets > 0 ? batchReopenRate : 0,
    sentimentSpikeCount: totalNegative,
  });

  // Step 9: Draft & validate `< 4096B` LF-only `.rainmaker-inbox.jsonl` proposals (dry-run default)
  const inboxRes = buildAndMaybeWriteInboxProposals(scoredClusters, {
    resolvedRoot,
    storeCfg,
    writeInbox,
    paranoid,
  });

  const severityCounts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const c of scoredClusters) {
    if (Object.prototype.hasOwnProperty.call(severityCounts, c.churnSeverity)) {
      severityCounts[c.churnSeverity] += 1;
    }
  }

  const summary = {
    inputSource,
    totalTickets,
    clusterCount: scoredClusters.length,
    indexEngine,
    dbPath,
    enclave,
    complianceCompartment: (storeCfg && storeCfg.complianceCompartment) || 'commercial',
    severityCounts,
    redaction: ingested.redactionStats,
    reopenRate: Math.round(batchReopenRate * 1000) / 1000,
    negativeSentimentCount: totalNegative,
  };

  const ollamaSummary = {
    requested: ollamaRes.requested,
    used: ollamaRes.used,
    model: ollamaRes.used ? ollamaRes.model : null,
    url: ollamaRes.used ? ollamaRes.url : null,
    fallbackReason: ollamaRes.fallbackReason,
  };

  // Step 10: Atomically write full scrubbed cluster report to `.local/ticket-clusters.json` or `--out`
  let fullReportPath = null;
  if (options.writeReport !== false) {
    let resolvedOut;
    if (options.out) {
      resolvedOut = assertSafeEngineOutputPath(options.out, resolvedRoot, {
        env,
        flagName: '--out',
        label: 'output path',
        invalidCode: 'REPORT_INVALID_OUT',
        protectedCode: 'ENGINE_PROTECTED_OUT',
      });
    } else {
      resolvedOut = assertPathWithinRoot(resolvedRoot, DEFAULT_REPORT_REL_PATH, 'report path');
    }

    const fullReport = {
      ok: true,
      generatedAt: new Date().toISOString(),
      batchId,
      summary,
      crisisBreaker: breakerEval,
      ollama: ollamaSummary,
      rubricSources: rubrics.sources,
      clusters: scoredClusters,
      inbox: inboxRes,
      warnings,
    };

    writeFileAtomicSafe(resolvedOut, `${JSON.stringify(fullReport, null, 2)}\n`, {
      mode: 0o600,
      dirMode: 0o700,
      label: 'ticket-cluster report',
    });

    fullReportPath = isPathWithin(resolvedRoot, resolvedOut)
      ? toPosixRel(resolvedRoot, resolvedOut)
      : resolvedOut;
  }

  const compactPayload = {
    ok: true,
    summary,
    crisisBreaker: {
      tripped: breakerEval.tripped,
      reasons: breakerEval.reasons,
      effectiveStep: breakerEval.effectiveStep,
      escalateTo: breakerEval.escalateTo,
      pushbackSeverity: breakerEval.pushbackSeverity,
    },
    ollama: ollamaSummary,
    rubricSources: rubrics.sources,
    clusters: scoredClusters.map((c) => compactClusterItem(c)),
    inbox: {
      mode: inboxRes.mode,
      totalProposals: inboxRes.totalProposals,
      validCount: inboxRes.validCount,
      writtenCount: inboxRes.writtenCount,
      skippedCount: inboxRes.skippedCount,
      skipped: inboxRes.skipped.slice(0, 12),
      proposals: inboxRes.proposals.map((p) => compactInboxProposal(p)),
    },
    warnings,
    fullReportPath,
    truncated: false,
  };

  if (options.skipByteCap === true) {
    return compactPayload;
  }

  return enforceTicketClusterByteCap(compactPayload, maxBytes);
}

// ---------------------------------------------------------------------------
// 12. CLI Argument Parser & Main
// ---------------------------------------------------------------------------

function parseCliArgs(argv) {
  const args = Array.isArray(argv) ? argv : [];
  const opts = {
    root: process.cwd(),
    input: null,
    db: null,
    noSqlite: false,
    ollama: false,
    ollamaUrl: DEFAULT_OLLAMA_URL,
    ollamaModel: DEFAULT_OLLAMA_MODEL,
    ollamaTimeoutMs: DEFAULT_OLLAMA_TIMEOUT_MS,
    enclave: undefined,
    emitInbox: false,
    writeInbox: false,
    paranoid: false,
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
      throw makeClusterError('CLUSTER_CLI_INVALID', `Missing value for ${flag}`);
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
    } else if (arg === '--no-sqlite') {
      opts.noSqlite = true;
    } else if (arg === '--ollama') {
      opts.ollama = true;
    } else if (arg === '--enclave') {
      opts.enclave = true;
    } else if (arg === '--emit-inbox') {
      opts.emitInbox = true;
    } else if (arg === '--write-inbox') {
      opts.writeInbox = true;
    } else if (arg === '--paranoid') {
      opts.paranoid = true;
    } else if (arg === '--root') {
      opts.root = requireValue(arg, i);
      i += 1;
    } else if (arg.startsWith('--root=')) {
      opts.root = arg.slice('--root='.length);
      if (!opts.root) throw makeClusterError('CLUSTER_CLI_INVALID', 'Missing value for --root');
    } else if (arg === '--input') {
      opts.input = requireValue(arg, i);
      i += 1;
    } else if (arg.startsWith('--input=')) {
      opts.input = arg.slice('--input='.length);
      if (!opts.input) throw makeClusterError('CLUSTER_CLI_INVALID', 'Missing value for --input');
    } else if (arg === '--db') {
      opts.db = requireValue(arg, i);
      i += 1;
    } else if (arg.startsWith('--db=')) {
      opts.db = arg.slice('--db='.length);
      if (!opts.db) throw makeClusterError('CLUSTER_CLI_INVALID', 'Missing value for --db');
    } else if (arg === '--ollama-url') {
      opts.ollamaUrl = requireValue(arg, i);
      i += 1;
    } else if (arg.startsWith('--ollama-url=')) {
      opts.ollamaUrl = arg.slice('--ollama-url='.length);
      if (!opts.ollamaUrl) throw makeClusterError('CLUSTER_CLI_INVALID', 'Missing value for --ollama-url');
    } else if (arg === '--ollama-model') {
      opts.ollamaModel = requireValue(arg, i);
      i += 1;
    } else if (arg.startsWith('--ollama-model=')) {
      opts.ollamaModel = arg.slice('--ollama-model='.length);
      if (!opts.ollamaModel) throw makeClusterError('CLUSTER_CLI_INVALID', 'Missing value for --ollama-model');
    } else if (arg === '--ollama-timeout') {
      const raw = Number(requireValue(arg, i));
      if (!Number.isFinite(raw) || raw < MIN_OLLAMA_TIMEOUT_MS || raw > MAX_OLLAMA_TIMEOUT_MS) {
        throw makeClusterError(
          'CLUSTER_CLI_INVALID',
          `Invalid --ollama-timeout: expected ${MIN_OLLAMA_TIMEOUT_MS}..${MAX_OLLAMA_TIMEOUT_MS} ms`
        );
      }
      opts.ollamaTimeoutMs = Math.floor(raw);
      i += 1;
    } else if (arg.startsWith('--ollama-timeout=')) {
      const raw = Number(arg.slice('--ollama-timeout='.length));
      if (!Number.isFinite(raw) || raw < MIN_OLLAMA_TIMEOUT_MS || raw > MAX_OLLAMA_TIMEOUT_MS) {
        throw makeClusterError(
          'CLUSTER_CLI_INVALID',
          `Invalid --ollama-timeout: expected ${MIN_OLLAMA_TIMEOUT_MS}..${MAX_OLLAMA_TIMEOUT_MS} ms`
        );
      }
      opts.ollamaTimeoutMs = Math.floor(raw);
    } else if (arg === '--out') {
      opts.out = requireValue(arg, i);
      i += 1;
    } else if (arg.startsWith('--out=')) {
      opts.out = arg.slice('--out='.length);
      if (!opts.out) throw makeClusterError('CLUSTER_CLI_INVALID', 'Missing value for --out');
    } else if (arg === '--max-bytes') {
      const raw = Number(requireValue(arg, i));
      if (!Number.isFinite(raw) || raw < MIN_OUTPUT_BYTES || raw > MAX_JSON_OUTPUT_BYTES) {
        throw makeClusterError(
          'CLUSTER_CLI_INVALID',
          `Invalid --max-bytes: expected ${MIN_OUTPUT_BYTES}..${MAX_JSON_OUTPUT_BYTES}`
        );
      }
      opts.maxBytes = Math.floor(raw);
      i += 1;
    } else if (arg.startsWith('--max-bytes=')) {
      const raw = Number(arg.slice('--max-bytes='.length));
      if (!Number.isFinite(raw) || raw < MIN_OUTPUT_BYTES || raw > MAX_JSON_OUTPUT_BYTES) {
        throw makeClusterError(
          'CLUSTER_CLI_INVALID',
          `Invalid --max-bytes: expected ${MIN_OUTPUT_BYTES}..${MAX_JSON_OUTPUT_BYTES}`
        );
      }
      opts.maxBytes = Math.floor(raw);
    } else {
      throw makeClusterError('CLUSTER_CLI_INVALID', `Unknown argument: ${arg}`);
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
      throw makeClusterError('CLUSTER_CLI_INVALID', err.message || String(err));
    }
    opts.json = opts.outputFormat === 'json';
    opts.toon = opts.outputFormat === 'toon';
  }

  return opts;
}

function formatHelpText() {
  return [
    'Usage: node engine/ticket-cluster.js --input <json|jsonl> [options]',
    '',
    'Options:',
    '  --input <path>             Local ticket batch file (JSON array/object or JSONL, bounded)',
    '  --root <dir>               Repository root directory (default: cwd)',
    '  --db <path>                SQLite FTS5 index path (default: .local/support-index.sqlite)',
    '  --no-sqlite                Force deterministic pure-JS BM25/Jaccard clustering fallback',
    '  --ollama                   Opt in to local loopback Ollama embeddings (commercial only)',
    '  --ollama-url <url>         Loopback Ollama URL (default: http://127.0.0.1:11434)',
    '  --ollama-model <name>      Ollama embedding model (default: nomic-embed-text)',
    '  --ollama-timeout <ms>      Ollama request timeout 200..5000 ms (default: 3000)',
    '  --enclave                  Enforce zero-network enclave posture (blocks --ollama fail-closed)',
    '  --emit-inbox               Show drafted <4096B LF .rainmaker-inbox.jsonl proposals (dry-run)',
    '  --write-inbox              Append validated, repro-verified/safe-gate proposals to .rainmaker-inbox.jsonl',
    '  --paranoid                 Apply paranoid Repro-Verified validation checks to inbox proposals',
    '  --out <path>               Write full scrubbed cluster report JSON (default: .local/ticket-clusters.json)',
    '  --max-bytes <n>            Cap compact stdout at 512..8192 UTF-8 bytes (default: 8192)',
    '  --json                     Emit compact JSON (<= 8192 UTF-8 bytes)',
    '  --format <json|toon>       Emit compact JSON or encode-only TOON (<= 8192 UTF-8 bytes)',
    '  --toon                     Shorthand for --format toon',
    '  -h, --help                 Show this help text',
  ].join('\n');
}

async function main(argv = process.argv.slice(2)) {
  let opts;
  try {
    opts = parseCliArgs(argv);
  } catch (err) {
    const msg = String(err && err.message ? err.message : err);
    const hasFormatFlag = argv.includes('--toon') || argv.some((a) => a === '--format' || a.startsWith('--format='));
    if (argv.includes('--json') && !hasFormatFlag) {
      process.stdout.write(JSON.stringify({ ok: false, errorCode: err.code || 'CLUSTER_CLI_INVALID', error: truncateUtf8(msg, 512) }) + '\n');
    } else {
      process.stderr.write(`Error: ${msg}\n`);
    }
    process.exit(2);
  }

  if (opts.help) {
    process.stdout.write(formatHelpText() + '\n');
    process.exit(0);
  }

  if (!opts.input) {
    const msg = 'Missing required --input <json|jsonl> argument';
    if (opts.json) {
      process.stdout.write(JSON.stringify({ ok: false, errorCode: 'TICKET_MISSING_INPUT', error: msg }) + '\n');
    } else {
      process.stderr.write(`Error: ${msg}\n`);
    }
    process.exit(2);
  }

  try {
    const result = await runTicketCluster(
      opts.toon
        ? { ...opts, skipByteCap: true }
        : opts.json
          ? { ...opts, maxBytes: Math.max(MIN_OUTPUT_BYTES, (opts.maxBytes || MAX_JSON_OUTPUT_BYTES) - 1) }
          : opts
    );
    if (opts.toon) {
      const effectiveMax = Math.min(MAX_TOON_OUTPUT_BYTES, opts.maxBytes || MAX_TOON_OUTPUT_BYTES) - 1;
      process.stdout.write(
        capToonPayload(toToonTicketClusterPayload(result), effectiveMax, { minTabularRows: 1 }) + '\n'
      );
    } else if (opts.json) {
      process.stdout.write(JSON.stringify(result) + '\n');
    } else {
      const s = result.summary;
      const lines = [
        `Ticket Clustering (${s.totalTickets} ticket(s) -> ${s.clusterCount} cluster(s), engine=${s.indexEngine})`,
        `  Severity bands: critical=${s.severityCounts.critical} high=${s.severityCounts.high} medium=${s.severityCounts.medium} low=${s.severityCounts.low}`,
        `  Redaction:      sensitive=${s.redaction.sensitiveRedactedCount} regulated=${s.redaction.regulatedDetectedCount} injection=${s.redaction.promptInjectionCount}`,
        `  Crisis Breaker: ${result.crisisBreaker.tripped ? `TRIPPED (${result.crisisBreaker.reasons.join('; ')})` : 'healthy'} -> ${result.crisisBreaker.effectiveStep}`,
        `  Inbox (${result.inbox.mode}): proposals=${result.inbox.totalProposals} written=${result.inbox.writtenCount} skipped=${result.inbox.skippedCount}`,
        `  Full report:    ${result.fullReportPath || 'none'}`,
      ];
      if (opts.emitInbox && result.inbox.proposals.length > 0) {
        lines.push('  Drafted Inbox Proposals:');
        for (const p of result.inbox.proposals.slice(0, 10)) {
          lines.push(`    - [${p.kind}] ${p.id} (${p.byteLength}B, valid=${p.valid}, written=${p.written}): ${p.summary}`);
        }
      }
      process.stdout.write(lines.join('\n') + '\n');
    }
  } catch (err) {
    const msg = String(err && err.message ? err.message : err);
    if (opts.json) {
      process.stdout.write(
        JSON.stringify({
          ok: false,
          errorCode: (err && err.code) || 'TICKET_CLUSTER_ERROR',
          error: truncateUtf8(msg, 512),
        }) + '\n'
      );
    } else {
      process.stderr.write(`Error: ${msg}\n`);
    }
    process.exit(1);
  }
}

if (require.main === module) {
  main();
}

module.exports = {
  DEFAULT_DB_REL_PATH,
  DEFAULT_REPORT_REL_PATH,
  DEFAULT_OLLAMA_URL,
  DEFAULT_OLLAMA_MODEL,
  DEFAULT_OLLAMA_TIMEOUT_MS,
  MAX_OLLAMA_TIMEOUT_MS,
  MAX_INPUT_FILE_BYTES,
  MAX_TICKETS_PER_BATCH,
  SIMILARITY_THRESHOLD,
  sqlQuote,
  scrubExternalField,
  parseRawTicketBatch,
  ingestAndScrubTickets,
  extractErrorCodesFromText,
  tokenizeScrubbedText,
  prepareTicketFeatures,
  jaccardSimilarity,
  resolveSqliteDbPath,
  indexAndScoreWithSqliteFts5,
  computePureJsBm25Neighbors,
  validateOllamaLoopbackUrl,
  validateOllamaPolicy,
  tryComputeOllamaEmbeddings,
  clusterPreparedTickets,
  loadScoringRubrics,
  scoreClusterWithRubrics,
  determineInboxKind,
  buildAndMaybeWriteInboxProposals,
  toToonTicketClusterPayload,
  enforceTicketClusterByteCap,
  runTicketCluster,
  parseCliArgs,
  truncateUtf8,
};
