#!/usr/bin/env node
'use strict';
// UserChamp PII-Scrubbed Log/Stack-Trace & Read-Only `.ai-audit` Regression Correlator
// (`engine/repro-correlator.js`, Gate 2: Repro-Verified).
//
// Deterministically verifies bug reports from raw customer logs or stack traces
// (`--log <path>` or bounded stdin, via `lib/fs-safe.js` `readRegularFileBounded`) outside LLM context:
//   1. Trust-Boundary Scrub First: immediately scrubs raw log text via `hooks/store.js`
//      (`scrubUntrustedBody` / `wrapUntrustedExternalHumanData`, `scanRegulatedData`,
//      `findSensitiveMatchDetailed`, `detectPromptInjection`, `stripSpoofedWireTags`) plus
//      post-scrub obfuscation/Base64/zero-width defense-in-depth BEFORE extracting stack frames,
//      exception names, symbols, or error codes so zero raw PII, secrets, local paths, or
//      regulated data ever enter parsing, stdout JSON, or `--out` dossiers.
//   2. Dataset & Source/Graph Mapping: looks up extracted HTTP/POSIX/Node/Windows error codes in
//      `engine/datasets.js` (`userchamp-error-codes`) and maps stack frames and symbols against
//      local repository source files via `rg` (`shell: false`, scrubbed env) or deterministic
//      pure-Node bounded fallback, plus strictly read-only code-graph lookup (`.crew/graph.json`
//      -> `.propellerhead-graph/graph.json` -> `rustygraphify-out/graph.json`) when present and non-symlink.
//   3. Read-Only Regression Correlation: correlates matched source files strictly read-only with
//      recent `git log -n 5 --oneline -- <files>` (`shell: false`, scrubbed env, capped file list)
//      and `.ai-audit/annotations.jsonl` PRISM risk deltas (`hooks/store.js` `readVibesContext` +
//      bounded symlink-safe read-only scan, NEVER mutating `.ai-audit/`).
//   4. Compact Bounded Repro Dossier: emits `<= 8192` UTF-8 byte JSON
//      (`{ reproVerified, matchedFiles, errorHints, recentCommits, vibesCorrelation,
//         recommendedRoute, scrubbedSignals }`) suitable for `[USERCHAMP-TICKET]` and
//      `PropellerHead` escalation.
//
// Zero external runtime dependencies, Node >= 18.

const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const {
  isPlainObject,
  isPathWithin,
  assertPathWithinRoot,
  assertNoSymlinksInAncestors,
  assertNotSymlinkIfExists,
  readRegularFileBounded,
  parseJsonPlainObject,
  writeFileAtomicSafe,
} = require('../lib/fs-safe');
const store = require('../hooks/store');
const {
  stripInvisibleChars,
  normalizeUnicodeForScan,
  findSensitiveMatchDetailed,
  scanRegulatedData,
  stripSpoofedWireTags,
  wrapUntrustedExternalHumanData,
  detectPromptInjection,
  sanitizeText,
  isSafeRepoRelativePath,
  readVibesContext,
  assertSafeEngineOutputPath,
} = store;
const {
  MAX_JSON_OUTPUT_BYTES,
  scrubChildEnv,
  findExecutable,
  resolveWindowsSafeInvocation,
} = require('../scripts/install-tools');
const {
  CODE_GRAPH_CANDIDATES,
  isValidOwnerId,
} = require('../lib/graph-owner');
const {
  isEnclaveMode,
  queryDataset,
} = require('./datasets');
const {
  MAX_TOON_OUTPUT_BYTES,
  capToonPayload,
  resolveCliOutputFormat,
} = require('./toon-format');
const {
  DEFAULT_EXCLUDED_DIRS,
  POSIX_ERROR_CODES,
  MAX_SRC_FILE_BYTES,
  resolveSourceRoots,
  collectSourceFiles,
  truncateUtf8,
} = require('./kb-drift');

const DEFAULT_REPORT_REL_PATH = path.join('.local', 'repro-dossier.json');
const MAX_LOG_BYTES = 1024 * 1024; // 1 MiB per customer log input
const MAX_ALLOWED_LOG_BYTES = 2 * 1024 * 1024; // 2 MiB hard ceiling
const MAX_GRAPH_BYTES = 8 * 1024 * 1024; // 8 MiB cap for read-only code-graph JSON (.crew/graph.json / legacy fallbacks)
const MAX_GRAPH_NODES = 100000;
const MAX_GRAPH_EDGES = 200000;
const MAX_AUDIT_BYTES = 4 * 1024 * 1024; // 4 MiB cap for read-only .ai-audit/annotations.jsonl
const MAX_TOTAL_SRC_BYTES = 32 * 1024 * 1024; // 32 MiB pure-Node symbol scan budget
const MAX_LOG_LINE_LENGTH = 8192;
const DEFAULT_SCAN_TIMEOUT_MS = 30000;
const MIN_OUTPUT_BYTES = 512;

const MAX_EXTRACTED_FRAMES = 40;
const MAX_EXTRACTED_EXCEPTIONS = 16;
const MAX_EXTRACTED_ERROR_CODES = 20;
const MAX_SEARCH_SYMBOLS = 24;
const MAX_MATCHED_FILES = 20;
const MAX_GIT_FILES = 10;
const MAX_GIT_COMMITS = 5;
const MAX_MATCHED_ANNOTATIONS = 10;
const MAX_GRAPH_NEIGHBORS = 6;
const MAX_LINES_PER_FILE = 8;
const MAX_SYMBOLS_PER_FILE = 8;

const SEVERITY_RANK = Object.freeze({
  P0: 4,
  P1: 3,
  P2: 2,
  P3: 1,
});

const CRISIS_ERROR_CODES = Object.freeze(new Set([
  'HTTP 502',
  'HTTP 503',
  'HTTP 504',
  'ENOSPC',
  'CERT_HAS_EXPIRED',
]));

const NAMED_ERROR_ALIASES = Object.freeze(new Set([
  'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
  'SELF_SIGNED_CERT_IN_CHAIN',
  'DEPTH_ZERO_SELF_SIGNED_CERT',
  'CERT_HAS_EXPIRED',
  'MODULE_NOT_FOUND',
  'INVALID_ARG_TYPE',
  'HEADERS_ALREADY_SENT',
  'TLS_ALTNAME_MISMATCH',
  'TLS_CERT_EXPIRED',
  'STREAM_DESTROYED',
  'FS_EISDIR',
  'BAD_REQUEST',
  'UNAUTHORIZED',
  'FORBIDDEN',
  'NOT_FOUND',
  'METHOD_NOT_ALLOWED',
  'REQUEST_TIMEOUT',
  'PAYLOAD_TOO_LARGE',
  'UNSUPPORTED_MEDIA_TYPE',
  'UNPROCESSABLE_ENTITY',
  'TOO_MANY_REQUESTS',
  'RATE_LIMIT',
  'INTERNAL_SERVER_ERROR',
  'BAD_GATEWAY',
  'SERVICE_UNAVAILABLE',
  'GATEWAY_TIMEOUT',
  'PERMISSION_DENIED',
  'NO_SUCH_FILE_OR_DIRECTORY',
  'CONNECTION_REFUSED',
  'CONNECTION_TIMED_OUT',
  'NO_SPACE_LEFT',
  'TOO_MANY_OPEN_FILES',
  'TOO_MANY_SYMLINKS',
  'OPERATION_NOT_PERMITTED',
  'ADDRESS_IN_USE',
  'CONNECTION_RESET',
  'BROKEN_PIPE',
  'IS_A_DIRECTORY',
  'NOT_A_DIRECTORY',
  'RESOURCE_BUSY',
  'READ_ONLY_FILESYSTEM',
  'FILE_TOO_LARGE',
  'INVALID_ARGUMENT',
  'DNS_NOT_FOUND',
  'DNS_TEMPORARY_FAILURE',
  'ACCESS_DENIED',
  'SHARING_VIOLATION',
]));

const CODE_FILE_EXT_PATTERN =
  'js|cjs|mjs|ts|tsx|jsx|py|rs|go|rb|java|kt|kts|swift|c|cc|cpp|cxx|h|hpp|cs|php|sh|bash|zsh|ps1|sql|vue|svelte|scala|ex|exs|lua';

const GENERIC_SYMBOLS = Object.freeze(new Set([
  'anonymous',
  'object',
  'module',
  'function',
  'promise',
  'array',
  'string',
  'number',
  'boolean',
  'error',
  'typeerror',
  'referenceerror',
  'rangeerror',
  'syntaxerror',
  'urierror',
  'evalerror',
  'exports',
  'require',
  'global',
  'globalthis',
  'process',
  'console',
  'main',
  'run',
  'exec',
  'call',
  'apply',
  'bind',
  'next',
  'then',
  'catch',
  'finally',
  'init',
  'start',
  'stop',
  'get',
  'set',
  'has',
  'add',
  'put',
  'del',
  'pop',
  'push',
  'map',
  'filter',
  'reduce',
  'foreach',
  'tostring',
  'valueof',
  'constructor',
  'prototype',
  'processticksandrejections',
  'listontimeout',
  'processtimers',
  'emit',
  'once',
  'on',
  'read',
  'write',
  'open',
  'close',
  'end',
  'data',
  'test',
  'describe',
  'it',
  'before',
  'after',
]));

const CONTAINER_PREFIXES = Object.freeze([
  '/app/',
  '/workspace/',
  '/workspaces/',
  '/srv/',
  '/opt/app/',
  '/code/',
  '/repo/',
  '/project/',
]);

function toPosixRel(rootDir, targetPath) {
  const rel = path.relative(rootDir, targetPath);
  return rel.split(path.sep).join('/') || '.';
}

function makeReproError(code, message) {
  const err = new Error(message);
  err.code = code;
  return err;
}

// ---------------------------------------------------------------------------
// 1. Trust-Boundary Scrubbing (MUST run BEFORE any parsing or extraction)
// ---------------------------------------------------------------------------

function runStoreScrub(rawText, source = 'customer-log') {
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

const SCRUB_CHUNK_CHARS = 256 * 1024; // Strictly <= hooks/store.js MAX_INSPECTION_CHARS (512 KiB)

function splitIntoScrubChunks(text, maxChars = SCRUB_CHUNK_CHARS) {
  if (text.length <= maxChars) return [text];
  const chunks = [];
  const lines = text.split('\n');
  let bucket = [];
  let bucketLen = 0;
  const flush = () => {
    if (bucket.length > 0) {
      chunks.push(bucket.join('\n'));
      bucket = [];
      bucketLen = 0;
    }
  };
  for (const line of lines) {
    if (line.length > maxChars) {
      flush();
      for (let off = 0; off < line.length; off += maxChars) {
        chunks.push(line.slice(off, off + maxChars));
      }
      continue;
    }
    const added = bucket.length === 0 ? line.length : line.length + 1;
    if (bucketLen + added > maxChars) {
      flush();
    }
    bucket.push(line);
    bucketLen += bucket.length === 1 ? line.length : line.length + 1;
  }
  flush();
  return chunks;
}

function scrubLogChunk(chunkStr, source) {
  // Inspect raw chunk strictly for boolean/domain/signal-name metadata (NEVER retain raw matches)
  const rawSensitive = findSensitiveMatchDetailed(chunkStr);
  const rawRegulated = scanRegulatedData(chunkStr);
  const rawInjection = detectPromptInjection(chunkStr);

  // Strip invisible obfuscation characters first so zero-width/bidi tricks cannot evade scrubbers
  const deInvis = stripInvisibleChars(chunkStr);
  let scrubbed = runStoreScrub(deInvis, source);

  const stillFlagged = (text) =>
    Boolean(findSensitiveMatchDetailed(text)) || scanRegulatedData(text).detected;

  if (stillFlagged(scrubbed)) {
    const lines = scrubbed.split('\n');
    const cleanLines = lines.map((line) => {
      if (!stillFlagged(line)) return line;
      const normLine = runStoreScrub(normalizeUnicodeForScan(line), source);
      if (!stillFlagged(normLine)) return normLine;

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

  scrubbed = stripSpoofedWireTags(scrubbed).replace(/\r\n/g, '\n').replace(/\r/g, '\n');

  // Final defense-in-depth post-condition check for this chunk
  if (stillFlagged(scrubbed)) {
    scrubbed = '[redacted]';
  }

  return {
    text: scrubbed,
    sensitiveRedacted: Boolean(rawSensitive),
    regulatedDetected: rawRegulated.detected,
    regulatedDomains: rawRegulated.domains,
    promptInjectionDetected: rawInjection.detected,
    promptInjectionSignals: rawInjection.signals,
  };
}

/**
 * Scrubs raw untrusted customer log/stack-trace text through `hooks/store.js` BEFORE
 * extracting stack frames, exception names, symbols, or error codes.
 *
 * Chunks inputs > 256 KiB along line boundaries so `hooks/store.js` `MAX_INSPECTION_CHARS`
 * (512 KiB) never truncates obfuscated/Base64/regulated data in large logs.
 */
function scrubRawLogText(rawText, options = {}) {
  const source = options.source || 'customer-log';
  const rawStr = String(rawText == null ? '' : rawText).replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  const inputBytes = Buffer.byteLength(rawStr, 'utf8');

  const chunks = splitIntoScrubChunks(rawStr, SCRUB_CHUNK_CHARS);
  const scrubbedParts = [];
  let sensitiveRedacted = false;
  let regulatedDetected = false;
  const regulatedDomainsSet = new Set();
  let promptInjectionDetected = false;
  const promptInjectionSignalsSet = new Set();

  for (const chunk of chunks) {
    const res = scrubLogChunk(chunk, source);
    scrubbedParts.push(res.text);
    if (res.sensitiveRedacted) sensitiveRedacted = true;
    if (res.regulatedDetected) {
      regulatedDetected = true;
      for (const d of res.regulatedDomains) regulatedDomainsSet.add(d);
    }
    if (res.promptInjectionDetected) {
      promptInjectionDetected = true;
      for (const s of res.promptInjectionSignals) promptInjectionSignalsSet.add(s);
    }
  }

  const scrubbed = scrubbedParts.join('\n');
  const lineCount = scrubbed ? scrubbed.split('\n').length : 0;

  return {
    text: scrubbed,
    inputBytes,
    lineCount,
    sensitiveRedacted,
    regulatedDetected,
    regulatedDomains: [...regulatedDomainsSet],
    promptInjectionDetected,
    promptInjectionSignals: [...promptInjectionSignalsSet],
  };
}

// ---------------------------------------------------------------------------
// 2. Extraction from Scrubbed Text (Stack Frames, Exceptions, Symbols, Codes)
// ---------------------------------------------------------------------------

const ANSI_ESCAPE_RE = /\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b\[[0-?]*[ -/]*[@-~]|\x1b[@-Z\\-_]/g;

const INTERNAL_RUST_SYMBOL_RE = /^(?:std|core|alloc|proc_macro|test)::|^(?:rust_begin_unwind|__rust_start_panic|__rust_try|_start|__libc_start_main)\b/;
const INTERNAL_GO_SYMBOL_RE = /^(?:runtime|runtime\/[a-z0-9_]+|syscall|reflect|testing|internal\/[a-z0-9_/]+)\./;
const INTERNAL_JVM_SYMBOL_RE = /^(?:java\.|javax\.|sun\.|jdk\.|org\.junit\.)/;

function normalizeFrameSymbol(rawSymbol) {
  let s = String(rawSymbol || '').trim();
  if (!s || s === '[redacted]') return null;
  s = s.replace(/^async\s+/i, '').replace(/^new\s+/i, '').trim();
  // Strip Java 9+ module/classloader prefix (e.g. `app//com.acme.Auth.verify` or `java.base/java.lang.Thread.run`)
  s = s.replace(/^[A-Za-z0-9_.-]*\/\/(?=[A-Za-z0-9_.$])/, '');
  // Strip Rust trait-impl angle-bracket wrappers like `<my_crate::Worker as core::ops::FnOnce<()>>::call_once`
  const rustTraitMatch = s.match(/^<([^>\s]+)\s+as\s+[^>]+>::([A-Za-z_][A-Za-z0-9_:]*)$/);
  if (rustTraitMatch) {
    s = `${rustTraitMatch[1]}::${rustTraitMatch[2]}`;
  }
  // Strip Rust trailing symbol hash `::h0123456789abcdef`
  s = s.replace(/::h[0-9a-f]{16}$/i, '');
  // Normalize Go receiver syntax `pkg/path.(*Handler).ServeWebhook` -> `Handler.ServeWebhook`
  const goRecvMatch = s.match(/(?:^|\/)([A-Za-z0-9_.-]+)\.\(\*?([A-Za-z_][A-Za-z0-9_]*)\)\.([A-Za-z_][A-Za-z0-9_]*)$/);
  if (goRecvMatch) {
    s = `${goRecvMatch[2]}.${goRecvMatch[3]}`;
  } else {
    // Strip Go package path prefix before final `pkg.Func`
    const goPkgMatch = s.match(/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_./-]*\/([A-Za-z0-9_-]+\.[A-Za-z_][A-Za-z0-9_]*)$/);
    if (goPkgMatch) {
      s = goPkgMatch[1];
    }
  }
  // Strip `[as alias]` suffixes while keeping the primary identifier
  const aliasMatch = s.match(/^([^\s\[]+)\s+\[as\s+([^\]]+)\]$/);
  if (aliasMatch) {
    s = aliasMatch[2].trim() || aliasMatch[1].trim();
  }
  // Remove leading/trailing punctuation or quotes
  s = s.replace(/^["'`(<]+/, '').replace(/(?<!["'`)>])["'`)>]+$/, '').trim();
  if (!s || s.includes('[redacted]')) return null;
  if (INTERNAL_RUST_SYMBOL_RE.test(s) || INTERNAL_GO_SYMBOL_RE.test(s) || INTERNAL_JVM_SYMBOL_RE.test(s)) {
    return null;
  }
  if (!/^[A-Za-z_$][A-Za-z0-9_$.:-]{1,96}$/.test(s)) return null;
  if (GENERIC_SYMBOLS.has(s.toLowerCase())) return null;
  return s;
}

function expandSymbolCandidates(symbol) {
  const candidates = [];
  if (!symbol) return candidates;
  const pushUnique = (cand) => {
    const clean = String(cand || '').trim();
    if (!clean || clean.length < 3) return;
    if (GENERIC_SYMBOLS.has(clean.toLowerCase())) return;
    if (!/^[A-Za-z_$][A-Za-z0-9_$]{2,64}$/.test(clean)) return;
    if (!candidates.includes(clean)) candidates.push(clean);
  };

  if (/^[A-Za-z_$][A-Za-z0-9_$]{2,64}$/.test(symbol)) {
    pushUnique(symbol);
    return candidates;
  }

  // Split dotted/scoped names like `Object.parseToken`, `AuthService.verify`, `crate::auth::verify`
  const parts = symbol.split(/(?:\.|::)/).filter(Boolean);
  for (let i = parts.length - 1; i >= 0; i--) {
    pushUnique(parts[i]);
  }
  return candidates;
}

function normalizeFrameFilePath(rawPath) {
  let p = String(rawPath || '').trim().replace(/^["'`(<]+/, '').replace(/(?<!["'`)>])["'`)>]+$/, '');
  if (!p || p.includes('[redacted]') || p.includes('\0')) {
    return { path: null, redactedPath: p.includes('[redacted]'), internal: false };
  }

  // Node / runtime internals and third-party node_modules / stdlib paths are marked internal
  if (
    p.startsWith('node:') ||
    p.startsWith('internal/') ||
    p.includes('/node_modules/') ||
    p.startsWith('node_modules/') ||
    p.startsWith('/rustc/') ||
    p.includes('/.cargo/registry/') ||
    p.startsWith('/usr/local/go/src/') ||
    p.startsWith('/usr/lib/go/src/') ||
    p === '<anonymous>' ||
    p === 'native'
  ) {
    return { path: null, redactedPath: false, internal: true };
  }

  p = p.replace(/\\/g, '/');

  // Strip well-known container/repo mount prefixes into repo-relative candidates
  for (const prefix of CONTAINER_PREFIXES) {
    if (p.toLowerCase().startsWith(prefix)) {
      p = p.slice(prefix.length);
      break;
    }
  }

  p = p.replace(/^\.\//, '').replace(/^\/+/, '');

  if (!p || !isSafeRepoRelativePath(p)) {
    return { path: null, redactedPath: false, internal: false };
  }
  // Ensure no sensitive substring survives in extracted path
  if (findSensitiveMatchDetailed(p) || scanRegulatedData(p).detected) {
    return { path: null, redactedPath: true, internal: false };
  }

  return { path: p, redactedPath: false, internal: false };
}

function parseLineNum(val) {
  const n = Number(val);
  return Number.isInteger(n) && n >= 1 && n <= 1000000 ? n : null;
}

function extractErrorCodesFromScrubbedLine(line, codeSet) {
  const pushCode = (code) => {
    if (!code || codeSet.size >= MAX_EXTRACTED_ERROR_CODES) return;
    codeSet.add(code);
  };

  // 1. Prefixed Node / Windows / SQLite error codes
  const prefixedRe = /\b((?:ERR|ERROR|SQLITE)_[A-Z0-9_]{2,48})\b/g;
  let m;
  while ((m = prefixedRe.exec(line)) !== null) {
    pushCode(m[1]);
  }

  // 2. Canonical POSIX / Node errno codes
  const posixRe = /\b(E[A-Z0-9_]{2,20})\b/g;
  while ((m = posixRe.exec(line)) !== null) {
    if (POSIX_ERROR_CODES.has(m[1])) {
      pushCode(m[1]);
    }
  }

  // 3. Explicit HTTP 4xx / 5xx status codes
  const httpRe = /\bHTTP(?:\/\d(?:\.\d)?)?\s+([45]\d{2})\b/gi;
  while ((m = httpRe.exec(line)) !== null) {
    pushCode(`HTTP ${m[1]}`);
  }
  const statusRe = /\b(?:status(?:_?code)?|http_?status)\s*[:=]\s*([45]\d{2})\b/gi;
  while ((m = statusRe.exec(line)) !== null) {
    pushCode(`HTTP ${m[1]}`);
  }
  const phraseHttpRe =
    /\b([45]\d{2})\s+(?:Bad Request|Unauthorized|Forbidden|Not Found|Method Not Allowed|Request Timeout|Conflict|Payload Too Large|Unsupported Media Type|Unprocessable Entity|Too Many Requests|Internal Server Error|Bad Gateway|Service Unavailable|Gateway Timeout)\b/gi;
  while ((m = phraseHttpRe.exec(line)) !== null) {
    pushCode(`HTTP ${m[1]}`);
  }

  // 4. Known named error constants (TLS / Node / dataset aliases)
  const namedRe = /\b([A-Z][A-Z0-9_]{4,48})\b/g;
  while ((m = namedRe.exec(line)) !== null) {
    if (NAMED_ERROR_ALIASES.has(m[1])) {
      pushCode(m[1]);
    }
  }
}

/**
 * Extracts stack frames, symbols, exceptions, and error codes strictly from
 * already-scrubbed log text.
 */
function extractSignalsFromScrubbedLog(scrubbedText) {
  const lines = String(scrubbedText || '').split('\n');
  const frames = [];
  const seenFrames = new Set();
  const exceptions = [];
  const seenExceptions = new Set();
  const errorCodesSet = new Set();
  const symbolsSet = new Set();

  const pathLineRe = new RegExp(
    `(?:^|[\\s(\\[{"'=,])([A-Za-z0-9_./-]+\\.(?:${CODE_FILE_EXT_PATTERN})):(\\d+)(?::(\\d+))?(?=[\\s)\\]}"',;:]|$)`,
    'g'
  );

  const pushFrame = (frame) => {
    if (frames.length >= MAX_EXTRACTED_FRAMES) return;
    const key = `${frame.kind}|${frame.symbol || ''}|${frame.file || ''}|${frame.line || ''}|${frame.redactedPath ? '1' : '0'}`;
    if (seenFrames.has(key)) return;
    seenFrames.add(key);
    frames.push(frame);
    if (frame.symbol) {
      for (const cand of expandSymbolCandidates(frame.symbol)) {
        if (symbolsSet.size < MAX_SEARCH_SYMBOLS) {
          symbolsSet.add(cand);
        }
      }
    }
  };

  for (let idx = 0; idx < lines.length; idx++) {
    const lineNum = idx + 1;
    const rawLine = lines[idx];
    const line = rawLine.length > MAX_LOG_LINE_LENGTH ? rawLine.slice(0, MAX_LOG_LINE_LENGTH) : rawLine;
    if (!line || !line.trim()) continue;

    // Extract error codes on every scrubbed line
    extractErrorCodesFromScrubbedLine(line, errorCodesSet);

    // 1. Node.js / JS / TS stack frame with function name and parenthesized location:
    //    `    at parseToken (src/auth.js:42:15)` or `    at parseToken ([redacted])`
    const nodeFnMatch = line.match(
      /^\s*at\s+(?:async\s+)?(?:new\s+)?([^\s(][^(]{0,120}?)\s+\(([^)]+)\)\s*$/
    );
    if (nodeFnMatch) {
      const symbol = normalizeFrameSymbol(nodeFnMatch[1]);
      const locRaw = nodeFnMatch[2].trim();
      if (locRaw.includes('[redacted]')) {
        if (symbol) {
          pushFrame({
            symbol,
            file: null,
            line: null,
            column: null,
            kind: 'node',
            redactedPath: true,
          });
        }
        continue;
      }
      const locParts = locRaw.match(/^(.+?):(\d+)(?::(\d+))?$/);
      if (locParts) {
        const normPath = normalizeFrameFilePath(locParts[1]);
        if (!normPath.internal && (normPath.path || symbol)) {
          pushFrame({
            symbol,
            file: normPath.path,
            line: normPath.path ? parseLineNum(locParts[2]) : null,
            column: normPath.path ? parseLineNum(locParts[3]) : null,
            kind: 'node',
            redactedPath: normPath.redactedPath,
          });
        }
        continue;
      }
      if (symbol) {
        pushFrame({
          symbol,
          file: null,
          line: null,
          column: null,
          kind: 'node',
          redactedPath: false,
        });
        continue;
      }
    }

    // 2. Node.js / JS / TS anonymous stack frame without parens:
    //    `    at src/server.js:118:9`
    const nodeBareMatch = line.match(/^\s*at\s+(?:async\s+)?([^\s()]+):(\d+)(?::(\d+))?\s*$/);
    if (nodeBareMatch) {
      const normPath = normalizeFrameFilePath(nodeBareMatch[1]);
      if (!normPath.internal && normPath.path) {
        pushFrame({
          symbol: null,
          file: normPath.path,
          line: parseLineNum(nodeBareMatch[2]),
          column: parseLineNum(nodeBareMatch[3]),
          kind: 'node',
          redactedPath: normPath.redactedPath,
        });
      }
      continue;
    }

    // 3. Python traceback frame:
    //    `  File "app/workers/sync.py", line 87, in refresh_token`
    const pyMatch = line.match(/^\s*File\s+"([^"]+)",\s+line\s+(\d+)(?:,\s+in\s+([^\s]+))?/);
    if (pyMatch) {
      const normPath = normalizeFrameFilePath(pyMatch[1]);
      const symbol = normalizeFrameSymbol(pyMatch[3]);
      if (!normPath.internal && (normPath.path || symbol)) {
        pushFrame({
          symbol,
          file: normPath.path,
          line: normPath.path ? parseLineNum(pyMatch[2]) : null,
          column: null,
          kind: 'python',
          redactedPath: normPath.redactedPath,
        });
      }
      continue;
    }

    // 4. Java / Kotlin / Scala stack frame:
    //    `    at com.acme.AuthService.verifyToken(AuthService.java:84)`
    //    `    at app//com.acme.AuthService.verifyToken(AuthService.kt:52)`
    //    `    at com.acme.AuthService.verifyToken(Unknown Source)`
    const javaMatch = line.match(
      /^\s*at\s+((?:[A-Za-z0-9_.-]*\/\/)?[A-Za-z0-9_.$]+)\((?:([A-Za-z0-9_.-]+\.(?:java|kt|kts|scala)):(\d+)|(Unknown Source|Native Method))\)\s*$/
    );
    if (javaMatch) {
      const symbol = normalizeFrameSymbol(javaMatch[1]);
      const normPath = javaMatch[2]
        ? normalizeFrameFilePath(javaMatch[2])
        : { path: null, redactedPath: false, internal: false };
      if (!normPath.internal && (normPath.path || symbol)) {
        pushFrame({
          symbol,
          file: normPath.path,
          line: javaMatch[3] ? parseLineNum(javaMatch[3]) : null,
          column: null,
          kind: 'jvm',
          redactedPath: normPath.redactedPath,
        });
      }
      continue;
    }

    // 4b. Rust backtrace frame (numbered 2-line format):
    //     `   0: my_crate::auth::verify_signature`
    //     `             at ./src/auth/token.rs:42:9` (or `at [redacted]`)
    const rustNumMatch = line.match(/^\s*\d+:\s+(?:0x[0-9a-f]+\s+-\s+)?([^\s].{1,180})$/);
    if (rustNumMatch && (rustNumMatch[1].includes('::') || (idx + 1 < lines.length && /^\s+at\s+/.test(lines[idx + 1])))) {
      const rawRustSym = rustNumMatch[1].trim();
      const symbol = normalizeFrameSymbol(rawRustSym);
      const nextLine = idx + 1 < lines.length ? lines[idx + 1] : '';
      const rustAtLoc = nextLine.match(/^\s+at\s+([^\s()]+?):(\d+)(?::(\d+))?\s*$/);
      const rustAtRedacted = !rustAtLoc && /^\s+at\s+.*\[redacted\]/.test(nextLine);
      if (rustAtLoc) {
        const normPath = normalizeFrameFilePath(rustAtLoc[1]);
        if (!normPath.internal && (normPath.path || symbol)) {
          pushFrame({
            symbol,
            file: normPath.path,
            line: normPath.path ? parseLineNum(rustAtLoc[2]) : null,
            column: normPath.path ? parseLineNum(rustAtLoc[3]) : null,
            kind: 'rust',
            redactedPath: normPath.redactedPath,
          });
        }
        idx += 1;
        continue;
      }
      if (rustAtRedacted) {
        if (symbol) {
          pushFrame({
            symbol,
            file: null,
            line: null,
            column: null,
            kind: 'rust',
            redactedPath: true,
          });
        }
        idx += 1;
        continue;
      }
      if (symbol) {
        pushFrame({
          symbol,
          file: null,
          line: null,
          column: null,
          kind: 'rust',
          redactedPath: false,
        });
        continue;
      }
    }

    // 4c. Go goroutine stack frame (2-line format):
    //     `github.com/acme/svc/internal/auth.VerifySessionToken(0xc00012a000)`
    //     `    /app/internal/auth/session.go:84 +0x1a4` (or `[redacted]`)
    const goFnMatch = line.match(
      /^\s*([A-Za-z0-9_./-]+(?:\.\(\*?[A-Za-z_][A-Za-z0-9_]*\))?\.[A-Za-z_][A-Za-z0-9_]*)\([^\n]*\)\s*$/
    );
    if (goFnMatch && idx + 1 < lines.length) {
      const nextLine = lines[idx + 1];
      const goLocMatch = nextLine.match(/^\s+([^\s:]+\.go):(\d+)(?:\s+\+0x[0-9a-f]+)?\s*$/);
      const goRedactedMatch = !goLocMatch && /^\s+\[redacted\](?::(\d+))?(?:\s+\+0x[0-9a-f]+)?\s*$/.test(nextLine);
      if (goLocMatch || goRedactedMatch) {
        const symbol = normalizeFrameSymbol(goFnMatch[1]);
        const normPath = goLocMatch
          ? normalizeFrameFilePath(goLocMatch[1])
          : { path: null, redactedPath: true, internal: false };
        if (!normPath.internal && (normPath.path || symbol)) {
          pushFrame({
            symbol,
            file: normPath.path,
            line: goLocMatch && normPath.path ? parseLineNum(goLocMatch[2]) : null,
            column: null,
            kind: 'go',
            redactedPath: normPath.redactedPath,
          });
        }
        idx += 1;
        continue;
      }
    }

    // 5. Exception / panic header line (JS/Python/Java/Rust/Go/Generic)
    const rustPanicMatch = line.match(/^\s*thread\s+'([^']{1,64})'\s+panicked\s+at\s+(.{1,220})$/);
    if (rustPanicMatch && exceptions.length < MAX_EXTRACTED_EXCEPTIONS) {
      const excName = 'RustPanic';
      const excMsg = sanitizeText(rustPanicMatch[2], 140);
      const excKey = `${excName}:${excMsg.toLowerCase()}`;
      if (!seenExceptions.has(excKey)) {
        seenExceptions.add(excKey);
        exceptions.push({
          name: excName,
          message: excMsg,
          line: lineNum,
        });
      }
    }

    const excMatch = line.match(
      /^\s*(?:Uncaught\s+|Caused by:\s+)?((?:[a-z][A-Za-z0-9_]*\.)*[A-Z][A-Za-z0-9_.]*(?:Error|Exception|Fault|Panic)|panic|fatal error)\s*:\s*(.{1,220})$/
    );
    if (excMatch && exceptions.length < MAX_EXTRACTED_EXCEPTIONS) {
      const excName = sanitizeText(excMatch[1], 64);
      const excMsg = sanitizeText(excMatch[2], 140);
      const excKey = `${excName}:${excMsg.toLowerCase()}`;
      if (excName && !seenExceptions.has(excKey)) {
        seenExceptions.add(excKey);
        exceptions.push({
          name: excName,
          message: excMsg,
          line: lineNum,
        });
        // Add custom exception class names as searchable symbols (skip built-in Error/TypeError)
        for (const cand of expandSymbolCandidates(excName)) {
          if (symbolsSet.size < MAX_SEARCH_SYMBOLS) {
            symbolsSet.add(cand);
          }
        }
      }
    }

    // 6. Generic `path:line` or `path:line:col` references embedded in log lines
    pathLineRe.lastIndex = 0;
    let pm;
    while ((pm = pathLineRe.exec(line)) !== null) {
      const normPath = normalizeFrameFilePath(pm[1]);
      if (!normPath.internal && normPath.path) {
        pushFrame({
          symbol: null,
          file: normPath.path,
          line: parseLineNum(pm[2]),
          column: parseLineNum(pm[3]),
          kind: 'path-line',
          redactedPath: normPath.redactedPath,
        });
      }
    }
    pathLineRe.lastIndex = 0;
  }

  // Also include distinctive ERR_* / SQLITE_* / ERROR_* codes as source search terms
  const errorCodes = Array.from(errorCodesSet);
  errorCodes.sort();

  return {
    frames,
    exceptions,
    errorCodes,
    symbols: Array.from(symbolsSet),
  };
}

// ---------------------------------------------------------------------------
// 3. Offline Error-Code Dataset Lookup (`engine/datasets.js`)
// ---------------------------------------------------------------------------

function lookupErrorHints(errorCodes, options = {}) {
  const { enclave = false, env = process.env, crewConfigDir } = options;
  const hintsByCode = new Map();
  const warnings = [];

  for (const rawCode of errorCodes.slice(0, MAX_EXTRACTED_ERROR_CODES)) {
    const queryStr = String(rawCode || '').trim();
    if (!queryStr) continue;
    let res;
    try {
      res = queryDataset('userchamp-error-codes', queryStr, {
        enclave,
        env,
        crewConfigDir,
        limit: 5,
      });
    } catch (err) {
      warnings.push({
        kind: 'dataset-lookup-error',
        detail: sanitizeText(String(err && err.message ? err.message : err), 120),
      });
      break;
    }

    if (!res || !Array.isArray(res.matches) || res.matches.length === 0) {
      continue;
    }

    const qUpper = queryStr.toUpperCase();
    const qNumeric = qUpper.startsWith('HTTP ') ? qUpper.slice(5).trim() : qUpper;

    // Require an exact canonical code or alias match to avoid noisy false-positive hints
    const exact = res.matches.find((entry) => {
      if (!isPlainObject(entry)) return false;
      const entryCode = String(entry.code || '').toUpperCase();
      if (entryCode === qUpper || entryCode === `HTTP ${qNumeric}`) return true;
      const aliases = Array.isArray(entry.aliases) ? entry.aliases.map((a) => String(a).toUpperCase()) : [];
      return aliases.includes(qUpper) || aliases.includes(qNumeric);
    });

    if (!exact) continue;

    const canonical = String(exact.code || queryStr);
    if (!hintsByCode.has(canonical)) {
      hintsByCode.set(canonical, {
        code: canonical,
        matchedFrom: queryStr,
        family: sanitizeText(String(exact.family || ''), 24),
        name: sanitizeText(String(exact.name || ''), 80),
        severity: sanitizeText(String(exact.severity || 'P2'), 8),
        retryable: Boolean(exact.retryable),
        summary: sanitizeText(String(exact.summary || ''), 180),
        triageHint: sanitizeText(String(exact.triageHint || ''), 200),
        crewRoute: Array.isArray(exact.crewRoute)
          ? exact.crewRoute.map((r) => sanitizeText(String(r), 32)).filter(Boolean)
          : [],
      });
    }
  }

  const hints = Array.from(hintsByCode.values());
  hints.sort((a, b) => {
    const rankDiff = (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0);
    if (rankDiff !== 0) return rankDiff;
    return a.code.localeCompare(b.code);
  });

  return { errorHints: hints, warnings };
}

// ---------------------------------------------------------------------------
// 4. Local Source File, Symbol Search (`rg` + Pure-Node) & Read-Only Graph Lookup
// ---------------------------------------------------------------------------

function ensureFileEntry(matchMap, relFile) {
  let entry = matchMap.get(relFile);
  if (!entry) {
    entry = {
      file: relFile,
      score: 0,
      sources: new Set(),
      lines: new Set(),
      symbols: new Set(),
      graphNodes: new Set(),
      graphNeighbors: new Set(),
      frameLineVerified: false,
    };
    matchMap.set(relFile, entry);
  }
  return entry;
}

function resolveGraphNodeRelPath(resolvedRoot, node) {
  if (!isPlainObject(node)) return null;
  const rawCandidates = [
    typeof node.file === 'string' ? node.file.trim() : '',
    typeof node.source_file === 'string' ? node.source_file.trim() : '',
  ];
  for (const rawSource of rawCandidates) {
    if (!rawSource) continue;
    if (path.isAbsolute(rawSource)) {
      if (isPathWithin(resolvedRoot, rawSource)) {
        const rel = toPosixRel(resolvedRoot, rawSource);
        if (isSafeRepoRelativePath(rel)) return rel;
      }
    } else {
      const cleaned = rawSource.replace(/\\/g, '/').replace(/^\.\//, '');
      if (isSafeRepoRelativePath(cleaned)) return cleaned;
    }
  }
  const rawId = typeof node.id === 'string' ? node.id.trim() : '';
  // Fallback to legacy v2 node id format: `v2:engine/datasets.js::function_declaration:foo`
  if (rawId.startsWith('v2:')) {
    const rest = rawId.slice(3);
    const sep = rest.indexOf('::');
    const filePart = (sep >= 0 ? rest.slice(0, sep) : rest).replace(/\\/g, '/');
    if (isSafeRepoRelativePath(filePart)) return filePart;
  }
  // File-level node IDs in `crew.code-graph.v1` / `propellerhead.code-graph.v1`
  if (rawId && !rawId.includes('::')) {
    const cleanedId = rawId.replace(/\\/g, '/').replace(/^\.\//, '');
    if (isSafeRepoRelativePath(cleanedId)) return cleanedId;
  }
  return null;
}

function parseGraphLineNumber(sourceLocation) {
  if (typeof sourceLocation === 'number' && Number.isInteger(sourceLocation) && sourceLocation > 0) {
    return sourceLocation;
  }
  if (typeof sourceLocation !== 'string') return null;
  const m = sourceLocation.match(/^L?(\d+)/i);
  return m ? parseLineNum(m[1]) : null;
}

/**
 * Strictly read-only inspection of code-graph JSON in canonical priority order:
 *   1. `.crew/graph.json`                (`crew.code-graph.v1`, `crew-graph`)
 *   2. `.propellerhead-graph/graph.json` (`propellerhead.code-graph.v1`, legacy fallback)
 *   3. `rustygraphify-out/graph.json`    (legacy `rustygraphify` v2 fallback)
 * Never writes or modifies any graph file or directory. Fail-closed on symlinks.
 */
function lookupCodeGraph(resolvedRoot, frames, symbols, allowedFilesSet, options = {}) {
  const warnings = [];
  if (options.noGraph) {
    return { graphUsed: false, graphSource: 'none', graphPath: null, graphOwner: null, warnings };
  }

  let selectedCand = null;
  let graphAbs = null;
  for (const cand of CODE_GRAPH_CANDIDATES) {
    let candAbs;
    try {
      candAbs = assertPathWithinRoot(resolvedRoot, cand.rel, `${cand.source} graph`);
    } catch (err) {
      warnings.push({
        kind: 'graph-symlink-blocked',
        detail: sanitizeText(String(err && err.message ? err.message : err), 120),
      });
      return { graphUsed: false, graphSource: 'none', graphPath: null, graphOwner: null, warnings };
    }

    let st;
    try {
      st = assertNotSymlinkIfExists(candAbs, `${cand.source} graph`);
    } catch (err) {
      warnings.push({
        kind: 'graph-symlink-blocked',
        detail: sanitizeText(String(err && err.message ? err.message : err), 120),
      });
      return { graphUsed: false, graphSource: 'none', graphPath: null, graphOwner: null, warnings };
    }

    if (st && st.isFile()) {
      selectedCand = cand;
      graphAbs = candAbs;
      break;
    }
  }

  if (!selectedCand || !graphAbs) {
    return { graphUsed: false, graphSource: 'none', graphPath: null, graphOwner: null, warnings };
  }

  let graphObj;
  try {
    const raw = readRegularFileBounded(graphAbs, {
      maxBytes: MAX_GRAPH_BYTES,
      baseDir: resolvedRoot,
      label: `${selectedCand.source} graph`,
    });
    graphObj = parseJsonPlainObject(raw, `${selectedCand.source} graph`);
  } catch (err) {
    warnings.push({
      kind: 'graph-read-skipped',
      detail: sanitizeText(String(err && err.message ? err.message : err), 120),
    });
    return { graphUsed: false, graphSource: 'none', graphPath: null, graphOwner: null, warnings };
  }

  const schema = typeof graphObj.schema === 'string' ? graphObj.schema : null;
  const graphSource =
    (schema && schema.startsWith('crew.')) || selectedCand.rel === '.crew/graph.json'
      ? 'crew-graph'
      : (schema && schema.startsWith('propellerhead.')) || selectedCand.rel === '.propellerhead-graph/graph.json'
        ? 'propeller-graph'
        : 'rustygraphify';
  const graphOwner = isValidOwnerId(graphObj.owner) ? graphObj.owner.trim() : null;

  const rawNodes = Array.isArray(graphObj.nodes) ? graphObj.nodes : [];
  const rawEdges = Array.isArray(graphObj.edges)
    ? graphObj.edges
    : (Array.isArray(graphObj.links) ? graphObj.links : []);
  const nodes = rawNodes.length > MAX_GRAPH_NODES ? rawNodes.slice(0, MAX_GRAPH_NODES) : rawNodes;
  const edges = rawEdges.length > MAX_GRAPH_EDGES ? rawEdges.slice(0, MAX_GRAPH_EDGES) : rawEdges;
  if (rawNodes.length > MAX_GRAPH_NODES || rawEdges.length > MAX_GRAPH_EDGES) {
    warnings.push({
      kind: 'graph-capped',
      detail: `Capped graph traversal at ${MAX_GRAPH_NODES} nodes and ${MAX_GRAPH_EDGES} edges`,
    });
  }

  const nodeById = new Map();
  const fileNodeIdByRel = new Map();
  const nodesByLabelLower = new Map();
  const nodesByRelFile = new Map();

  const indexLabel = (labelStr, info) => {
    const trimmed = typeof labelStr === 'string' ? labelStr.trim() : '';
    if (!trimmed) return;
    const key = trimmed.toLowerCase();
    let list = nodesByLabelLower.get(key);
    if (!list) {
      list = [];
      nodesByLabelLower.set(key, list);
    }
    if (list.length < 16 && !list.some((x) => x.id === info.id && x.label === trimmed && x.line === info.line)) {
      list.push({ ...info, label: trimmed });
    }
  };

  for (const node of nodes) {
    if (!isPlainObject(node)) continue;
    const relFile = resolveGraphNodeRelPath(resolvedRoot, node);
    if (!relFile) continue;
    if (allowedFilesSet.size > 0 && !allowedFilesSet.has(relFile)) continue;

    const nodeId = typeof node.id === 'string' && node.id.trim() ? node.id.trim() : relFile;
    const isFileNode = typeof node.file === 'string' || nodeId === relFile;
    const info = {
      id: nodeId,
      label: typeof node.label === 'string' ? node.label.trim() : '',
      relFile,
      line: parseGraphLineNumber(node.source_location ?? node.line),
      isFileNode,
    };
    nodeById.set(info.id, info);
    if (isFileNode && !fileNodeIdByRel.has(relFile)) {
      fileNodeIdByRel.set(relFile, info.id);
    }

    if (info.label) {
      indexLabel(info.label, info);
    }
    if (Array.isArray(node.exports)) {
      for (const expName of node.exports.slice(0, 128)) {
        indexLabel(expName, info);
      }
    }

    let fileNodes = nodesByRelFile.get(relFile);
    if (!fileNodes) {
      fileNodes = [];
      nodesByRelFile.set(relFile, fileNodes);
    }
    if (fileNodes.length < 32) fileNodes.push(info);
  }

  // Index top-level `symbols` table from `crew.code-graph.v1` / `propellerhead.code-graph.v1`
  if (isPlainObject(graphObj.symbols)) {
    let symIndexed = 0;
    for (const [symName, symEntry] of Object.entries(graphObj.symbols)) {
      if (symIndexed >= MAX_GRAPH_NODES) break;
      if (!isPlainObject(symEntry) || !Array.isArray(symEntry.definitions)) continue;
      for (const def of symEntry.definitions.slice(0, 16)) {
        if (!isPlainObject(def) || typeof def.file !== 'string') continue;
        const relFile = resolveGraphNodeRelPath(resolvedRoot, { file: def.file });
        if (!relFile) continue;
        if (allowedFilesSet.size > 0 && !allowedFilesSet.has(relFile)) continue;
        const nodeId = fileNodeIdByRel.get(relFile) || relFile;
        if (!nodeById.has(nodeId)) {
          nodeById.set(nodeId, { id: nodeId, label: symName, relFile, line: null, isFileNode: true });
        }
        indexLabel(symName, {
          id: nodeId,
          label: symName,
          relFile,
          line: parseGraphLineNumber(def.line),
          isFileNode: true,
        });
        symIndexed += 1;
      }
    }
  }

  // Collect matched node IDs from extracted symbols and frame filenames
  const matchedNodeIds = new Set();
  const hits = [];

  for (const sym of symbols) {
    const list = nodesByLabelLower.get(sym.toLowerCase());
    if (!list) continue;
    for (const info of list) {
      matchedNodeIds.add(info.id);
      hits.push({
        relFile: info.relFile,
        label: info.label,
        line: info.line,
        matchedSymbol: sym,
        nodeId: info.id,
      });
    }
  }

  for (const frame of frames) {
    if (!frame.file) continue;
    if (nodesByRelFile.has(frame.file)) {
      for (const info of nodesByRelFile.get(frame.file)) {
        const symbolMatches =
          frame.symbol && info.label && info.label.toLowerCase() === frame.symbol.toLowerCase();
        if (symbolMatches || info.isFileNode) {
          matchedNodeIds.add(info.id);
          hits.push({
            relFile: info.relFile,
            label: info.label || frame.symbol || path.posix.basename(info.relFile),
            line: info.line || frame.line || null,
            matchedSymbol: frame.symbol || null,
            nodeId: info.id,
          });
        }
      }
    }
  }

  // Find read-only adjacent neighbor files connected by graph edges (`from`/`to` or legacy `source`/`target`)
  const neighborFilesByFile = new Map();
  if (matchedNodeIds.size > 0 && edges.length > 0) {
    for (const edge of edges) {
      if (!isPlainObject(edge)) continue;
      const srcId =
        typeof edge.from === 'string' && edge.from.trim()
          ? edge.from.trim()
          : (typeof edge.source === 'string' ? edge.source.trim() : '');
      const tgtId =
        typeof edge.to === 'string' && edge.to.trim()
          ? edge.to.trim()
          : (typeof edge.target === 'string' ? edge.target.trim() : '');
      if (!srcId || !tgtId) continue;

      const srcMatched = matchedNodeIds.has(srcId);
      const tgtMatched = matchedNodeIds.has(tgtId);
      if (!srcMatched && !tgtMatched) continue;

      const srcNode = nodeById.get(srcId);
      const tgtNode = nodeById.get(tgtId);
      if (!srcNode || !tgtNode) continue;
      if (srcNode.relFile === tgtNode.relFile) continue;

      const anchorFile = srcMatched ? srcNode.relFile : tgtNode.relFile;
      const peerFile = srcMatched ? tgtNode.relFile : srcNode.relFile;
      let set = neighborFilesByFile.get(anchorFile);
      if (!set) {
        set = new Set();
        neighborFilesByFile.set(anchorFile, set);
      }
      if (set.size < MAX_GRAPH_NEIGHBORS) {
        set.add(peerFile);
      }
    }
  }

  return {
    graphUsed: true,
    graphSource,
    graphPath: selectedCand.rel,
    graphOwner,
    nodeCount: nodeById.size,
    hits,
    neighborFilesByFile,
    warnings,
  };
}

const lookupRustyGraph = lookupCodeGraph;

/**
 * Pure-Node bounded symbol search fallback (zero external CLIs required).
 */
function searchSymbolsPureNode(searchTerms, sourceFiles, resolvedRoot, options = {}) {
  const hits = [];
  if (searchTerms.length === 0 || sourceFiles.length === 0) {
    return { engine: 'node-fallback', hits, filesScanned: 0, timedOut: false, byteCapReached: false };
  }

  const deadlineMs =
    Number.isFinite(Number(options.deadlineMs)) ? Number(options.deadlineMs) : Infinity;
  const maxTotalBytes =
    Number.isFinite(Number(options.maxTotalBytes)) && Number(options.maxTotalBytes) > 0
      ? Math.floor(Number(options.maxTotalBytes))
      : MAX_TOTAL_SRC_BYTES;

  const hitsPerTerm = new Map();
  let filesScanned = 0;
  let totalBytesRead = 0;
  let timedOut = false;
  let byteCapReached = false;

  for (const absPath of sourceFiles) {
    if (Date.now() > deadlineMs) {
      timedOut = true;
      break;
    }
    if (totalBytesRead >= maxTotalBytes) {
      byteCapReached = true;
      break;
    }
    let content;
    try {
      content = readRegularFileBounded(absPath, {
        maxBytes: Math.min(MAX_SRC_FILE_BYTES, maxTotalBytes - totalBytesRead),
        baseDir: resolvedRoot,
        label: 'source file',
      });
    } catch {
      continue;
    }
    totalBytesRead += Buffer.byteLength(content, 'utf8');
    if (content.includes('\0')) continue;
    filesScanned += 1;
    const relPath = toPosixRel(resolvedRoot, absPath);
    let lines = null;

    for (const term of searchTerms) {
      if ((hitsPerTerm.get(term) || 0) >= 12) continue;
      if (!content.includes(term)) continue;

      if (lines === null) {
        lines = content.replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n');
      }
      let fileMatches = 0;
      for (let idx = 0; idx < lines.length && fileMatches < 3; idx++) {
        if (lines[idx].includes(term)) {
          hits.push({
            file: relPath,
            line: idx + 1,
            symbol: term,
          });
          fileMatches += 1;
          hitsPerTerm.set(term, (hitsPerTerm.get(term) || 0) + 1);
        }
      }
    }
  }

  return {
    engine: 'node-fallback',
    hits,
    filesScanned,
    timedOut,
    byteCapReached,
  };
}

/**
 * Searches extracted symbols/error codes across repository source files via `rg`
 * (`shell: false`, scrubbed child env, `--fixed-strings`, `--no-follow`).
 */
function searchSymbolsWithRg(searchTerms, options) {
  const {
    rgPath,
    resolvedRoot,
    sourceRoots,
    excludedPaths = [],
    explicitSrc,
    sourceFilesCount,
    allowedFilesSet,
    env,
    spawnFn,
  } = options;

  if (searchTerms.length === 0 || sourceRoots.length === 0) {
    return { ok: true, engine: 'rg', hits: [], filesScanned: sourceFilesCount };
  }

  const cleanEnv = scrubChildEnv(env);
  const globArgs = [];
  for (const dirName of DEFAULT_EXCLUDED_DIRS) {
    if (explicitSrc && dirName === 'docs') continue;
    globArgs.push('--glob', `!${dirName}/**`);
  }
  globArgs.push('--glob', '!*.log');
  for (const exAbs of excludedPaths) {
    if (isPathWithin(resolvedRoot, exAbs)) {
      const rel = toPosixRel(resolvedRoot, exAbs);
      if (rel && rel !== '.') {
        globArgs.push('--glob', `!${rel}`);
      }
    }
  }

  const baseArgs = [
    '--fixed-strings',
    '--line-number',
    '--with-filename',
    '--no-heading',
    '--no-messages',
    '--no-follow',
    '--max-count',
    '5',
    '--max-filesize',
    '1M',
    ...globArgs,
  ];
  for (const term of searchTerms) {
    baseArgs.push('-e', term);
  }
  baseArgs.push('--', ...sourceRoots);

  const inv = resolveWindowsSafeInvocation(rgPath, baseArgs, cleanEnv);
  const res = spawnFn(inv.binary, inv.args, {
    cwd: resolvedRoot,
    env: cleanEnv,
    encoding: 'utf8',
    timeout: 15000,
    maxBuffer: 4 * 1024 * 1024,
    shell: false,
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  if (res.error || (res.status !== 0 && res.status !== 1)) {
    return {
      ok: false,
      error: res.error ? res.error.message : `rg exited ${res.status}`,
    };
  }

  const hits = [];
  const hitsPerTerm = new Map();
  const stdout = String(res.stdout || '');
  for (const rawLine of stdout.split(/\r?\n/)) {
    if (!rawLine) continue;
    // Match `<file>:<line>:<content>` (Windows drive letters handled by checking path prefix)
    const lineMatch = rawLine.match(/^(.+?):(\d+):(.*)$/);
    if (!lineMatch) continue;

    const rawFile = lineMatch[1];
    const lineNum = parseLineNum(lineMatch[2]);
    const matchedContent = lineMatch[3] || '';
    if (!lineNum) continue;

    const absFile = path.isAbsolute(rawFile) ? path.resolve(rawFile) : path.resolve(resolvedRoot, rawFile);
    if (!isPathWithin(resolvedRoot, absFile)) continue;
    const relFile = toPosixRel(resolvedRoot, absFile);
    if (!isSafeRepoRelativePath(relFile)) continue;
    if (allowedFilesSet.size > 0 && !allowedFilesSet.has(relFile)) continue;

    for (const term of searchTerms) {
      if ((hitsPerTerm.get(term) || 0) >= 12) continue;
      if (matchedContent.includes(term)) {
        hits.push({
          file: relFile,
          line: lineNum,
          symbol: term,
        });
        hitsPerTerm.set(term, (hitsPerTerm.get(term) || 0) + 1);
      }
    }
  }

  return {
    ok: true,
    engine: 'rg',
    hits,
    filesScanned: sourceFilesCount,
  };
}

/**
 * Maps stack frames, symbols, and distinctive error codes against local source files
 * (direct frame path match + `rg`/pure-Node search + read-only `.crew/graph.json` or legacy graph).
 */
function mapSignalsToSource(signals, options) {
  const {
    resolvedRoot,
    src,
    excludedPaths = [],
    env,
    spawnFn,
    findExecutableFn,
    preferPureNode,
    noGraph,
  } = options;

  const warnings = [];
  const srcResolution = resolveSourceRoots(resolvedRoot, src);
  for (const missing of srcResolution.missingSrcPaths) {
    warnings.push({ kind: 'missing-src-path', path: missing });
  }

  const srcCollection = collectSourceFiles(
    resolvedRoot,
    srcResolution.roots,
    excludedPaths,
    srcResolution.explicit
  );
  // Exclude raw `.log` files from source correlation so customer/runtime logs never self-match as source code
  const sourceFiles = srcCollection.files.filter(
    (absPath) => path.extname(absPath).toLowerCase() !== '.log'
  );
  if (srcCollection.capped) {
    warnings.push({
      kind: 'source-file-cap-reached',
      detail: 'Source scan hit bounded file cap',
    });
  }

  const relToAbs = new Map();
  const basenameToRels = new Map();
  const relFiles = [];
  for (const absPath of sourceFiles) {
    const rel = toPosixRel(resolvedRoot, absPath);
    relToAbs.set(rel, absPath);
    relFiles.push(rel);
    const base = path.posix.basename(rel).toLowerCase();
    let list = basenameToRels.get(base);
    if (!list) {
      list = [];
      basenameToRels.set(base, list);
    }
    list.push(rel);
  }
  const allowedFilesSet = new Set(relFiles);
  const matchMap = new Map();

  // Helper to verify frame line falls within bounded source file line count
  const fileLineCountCache = new Map();
  const verifyFileLine = (relFile, lineNum) => {
    if (!lineNum || lineNum < 1) return false;
    if (!fileLineCountCache.has(relFile)) {
      const abs = relToAbs.get(relFile);
      if (!abs) {
        fileLineCountCache.set(relFile, 0);
      } else {
        try {
          const content = readRegularFileBounded(abs, {
            maxBytes: MAX_SRC_FILE_BYTES,
            baseDir: resolvedRoot,
            label: 'source file',
          });
          fileLineCountCache.set(relFile, content.split('\n').length);
        } catch {
          fileLineCountCache.set(relFile, 0);
        }
      }
    }
    const count = fileLineCountCache.get(relFile) || 0;
    return count > 0 && lineNum <= count;
  };

  // Pass A: Direct stack-frame path matching against collected source files
  for (const frame of signals.frames) {
    if (!frame.file) continue;
    let matchedRel = null;
    let matchWeight = 0;

    if (allowedFilesSet.has(frame.file)) {
      matchedRel = frame.file;
      matchWeight = 60;
    } else {
      // Suffix match (e.g., `auth/token.js` matching `src/auth/token.js` or vice versa)
      const suffixCandidates = relFiles.filter(
        (rf) => rf.endsWith(`/${frame.file}`) || frame.file.endsWith(`/${rf}`)
      );
      if (suffixCandidates.length > 0) {
        suffixCandidates.sort((a, b) => b.length - a.length || a.localeCompare(b));
        matchedRel = suffixCandidates[0];
        matchWeight = 48;
      } else {
        // Unique basename fallback (only when unambiguous: <= 2 files share the basename)
        const base = path.posix.basename(frame.file).toLowerCase();
        const byBase = basenameToRels.get(base) || [];
        if (byBase.length === 1) {
          matchedRel = byBase[0];
          matchWeight = 32;
        }
      }
    }

    if (matchedRel) {
      const entry = ensureFileEntry(matchMap, matchedRel);
      entry.score += matchWeight;
      entry.sources.add('frame-path');
      if (frame.line && entry.lines.size < MAX_LINES_PER_FILE) {
        entry.lines.add(frame.line);
        if (verifyFileLine(matchedRel, frame.line)) {
          entry.frameLineVerified = true;
          entry.score += 15;
          entry.sources.add('frame-line-verified');
        }
      }
      if (frame.symbol && entry.symbols.size < MAX_SYMBOLS_PER_FILE) {
        entry.symbols.add(frame.symbol);
      }
    }
  }

  // Pass B: Read-only code-graph lookup (`.crew/graph.json` -> `.propellerhead-graph/graph.json` -> `rustygraphify-out/graph.json`)
  const graphRes = lookupCodeGraph(
    resolvedRoot,
    signals.frames,
    signals.symbols,
    allowedFilesSet,
    { noGraph }
  );
  for (const w of graphRes.warnings) warnings.push(w);
  if (graphRes.graphUsed && Array.isArray(graphRes.hits)) {
    for (const hit of graphRes.hits) {
      const entry = ensureFileEntry(matchMap, hit.relFile);
      entry.score += 28;
      entry.sources.add('graph');
      if (hit.line && entry.lines.size < MAX_LINES_PER_FILE) {
        entry.lines.add(hit.line);
      }
      if (hit.matchedSymbol && entry.symbols.size < MAX_SYMBOLS_PER_FILE) {
        entry.symbols.add(hit.matchedSymbol);
      }
      if (hit.label && entry.graphNodes.size < MAX_SYMBOLS_PER_FILE) {
        entry.graphNodes.add(sanitizeText(hit.label, 64));
      }
      const neighbors = graphRes.neighborFilesByFile.get(hit.relFile);
      if (neighbors) {
        for (const n of neighbors) {
          if (entry.graphNeighbors.size < MAX_GRAPH_NEIGHBORS) {
            entry.graphNeighbors.add(n);
          }
        }
      }
    }
  }

  // Pass C: Symbol & distinctive error-code search (`rg` or pure-Node fallback)
  const searchTerms = [];
  const pushTerm = (t) => {
    if (!t || searchTerms.length >= MAX_SEARCH_SYMBOLS) return;
    if (!searchTerms.includes(t)) searchTerms.push(t);
  };
  for (const sym of signals.symbols) pushTerm(sym);
  for (const code of signals.errorCodes) {
    if (/^(?:ERR|ERROR|SQLITE)_[A-Z0-9_]{3,48}$/.test(code)) {
      pushTerm(code);
    }
  }

  let searchResult;
  if (searchTerms.length === 0) {
    searchResult = {
      engine: preferPureNode ? 'node-fallback' : (findExecutableFn('rg', env) ? 'rg' : 'node-fallback'),
      hits: [],
      filesScanned: sourceFiles.length,
    };
  } else {
    const rgPath = preferPureNode ? null : findExecutableFn('rg', env);
    if (rgPath && srcResolution.roots.length > 0) {
      const rgRes = searchSymbolsWithRg(searchTerms, {
        rgPath,
        resolvedRoot,
        sourceRoots: srcResolution.roots,
        excludedPaths,
        explicitSrc: srcResolution.explicit,
        sourceFilesCount: sourceFiles.length,
        allowedFilesSet,
        env,
        spawnFn,
      });
      if (rgRes.ok) {
        searchResult = rgRes;
      } else {
        warnings.push({
          kind: 'rg-fallback',
          detail: sanitizeText(`rg failed (${rgRes.error}); fell back to pure-Node scanner`, 120),
        });
        searchResult = searchSymbolsPureNode(searchTerms, sourceFiles, resolvedRoot, {
          deadlineMs: Date.now() + DEFAULT_SCAN_TIMEOUT_MS,
        });
      }
    } else {
      searchResult = searchSymbolsPureNode(searchTerms, sourceFiles, resolvedRoot, {
        deadlineMs: Date.now() + DEFAULT_SCAN_TIMEOUT_MS,
      });
    }
  }
  if (searchResult.timedOut) {
    warnings.push({
      kind: 'symbol-scan-timeout',
      detail: `Symbol search reached ${DEFAULT_SCAN_TIMEOUT_MS}ms wall-clock deadline`,
    });
  }
  if (searchResult.byteCapReached) {
    warnings.push({
      kind: 'source-byte-cap-reached',
      detail: 'Symbol search reached total source byte cap',
    });
  }

  for (const hit of searchResult.hits) {
    const entry = ensureFileEntry(matchMap, hit.file);
    const isCodeTerm = /^(?:ERR|ERROR|SQLITE)_/.test(hit.symbol);
    entry.score += isCodeTerm ? 14 : 24;
    entry.sources.add('symbol-search');
    if (hit.line && entry.lines.size < MAX_LINES_PER_FILE) {
      entry.lines.add(hit.line);
    }
    if (hit.symbol && entry.symbols.size < MAX_SYMBOLS_PER_FILE) {
      entry.symbols.add(hit.symbol);
    }
  }

  const matchedFiles = Array.from(matchMap.values())
    .map((entry) => {
      const sources = Array.from(entry.sources).sort();
      const lines = Array.from(entry.lines).sort((a, b) => a - b);
      const symbols = Array.from(entry.symbols).sort();
      const graphNodes = Array.from(entry.graphNodes).sort();
      const graphNeighbors = Array.from(entry.graphNeighbors).sort();

      let confidence = 'low';
      if (
        entry.frameLineVerified ||
        (entry.sources.has('frame-path') && (entry.sources.has('symbol-search') || entry.sources.has('graph'))) ||
        entry.score >= 55
      ) {
        confidence = 'high';
      } else if (
        entry.sources.has('frame-path') ||
        (entry.sources.has('symbol-search') && entry.sources.has('graph')) ||
        entry.score >= 24
      ) {
        confidence = 'medium';
      }

      const out = {
        file: entry.file,
        confidence,
        score: entry.score,
        sources,
        lines,
        symbols,
      };
      if (graphNodes.length > 0) out.graphNodes = graphNodes;
      if (graphNeighbors.length > 0) out.graphNeighbors = graphNeighbors;
      return out;
    })
    .sort((a, b) => {
      if (b.score !== a.score) return b.score - a.score;
      return a.file.localeCompare(b.file);
    })
    .slice(0, MAX_MATCHED_FILES);

  return {
    matchedFiles,
    searchEngine: searchResult.engine,
    sourceFilesScanned: searchResult.filesScanned,
    graphUsed: Boolean(graphRes.graphUsed),
    graphSource: graphRes.graphSource || 'none',
    graphPath: graphRes.graphPath || null,
    graphOwner: graphRes.graphOwner || null,
    warnings,
  };
}

// ---------------------------------------------------------------------------
// 5. Read-Only Git Log Correlation (`git log -n 5 --oneline -- <files>`)
// ---------------------------------------------------------------------------

function scrubCommitSubject(rawSubject) {
  const noAnsi = String(rawSubject || '').replace(ANSI_ESCAPE_RE, '');
  const scrubbed = scrubRawLogText(noAnsi, { source: 'git-commit-subject' }).text;
  return sanitizeText(scrubbed, 140);
}

function correlateRecentCommits(resolvedRoot, matchedFiles, options = {}) {
  const { env = process.env, spawnFn = spawnSync, findExecutableFn = findExecutable, noGit = false } = options;
  if (noGit || !Array.isArray(matchedFiles) || matchedFiles.length === 0) {
    return { recentCommits: [], gitChecked: false };
  }

  const gitPath = findExecutableFn('git', env);
  if (!gitPath) {
    return { recentCommits: [], gitChecked: false };
  }

  const safeFiles = matchedFiles
    .map((m) => (typeof m === 'string' ? m : m.file))
    .filter(
      (f) =>
        typeof f === 'string' &&
        isSafeRepoRelativePath(f) &&
        !f.startsWith('-') &&
        !f.startsWith(':')
    )
    .slice(0, MAX_GIT_FILES);

  if (safeFiles.length === 0) {
    return { recentCommits: [], gitChecked: false };
  }

  const cleanEnv = {
    ...scrubChildEnv(env),
    GIT_TERMINAL_PROMPT: '0',
  };
  const args = [
    '--no-pager',
    '--literal-pathspecs',
    '-c',
    'core.fsmonitor=false',
    '-c',
    'core.pager=cat',
    'log',
    '-n',
    String(MAX_GIT_COMMITS),
    '--oneline',
    '--no-decorate',
    '--',
    ...safeFiles,
  ];
  const inv = resolveWindowsSafeInvocation(gitPath, args, cleanEnv);

  const res = spawnFn(inv.binary, inv.args, {
    cwd: resolvedRoot,
    env: cleanEnv,
    encoding: 'utf8',
    timeout: 10000,
    maxBuffer: 512 * 1024,
    shell: false,
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  if (res.error || res.status !== 0) {
    return { recentCommits: [], gitChecked: false };
  }

  const commits = [];
  const seenHashes = new Set();
  for (const line of String(res.stdout || '').split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const m = trimmed.match(/^([0-9a-f]{6,40})\s+(.+)$/i);
    if (!m) continue;
    const hash = m[1];
    if (seenHashes.has(hash)) continue;
    seenHashes.add(hash);
    commits.push({
      hash,
      subject: scrubCommitSubject(m[2]),
    });
    if (commits.length >= MAX_GIT_COMMITS) break;
  }

  return { recentCommits: commits, gitChecked: true };
}

// ---------------------------------------------------------------------------
// 6. Strictly Read-Only `.ai-audit/annotations.jsonl` PRISM Correlation
// ---------------------------------------------------------------------------

function normalizeAuditFileRef(resolvedRoot, rawFile) {
  if (typeof rawFile !== 'string' || !rawFile.trim()) return null;
  const trimmed = rawFile.trim();
  if (path.isAbsolute(trimmed)) {
    if (!isPathWithin(resolvedRoot, trimmed)) return null;
    const rel = toPosixRel(resolvedRoot, trimmed);
    return isSafeRepoRelativePath(rel) ? rel : null;
  }
  const normalized = trimmed.replace(/\\/g, '/').replace(/^\.\//, '');
  return isSafeRepoRelativePath(normalized) ? normalized : null;
}

function extractAnnotationFiles(resolvedRoot, row) {
  const out = [];
  const push = (val) => {
    const rel = normalizeAuditFileRef(resolvedRoot, val);
    if (rel && !out.includes(rel)) out.push(rel);
  };

  push(row.file_path);
  push(row.file);
  push(row.filePath);
  push(row.path);

  for (const arrKey of ['files', 'delegated_files', 'touched_files', 'affectedFiles']) {
    if (Array.isArray(row[arrKey])) {
      for (const item of row[arrKey]) push(item);
    }
  }
  return out;
}

function extractPrismDelta(row) {
  const candidates = [
    row.prismRiskDelta,
    row.prism_risk_delta,
    row.risk_delta,
    row.riskDelta,
    isPlainObject(row.prism) ? row.prism.riskDelta : undefined,
    isPlainObject(row.prism) ? row.prism.risk_delta : undefined,
    isPlainObject(row.metadata) ? row.metadata.prismRiskDelta : undefined,
    isPlainObject(row.metadata) ? row.metadata.prism_risk_delta : undefined,
    isPlainObject(row.metadata) ? row.metadata.risk_delta : undefined,
  ];
  for (const c of candidates) {
    if (c !== undefined && c !== null && c !== '') {
      const n = Number(c);
      if (Number.isFinite(n)) return n;
    }
  }
  return null;
}

/**
 * Strictly read-only `.ai-audit` correlation composing `hooks/store.js` `readVibesContext`
 * and a bounded, symlink-safe scan of `.ai-audit/annotations.jsonl`.
 * NEVER creates, edits, appends, or mutates any file under `.ai-audit/`.
 */
function correlateVibesAudit(resolvedRoot, matchedFiles, recentCommits) {
  const warnings = [];
  const auditDirRel = '.ai-audit';
  const annRel = path.join('.ai-audit', 'annotations.jsonl');

  let auditDirAbs;
  let annAbs;
  try {
    auditDirAbs = assertPathWithinRoot(resolvedRoot, auditDirRel, '.ai-audit directory');
    annAbs = assertPathWithinRoot(resolvedRoot, annRel, '.ai-audit/annotations.jsonl');
  } catch (err) {
    warnings.push({
      kind: 'ai-audit-symlink-blocked',
      detail: sanitizeText(String(err && err.message ? err.message : err), 120),
    });
    return {
      vibesCorrelation: {
        present: false,
        readOnly: true,
        annotationsCount: 0,
        verifiedCount: 0,
        incidentsCount: 0,
        latestPrismRiskDelta: null,
        latestAnnotationId: null,
        matchedAnnotationsCount: 0,
        maxMatchedPrismRiskDelta: null,
        elevatedRisk: false,
        matchedAnnotations: [],
      },
      warnings,
    };
  }

  let dirStat;
  let annStat;
  try {
    dirStat = assertNotSymlinkIfExists(auditDirAbs, '.ai-audit directory');
    annStat = assertNotSymlinkIfExists(annAbs, '.ai-audit/annotations.jsonl');
  } catch (err) {
    warnings.push({
      kind: 'ai-audit-symlink-blocked',
      detail: sanitizeText(String(err && err.message ? err.message : err), 120),
    });
    return {
      vibesCorrelation: {
        present: false,
        readOnly: true,
        annotationsCount: 0,
        verifiedCount: 0,
        incidentsCount: 0,
        latestPrismRiskDelta: null,
        latestAnnotationId: null,
        matchedAnnotationsCount: 0,
        maxMatchedPrismRiskDelta: null,
        elevatedRisk: false,
        matchedAnnotations: [],
      },
      warnings,
    };
  }

  if (!dirStat || !dirStat.isDirectory()) {
    return {
      vibesCorrelation: {
        present: false,
        readOnly: true,
        annotationsCount: 0,
        verifiedCount: 0,
        incidentsCount: 0,
        latestPrismRiskDelta: null,
        latestAnnotationId: null,
        matchedAnnotationsCount: 0,
        maxMatchedPrismRiskDelta: null,
        elevatedRisk: false,
        matchedAnnotations: [],
      },
      warnings,
    };
  }

  // Also check `.ai-audit/incidents` is not a symlink before invoking `readVibesContext`
  let vibesSummary = null;
  try {
    assertNotSymlinkIfExists(path.join(auditDirAbs, 'incidents'), '.ai-audit/incidents');
    vibesSummary = readVibesContext(resolvedRoot);
  } catch (err) {
    warnings.push({
      kind: 'ai-audit-read-warning',
      detail: sanitizeText(String(err && err.message ? err.message : err), 120),
    });
  }

  const matchedFileSet = new Set(
    (matchedFiles || []).map((m) => (typeof m === 'string' ? m : m.file)).filter(Boolean)
  );
  const commitHashes = (recentCommits || [])
    .map((c) => String(c.hash || '').toLowerCase())
    .filter((h) => h.length >= 6);

  const matchedAnnotations = [];
  let maxMatchedDelta = null;
  let latestPrismRiskDelta = vibesSummary ? vibesSummary.latestPrismRiskDelta : null;
  let latestAnnotationId = vibesSummary ? vibesSummary.latestAnnotationId : null;
  let scannedCount = 0;

  if (annStat && annStat.isFile()) {
    let rawAnn = null;
    try {
      rawAnn = readRegularFileBounded(annAbs, {
        maxBytes: MAX_AUDIT_BYTES,
        baseDir: resolvedRoot,
        label: '.ai-audit/annotations.jsonl',
      });
    } catch (err) {
      warnings.push({
        kind: 'ai-audit-scan-capped',
        detail: sanitizeText(String(err && err.message ? err.message : err), 120),
      });
    }

    if (typeof rawAnn === 'string' && rawAnn.length > 0) {
      for (const line of rawAnn.split(/\r?\n/)) {
        const trimmed = line.trim();
        if (!trimmed.startsWith('{')) continue;
        let row;
        try {
          row = JSON.parse(trimmed);
        } catch {
          continue;
        }
        if (!isPlainObject(row)) continue;
        scannedCount += 1;

        const delta = extractPrismDelta(row);
        if (delta !== null) {
          latestPrismRiskDelta = delta;
        }
        const rowId = row.id || row.annotation_id || row.session_id || null;
        if (rowId) {
          latestAnnotationId = sanitizeText(String(rowId), 48);
        }

        const rowFiles = extractAnnotationFiles(resolvedRoot, row);
        const overlappingFiles = rowFiles.filter((f) => matchedFileSet.has(f));

        const rawCommit = String(row.commit_hash || row.commit || row.commitHash || '').trim().toLowerCase();
        const commitMatched =
          rawCommit.length >= 6 &&
          commitHashes.some((h) => rawCommit.startsWith(h) || h.startsWith(rawCommit));

        if (overlappingFiles.length > 0 || commitMatched) {
          if (delta !== null && (maxMatchedDelta === null || delta > maxMatchedDelta)) {
            maxMatchedDelta = delta;
          }

          const annEntry = {
            id: rowId ? sanitizeText(String(rowId), 48) : `ann-${scannedCount}`,
            type: sanitizeText(String(row.type || 'annotation'), 24),
            file: overlappingFiles[0] || rowFiles[0] || null,
            ...(Number.isInteger(row.line_start) ? { lineStart: row.line_start } : {}),
            ...(Number.isInteger(row.line_end) ? { lineEnd: row.line_end } : {}),
            ...(delta !== null ? { prismRiskDelta: delta } : {}),
            ...(typeof row.verified === 'boolean' ? { verified: row.verified } : {}),
            ...(rawCommit ? { commitHash: sanitizeText(rawCommit.slice(0, 12), 16) } : {}),
            ...(row.action ? { action: sanitizeText(String(row.action), 32) } : {}),
            ...(row.assurance_level ? { assuranceLevel: sanitizeText(String(row.assurance_level), 24) } : {}),
            ...(row.timestamp ? { timestamp: sanitizeText(String(row.timestamp), 32) } : {}),
          };
          matchedAnnotations.push(annEntry);
        }
      }
    }
  }

  // Prioritize matched annotations with highest PRISM risk delta, then most recent entries
  matchedAnnotations.sort((a, b) => {
    const da = typeof a.prismRiskDelta === 'number' ? a.prismRiskDelta : -Infinity;
    const db = typeof b.prismRiskDelta === 'number' ? b.prismRiskDelta : -Infinity;
    if (db !== da) return db - da;
    return String(b.timestamp || '').localeCompare(String(a.timestamp || ''));
  });

  const elevatedRisk =
    (maxMatchedDelta !== null && maxMatchedDelta > 0) ||
    (latestPrismRiskDelta !== null && latestPrismRiskDelta > 0 && matchedAnnotations.length > 0);

  return {
    vibesCorrelation: {
      present: Boolean(vibesSummary || (annStat && annStat.isFile())),
      readOnly: true,
      annotationsCount: vibesSummary ? vibesSummary.annotationsCount : scannedCount,
      verifiedCount: vibesSummary ? vibesSummary.verifiedCount : 0,
      incidentsCount: vibesSummary ? vibesSummary.incidentsCount : 0,
      latestPrismRiskDelta,
      latestAnnotationId,
      matchedAnnotationsCount: matchedAnnotations.length,
      maxMatchedPrismRiskDelta: maxMatchedDelta,
      elevatedRisk,
      matchedAnnotations: matchedAnnotations.slice(0, MAX_MATCHED_ANNOTATIONS),
    },
    warnings,
  };
}

// ---------------------------------------------------------------------------
// 7. Repro Verification Decision & Crew Routing
// ---------------------------------------------------------------------------

function determineReproAndRoute(scrubbed, signals, matchedFiles, errorHints, recentCommits, vibesCorrelation) {
  const hasHighOrMediumMatch = matchedFiles.some(
    (m) => m.confidence === 'high' || m.confidence === 'medium'
  );
  const hasCodeSignal =
    signals.frames.length > 0 ||
    signals.exceptions.length > 0 ||
    signals.symbols.length > 0 ||
    signals.errorCodes.length > 0;

  const reproVerified = Boolean(matchedFiles.length > 0 && hasHighOrMediumMatch && hasCodeSignal);

  const hasCrisisCode = errorHints.some((h) => CRISIS_ERROR_CODES.has(h.code) || h.severity === 'P0');
  const crisisAdvisory = Boolean(scrubbed.regulatedDetected || hasCrisisCode);

  let severity = 'P2';
  if (crisisAdvisory) {
    severity = 'P0';
  } else if (
    errorHints.some((h) => h.severity === 'P1') ||
    (reproVerified && vibesCorrelation.elevatedRisk) ||
    (reproVerified && recentCommits.length > 0 && signals.exceptions.length > 0)
  ) {
    severity = 'P1';
  } else if (!reproVerified && errorHints.length === 0 && signals.exceptions.length === 0) {
    severity = 'P3';
  }

  const peers = [];
  const pushPeer = (p) => {
    if (p && !peers.includes(p)) peers.push(p);
  };

  let primary;
  let inboxKind;
  let reason;

  if (crisisAdvisory) {
    primary = 'HeadHoncho';
    pushPeer('HeadHoncho');
    pushPeer('PropellerHead');
    inboxKind = 'safe-gate';
    reason = scrubbed.regulatedDetected
      ? `Regulated data (${scrubbed.regulatedDomains.join(', ')}) detected in customer log; hold in Draft-Only, trip Crisis Breaker, and escalate.`
      : 'Critical P0 outage/certificate/disk error signal detected; hold outbound replies, verify scope, and escalate.';
  } else if (reproVerified) {
    primary = 'PropellerHead';
    pushPeer('PropellerHead');
    for (const hint of errorHints) {
      for (const route of hint.crewRoute || []) pushPeer(route);
    }
    inboxKind = 'verified-bug';
    const topFile = matchedFiles[0].file;
    reason = vibesCorrelation.elevatedRisk
      ? `Verified repro mapped to ${topFile} with elevated .ai-audit PRISM risk delta; escalate regression to PropellerHead.`
      : `Verified repro mapped to ${topFile} (${matchedFiles.length} matched source file(s)); log verified-bug and route to PropellerHead.`;
  } else if (errorHints.length > 0) {
    const hintedPeers = [];
    for (const hint of errorHints) {
      for (const route of hint.crewRoute || []) {
        if (!hintedPeers.includes(route)) hintedPeers.push(route);
      }
    }
    primary = hintedPeers[0] || 'StoryTeller';
    for (const p of hintedPeers) pushPeer(p);
    inboxKind = null;
    reason = 'Error code recognized in offline dataset, but no local source file matched; keep in Draft-Only and gather exact repro steps.';
  } else {
    primary = 'Draft-Only';
    inboxKind = null;
    reason = 'No local source files or known error codes matched the scrubbed log; remain in Step 1 Draft-Only and request minimal repro details.';
  }

  return {
    reproVerified,
    recommendedRoute: {
      primary,
      peers,
      severity,
      inboxKind,
      crisisAdvisory,
      ticketEnvelopeReady: true,
      reason: sanitizeText(reason, 220),
    },
  };
}

function toToonReproPayload(payload) {
  const joinVals = (arr) => (Array.isArray(arr) ? arr.join(' ') : '');
  const vibes = payload.vibesCorrelation || {};
  const sig = payload.scrubbedSignals || {};
  const matchedFiles = Array.isArray(payload.matchedFiles)
    ? payload.matchedFiles.map((m) => ({
        file: m.file || '',
        confidence: m.confidence || 'low',
        sources: joinVals(m.sources),
        lines: joinVals(m.lines),
        symbols: joinVals(m.symbols),
        graphNodes: joinVals(m.graphNodes),
      }))
    : [];
  const errorHints = Array.isArray(payload.errorHints)
    ? payload.errorHints.map((h) => ({
        code: h.code || '',
        matchedFrom: h.matchedFrom || '',
        family: h.family || '',
        name: h.name || '',
        severity: h.severity || 'P2',
        retryable: Boolean(h.retryable),
        crewRoute: joinVals(h.crewRoute),
        summary: h.summary || '',
      }))
    : [];
  const recentCommits = Array.isArray(payload.recentCommits)
    ? payload.recentCommits.map((c) => ({
        hash: c.hash || '',
        subject: c.subject || '',
      }))
    : [];
  const matchedAnnotations = Array.isArray(vibes.matchedAnnotations)
    ? vibes.matchedAnnotations.map((a) => ({
        id: a.id || '',
        type: a.type || '',
        file: a.file || '',
        prismRiskDelta: a.prismRiskDelta ?? null,
        verified: a.verified ?? null,
        commitHash: a.commitHash || '',
        action: a.action || '',
      }))
    : [];
  const frames = Array.isArray(sig.frames)
    ? sig.frames.map((f) => ({
        kind: f.kind || '',
        symbol: f.symbol || '',
        file: f.file || '',
        line: f.line ?? 0,
        column: f.column ?? 0,
        redactedPath: Boolean(f.redactedPath),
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
    enclave: Boolean(payload.enclave),
    reproVerified: Boolean(payload.reproVerified),
    searchEngine: payload.searchEngine || '',
    graphUsed: Boolean(payload.graphUsed),
    graphSource: payload.graphSource || 'none',
    graphPath: payload.graphPath || null,
    graphOwner: payload.graphOwner || null,
    matchedFiles,
    errorHints,
    recentCommits,
    vibesCorrelation: {
      present: Boolean(vibes.present),
      readOnly: vibes.readOnly !== false,
      annotationsCount: Number(vibes.annotationsCount) || 0,
      verifiedCount: Number(vibes.verifiedCount) || 0,
      incidentsCount: Number(vibes.incidentsCount) || 0,
      latestPrismRiskDelta: vibes.latestPrismRiskDelta ?? null,
      matchedAnnotationsCount: Number(vibes.matchedAnnotationsCount) || 0,
      maxMatchedPrismRiskDelta: vibes.maxMatchedPrismRiskDelta ?? null,
      elevatedRisk: Boolean(vibes.elevatedRisk),
      matchedAnnotations,
    },
    recommendedRoute: payload.recommendedRoute || {},
    scrubbedSignals: {
      inputBytes: Number(sig.inputBytes) || 0,
      lineCount: Number(sig.lineCount) || 0,
      sensitiveRedacted: Boolean(sig.sensitiveRedacted),
      regulatedDetected: Boolean(sig.regulatedDetected),
      regulatedDomains: Array.isArray(sig.regulatedDomains) ? sig.regulatedDomains : [],
      promptInjectionDetected: Boolean(sig.promptInjectionDetected),
      exceptions: Array.isArray(sig.exceptions) ? sig.exceptions : [],
      errorCodes: Array.isArray(sig.errorCodes) ? sig.errorCodes : [],
      frameCount: Number(sig.frameCount) || 0,
      frames,
      symbols: Array.isArray(sig.symbols) ? sig.symbols : [],
    },
    ...(warnings.length > 0 ? { warnings } : {}),
    fullReportPath: payload.fullReportPath || null,
    truncated: Boolean(payload.truncated),
  };
}

// ---------------------------------------------------------------------------
// 8. Hard `<= 8192` UTF-8 Byte Cap Enforcement
// ---------------------------------------------------------------------------

function enforceReproByteCap(payload, maxBytes = MAX_JSON_OUTPUT_BYTES) {
  const cap = Math.max(
    MIN_OUTPUT_BYTES,
    Math.min(MAX_JSON_OUTPUT_BYTES, Math.floor(Number(maxBytes) || MAX_JSON_OUTPUT_BYTES))
  );

  const out = {
    ...payload,
    matchedFiles: Array.isArray(payload.matchedFiles)
      ? payload.matchedFiles.map((m) => ({
          ...m,
          sources: Array.isArray(m.sources) ? m.sources.slice() : [],
          lines: Array.isArray(m.lines) ? m.lines.slice() : [],
          symbols: Array.isArray(m.symbols) ? m.symbols.slice() : [],
          ...(Array.isArray(m.graphNodes) ? { graphNodes: m.graphNodes.slice() } : {}),
          ...(Array.isArray(m.graphNeighbors) ? { graphNeighbors: m.graphNeighbors.slice() } : {}),
        }))
      : [],
    errorHints: Array.isArray(payload.errorHints) ? payload.errorHints.slice() : [],
    recentCommits: Array.isArray(payload.recentCommits) ? payload.recentCommits.slice() : [],
    vibesCorrelation: payload.vibesCorrelation
      ? {
          ...payload.vibesCorrelation,
          matchedAnnotations: Array.isArray(payload.vibesCorrelation.matchedAnnotations)
            ? payload.vibesCorrelation.matchedAnnotations.slice()
            : [],
        }
      : {},
    recommendedRoute: payload.recommendedRoute ? { ...payload.recommendedRoute } : {},
    scrubbedSignals: payload.scrubbedSignals
      ? {
          ...payload.scrubbedSignals,
          regulatedDomains: Array.isArray(payload.scrubbedSignals.regulatedDomains)
            ? payload.scrubbedSignals.regulatedDomains.slice()
            : [],
          promptInjectionSignals: Array.isArray(payload.scrubbedSignals.promptInjectionSignals)
            ? payload.scrubbedSignals.promptInjectionSignals.slice()
            : [],
          exceptions: Array.isArray(payload.scrubbedSignals.exceptions)
            ? payload.scrubbedSignals.exceptions.slice()
            : [],
          errorCodes: Array.isArray(payload.scrubbedSignals.errorCodes)
            ? payload.scrubbedSignals.errorCodes.slice()
            : [],
          frames: Array.isArray(payload.scrubbedSignals.frames)
            ? payload.scrubbedSignals.frames.slice()
            : [],
          symbols: Array.isArray(payload.scrubbedSignals.symbols)
            ? payload.scrubbedSignals.symbols.slice()
            : [],
        }
      : {},
    warnings: Array.isArray(payload.warnings) ? payload.warnings.slice() : [],
  };

  const measure = () => Buffer.byteLength(JSON.stringify(out), 'utf8');
  if (measure() <= cap) {
    return out;
  }

  // Stage 1: Trim secondary/verbose arrays first via O(log N) binary search
  const trimArray = (arr, minLen = 0) => {
    if (!Array.isArray(arr) || arr.length <= minLen || measure() <= cap) return;
    const orig = arr.slice();
    out.truncated = true;
    let lo = minLen;
    let hi = orig.length;
    while (lo < hi) {
      const mid = Math.ceil((lo + hi) / 2);
      arr.length = 0;
      for (let i = 0; i < mid; i++) arr.push(orig[i]);
      if (measure() <= cap) lo = mid;
      else hi = mid - 1;
    }
    arr.length = 0;
    for (let i = 0; i < lo; i++) arr.push(orig[i]);
  };

  trimArray(out.warnings, 0);
  if (measure() <= cap) return out;

  if (Array.isArray(out.scrubbedSignals.frames)) {
    trimArray(out.scrubbedSignals.frames, 3);
    if (measure() <= cap) return out;
  }

  if (Array.isArray(out.scrubbedSignals.symbols)) {
    trimArray(out.scrubbedSignals.symbols, 4);
    if (measure() <= cap) return out;
  }

  if (Array.isArray(out.scrubbedSignals.exceptions)) {
    trimArray(out.scrubbedSignals.exceptions, 2);
    if (measure() <= cap) return out;
  }

  // Stage 2: Trim nested graphNeighbors/graphNodes inside matchedFiles
  for (const mf of out.matchedFiles) {
    if (mf.graphNeighbors) {
      delete mf.graphNeighbors;
      out.truncated = true;
    }
    if (mf.graphNodes && mf.graphNodes.length > 2) {
      mf.graphNodes = mf.graphNodes.slice(0, 2);
      out.truncated = true;
    }
    if (mf.symbols && mf.symbols.length > 3) {
      mf.symbols = mf.symbols.slice(0, 3);
      out.truncated = true;
    }
    if (mf.lines && mf.lines.length > 3) {
      mf.lines = mf.lines.slice(0, 3);
      out.truncated = true;
    }
  }
  if (measure() <= cap) return out;

  // Stage 3: Balance trimming across primary dossier lists via O(log N) binary search
  const targetArrays = [
    out.vibesCorrelation.matchedAnnotations,
    out.scrubbedSignals.frames,
    out.scrubbedSignals.symbols,
    out.matchedFiles,
    out.errorHints,
    out.recentCommits,
    out.scrubbedSignals.exceptions,
    out.scrubbedSignals.errorCodes,
  ].filter(Array.isArray);

  const origTargets = targetArrays.map((arr) => arr.slice());
  const maxTargetLen = Math.max(0, ...origTargets.map((arr) => arr.length));
  if (maxTargetLen > 0 && measure() > cap) {
    out.truncated = true;
    const applyUniformCap = (limit) => {
      for (let i = 0; i < targetArrays.length; i++) {
        const arr = targetArrays[i];
        const orig = origTargets[i];
        const nextLen = Math.min(orig.length, limit);
        arr.length = 0;
        for (let j = 0; j < nextLen; j++) arr.push(orig[j]);
      }
    };
    let lo = 0;
    let hi = maxTargetLen;
    while (lo < hi) {
      const mid = Math.ceil((lo + hi) / 2);
      applyUniformCap(mid);
      if (measure() <= cap) lo = mid;
      else hi = mid - 1;
    }
    applyUniformCap(lo);
    if (lo < maxTargetLen && measure() <= cap) {
      for (let i = 0; i < targetArrays.length; i++) {
        if (origTargets[i].length > lo) {
          targetArrays[i].push(origTargets[i][lo]);
          if (measure() > cap) {
            targetArrays[i].pop();
          }
        }
      }
    }
  }

  if (measure() <= cap) return out;

  // Stage 4: Ultimate guaranteed <= cap minimal dossier
  const minimal = {
    ok: Boolean(out.ok),
    reproVerified: Boolean(out.reproVerified),
    matchedFiles: out.matchedFiles.slice(0, 1).map((m) => ({
      file: truncateUtf8(String(m.file || ''), 80),
      confidence: m.confidence || 'low',
    })),
    errorHints: [],
    recentCommits: [],
    vibesCorrelation: {
      present: Boolean(out.vibesCorrelation.present),
      readOnly: true,
      matchedAnnotationsCount: Number(out.vibesCorrelation.matchedAnnotationsCount) || 0,
      maxMatchedPrismRiskDelta:
        out.vibesCorrelation.maxMatchedPrismRiskDelta !== undefined
          ? out.vibesCorrelation.maxMatchedPrismRiskDelta
          : null,
      elevatedRisk: Boolean(out.vibesCorrelation.elevatedRisk),
    },
    recommendedRoute: {
      primary: out.recommendedRoute.primary || 'Draft-Only',
      severity: out.recommendedRoute.severity || 'P2',
      crisisAdvisory: Boolean(out.recommendedRoute.crisisAdvisory),
    },
    scrubbedSignals: {
      sensitiveRedacted: Boolean(out.scrubbedSignals.sensitiveRedacted),
      regulatedDetected: Boolean(out.scrubbedSignals.regulatedDetected),
      frameCount: Number(out.scrubbedSignals.frameCount) || 0,
    },
    fullReportPath: out.fullReportPath ? truncateUtf8(String(out.fullReportPath), 120) : null,
    truncated: true,
  };

  if (Buffer.byteLength(JSON.stringify(minimal), 'utf8') <= cap) {
    return minimal;
  }

  return {
    ok: Boolean(out.ok),
    reproVerified: Boolean(out.reproVerified),
    matchedFiles: [],
    errorHints: [],
    recentCommits: [],
    vibesCorrelation: { present: Boolean(out.vibesCorrelation.present), readOnly: true },
    recommendedRoute: { primary: out.recommendedRoute.primary || 'Draft-Only' },
    scrubbedSignals: { sensitiveRedacted: Boolean(out.scrubbedSignals.sensitiveRedacted) },
    truncated: true,
  };
}

// ---------------------------------------------------------------------------
// 9. Main Orchestrator: `correlateRepro(options)`
// ---------------------------------------------------------------------------

function loadRawLogInput(options, resolvedRoot) {
  const maxLogBytes = Math.min(
    MAX_ALLOWED_LOG_BYTES,
    Math.max(1024, Math.floor(Number(options.maxLogBytes) || MAX_LOG_BYTES))
  );

  if (typeof options.text === 'string') {
    if (Buffer.byteLength(options.text, 'utf8') > maxLogBytes) {
      throw makeReproError('REPRO_LOG_TOO_LARGE', `Refused oversized customer log input (> ${maxLogBytes}B)`);
    }
    return { rawText: options.text, inputSource: 'inline', resolvedLogPath: null };
  }

  const logPath = options.log || options.input;
  if (typeof logPath !== 'string' || !logPath.trim() || logPath.includes('\0')) {
    throw makeReproError('REPRO_INVALID_LOG', 'Missing or invalid --log path: expected non-empty file path');
  }

  const resolvedLog = path.resolve(resolvedRoot, logPath.trim());
  assertNoSymlinksInAncestors(resolvedLog);
  const st = assertNotSymlinkIfExists(resolvedLog, 'customer log file');
  if (!st) {
    throw makeReproError('REPRO_LOG_MISSING', `Customer log file not found: ${logPath}`);
  }
  if (!st.isFile()) {
    throw makeReproError('REPRO_LOG_NOT_FILE', `Customer log path must be a regular file: ${logPath}`);
  }

  const rawText = readRegularFileBounded(resolvedLog, {
    encoding: 'utf8',
    maxBytes: maxLogBytes,
    label: 'customer log',
  });

  return {
    rawText,
    resolvedLogPath: resolvedLog,
    inputSource: isPathWithin(resolvedRoot, resolvedLog)
      ? toPosixRel(resolvedRoot, resolvedLog)
      : path.basename(resolvedLog),
  };
}

/**
 * Deterministically correlates a raw customer log or stack trace against local
 * source files, offline error-code datasets, recent git history, and read-only
 * `.ai-audit/annotations.jsonl` PRISM risk deltas.
 */
function correlateRepro(options = {}) {
  const env = options.env || process.env;
  const spawnFn = options.spawnFn || spawnSync;
  const findExecutableFn = options.findExecutableFn || findExecutable;
  const enclave = isEnclaveMode(options, env);
  const preferPureNode = Boolean(options.preferPureNode || options.noRg);
  const noGraph = Boolean(options.noGraph);
  const noGit = Boolean(options.noGit);
  const maxBytes = options.maxBytes || MAX_JSON_OUTPUT_BYTES;

  const resolvedRoot = path.resolve(options.root || process.cwd());
  assertNoSymlinksInAncestors(resolvedRoot);

  // Step 0: Bounded, symlink-safe log read
  const { rawText, inputSource, resolvedLogPath } = loadRawLogInput(options, resolvedRoot);

  const excludedPaths = [];
  if (resolvedLogPath) excludedPaths.push(resolvedLogPath);
  if (typeof options.out === 'string' && options.out.trim() && !options.out.includes('\0')) {
    excludedPaths.push(path.resolve(resolvedRoot, options.out.trim()));
  }

  // Step 1: Immediately scrub raw log via hooks/store.js BEFORE any parsing
  const scrubbed = scrubRawLogText(rawText, { source: 'customer-log' });

  // Step 1b: Extract stack frames, exceptions, symbols, and error codes strictly from scrubbed text
  const signals = extractSignalsFromScrubbedLog(scrubbed.text);

  const warnings = [];

  // Step 2a: Offline dataset error-code lookup (`userchamp-error-codes`)
  const datasetLookup = lookupErrorHints(signals.errorCodes, {
    enclave,
    env,
    crewConfigDir: options.crewConfigDir,
  });
  for (const w of datasetLookup.warnings) warnings.push(w);

  // Step 2b: Map stack frames, symbols, and graph nodes to local source files
  const sourceMapping = mapSignalsToSource(signals, {
    resolvedRoot,
    src: options.src,
    excludedPaths,
    env,
    spawnFn,
    findExecutableFn,
    preferPureNode,
    noGraph,
  });
  for (const w of sourceMapping.warnings) warnings.push(w);

  // Step 3a: Strictly read-only `git log -n 5 --oneline -- <files>`
  const gitRes = correlateRecentCommits(resolvedRoot, sourceMapping.matchedFiles, {
    env,
    spawnFn,
    findExecutableFn,
    noGit,
  });

  // Step 3b: Strictly read-only `.ai-audit/annotations.jsonl` PRISM correlation
  const vibesRes = correlateVibesAudit(resolvedRoot, sourceMapping.matchedFiles, gitRes.recentCommits);
  for (const w of vibesRes.warnings) warnings.push(w);

  // Step 4: Determine Repro-Verified status and Crew route
  const { reproVerified, recommendedRoute } = determineReproAndRoute(
    scrubbed,
    signals,
    sourceMapping.matchedFiles,
    datasetLookup.errorHints,
    gitRes.recentCommits,
    vibesRes.vibesCorrelation
  );

  const scrubbedSignals = {
    inputBytes: scrubbed.inputBytes,
    lineCount: scrubbed.lineCount,
    sensitiveRedacted: scrubbed.sensitiveRedacted,
    regulatedDetected: scrubbed.regulatedDetected,
    regulatedDomains: scrubbed.regulatedDomains,
    promptInjectionDetected: scrubbed.promptInjectionDetected,
    promptInjectionSignals: scrubbed.promptInjectionSignals,
    exceptions: signals.exceptions,
    errorCodes: signals.errorCodes,
    frameCount: signals.frames.length,
    frames: signals.frames,
    symbols: signals.symbols,
  };

  const fullReport = {
    ok: true,
    generatedAt: new Date().toISOString(),
    inputSource,
    enclave,
    reproVerified,
    searchEngine: sourceMapping.searchEngine,
    sourceFilesScanned: sourceMapping.sourceFilesScanned,
    graphUsed: sourceMapping.graphUsed,
    graphSource: sourceMapping.graphSource,
    graphPath: sourceMapping.graphPath,
    graphOwner: sourceMapping.graphOwner,
    gitChecked: gitRes.gitChecked,
    matchedFiles: sourceMapping.matchedFiles,
    errorHints: datasetLookup.errorHints,
    recentCommits: gitRes.recentCommits,
    vibesCorrelation: vibesRes.vibesCorrelation,
    recommendedRoute,
    scrubbedSignals,
    warnings,
  };

  const compactBase = {
    ok: true,
    enclave,
    reproVerified,
    searchEngine: sourceMapping.searchEngine,
    graphUsed: sourceMapping.graphUsed,
    graphSource: sourceMapping.graphSource,
    graphPath: sourceMapping.graphPath,
    graphOwner: sourceMapping.graphOwner,
    matchedFiles: sourceMapping.matchedFiles,
    errorHints: datasetLookup.errorHints,
    recentCommits: gitRes.recentCommits,
    vibesCorrelation: vibesRes.vibesCorrelation,
    recommendedRoute,
    scrubbedSignals,
    warnings,
    fullReportPath: null,
    truncated: false,
  };

  const preCapBytes = Buffer.byteLength(JSON.stringify(compactBase), 'utf8');
  const needsReportWrite =
    Boolean(options.out) ||
    options.writeReport === true ||
    (options.writeReport !== false && preCapBytes > Math.min(MAX_JSON_OUTPUT_BYTES, maxBytes));

  let fullReportPath = null;
  if (needsReportWrite) {
    let resolvedOut;
    if (options.out) {
      resolvedOut = assertSafeEngineOutputPath(options.out, resolvedRoot, {
        env,
        flagName: '--out',
        label: 'output path',
        invalidCode: 'REPRO_INVALID_OUT',
        protectedCode: 'ENGINE_PROTECTED_OUT',
      });
    } else {
      resolvedOut = assertPathWithinRoot(resolvedRoot, DEFAULT_REPORT_REL_PATH, 'report path');
    }

    writeFileAtomicSafe(resolvedOut, JSON.stringify(fullReport, null, 2) + '\n', {
      mode: 0o600,
      label: 'repro-correlator dossier',
    });

    fullReportPath = isPathWithin(resolvedRoot, resolvedOut)
      ? toPosixRel(resolvedRoot, resolvedOut)
      : resolvedOut;
  }

  compactBase.fullReportPath = fullReportPath;
  if (options.skipByteCap === true) {
    return compactBase;
  }
  return enforceReproByteCap(compactBase, maxBytes);
}

// ---------------------------------------------------------------------------
// 10. Bounded Stdin & CLI Entrypoint
// ---------------------------------------------------------------------------

function readStdinBounded(stream, maxBytes = MAX_LOG_BYTES) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let settled = false;

    const fail = (err) => {
      if (settled) return;
      settled = true;
      stream.destroy();
      reject(err);
    };

    stream.on('data', (chunk) => {
      if (settled) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), 'utf8');
      total += buf.length;
      if (total > maxBytes) {
        fail(makeReproError('REPRO_LOG_TOO_LARGE', `Refused oversized stdin log (> ${maxBytes}B)`));
        return;
      }
      chunks.push(buf);
    });

    stream.on('error', (err) => fail(err));

    stream.on('end', () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(chunks, total).toString('utf8'));
    });
  });
}

function parseCliArgs(argv) {
  const opts = {
    root: process.cwd(),
    log: null,
    src: null,
    enclave: undefined,
    noRg: false,
    noGraph: false,
    noGit: false,
    out: null,
    json: false,
    toon: false,
    format: undefined,
    outputFormat: 'human',
    maxBytes: MAX_JSON_OUTPUT_BYTES,
    help: false,
  };

  const requireValue = (flag, idx) => {
    const val = argv[idx + 1];
    if (val === undefined || val === '' || (val.startsWith('--') && val !== '-')) {
      throw makeReproError('REPRO_CLI_INVALID', `Missing value for ${flag}`);
    }
    return val;
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') {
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
    } else if (arg === '--no-rg') {
      opts.noRg = true;
    } else if (arg === '--no-graph') {
      opts.noGraph = true;
    } else if (arg === '--no-git') {
      opts.noGit = true;
    } else if (arg === '--log' || arg === '-l' || arg === '--input') {
      opts.log = requireValue(arg, i);
      i += 1;
    } else if (arg.startsWith('--log=')) {
      opts.log = arg.slice('--log='.length);
      if (!opts.log) throw makeReproError('REPRO_CLI_INVALID', 'Missing value for --log');
    } else if (arg.startsWith('--input=')) {
      opts.log = arg.slice('--input='.length);
      if (!opts.log) throw makeReproError('REPRO_CLI_INVALID', 'Missing value for --input');
    } else if (arg === '--root') {
      opts.root = requireValue(arg, i);
      i += 1;
    } else if (arg.startsWith('--root=')) {
      opts.root = arg.slice('--root='.length);
      if (!opts.root) throw makeReproError('REPRO_CLI_INVALID', 'Missing value for --root');
    } else if (arg === '--src') {
      opts.src = requireValue(arg, i);
      i += 1;
    } else if (arg.startsWith('--src=')) {
      opts.src = arg.slice('--src='.length);
      if (!opts.src) throw makeReproError('REPRO_CLI_INVALID', 'Missing value for --src');
    } else if (arg === '--out') {
      opts.out = requireValue(arg, i);
      i += 1;
    } else if (arg.startsWith('--out=')) {
      opts.out = arg.slice('--out='.length);
      if (!opts.out) throw makeReproError('REPRO_CLI_INVALID', 'Missing value for --out');
    } else if (arg === '--max-bytes') {
      const raw = requireValue(arg, i);
      const parsed = Number(raw);
      if (!Number.isFinite(parsed) || parsed < MIN_OUTPUT_BYTES || parsed > MAX_JSON_OUTPUT_BYTES) {
        throw makeReproError(
          'REPRO_CLI_INVALID',
          `Invalid --max-bytes: expected ${MIN_OUTPUT_BYTES}..${MAX_JSON_OUTPUT_BYTES}`
        );
      }
      opts.maxBytes = Math.floor(parsed);
      i += 1;
    } else if (arg.startsWith('--max-bytes=')) {
      const raw = arg.slice('--max-bytes='.length);
      const parsed = Number(raw);
      if (!Number.isFinite(parsed) || parsed < MIN_OUTPUT_BYTES || parsed > MAX_JSON_OUTPUT_BYTES) {
        throw makeReproError(
          'REPRO_CLI_INVALID',
          `Invalid --max-bytes: expected ${MIN_OUTPUT_BYTES}..${MAX_JSON_OUTPUT_BYTES}`
        );
      }
      opts.maxBytes = Math.floor(parsed);
    } else {
      throw makeReproError('REPRO_CLI_INVALID', `Unknown argument: ${arg}`);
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
      throw makeReproError('REPRO_CLI_INVALID', err.message || String(err));
    }
    opts.json = opts.outputFormat === 'json';
    opts.toon = opts.outputFormat === 'toon';
  }

  return opts;
}

function formatHelpText() {
  return [
    'Usage: node engine/repro-correlator.js --log <path> [options]',
    '',
    'Scrubs raw customer logs/stack traces via hooks/store.js BEFORE parsing, maps frames/symbols',
    'to local source files (rg / pure-Node fallback + read-only .crew/graph.json or legacy graph),',
    'looks up error codes in offline userchamp-error-codes dataset, and correlates strictly',
    'read-only git log and .ai-audit/annotations.jsonl PRISM risk deltas.',
    '',
    'Options:',
    '  -l, --log <path>      Path to raw customer log/stack trace (or "-" to read stdin)',
    '  --root <dir>          Repository root directory (default: cwd)',
    '  --src <csv>           Comma-separated repo-relative source roots to search',
    '  --enclave             Enforce offline-only enclave dataset posture',
    '  --no-rg               Force pure-Node bounded scanner fallback instead of rg',
    '  --no-graph            Skip read-only code-graph lookup (.crew/graph.json / legacy fallbacks)',
    '  --no-git              Skip read-only git log correlation',
    '  --out <path>          Write full scrubbed repro dossier JSON to <path>',
    '  --max-bytes <n>       Cap compact stdout at 512..8192 UTF-8 bytes (default: 8192)',
    '  --json                Emit compact JSON (<= 8192 UTF-8 bytes)',
    '  --format <json|toon>  Emit compact JSON or encode-only TOON (<= 8192 UTF-8 bytes)',
    '  --toon                Shorthand for --format toon',
    '  -h, --help            Show this help text',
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
      process.stdout.write(JSON.stringify({ ok: false, error: truncateUtf8(msg, 512) }) + '\n');
    } else {
      process.stderr.write(`Error: ${msg}\n`);
    }
    process.exit(2);
  }

  if (opts.help) {
    process.stdout.write(formatHelpText() + '\n');
    process.exit(0);
  }

  try {
    const runOpts = { ...opts };
    if (!runOpts.log || runOpts.log === '-') {
      if (process.stdin.isTTY) {
        const msg = 'Missing customer log input: pass --log <path> or pipe log text on stdin';
        if (opts.json) {
          process.stdout.write(JSON.stringify({ ok: false, error: msg }) + '\n');
        } else {
          process.stderr.write(`Error: ${msg}\n`);
        }
        process.exit(2);
      }
      runOpts.text = await readStdinBounded(process.stdin, MAX_LOG_BYTES);
      delete runOpts.log;
    }

    const result = correlateRepro(
      opts.toon
        ? { ...runOpts, skipByteCap: true }
        : opts.json
          ? { ...runOpts, maxBytes: Math.max(MIN_OUTPUT_BYTES, (runOpts.maxBytes || MAX_JSON_OUTPUT_BYTES) - 1) }
          : runOpts
    );
    if (opts.toon) {
      const effectiveMax = Math.min(MAX_TOON_OUTPUT_BYTES, opts.maxBytes || MAX_TOON_OUTPUT_BYTES) - 1;
      process.stdout.write(
        capToonPayload(toToonReproPayload(result), effectiveMax, { minTabularRows: 1 }) + '\n'
      );
    } else if (opts.json) {
      process.stdout.write(JSON.stringify(result) + '\n');
    } else {
      const route = result.recommendedRoute || {};
      const vibes = result.vibesCorrelation || {};
      const sig = result.scrubbedSignals || {};
      const lines = [
        `Repro Correlator (${result.reproVerified ? 'REPRO VERIFIED' : 'UNVERIFIED'})`,
        `  Route:            ${route.primary || 'Draft-Only'} [${route.severity || 'P2'}]${route.crisisAdvisory ? ' (CRISIS ADVISORY)' : ''}`,
        `  Matched files:    ${result.matchedFiles.length} (engine=${result.searchEngine}, graph=${result.graphUsed})`,
        `  Error hints:      ${result.errorHints.length}`,
        `  Recent commits:   ${result.recentCommits.length}`,
        `  VIBES (.ai-audit): present=${Boolean(vibes.present)} matched=${vibes.matchedAnnotationsCount || 0} maxDelta=${vibes.maxMatchedPrismRiskDelta ?? 'n/a'} (read-only)`,
        `  Scrubbed signals: frames=${sig.frameCount || 0} codes=${(sig.errorCodes || []).length} redacted=${Boolean(sig.sensitiveRedacted)} regulated=${Boolean(sig.regulatedDetected)}`,
      ];
      for (const mf of result.matchedFiles.slice(0, 6)) {
        lines.push(`  - ${mf.file} [${mf.confidence}] (${(mf.sources || []).join(', ')})`);
      }
      if (result.fullReportPath) {
        lines.push(`  Full report:      ${result.fullReportPath}`);
      }
      process.stdout.write(lines.join('\n') + '\n');
    }
  } catch (err) {
    const msg = String(err && err.message ? err.message : err);
    if (opts.json) {
      process.stdout.write(JSON.stringify({ ok: false, error: truncateUtf8(msg, 512) }) + '\n');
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
  DEFAULT_REPORT_REL_PATH,
  MAX_LOG_BYTES,
  MAX_GRAPH_BYTES,
  MAX_AUDIT_BYTES,
  CRISIS_ERROR_CODES,
  scrubRawLogText,
  normalizeFrameSymbol,
  expandSymbolCandidates,
  normalizeFrameFilePath,
  extractErrorCodesFromScrubbedLine,
  extractSignalsFromScrubbedLog,
  lookupErrorHints,
  lookupCodeGraph,
  lookupRustyGraph,
  searchSymbolsPureNode,
  searchSymbolsWithRg,
  mapSignalsToSource,
  correlateRecentCommits,
  correlateVibesAudit,
  determineReproAndRoute,
  toToonReproPayload,
  enforceReproByteCap,
  correlateRepro,
  readStdinBounded,
  parseCliArgs,
};
