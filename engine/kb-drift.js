#!/usr/bin/env node
'use strict';
// UserChamp KB-vs-Code Drift Verification Engine (`engine/kb-drift.js`).
// Deterministic local drift checker uniting:
//   - Symlink-safe, bounded KB resolution via `.userchamp.json` `kbPaths` or `--kb-paths <csv>`
//   - Markdown extraction of CLI flags, error codes/strings, slash commands, config keys, and UI labels
//   - Source verification via `rg` (shell: false, scrubbed env) with pure-Node bounded fallback
//   - `INV-DC-10` copy-lock scan via `hooks/store.js` `detectFalseCertificationClaim`
//   - Optional `lychee` link checking (`--check-links`, `--offline` / enclave-safe)
//   - Optional Crew Foundry `copy_readability_slop_lint` bridge with local fallback
//   - Strict `<= 8192` UTF-8 byte compact JSON output; full unbounded report to `.local/kb-drift-report.json` or `--out`
//
// Zero external runtime dependencies, Node >= 18.

const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const {
  assertPathWithinRoot,
  assertNoSymlinksInAncestors,
  assertNotSymlinkIfExists,
  readRegularFileBounded,
  writeFileAtomicSafe,
  isPathWithin,
} = require('../lib/fs-safe');
const {
  DEFAULT_KB_PATHS,
  REGULATED_COMPARTMENTS,
  readStore,
  detectFalseCertificationClaim,
  normalizeUnicodeForScan,
  scrubUntrustedBody,
  sanitizeText,
  assertSafeEngineOutputPath,
} = require('../hooks/store');
const {
  MAX_JSON_OUTPUT_BYTES,
  scrubChildEnv,
  findExecutable,
  resolveWindowsSafeInvocation,
} = require('../scripts/install-tools');
const {
  isEnclaveMode,
} = require('./datasets');
const {
  MAX_TOON_OUTPUT_BYTES,
  capToonPayload,
  resolveCliOutputFormat,
} = require('./toon-format');

const DEFAULT_REPORT_REL_PATH = path.join('.local', 'kb-drift-report.json');
const MAX_KB_FILES = 500;
const MAX_KB_FILE_BYTES = 512 * 1024; // 512 KiB per KB markdown file
const MAX_SRC_FILES = 2500;
const MAX_SRC_FILE_BYTES = 1024 * 1024; // 1 MiB per source file
const MAX_TOTAL_SRC_BYTES = 32 * 1024 * 1024; // 32 MiB total pure-Node scan budget
const MAX_WALK_DEPTH = 16;
const MAX_LINE_LENGTH = 16384;
const DEFAULT_SCAN_TIMEOUT_MS = 30000;
const MAX_FOUNDRY_INPUT_BYTES = 64 * 1024;
const MIN_OUTPUT_BYTES = 512;

const SKIP_LOCKFILES = Object.freeze(new Set([
  'package-lock.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'cargo.lock',
  'poetry.lock',
  'composer.lock',
  'gemfile.lock',
  'go.sum',
]));

function isSkippedGeneratedOrLockfile(fileName) {
  const lower = String(fileName || '').toLowerCase();
  if (SKIP_LOCKFILES.has(lower)) return true;
  if (
    lower.endsWith('.min.js') ||
    lower.endsWith('.min.css') ||
    lower.endsWith('.bundle.js') ||
    lower.endsWith('.map')
  ) {
    return true;
  }
  return false;
}

const KB_EXTENSIONS = Object.freeze(new Set(['.md', '.mdx', '.markdown']));
const EXPLICIT_KB_FILE_EXTENSIONS = Object.freeze(new Set(['.md', '.mdx', '.markdown', '.txt']));

const DEFAULT_EXCLUDED_DIRS = Object.freeze(new Set([
  '.git',
  'node_modules',
  '.local',
  'docs',
  '.crew',
  '.maestro',
  '.ai-audit',
  '.sloptimize',
  '.propellerhead-graph',
  'rustygraphify-out',
  'coverage',
  '.worktrees',
  'worktrees',
  '.tmp',
  'dist',
  'build',
  'out',
  '.next',
  'target',
  '__pycache__',
  '.venv',
  'venv',
]));

const BINARY_EXTENSIONS = Object.freeze(new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.bmp', '.tiff',
  '.pdf', '.zip', '.gz', '.tar', '.tgz', '.bz2', '.xz', '.7z', '.rar',
  '.woff', '.woff2', '.ttf', '.eot', '.otf',
  '.mp3', '.mp4', '.mov', '.avi', '.mkv', '.wav', '.ogg', '.webm',
  '.exe', '.dll', '.so', '.dylib', '.bin', '.wasm', '.pyc', '.o', '.a',
  '.sqlite', '.sqlite3', '.db', '.db-wal', '.db-shm',
]));

const POSIX_ERROR_CODES = Object.freeze(new Set([
  'EACCES', 'EADDRINUSE', 'EADDRNOTAVAIL', 'EAGAIN', 'EBADF', 'EBUSY',
  'ECONNABORTED', 'ECONNREFUSED', 'ECONNRESET', 'EEXIST', 'EFAULT', 'EFBIG',
  'EHOSTUNREACH', 'EINTR', 'EINVAL', 'EIO', 'EISDIR', 'ELOOP', 'EMFILE',
  'ENAMETOOLONG', 'ENETDOWN', 'ENETUNREACH', 'ENFILE', 'ENOBUFS', 'ENODEV',
  'ENOENT', 'ENOMEM', 'ENOSPC', 'ENOSYS', 'ENOTCONN', 'ENOTDIR', 'ENOTEMPTY',
  'ENOTSOCK', 'ENOTSUP', 'EPERM', 'EPIPE', 'EPROTO', 'EPROTONOSUPPORT',
  'ERANGE', 'EROFS', 'ESPIPE', 'ESRCH', 'ETIMEDOUT', 'EXDEV', 'ENOTFOUND',
  'EAI_AGAIN', 'EAI_NONAME',
]));

const NON_CONFIG_EXTENSIONS = Object.freeze(new Set([
  'js', 'cjs', 'mjs', 'ts', 'tsx', 'jsx', 'md', 'mdx', 'json', 'jsonl',
  'yaml', 'yml', 'txt', 'sh', 'bash', 'zsh', 'py', 'rs', 'go', 'rb', 'java',
  'c', 'h', 'cpp', 'hpp', 'cs', 'php', 'css', 'scss', 'less', 'html', 'htm',
  'xml', 'svg', 'png', 'jpg', 'jpeg', 'gif', 'webp', 'ico', 'pdf', 'zip',
  'gz', 'tar', 'sqlite', 'db', 'env', 'lock', 'toml', 'ini', 'cfg', 'conf',
  'csv', 'log', 'exe', 'cmd', 'bat', 'ps1', 'wasm',
  'com', 'org', 'net', 'io', 'dev', 'ai', 'app', 'here', 'edu', 'gov', 'co',
]));

const NON_CONFIG_PREFIXES = Object.freeze(new Set([
  'process', 'console', 'module', 'exports', 'fs', 'path', 'os', 'http', 'https',
  'crypto', 'buffer', 'math', 'object', 'array', 'string', 'number', 'json',
  'window', 'document', 'global', 'globalthis', 'node', 'npm', 'npx', 'git',
]));

const GENERIC_CONFIG_KEYS = Object.freeze(new Set([
  'name', 'id', 'type', 'value', 'data', 'status', 'message', 'ok', 'error',
  'version', 'description', 'title', 'text', 'path', 'url', 'key', 'items',
  'list', 'count', 'total', 'date', 'time', 'created', 'updated', 'enabled',
  'default', 'mode', 'level', 'source', 'target', 'summary', 'notes', 'tags',
  'label', 'index', 'result', 'results', 'output', 'input', 'config', 'options',
  'settings', 'files', 'args', 'command', 'true', 'false', 'null', 'example',
]));

const SLASH_PATH_EXCLUSIONS = Object.freeze(new Set([
  '/usr', '/etc', '/var', '/tmp', '/bin', '/sbin', '/opt', '/home', '/users',
  '/dev', '/proc', '/sys', '/root', '/api', '/v1', '/v2', '/v3', '/docs',
  '/src', '/lib', '/test', '/tests', '/dist', '/build', '/public', '/assets',
  '/private', '/volumes', '/applications', '/library', '/system',
]));

const GENERIC_UI_STOPWORDS = Object.freeze(new Set([
  'settings', 'home', 'back', 'next', 'save', 'cancel', 'close', 'help',
  'menu', 'tab', 'page', 'edit', 'view', 'file', 'more', 'open', 'done',
  'ok', 'yes', 'no', 'here', 'this', 'that', 'add', 'remove', 'delete',
  'submit', 'continue', 'confirm', 'apply', 'reset', 'search', 'details',
  'overview', 'general', 'options', 'profile', 'account', 'info', 'note',
]));

const CLI_FENCE_LANGS = Object.freeze(new Set([
  '', 'sh', 'bash', 'zsh', 'shell', 'console', 'cli', 'cmd', 'powershell', 'pwsh', 'text', 'plaintext',
]));

const ERROR_FENCE_LANGS = Object.freeze(new Set([
  '', 'error', 'log', 'stderr', 'output', 'text', 'plaintext', 'console',
]));

const CONFIG_FENCE_LANGS = Object.freeze(new Set([
  'json', 'jsonc', 'yaml', 'yml',
]));

const SLOP_PHRASES = Object.freeze([
  { id: 'apologize-inconvenience', re: /\bwe\s+apologize\s+for\s+any\s+inconvenience\b/gi },
  { id: 'thank-reaching-out', re: /\bthank\s+you\s+for\s+reaching\s+out\b/gi },
  { id: 'do-not-hesitate', re: /\bplease\s+do\s+not\s+hesitate\s+to\b/gi },
  { id: 'as-an-ai', re: /\bas\s+an\s+ai(?:\s+language\s+model|\s+assistant)?\b/gi },
  { id: 'rest-assured', re: /\brest\s+assured\b/gi },
  { id: 'at-this-point-in-time', re: /\bat\s+this\s+point\s+in\s+time\b/gi },
  { id: 'value-your-patience', re: /\bwe\s+(?:truly\s+)?value\s+your\s+patience\b/gi },
]);

const ERROR_CONTEXT_RE =
  /\b(?:error|errors|err|fail|fails|failed|failure|exception|warning|throws?|thrown|returns?|displays?|shows?|message|troubleshoot|troubleshooting|symptom)\b/i;

const CONFIG_CONTEXT_RE =
  /\b(?:config|configuration|setting|settings|option|options|key|keys|field|fields|property|properties|schema|json|yaml|yml|\.userchamp\.json|parameter|flag|toggle|store)\b/i;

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

function parseCsvList(value) {
  if (Array.isArray(value)) {
    return value
      .flatMap((v) => String(v == null ? '' : v).split(','))
      .map((s) => s.trim())
      .filter(Boolean);
  }
  if (typeof value === 'string') {
    return value
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
  }
  return [];
}

/**
 * Resolves KB paths from explicit `options.kbPaths` or `.userchamp.json` `kbPaths`
 * (via `hooks/store.js` `readStore`), enforcing strict root containment and symlink checks.
 */
function resolveKbFiles(options = {}) {
  const resolvedRoot = path.resolve(options.root || process.cwd());
  assertNoSymlinksInAncestors(resolvedRoot);
  const env = options.env || process.env;

  let rawKbPaths = parseCsvList(options.kbPaths);
  let kbPathsSource = 'explicit';
  if (rawKbPaths.length === 0) {
    const store = readStore(resolvedRoot, env);
    if (store && Array.isArray(store.kbPaths) && store.kbPaths.length > 0) {
      rawKbPaths = store.kbPaths.slice();
      kbPathsSource = 'store';
    } else {
      rawKbPaths = DEFAULT_KB_PATHS.slice();
      kbPathsSource = 'default';
    }
  }

  const resolvedKbRoots = [];
  const missingKbPaths = [];
  const kbFiles = [];
  const seenFiles = new Set();
  const warnings = [];
  let truncatedFileWalk = false;

  for (const rawEntry of rawKbPaths) {
    const resolvedTarget = assertPathWithinRoot(resolvedRoot, rawEntry, 'kbPath');
    const st = assertNotSymlinkIfExists(resolvedTarget, 'kbPath');
    if (!st) {
      missingKbPaths.push(toPosixRel(resolvedRoot, resolvedTarget));
      continue;
    }
    resolvedKbRoots.push(resolvedTarget);

    if (st.isFile()) {
      const ext = path.extname(resolvedTarget).toLowerCase();
      if (!EXPLICIT_KB_FILE_EXTENSIONS.has(ext)) {
        warnings.push({
          kind: 'unsupported-kb-extension',
          path: toPosixRel(resolvedRoot, resolvedTarget),
        });
        continue;
      }
      if (!seenFiles.has(resolvedTarget) && kbFiles.length < MAX_KB_FILES) {
        seenFiles.add(resolvedTarget);
        kbFiles.push(resolvedTarget);
      }
      continue;
    }

    if (!st.isDirectory()) {
      warnings.push({
        kind: 'non-regular-kb-entry',
        path: toPosixRel(resolvedRoot, resolvedTarget),
      });
      continue;
    }

    const maxDepth =
      Number.isFinite(Number(options.maxDepth)) && Number(options.maxDepth) >= 0
        ? Math.floor(Number(options.maxDepth))
        : MAX_WALK_DEPTH;
    const deadlineMs =
      Number.isFinite(Number(options.deadlineMs)) ? Number(options.deadlineMs) : Infinity;
    const visitedDirs = new Set();
    if (typeof st.dev === 'number' && typeof st.ino === 'number') {
      visitedDirs.add(`${st.dev}:${st.ino}`);
    }

    const stack = [{ dir: resolvedTarget, depth: 0 }];
    while (stack.length > 0) {
      if (Date.now() > deadlineMs) {
        warnings.push({
          kind: 'kb-scan-timeout',
          detail: 'KB file discovery reached wall-clock deadline',
        });
        break;
      }
      const { dir: currentDir, depth } = stack.pop();
      if (depth > maxDepth) continue;
      let entries;
      try {
        entries = fs.readdirSync(currentDir).sort();
      } catch {
        continue;
      }
      for (const name of entries) {
        const full = path.join(currentDir, name);
        let entryStat;
        try {
          entryStat = fs.lstatSync(full);
        } catch {
          continue;
        }
        if (entryStat.isSymbolicLink()) {
          warnings.push({
            kind: 'symlink-skipped',
            path: toPosixRel(resolvedRoot, full),
          });
          continue;
        }
        if (entryStat.isDirectory()) {
          if (name === '.git' || name === 'node_modules') continue;
          const dirKey =
            typeof entryStat.dev === 'number' && typeof entryStat.ino === 'number'
              ? `${entryStat.dev}:${entryStat.ino}`
              : null;
          if (dirKey && visitedDirs.has(dirKey)) continue;
          if (dirKey) visitedDirs.add(dirKey);
          if (depth + 1 <= maxDepth) {
            stack.push({ dir: full, depth: depth + 1 });
          }
          continue;
        }
        if (!entryStat.isFile()) continue;
        const ext = path.extname(name).toLowerCase();
        if (!KB_EXTENSIONS.has(ext)) continue;
        if (kbFiles.length >= MAX_KB_FILES) {
          truncatedFileWalk = true;
          break;
        }
        if (!seenFiles.has(full)) {
          seenFiles.add(full);
          kbFiles.push(full);
        }
      }
      if (truncatedFileWalk) break;
    }
  }

  kbFiles.sort();
  if (truncatedFileWalk) {
    warnings.push({
      kind: 'kb-file-cap-reached',
      detail: `Capped KB scan at ${MAX_KB_FILES} files`,
    });
  }

  return {
    root: resolvedRoot,
    kbPathsSource,
    kbPathsRequested: rawKbPaths,
    resolvedKbRoots,
    missingKbPaths,
    kbFiles,
    warnings,
  };
}

/**
 * Resolves repository source roots from explicit `options.src` or defaults to `root`.
 */
function resolveSourceRoots(resolvedRoot, srcOption) {
  const rawSrc = parseCsvList(srcOption);
  if (rawSrc.length === 0) {
    return {
      explicit: false,
      roots: [resolvedRoot],
      missingSrcPaths: [],
    };
  }
  const roots = [];
  const missingSrcPaths = [];
  for (const entry of rawSrc) {
    const target = assertPathWithinRoot(resolvedRoot, entry, 'srcPath');
    const st = assertNotSymlinkIfExists(target, 'srcPath');
    if (!st) {
      missingSrcPaths.push(toPosixRel(resolvedRoot, target));
      continue;
    }
    roots.push(target);
  }
  return {
    explicit: true,
    roots,
    missingSrcPaths,
  };
}

function addTokenHit(map, token, meta) {
  if (!token || typeof token !== 'string') return;
  const key = meta.caseInsensitiveKey ? token.toLowerCase() : token;
  let existing = map.get(key);
  if (!existing) {
    existing = {
      token,
      category: meta.category,
      kind: meta.kind || meta.category,
      alternates: Array.isArray(meta.alternates) ? meta.alternates.slice() : [],
      caseInsensitive: Boolean(meta.caseInsensitive),
      dottedSegments: Array.isArray(meta.dottedSegments) ? meta.dottedSegments.slice() : null,
      files: [],
      line: meta.line,
    };
    map.set(key, existing);
  }
  if (!existing.files.includes(meta.file)) {
    existing.files.push(meta.file);
  }
}

function isLikelyConfigDottedKey(candidate) {
  if (!/^[a-z][a-zA-Z0-9_-]{1,32}(?:\.[a-z][a-zA-Z0-9_-]{1,32}){1,3}$/.test(candidate)) {
    return false;
  }
  const parts = candidate.split('.');
  const first = parts[0].toLowerCase();
  const last = parts[parts.length - 1].toLowerCase();
  if (NON_CONFIG_PREFIXES.has(first)) return false;
  if (NON_CONFIG_EXTENSIONS.has(last)) return false;
  return true;
}

function isLikelyStandaloneConfigKey(candidate) {
  if (!/^[a-z][a-zA-Z0-9_]{2,47}$/.test(candidate)) return false;
  if (GENERIC_CONFIG_KEYS.has(candidate.toLowerCase())) return false;
  // Require camelCase or snake_case so plain English words are not flagged as config keys.
  return /[A-Z]/.test(candidate) || candidate.includes('_');
}

function isLikelyErrorMessage(str) {
  const s = String(str || '').trim();
  if (s.length < 8 || s.length > 120) return false;
  if (s.startsWith('--') || s.startsWith('/') || /^https?:\/\//i.test(s)) return false;
  if (/^(?:npm|npx|node|git|crew|rg|sqlite3|lychee|jq|curl|brew|apt|winget)\s+/i.test(s)) return false;
  if (!/[A-Za-z]{3,}/.test(s)) return false;
  if (!/\s/.test(s)) return false;
  // Reject strings that look like shell pipelines or markdown formatting
  if (/[|;&$`<>]/.test(s)) return false;
  return true;
}

function cleanUiLabel(raw) {
  const s = String(raw || '').trim().replace(/\s+/g, ' ');
  if (s.length < 3 || s.length > 60) return null;
  if (s.startsWith('--') || s.startsWith('/') || /^https?:\/\//i.test(s)) return null;
  if (/[`<>|{}]/.test(s)) return null;
  if (!/[A-Za-z]{2,}/.test(s)) return null;
  if (GENERIC_UI_STOPWORDS.has(s.toLowerCase())) return null;
  return s;
}

/**
 * Extracts documented CLI flags, error codes/strings, slash commands, config keys,
 * and UI labels from a Markdown KB file.
 */
function extractKbTokensFromContent(content, relFile, buckets) {
  const text = String(content || '').replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  const lines = text.split('\n');

  let inFence = false;
  let fenceMarker = '';
  let fenceLang = '';

  for (let idx = 0; idx < lines.length; idx++) {
    const lineNum = idx + 1;
    const rawLine = lines[idx];
    const line = rawLine.length > MAX_LINE_LENGTH ? rawLine.slice(0, MAX_LINE_LENGTH) : rawLine;

    // Toggle fenced code blocks
    const fenceMatch = line.match(/^\s*(`{3,}|~{3,})\s*([A-Za-z0-9_-]*)/);
    if (fenceMatch) {
      if (!inFence) {
        inFence = true;
        fenceMarker = fenceMatch[1][0];
        fenceLang = (fenceMatch[2] || '').toLowerCase();
      } else if (fenceMatch[1][0] === fenceMarker) {
        inFence = false;
        fenceMarker = '';
        fenceLang = '';
      }
      continue;
    }

    if (inFence) {
      // 1. CLI flags inside CLI fenced blocks
      if (CLI_FENCE_LANGS.has(fenceLang)) {
        const flagRe = /(?<![A-Za-z0-9_-])(--[a-z][a-z0-9]*(?:-[a-z0-9]+)*)(?=[\s=,|\]\)\`'":;]|$)/g;
        let m;
        while ((m = flagRe.exec(line)) !== null) {
          const flag = m[1];
          if (flag.length >= 4 && !/^--\d+$/.test(flag)) {
            addTokenHit(buckets.flags, flag, {
              category: 'flag',
              kind: 'cli-flag',
              file: relFile,
              line: lineNum,
            });
          }
        }
      }

      // 2. Error codes and fenced error lines
      extractErrorCodesFromLine(line, relFile, lineNum, buckets.errors);
      if (ERROR_FENCE_LANGS.has(fenceLang)) {
        const errLineMatch = line.match(
          /^\s*(?:Error|TypeError|RangeError|SyntaxError|ReferenceError|FATAL|Exception|ERR(?:OR)?)\s*:\s*(.{6,120})$/i
        );
        if (errLineMatch) {
          const msg = errLineMatch[1].trim().replace(/^["']|["']$/g, '');
          if (isLikelyErrorMessage(msg)) {
            addTokenHit(buckets.errors, msg, {
              category: 'error',
              kind: 'error-string',
              caseInsensitive: true,
              caseInsensitiveKey: true,
              file: relFile,
              line: lineNum,
            });
          }
        }
      }

      // 3. Config keys inside JSON/YAML fenced blocks
      if (CONFIG_FENCE_LANGS.has(fenceLang)) {
        const jsonKeyRe = /"([a-z][a-zA-Z0-9_-]{2,47})"\s*:/g;
        let km;
        while ((km = jsonKeyRe.exec(line)) !== null) {
          const key = km[1];
          if (isLikelyStandaloneConfigKey(key) || (key.includes('-') && !GENERIC_CONFIG_KEYS.has(key))) {
            addTokenHit(buckets.labels, key, {
              category: 'label',
              kind: 'config-key',
              file: relFile,
              line: lineNum,
            });
          }
        }
        if (fenceLang === 'yaml' || fenceLang === 'yml') {
          const yamlKeyMatch = line.match(/^\s*([a-z][a-zA-Z0-9_-]{2,47})\s*:/);
          if (yamlKeyMatch) {
            const key = yamlKeyMatch[1];
            if (isLikelyStandaloneConfigKey(key)) {
              addTokenHit(buckets.labels, key, {
                category: 'label',
                kind: 'config-key',
                file: relFile,
                line: lineNum,
              });
            }
          }
        }
      }
      continue;
    }

    // Outside fenced blocks: scan inline code spans first
    const inlineCodeSpans = [];
    const inlineCodeRe = /`([^`\n]+)`/g;
    let cm;
    while ((cm = inlineCodeRe.exec(line)) !== null) {
      inlineCodeSpans.push(cm[1]);
    }

    const isErrorLine = ERROR_CONTEXT_RE.test(line);
    const isConfigLine = CONFIG_CONTEXT_RE.test(line);

    for (const span of inlineCodeSpans) {
      const trimmed = span.trim();
      if (!trimmed) continue;

      // 1. CLI flags inside inline code
      const flagRe = /(?<![A-Za-z0-9_-])(--[a-z][a-z0-9]*(?:-[a-z0-9]+)*)(?=[\s=,|\]\)\`'":;]|$)/g;
      let fm;
      while ((fm = flagRe.exec(trimmed)) !== null) {
        const flag = fm[1];
        if (flag.length >= 4 && !/^--\d+$/.test(flag)) {
          addTokenHit(buckets.flags, flag, {
            category: 'flag',
            kind: 'cli-flag',
            file: relFile,
            line: lineNum,
          });
        }
      }

      // 2. Backticked error identifiers & error messages
      if (
        /^[A-Z][A-Za-z0-9]*(?:Error|Exception|Fault)$/.test(trimmed) ||
        /^E\d{3,5}$/.test(trimmed) ||
        /^[A-Z][A-Z0-9_]*_ERR(?:OR)?(?:_[A-Z0-9_]+)?$/.test(trimmed)
      ) {
        addTokenHit(buckets.errors, trimmed, {
          category: 'error',
          kind: 'error-identifier',
          file: relFile,
          line: lineNum,
        });
      } else if (isErrorLine && isLikelyErrorMessage(trimmed)) {
        addTokenHit(buckets.errors, trimmed, {
          category: 'error',
          kind: 'error-string',
          caseInsensitive: true,
          caseInsensitiveKey: true,
          file: relFile,
          line: lineNum,
        });
      }

      // 3a. Slash commands inside inline code (e.g., `/userchamp-kb` or `/sync-now arg`)
      const slashRe = /(?<![A-Za-z0-9_./:-])(\/[a-z][a-z0-9_-]{1,40})(?![A-Za-z0-9_./-])(?!\/)/g;
      let sm;
      while ((sm = slashRe.exec(trimmed)) !== null) {
        const cmd = sm[1];
        if (!SLASH_PATH_EXCLUSIONS.has(cmd.toLowerCase())) {
          addTokenHit(buckets.labels, cmd, {
            category: 'label',
            kind: 'slash-command',
            file: relFile,
            line: lineNum,
          });
        }
      }

      // 3b. Config keys inside inline code (dotted keys or contextual camelCase/snake_case keys)
      if (isLikelyConfigDottedKey(trimmed)) {
        addTokenHit(buckets.labels, trimmed, {
          category: 'label',
          kind: 'config-key',
          dottedSegments: trimmed.split('.'),
          file: relFile,
          line: lineNum,
        });
      } else if (isConfigLine && isLikelyStandaloneConfigKey(trimmed)) {
        addTokenHit(buckets.labels, trimmed, {
          category: 'label',
          kind: 'config-key',
          file: relFile,
          line: lineNum,
        });
      }
    }

    // 2b. Error codes in prose/line
    extractErrorCodesFromLine(line, relFile, lineNum, buckets.errors);

    // 2c. Quoted error strings on error-context lines
    if (isErrorLine) {
      const quotedRe = /"([^"\n]{8,120})"/g;
      let qm;
      while ((qm = quotedRe.exec(line)) !== null) {
        const candidate = qm[1].trim();
        if (isLikelyErrorMessage(candidate)) {
          addTokenHit(buckets.errors, candidate, {
            category: 'error',
            kind: 'error-string',
            caseInsensitive: true,
            caseInsensitiveKey: true,
            file: relFile,
            line: lineNum,
          });
        }
      }
    }

    // 3c. Slash commands in bold (e.g., **/userchamp-kb**)
    const boldSlashRe = /\*\*(\/[a-z][a-z0-9_-]{1,40})\*\*/g;
    let bsm;
    while ((bsm = boldSlashRe.exec(line)) !== null) {
      const cmd = bsm[1];
      if (!SLASH_PATH_EXCLUSIONS.has(cmd.toLowerCase())) {
        addTokenHit(buckets.labels, cmd, {
          category: 'label',
          kind: 'slash-command',
          file: relFile,
          line: lineNum,
        });
      }
    }

    // 3d. UI navigation breadcrumbs (e.g., **Settings > Billing > Cancel Plan**)
    const boldSpanRe = /\*\*([^*\n]{3,200})\*\*/g;
    let bcm;
    while ((bcm = boldSpanRe.exec(line)) !== null) {
      const inner = bcm[1];
      if (!/[>→›]/.test(inner)) continue;
      const segments = inner.split(/[>→›]/);
      if (segments.length < 2) continue;
      for (const seg of segments) {
        const cleaned = cleanUiLabel(seg);
        if (cleaned) {
          addTokenHit(buckets.labels, cleaned, {
            category: 'label',
            kind: 'ui-label',
            caseInsensitive: true,
            caseInsensitiveKey: true,
            file: relFile,
            line: lineNum,
          });
        }
      }
    }

    // 3e. UI labels via action verbs (click/select/press/open/toggle/choose/navigate to/go to/under)
    const actionUiRe =
      /\b(?:click|select|press|tap|open|toggle|choose|navigate\s+to|go\s+to)\s+(?:the\s+)?(?:\*\*([^*\n>→›]{3,60})\*\*|"([^"\n>→›]{3,60})"|'([^'\n>→›]{3,60})')/gi;
    let aum;
    while ((aum = actionUiRe.exec(line)) !== null) {
      const rawLabel = aum[1] || aum[2] || aum[3];
      const cleaned = cleanUiLabel(rawLabel);
      if (cleaned) {
        addTokenHit(buckets.labels, cleaned, {
          category: 'label',
          kind: 'ui-label',
          caseInsensitive: true,
          caseInsensitiveKey: true,
          file: relFile,
          line: lineNum,
        });
      }
    }

    // 3f. UI labels followed immediately by a UI element noun
    const nounUiRe =
      /(?:\*\*([^*\n>→›]{3,60})\*\*|"([^"\n>→›]{3,60})"|'([^'\n>→›]{3,60})')\s+(?:button|tab|menu|link|panel|page|section|toggle|checkbox|dropdown|dialog|modal|switch|icon|field|screen|view|sidebar|banner|card)\b/gi;
    let num;
    while ((num = nounUiRe.exec(line)) !== null) {
      const rawLabel = num[1] || num[2] || num[3];
      const cleaned = cleanUiLabel(rawLabel);
      if (cleaned) {
        addTokenHit(buckets.labels, cleaned, {
          category: 'label',
          kind: 'ui-label',
          caseInsensitive: true,
          caseInsensitiveKey: true,
          file: relFile,
          line: lineNum,
        });
      }
    }
  }
}

function extractErrorCodesFromLine(line, relFile, lineNum, errorBucket) {
  // ERR_* and SQLITE_* codes
  const prefixedRe = /\b((?:ERR|SQLITE)_[A-Z0-9_]{2,48})\b/g;
  let m;
  while ((m = prefixedRe.exec(line)) !== null) {
    addTokenHit(errorBucket, m[1], {
      category: 'error',
      kind: 'error-code',
      file: relFile,
      line: lineNum,
    });
  }

  // Canonical POSIX / Node errno symbols
  const posixRe = /\b(E[A-Z0-9_]{2,20})\b/g;
  while ((m = posixRe.exec(line)) !== null) {
    if (POSIX_ERROR_CODES.has(m[1])) {
      addTokenHit(errorBucket, m[1], {
        category: 'error',
        kind: 'error-code',
        file: relFile,
        line: lineNum,
      });
    }
  }

  // HTTP 4xx / 5xx status codes
  const httpRe = /\bHTTP\s+([45]\d{2})\b/gi;
  while ((m = httpRe.exec(line)) !== null) {
    const code = m[1];
    addTokenHit(errorBucket, `HTTP ${code}`, {
      category: 'error',
      kind: 'http-status',
      alternates: [code],
      file: relFile,
      line: lineNum,
    });
  }
}

/**
 * Runs `detectFalseCertificationClaim` (`hooks/store.js`) line-by-line for accurate
 * file+line `INV-DC-10` copy-lock diagnostics.
 */
function scanFalseCertClaims(content, relFile) {
  const normalizedWhole = normalizeUnicodeForScan(String(content || ''));
  const whole = detectFalseCertificationClaim(normalizedWhole);
  if (!whole.detected) return [];
  const hits = [];
  const lines = String(content || '').replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n');
  for (let idx = 0; idx < lines.length; idx++) {
    const res = detectFalseCertificationClaim(normalizeUnicodeForScan(lines[idx]));
    if (!res.detected) continue;
    for (const match of res.matches) {
      hits.push({
        file: relFile,
        line: idx + 1,
        match,
        guidance: res.guidance,
      });
    }
  }
  if (hits.length === 0) {
    for (const match of whole.matches) {
      hits.push({
        file: relFile,
        line: 1,
        match,
        guidance: whole.guidance,
      });
    }
  }
  return hits;
}

/**
 * Collects bounded, symlink-safe source file paths under `sourceRoots`, excluding
 * `.git`, `node_modules`, `.local`, `docs`, binary assets, and resolved KB directories.
 */
function collectSourceFiles(resolvedRoot, sourceRoots, resolvedKbRoots, explicitSrc, options = {}) {
  const files = [];
  const seen = new Set();
  const visitedDirs = new Set();
  const maxDepth =
    Number.isFinite(Number(options.maxDepth)) && Number(options.maxDepth) >= 0
      ? Math.floor(Number(options.maxDepth))
      : MAX_WALK_DEPTH;
  const deadlineMs =
    Number.isFinite(Number(options.deadlineMs)) ? Number(options.deadlineMs) : Infinity;
  let capped = false;
  let timedOut = false;

  const isExcludedKbPath = (candidate) =>
    resolvedKbRoots.some((kbRoot) => isPathWithin(kbRoot, candidate));

  for (const srcRoot of sourceRoots) {
    if (Date.now() > deadlineMs) {
      timedOut = true;
      break;
    }
    let st;
    try {
      st = fs.lstatSync(srcRoot);
    } catch {
      continue;
    }
    if (st.isSymbolicLink()) continue;
    if (st.isFile()) {
      const baseName = path.basename(srcRoot);
      if (!isExcludedKbPath(srcRoot) && !seen.has(srcRoot) && !isSkippedGeneratedOrLockfile(baseName)) {
        const ext = path.extname(srcRoot).toLowerCase();
        if (!BINARY_EXTENSIONS.has(ext)) {
          seen.add(srcRoot);
          files.push(srcRoot);
        }
      }
      continue;
    }
    if (!st.isDirectory()) continue;

    if (typeof st.dev === 'number' && typeof st.ino === 'number') {
      visitedDirs.add(`${st.dev}:${st.ino}`);
    }

    const stack = [{ dir: srcRoot, depth: 0 }];
    while (stack.length > 0) {
      if (Date.now() > deadlineMs) {
        timedOut = true;
        break;
      }
      const { dir, depth } = stack.pop();
      if (depth > maxDepth) continue;
      let entries;
      try {
        entries = fs.readdirSync(dir).sort();
      } catch {
        continue;
      }
      for (const name of entries) {
        const full = path.join(dir, name);
        let entryStat;
        try {
          entryStat = fs.lstatSync(full);
        } catch {
          continue;
        }
        if (entryStat.isSymbolicLink()) continue;
        if (isExcludedKbPath(full)) continue;
        if (entryStat.isDirectory()) {
          if (DEFAULT_EXCLUDED_DIRS.has(name)) {
            // If user explicitly targeted a directory like `docs/src`, allow `docs` only when explicit
            if (!(explicitSrc && name === 'docs')) continue;
          }
          const dirKey =
            typeof entryStat.dev === 'number' && typeof entryStat.ino === 'number'
              ? `${entryStat.dev}:${entryStat.ino}`
              : null;
          if (dirKey && visitedDirs.has(dirKey)) continue;
          if (dirKey) visitedDirs.add(dirKey);
          if (depth + 1 <= maxDepth) {
            stack.push({ dir: full, depth: depth + 1 });
          }
          continue;
        }
        if (!entryStat.isFile()) continue;
        if (isSkippedGeneratedOrLockfile(name)) continue;
        const ext = path.extname(name).toLowerCase();
        if (BINARY_EXTENSIONS.has(ext)) continue;
        if (entryStat.size > MAX_SRC_FILE_BYTES) continue;
        if (files.length >= MAX_SRC_FILES) {
          capped = true;
          break;
        }
        if (!seen.has(full)) {
          seen.add(full);
          files.push(full);
        }
      }
      if (capped || timedOut) break;
    }
    if (capped || timedOut) break;
  }

  files.sort();
  return { files, capped, timedOut };
}

function matchHttpNumericInText(text, code) {
  const re = new RegExp(`(?<![0-9])${code}(?![0-9])`);
  return re.test(text);
}

/**
 * Pure-Node deterministic bounded source verifier (zero external CLIs required).
 */
function verifyTokensPureNode(tokenEntries, sourceFiles, resolvedRoot, options = {}) {
  const foundSet = new Set();
  const remaining = new Map();
  const dottedSegmentNeeds = new Map(); // tokenKey -> Set of missing segments
  const deadlineMs =
    Number.isFinite(Number(options.deadlineMs)) ? Number(options.deadlineMs) : Infinity;
  const maxTotalBytes =
    Number.isFinite(Number(options.maxTotalBytes)) && Number(options.maxTotalBytes) > 0
      ? Math.floor(Number(options.maxTotalBytes))
      : MAX_TOTAL_SRC_BYTES;

  for (let i = 0; i < tokenEntries.length; i++) {
    const entry = tokenEntries[i];
    remaining.set(i, entry);
    if (Array.isArray(entry.dottedSegments) && entry.dottedSegments.length >= 2) {
      dottedSegmentNeeds.set(i, new Set(entry.dottedSegments));
    }
  }

  let filesRead = 0;
  let totalBytesRead = 0;
  let timedOut = false;
  let byteCapReached = false;

  for (const filePath of sourceFiles) {
    if (remaining.size === 0) break;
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
      content = readRegularFileBounded(filePath, {
        maxBytes: Math.min(MAX_SRC_FILE_BYTES, maxTotalBytes - totalBytesRead),
        baseDir: resolvedRoot,
        label: 'source file',
      });
    } catch {
      continue;
    }
    totalBytesRead += Buffer.byteLength(content, 'utf8');
    if (content.includes('\0')) continue;
    filesRead += 1;
    let contentLower = null;

    for (const [idx, entry] of Array.from(remaining.entries())) {
      let matched = false;
      if (content.includes(entry.token)) {
        matched = true;
      } else if (entry.caseInsensitive) {
        if (contentLower === null) contentLower = content.toLowerCase();
        if (contentLower.includes(entry.token.toLowerCase())) {
          matched = true;
        }
      }

      if (!matched && entry.kind === 'http-status' && Array.isArray(entry.alternates)) {
        for (const code of entry.alternates) {
          if (matchHttpNumericInText(content, code)) {
            matched = true;
            break;
          }
        }
      }

      if (!matched && dottedSegmentNeeds.has(idx)) {
        const missingSegs = dottedSegmentNeeds.get(idx);
        for (const seg of Array.from(missingSegs)) {
          if (content.includes(seg)) {
            missingSegs.delete(seg);
          }
        }
        if (missingSegs.size === 0) {
          matched = true;
        }
      }

      if (matched) {
        foundSet.add(idx);
        remaining.delete(idx);
        dottedSegmentNeeds.delete(idx);
      }
    }
  }

  return {
    engine: 'node-fallback',
    foundIndices: foundSet,
    sourceFilesScanned: filesRead,
    timedOut,
    byteCapReached,
  };
}

/**
 * Verifies tokens using `rg` (`shell: false`, scrubbed env, fixed-string literal search)
 * with automatic fallback to `verifyTokensPureNode` if `rg` errors.
 */
function verifyTokensWithRg(tokenEntries, options) {
  const {
    rgPath,
    resolvedRoot,
    sourceRoots,
    resolvedKbRoots,
    explicitSrc,
    sourceFilesCount,
    env,
    spawnFn,
  } = options;

  const cleanEnv = scrubChildEnv(env);
  const globArgs = [];
  for (const dirName of DEFAULT_EXCLUDED_DIRS) {
    if (explicitSrc && dirName === 'docs') continue;
    globArgs.push('--glob', `!${dirName}/**`);
  }
  for (const kbRoot of resolvedKbRoots) {
    const rel = toPosixRel(resolvedRoot, kbRoot);
    if (rel && rel !== '.') {
      globArgs.push('--glob', `!${rel}`, '--glob', `!${rel}/**`);
    }
  }

  const runRgFixedQuery = (patterns, { ignoreCase = false, wordRegexp = false } = {}) => {
    const baseArgs = [
      '--fixed-strings',
      '--only-matching',
      '--no-filename',
      '--no-line-number',
      '--no-messages',
      '--no-follow',
      '--max-filesize',
      '1M',
      ...globArgs,
    ];
    if (ignoreCase) baseArgs.push('--ignore-case');
    if (wordRegexp) baseArgs.push('--word-regexp');
    for (const pat of patterns) {
      baseArgs.push('-e', pat);
    }
    baseArgs.push('--', ...sourceRoots);

    const inv = resolveWindowsSafeInvocation(rgPath, baseArgs, cleanEnv);
    const res = spawnFn(inv.binary, inv.args, {
      cwd: resolvedRoot,
      env: cleanEnv,
      encoding: 'utf8',
      timeout: 15000,
      maxBuffer: 8 * 1024 * 1024,
      shell: false,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    if (res.error || (res.status !== 0 && res.status !== 1)) {
      return { ok: false, error: res.error ? res.error.message : `rg exited ${res.status}` };
    }
    const matches = new Set();
    if (res.stdout) {
      for (const line of String(res.stdout).split(/\r?\n/)) {
        if (line) matches.add(ignoreCase ? line.toLowerCase() : line);
      }
    }
    return { ok: true, matches };
  };

  const runRgSingleExists = (pattern, { ignoreCase = false, wordRegexp = false } = {}) => {
    const baseArgs = [
      '--fixed-strings',
      '--quiet',
      '--no-messages',
      '--no-follow',
      '--max-filesize',
      '1M',
      ...globArgs,
    ];
    if (ignoreCase) baseArgs.push('--ignore-case');
    if (wordRegexp) baseArgs.push('--word-regexp');
    baseArgs.push('--', pattern, ...sourceRoots);

    const inv = resolveWindowsSafeInvocation(rgPath, baseArgs, cleanEnv);
    const res = spawnFn(inv.binary, inv.args, {
      cwd: resolvedRoot,
      env: cleanEnv,
      encoding: 'utf8',
      timeout: 10000,
      shell: false,
      stdio: ['ignore', 'ignore', 'pipe'],
    });
    if (res.error || (res.status !== 0 && res.status !== 1)) {
      return { ok: false };
    }
    return { ok: true, found: res.status === 0 };
  };

  const foundIndices = new Set();
  const csTokens = [];
  const ciTokens = [];
  for (let i = 0; i < tokenEntries.length; i++) {
    if (tokenEntries[i].caseInsensitive) {
      ciTokens.push({ idx: i, entry: tokenEntries[i] });
    } else {
      csTokens.push({ idx: i, entry: tokenEntries[i] });
    }
  }

  const BATCH_SIZE = 40;
  const processGroup = (group, ignoreCase) => {
    for (let start = 0; start < group.length; start += BATCH_SIZE) {
      const slice = group.slice(start, start + BATCH_SIZE);
      const patterns = slice.map((item) => item.entry.token);
      const batchRes = runRgFixedQuery(patterns, { ignoreCase });
      if (!batchRes.ok) {
        return { ok: false, error: batchRes.error };
      }
      const matchedList = Array.from(batchRes.matches);
      for (const item of slice) {
        const needle = ignoreCase ? item.entry.token.toLowerCase() : item.entry.token;
        if (batchRes.matches.has(needle) || matchedList.some((m) => m.includes(needle))) {
          foundIndices.add(item.idx);
        }
      }
    }
    return { ok: true };
  };

  const r1 = processGroup(csTokens, false);
  if (!r1.ok) return { ok: false, error: r1.error };
  const r2 = processGroup(ciTokens, true);
  if (!r2.ok) return { ok: false, error: r2.error };

  // Secondary exact checks for unmatched HTTP status codes (word-bounded numeric code)
  // and unmatched dotted config keys (all dot-separated segments present).
  for (let i = 0; i < tokenEntries.length; i++) {
    if (foundIndices.has(i)) continue;
    const entry = tokenEntries[i];

    if (entry.kind === 'http-status' && Array.isArray(entry.alternates)) {
      for (const code of entry.alternates) {
        const q = runRgSingleExists(code, { wordRegexp: true });
        if (!q.ok) return { ok: false, error: 'rg status check failed' };
        if (q.found) {
          foundIndices.add(i);
          break;
        }
      }
    } else if (Array.isArray(entry.dottedSegments) && entry.dottedSegments.length >= 2) {
      let allPresent = true;
      for (const seg of entry.dottedSegments) {
        const q = runRgSingleExists(seg);
        if (!q.ok) return { ok: false, error: 'rg segment check failed' };
        if (!q.found) {
          allPresent = false;
          break;
        }
      }
      if (allPresent) foundIndices.add(i);
    }
  }

  return {
    ok: true,
    engine: 'rg',
    foundIndices,
    sourceFilesScanned: sourceFilesCount,
  };
}

/**
 * Extracts Markdown links `[text](target)` outside fenced code blocks.
 */
function extractMarkdownLinks(content) {
  const links = [];
  const lines = String(content || '').replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n');
  let inFence = false;
  let fenceMarker = '';

  for (let idx = 0; idx < lines.length; idx++) {
    const line = lines[idx];
    const fenceMatch = line.match(/^\s*(`{3,}|~{3,})/);
    if (fenceMatch) {
      if (!inFence) {
        inFence = true;
        fenceMarker = fenceMatch[1][0];
      } else if (fenceMatch[1][0] === fenceMarker) {
        inFence = false;
        fenceMarker = '';
      }
      continue;
    }
    if (inFence) continue;

    // Strip inline code spans so example links inside backticks are ignored
    const cleanedLine = line.replace(/`[^`\n]+`/g, '');
    const linkRe = /!?\[[^\]\[\r\n]{0,512}\]\([ \t]{0,8}([^()\s\r\n]{1,2048})(?:[ \t]{1,8}"[^"\r\n]{0,256}")?[ \t]{0,8}\)/g;
    let m;
    while ((m = linkRe.exec(cleanedLine)) !== null) {
      const rawTarget = m[1].replace(/^<|>$/g, '').trim();
      if (!rawTarget) continue;
      links.push({ target: rawTarget, line: idx + 1 });
    }
  }
  return links;
}

function slugifyMarkdownHeading(rawHeading) {
  return String(rawHeading || '')
    .replace(/`([^`]+)`/g, '$1')
    .replace(/\[([^\]\[\r\n]{1,512})\]\([^()\r\n]{1,2048}\)/g, '$1')
    .replace(/[*_~]/g, '')
    .toLowerCase()
    .trim()
    .replace(/[^\p{L}\p{N}\s-]/gu, '')
    .replace(/\s+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-|-$/g, '');
}

function extractMarkdownAnchors(content) {
  const anchors = new Set();
  const slugCounts = new Map();
  const lines = String(content || '').replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n');
  let inFence = false;
  let fenceMarker = '';

  for (const line of lines) {
    const fenceMatch = line.match(/^\s*(`{3,}|~{3,})/);
    if (fenceMatch) {
      if (!inFence) {
        inFence = true;
        fenceMarker = fenceMatch[1][0];
      } else if (fenceMatch[1][0] === fenceMarker) {
        inFence = false;
        fenceMarker = '';
      }
      continue;
    }
    if (inFence) continue;

    const headingMatch = line.match(/^\s*#{1,6}\s+(.+)$/);
    if (headingMatch) {
      const cleanedHeading = headingMatch[1].trim().replace(/(?<!#)#+$/, '').trim();
      const baseSlug = slugifyMarkdownHeading(cleanedHeading);
      if (baseSlug) {
        const count = slugCounts.get(baseSlug) || 0;
        slugCounts.set(baseSlug, count + 1);
        anchors.add(count === 0 ? baseSlug : `${baseSlug}-${count}`);
      }
    }

    const htmlAnchorRe = /<a\b[^<>\r\n]{0,512}\b(?:id|name)=["']([^"'<>\r\n]{1,128})["']/gi;
    let am;
    while ((am = htmlAnchorRe.exec(line)) !== null) {
      const id = String(am[1] || '').trim().toLowerCase();
      if (id) anchors.add(id);
    }
  }
  return anchors;
}

const HISTORICAL_VERSION_LINE_RE =
  /\b(?:changelog|migrating\s+from|upgrad(?:e|ing)\s+from|since\s+v?\d|deprecated\s+in|removed\s+in|introduced\s+in|previous\s+version|older\s+version|prior\s+version|legacy\s+version|node(?:\.js)?\s*(?:>=|v?\d)|python\s*\d|rust\s*\d|go\s*\d|java\s*\d)\b/i;

function readPackageVersionMeta(resolvedRoot) {
  const pkgPath = path.join(resolvedRoot, 'package.json');
  try {
    const st = assertNotSymlinkIfExists(pkgPath, 'package.json');
    if (!st || !st.isFile()) return null;
    const raw = readRegularFileBounded(pkgPath, {
      maxBytes: 256 * 1024,
      baseDir: resolvedRoot,
      label: 'package.json',
    });
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
    const version = typeof parsed.version === 'string' ? parsed.version.trim() : '';
    if (!/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(version)) return null;
    const name = typeof parsed.name === 'string' ? parsed.name.trim() : '';
    return { version, name };
  } catch {
    return null;
  }
}

/**
 * Scans KB docs for explicit current/latest/package version claims that disagree
 * with `package.json` `version` while skipping historical changelog/migration lines.
 */
function scanVersionSkew(kbDocs, resolvedRoot) {
  const pkg = readPackageVersionMeta(resolvedRoot);
  if (!pkg) return [];
  const findings = [];
  const seen = new Set();
  const escapedPkgName = pkg.name
    ? pkg.name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    : null;
  const pkgInstallRe = escapedPkgName
    ? new RegExp(`(?<![A-Za-z0-9_@/-])${escapedPkgName}@v?(\\d+\\.\\d+\\.\\d+(?:-[0-9A-Za-z.-]+)?)\\b`, 'gi')
    : null;

  for (const doc of kbDocs) {
    const lines = String(doc.content || '').replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n');
    let inFence = false;
    let fenceMarker = '';
    for (let idx = 0; idx < lines.length; idx++) {
      const line = lines[idx];
      const lineNum = idx + 1;
      const fenceMatch = line.match(/^\s*(`{3,}|~{3,})/);
      if (fenceMatch) {
        if (!inFence) {
          inFence = true;
          fenceMarker = fenceMatch[1][0];
        } else if (fenceMatch[1][0] === fenceMarker) {
          inFence = false;
          fenceMarker = '';
        }
        continue;
      }

      if (HISTORICAL_VERSION_LINE_RE.test(line)) continue;

      const recordHit = (foundVersion, context) => {
        if (!foundVersion || foundVersion === pkg.version) return;
        const key = `${doc.relPath}:${lineNum}:${foundVersion}`;
        if (seen.has(key)) return;
        seen.add(key);
        findings.push({
          file: doc.relPath,
          line: lineNum,
          foundVersion,
          expectedVersion: pkg.version,
          context: sanitizeText(context, 100),
        });
      };

      const explicitRe =
        /\b(?:current|latest|active|installed|package|release)\s+version\s*(?:is|:|=)?\s*`?v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)`?\b/gi;
      let m;
      while ((m = explicitRe.exec(line)) !== null) {
        recordHit(m[1], m[0]);
      }

      if (!inFence) {
        const headerVerMatch = line.match(
          /^\s*(?:version|release)\s*:\s*["'`]?v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)["'`]?\s*$/i
        );
        if (headerVerMatch) {
          recordHit(headerVerMatch[1], line.trim());
        }
      }

      if (pkgInstallRe) {
        pkgInstallRe.lastIndex = 0;
        while ((m = pkgInstallRe.exec(line)) !== null) {
          recordHit(m[1], m[0]);
        }
        pkgInstallRe.lastIndex = 0;
      }
    }
  }
  return findings;
}

/**
 * Deterministic local relative-link and Markdown heading anchor verifier (zero network I/O).
 */
function runLocalLinkCheck(kbDocs, resolvedRoot, enclave) {
  const brokenLinks = [];
  let remoteLinksSkipped = 0;
  const anchorCache = new Map();

  const getFileAnchors = (absPath, preloadedContent = null) => {
    if (anchorCache.has(absPath)) return anchorCache.get(absPath);
    let text = preloadedContent;
    if (text === null) {
      try {
        text = readRegularFileBounded(absPath, {
          maxBytes: MAX_KB_FILE_BYTES,
          baseDir: resolvedRoot,
          label: 'link target markdown',
        });
      } catch {
        anchorCache.set(absPath, null);
        return null;
      }
    }
    const set = extractMarkdownAnchors(text);
    anchorCache.set(absPath, set);
    return set;
  };

  for (const doc of kbDocs) {
    anchorCache.set(doc.absPath, extractMarkdownAnchors(doc.content));
  }

  for (const doc of kbDocs) {
    const links = extractMarkdownLinks(doc.content);
    for (const link of links) {
      const target = link.target;
      if (/^https?:\/\//i.test(target)) {
        remoteLinksSkipped += 1;
        continue;
      }
      if (/^(?:mailto:|tel:|javascript:|data:)/i.test(target)) {
        continue;
      }

      const hashIdx = target.indexOf('#');
      const rawFragment = hashIdx >= 0 ? target.slice(hashIdx + 1).trim() : '';
      const pathPart = (hashIdx >= 0 ? target.slice(0, hashIdx) : target).split('?')[0];

      // Same-file Markdown heading anchor link (`#section-slug`)
      if (!pathPart && rawFragment) {
        let decodedAnchor = rawFragment;
        try {
          decodedAnchor = decodeURIComponent(rawFragment);
        } catch {
          // keep raw fragment
        }
        const normalizedAnchor = decodedAnchor.toLowerCase();
        const selfAnchors = getFileAnchors(doc.absPath, doc.content);
        if (selfAnchors && !selfAnchors.has(normalizedAnchor)) {
          brokenLinks.push({
            file: doc.relPath,
            line: link.line,
            target: `#${rawFragment}`,
            status: 'stale-anchor',
            detail: `Heading anchor "#${rawFragment}" not found in ${doc.relPath}`,
          });
        }
        continue;
      }
      if (!pathPart) continue;

      const baseDir = path.dirname(doc.absPath);
      const candidate = path.resolve(baseDir, pathPart);
      if (!isPathWithin(resolvedRoot, candidate)) {
        brokenLinks.push({
          file: doc.relPath,
          line: link.line,
          target: pathPart,
          status: 'outside-root',
          detail: 'Relative link escapes repository root',
        });
        continue;
      }
      try {
        const st = assertNotSymlinkIfExists(candidate, 'link target');
        if (!st) {
          brokenLinks.push({
            file: doc.relPath,
            line: link.line,
            target: pathPart,
            status: 'missing',
            detail: 'Local target does not exist',
          });
        } else if (rawFragment && st.isFile() && KB_EXTENSIONS.has(path.extname(candidate).toLowerCase())) {
          let decodedAnchor = rawFragment;
          try {
            decodedAnchor = decodeURIComponent(rawFragment);
          } catch {
            // keep raw fragment
          }
          const targetAnchors = getFileAnchors(candidate);
          if (targetAnchors && !targetAnchors.has(decodedAnchor.toLowerCase())) {
            brokenLinks.push({
              file: doc.relPath,
              line: link.line,
              target: `${pathPart}#${rawFragment}`,
              status: 'stale-anchor',
              detail: `Heading anchor "#${rawFragment}" not found in ${toPosixRel(resolvedRoot, candidate)}`,
            });
          }
        }
      } catch (err) {
        brokenLinks.push({
          file: doc.relPath,
          line: link.line,
          target: pathPart,
          status: 'unsafe-target',
          detail: String(err && err.message ? err.message : err).slice(0, 120),
        });
      }
    }
  }

  return {
    brokenLinks,
    remoteLinksSkipped,
    enclaveSkippedRemoteLinks: enclave ? remoteLinksSkipped : 0,
  };
}

/**
 * Runs optional `lychee` link check (`shell: false`, scrubbed env) when `--check-links`
 * is passed. Strictly forces `--offline` and refuses remote URL fetches in `--enclave` mode.
 */
function runLinkCheck(kbDocs, options) {
  const {
    checkLinks,
    enclave,
    offline,
    resolvedRoot,
    env,
    spawnFn,
    findExecutableFn,
  } = options;

  if (!checkLinks) {
    return {
      engine: 'none',
      brokenLinks: [],
      enclaveSkippedRemoteLinks: 0,
      warnings: [],
    };
  }

  const warnings = [];
  if (kbDocs.length === 0) {
    return {
      engine: 'none',
      brokenLinks: [],
      enclaveSkippedRemoteLinks: 0,
      warnings,
    };
  }

  // Count remote links so enclave mode explicitly reports refused/skipped remote URLs.
  let remoteLinkCount = 0;
  for (const doc of kbDocs) {
    for (const link of extractMarkdownLinks(doc.content)) {
      if (/^https?:\/\//i.test(link.target)) {
        remoteLinkCount += 1;
      }
    }
  }

  if (enclave && remoteLinkCount > 0) {
    warnings.push({
      kind: 'enclave-remote-links-refused',
      detail: `Skipped ${remoteLinkCount} remote URL(s) under --enclave mode (offline-only link verification).`,
    });
  }

  const lycheePath = findExecutableFn('lychee', env);
  if (!lycheePath) {
    const localRes = runLocalLinkCheck(kbDocs, resolvedRoot, enclave);
    warnings.push({
      kind: 'lychee-not-installed',
      detail: 'lychee not found; verified local relative links using deterministic Node fallback.',
    });
    return {
      engine: 'local-fallback',
      brokenLinks: localRes.brokenLinks,
      enclaveSkippedRemoteLinks: enclave ? remoteLinkCount : 0,
      warnings,
    };
  }

  const cleanEnv = scrubChildEnv(env);
  const forceOffline = Boolean(enclave || offline);
  const args = ['--format', 'json', '--no-progress'];
  if (forceOffline) {
    args.push('--offline');
  }
  args.push('--', ...kbDocs.map((d) => d.absPath));

  const inv = resolveWindowsSafeInvocation(lycheePath, args, cleanEnv);
  const res = spawnFn(inv.binary, inv.args, {
    cwd: resolvedRoot,
    env: cleanEnv,
    encoding: 'utf8',
    timeout: 30000,
    maxBuffer: 8 * 1024 * 1024,
    shell: false,
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  if (res.error) {
    const localRes = runLocalLinkCheck(kbDocs, resolvedRoot, enclave);
    warnings.push({
      kind: 'lychee-exec-failed',
      detail: `lychee invocation failed (${String(res.error.message || res.error).slice(0, 120)}); fell back to local link check.`,
    });
    return {
      engine: 'local-fallback',
      brokenLinks: localRes.brokenLinks,
      enclaveSkippedRemoteLinks: enclave ? remoteLinkCount : 0,
      warnings,
    };
  }

  // Lychee exits 0 (all ok) or 2 (broken links found) and emits JSON to stdout
  const brokenLinks = [];
  try {
    const parsed = JSON.parse(String(res.stdout || '{}'));
    const failMap = parsed && typeof parsed === 'object' ? (parsed.fail_map || parsed.error_map || {}) : {};
    for (const [fileKey, entries] of Object.entries(failMap)) {
      const relFile = isPathWithin(resolvedRoot, path.resolve(resolvedRoot, fileKey))
        ? toPosixRel(resolvedRoot, path.resolve(resolvedRoot, fileKey))
        : path.basename(fileKey);
      if (!Array.isArray(entries)) continue;
      for (const item of entries) {
        const target = String((item && (item.url || item.target)) || '').slice(0, 200);
        const statusText = item && item.status
          ? (typeof item.status === 'string' ? item.status : String(item.status.code || item.status.text || 'failed'))
          : 'failed';
        const detail = item && item.status && typeof item.status === 'object' && item.status.details
          ? String(item.status.details).slice(0, 140)
          : String(statusText).slice(0, 140);
        brokenLinks.push({
          file: relFile,
          target,
          status: statusText,
          detail,
        });
      }
    }
  } catch {
    const localRes = runLocalLinkCheck(kbDocs, resolvedRoot, enclave);
    warnings.push({
      kind: 'lychee-parse-fallback',
      detail: 'Could not parse lychee JSON output; fell back to deterministic local link check.',
    });
    return {
      engine: 'local-fallback',
      brokenLinks: localRes.brokenLinks,
      enclaveSkippedRemoteLinks: enclave ? remoteLinkCount : 0,
      warnings,
    };
  }

  return {
    engine: forceOffline ? 'lychee-offline' : 'lychee',
    brokenLinks,
    enclaveSkippedRemoteLinks: enclave ? remoteLinkCount : 0,
    warnings,
  };
}

function countSyllables(word) {
  const clean = String(word || '').toLowerCase().replace(/[^a-z]/g, '');
  if (!clean) return 0;
  if (clean.length <= 3) return 1;
  const trimmed = clean.replace(/(?:[^laeiouy]es|ed|[^laeiouy]e)$/, '').replace(/^y/, '');
  const groups = trimmed.match(/[aeiouy]{1,2}/g);
  return Math.max(1, groups ? groups.length : 1);
}

/**
 * Built-in deterministic readability & corporate-slop fallback when Crew Foundry CLI is absent.
 */
function runLocalReadabilitySlopLint(kbDocs) {
  let totalWords = 0;
  let totalSentences = 0;
  let totalSyllables = 0;
  const slopHits = [];

  for (const doc of kbDocs) {
    const text = String(doc.content || '')
      .replace(/```[\s\S]{0,65536}?```/g, ' ')
      .replace(/`[^`\n]+`/g, ' ')
      .replace(/\[([^\]\[\r\n]{1,512})\]\([^()\r\n]{1,2048}\)/g, '$1');

    for (const rule of SLOP_PHRASES) {
      rule.re.lastIndex = 0;
      let m;
      while ((m = rule.re.exec(text)) !== null) {
        slopHits.push({
          file: doc.relPath,
          rule: rule.id,
          match: m[0],
        });
      }
      rule.re.lastIndex = 0;
    }

    const sentences = text
      .split(/(?<![.!?])[.!?]+(?:\s+|$)/)
      .map((s) => s.trim())
      .filter((s) => /[A-Za-z]/.test(s));
    const words = text.match(/\b[A-Za-z][A-Za-z'-]*\b/g) || [];
    totalSentences += sentences.length;
    totalWords += words.length;
    for (const w of words) {
      totalSyllables += countSyllables(w);
    }
  }

  let fkGrade = 0;
  if (totalWords > 0 && totalSentences > 0) {
    const rawGrade = 0.39 * (totalWords / totalSentences) + 11.8 * (totalSyllables / totalWords) - 15.59;
    fkGrade = Math.max(0, Math.round(rawGrade * 10) / 10);
  }

  return {
    foundryUsed: false,
    fkGrade,
    slopHitsCount: slopHits.length,
    slopHits: slopHits.slice(0, 20),
  };
}

/**
 * Optionally invokes `crew tool run copy_readability_slop_lint` (`shell: false`, scrubbed env)
 * when `crew` CLI is present, with seamless local deterministic fallback.
 */
function runReadabilitySlopLint(kbDocs, options) {
  const { env, spawnFn, findExecutableFn, useFoundry = true, enclave = false, resolvedRoot } = options;
  if (kbDocs.length === 0) {
    return { foundryUsed: false, fkGrade: 0, slopHitsCount: 0, slopHits: [] };
  }

  const crewPath = useFoundry && !enclave ? findExecutableFn('crew', env) : null;
  if (crewPath) {
    const cleanEnv = scrubChildEnv(env);
    let combined = '';
    for (const doc of kbDocs) {
      const scrubbedContent = scrubUntrustedBody(String(doc.content || ''));
      const next = `\n--- ${doc.relPath} ---\n${scrubbedContent}\n`;
      if (Buffer.byteLength(combined + next, 'utf8') > MAX_FOUNDRY_INPUT_BYTES) break;
      combined += next;
    }
    const args = ['tool', 'run', 'copy_readability_slop_lint', '--json'];
    const inv = resolveWindowsSafeInvocation(crewPath, args, cleanEnv);
    const res = spawnFn(inv.binary, inv.args, {
      cwd: resolvedRoot,
      env: cleanEnv,
      input: combined,
      encoding: 'utf8',
      timeout: 10000,
      maxBuffer: 2 * 1024 * 1024,
      shell: false,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    if (!res.error && res.status === 0 && res.stdout) {
      try {
        const parsed = JSON.parse(String(res.stdout).trim());
        if (parsed && typeof parsed === 'object') {
          const fk = Number(parsed.fkGrade ?? parsed.grade ?? parsed.fleschKincaidGrade ?? 0);
          const rawHits = Array.isArray(parsed.slopHits || parsed.findings)
            ? (parsed.slopHits || parsed.findings).slice(0, 20)
            : [];
          const hits = rawHits.map((h) => {
            if (h && typeof h === 'object' && !Array.isArray(h)) {
              return {
                ...(h.file ? { file: sanitizeText(String(h.file), 120) } : {}),
                rule: sanitizeText(String(h.rule || h.id || 'foundry-copy-lint'), 64) || 'foundry-copy-lint',
                match: sanitizeText(String(h.match || h.phrase || h.message || ''), 120),
              };
            }
            return { rule: 'foundry-copy-lint', match: sanitizeText(String(h || ''), 120) };
          });
          return {
            foundryUsed: true,
            fkGrade: Number.isFinite(fk) ? Math.round(fk * 10) / 10 : 0,
            slopHitsCount: Number(parsed.slopHitsCount ?? hits.length) || 0,
            slopHits: hits,
          };
        }
      } catch {
        // Fall through to deterministic local fallback
      }
    }
  }

  return runLocalReadabilitySlopLint(kbDocs);
}

function toToonKbDriftPayload(payload) {
  const joinFiles = (files) => (Array.isArray(files) ? files.join(' ') : '');
  return {
    ok: Boolean(payload.ok),
    summary: payload.summary || {},
    driftedFlags: Array.isArray(payload.driftedFlags)
      ? payload.driftedFlags.map((x) => ({
          token: x.token || '',
          files: joinFiles(x.files),
          line: Number(x.line) || 0,
        }))
      : [],
    missingErrors: Array.isArray(payload.missingErrors)
      ? payload.missingErrors.map((x) => ({
          token: x.token || '',
          kind: x.kind || '',
          files: joinFiles(x.files),
          line: Number(x.line) || 0,
        }))
      : [],
    staleLabels: Array.isArray(payload.staleLabels)
      ? payload.staleLabels.map((x) => ({
          token: x.token || '',
          kind: x.kind || '',
          files: joinFiles(x.files),
          line: Number(x.line) || 0,
        }))
      : [],
    falseCertHits: Array.isArray(payload.falseCertHits)
      ? payload.falseCertHits.map((x) => ({
          file: x.file || '',
          line: Number(x.line) || 0,
          match: x.match || '',
          guidance: x.guidance || '',
        }))
      : [],
    brokenLinks: Array.isArray(payload.brokenLinks)
      ? payload.brokenLinks.map((x) => ({
          file: x.file || '',
          line: Number(x.line) || 0,
          target: x.target || '',
          status: x.status || '',
          detail: x.detail || '',
        }))
      : [],
    versionSkew: Array.isArray(payload.versionSkew)
      ? payload.versionSkew.map((x) => ({
          file: x.file || '',
          line: Number(x.line) || 0,
          foundVersion: x.foundVersion || '',
          expectedVersion: x.expectedVersion || '',
          context: x.context || '',
        }))
      : [],
    fullReportPath: payload.fullReportPath || null,
    truncated: Boolean(payload.truncated),
  };
}

/**
 * Enforces the hard `<= 8192` UTF-8 byte ceiling on compact KB-drift JSON output.
 * Trims detail arrays evenly from the largest bucket first so no single category starves others.
 */
function enforceKbDriftByteCap(payload, maxBytes = MAX_JSON_OUTPUT_BYTES) {
  const cap = Math.max(
    MIN_OUTPUT_BYTES,
    Math.min(MAX_JSON_OUTPUT_BYTES, Math.floor(Number(maxBytes) || MAX_JSON_OUTPUT_BYTES))
  );

  const out = {
    ...payload,
    summary: payload.summary ? { ...payload.summary } : {},
    driftedFlags: Array.isArray(payload.driftedFlags) ? payload.driftedFlags.slice() : [],
    missingErrors: Array.isArray(payload.missingErrors) ? payload.missingErrors.slice() : [],
    staleLabels: Array.isArray(payload.staleLabels) ? payload.staleLabels.slice() : [],
    falseCertHits: Array.isArray(payload.falseCertHits) ? payload.falseCertHits.slice() : [],
    brokenLinks: Array.isArray(payload.brokenLinks) ? payload.brokenLinks.slice() : [],
    versionSkew: Array.isArray(payload.versionSkew) ? payload.versionSkew.slice() : [],
  };

  const measure = () => Buffer.byteLength(JSON.stringify(out), 'utf8');
  if (measure() <= cap) {
    return out;
  }

  const listKeys = ['driftedFlags', 'missingErrors', 'staleLabels', 'falseCertHits', 'brokenLinks', 'versionSkew'];

  // First shrink long per-item `files` arrays inside findings if present
  let shrankFiles = false;
  for (const key of listKeys) {
    out[key] = out[key].map((item) => {
      if (item && typeof item === 'object' && Array.isArray(item.files) && item.files.length > 3) {
        shrankFiles = true;
        return { ...item, files: item.files.slice(0, 3) };
      }
      return item;
    });
  }
  if (shrankFiles) {
    out.truncated = true;
  }
  if (measure() <= cap) {
    return out;
  }

  // Trim evenly across detail arrays via O(log N) binary search on uniform cap
  const origLists = listKeys.map((key) => out[key]);
  const maxListLen = Math.max(0, ...origLists.map((arr) => arr.length));
  if (maxListLen > 0) {
    out.truncated = true;
    const applyUniformCap = (limit) => {
      for (let i = 0; i < listKeys.length; i++) {
        out[listKeys[i]] = origLists[i].slice(0, limit);
      }
    };
    let lo = 0;
    let hi = maxListLen;
    while (lo < hi) {
      const mid = Math.ceil((lo + hi) / 2);
      applyUniformCap(mid);
      if (measure() <= cap) {
        lo = mid;
      } else {
        hi = mid - 1;
      }
    }
    applyUniformCap(lo);
    if (lo < maxListLen && measure() <= cap) {
      for (let i = 0; i < listKeys.length; i++) {
        if (origLists[i].length > lo) {
          out[listKeys[i]] = origLists[i].slice(0, lo + 1);
          if (measure() > cap) {
            out[listKeys[i]] = origLists[i].slice(0, lo);
          }
        }
      }
    }
  }

  if (measure() <= cap) {
    return out;
  }

  // Drop optional summary lists if still over cap
  for (const optKey of ['kbPathsResolved', 'missingKbPaths', 'warnings', 'readability']) {
    if (out.summary && Object.prototype.hasOwnProperty.call(out.summary, optKey)) {
      delete out.summary[optKey];
      out.truncated = true;
      if (measure() <= cap) return out;
    }
  }

  // Ultimate guaranteed <= cap fallback (UTF-8 byte-safe path truncation)
  const minimal = {
    ok: Boolean(out.ok),
    summary: {
      kbFilesScanned: Number(out.summary.kbFilesScanned) || 0,
      sourceFilesScanned: Number(out.summary.sourceFilesScanned) || 0,
      driftedFlagsCount: Number(out.summary.driftedFlagsCount) || 0,
      missingErrorsCount: Number(out.summary.missingErrorsCount) || 0,
      staleLabelsCount: Number(out.summary.staleLabelsCount) || 0,
      falseCertHitsCount: Number(out.summary.falseCertHitsCount) || 0,
      brokenLinksCount: Number(out.summary.brokenLinksCount) || 0,
      versionSkewCount: Number(out.summary.versionSkewCount) || 0,
      clean: Boolean(out.summary.clean),
    },
    driftedFlags: [],
    missingErrors: [],
    staleLabels: [],
    falseCertHits: [],
    brokenLinks: [],
    versionSkew: [],
    fullReportPath: out.fullReportPath ? truncateUtf8(String(out.fullReportPath), 120) : null,
    truncated: true,
  };
  if (Buffer.byteLength(JSON.stringify(minimal), 'utf8') <= cap) {
    return minimal;
  }
  minimal.fullReportPath = null;
  if (Buffer.byteLength(JSON.stringify(minimal), 'utf8') <= cap) {
    return minimal;
  }
  return {
    ok: Boolean(out.ok),
    summary: { clean: Boolean(out.summary.clean) },
    driftedFlags: [],
    missingErrors: [],
    staleLabels: [],
    falseCertHits: [],
    brokenLinks: [],
    versionSkew: [],
    fullReportPath: null,
    truncated: true,
  };
}

/**
 * Runs a full KB-vs-Code drift verification pass and returns a compact `<= 8 KiB`
 * report while writing the full unbounded details to `.local/kb-drift-report.json`
 * or `options.out`.
 */
function runKbDrift(options = {}) {
  const env = options.env || process.env;
  const spawnFn = options.spawnFn || spawnSync;
  const findExecutableFn = options.findExecutableFn || findExecutable;
  const checkLinks = Boolean(options.checkLinks);
  const offline = Boolean(options.offline);
  const preferPureNode = Boolean(options.preferPureNode || options.noRg);
  const maxBytes = options.maxBytes || MAX_JSON_OUTPUT_BYTES;
  const timeoutMs =
    Number.isFinite(Number(options.timeoutMs)) && Number(options.timeoutMs) > 0
      ? Math.floor(Number(options.timeoutMs))
      : DEFAULT_SCAN_TIMEOUT_MS;
  const deadlineMs = Date.now() + timeoutMs;

  const kbResolution = resolveKbFiles({
    root: options.root,
    kbPaths: options.kbPaths,
    env,
    maxDepth: options.maxDepth,
    deadlineMs,
  });
  const resolvedRoot = kbResolution.root;
  const storeCfg = readStore(resolvedRoot, env);
  const complianceCompartment = String((storeCfg && storeCfg.complianceCompartment) || 'commercial').toLowerCase();
  const enclave = isEnclaveMode(options, env) || REGULATED_COMPARTMENTS.includes(complianceCompartment);
  const srcResolution = resolveSourceRoots(resolvedRoot, options.src);

  const warnings = kbResolution.warnings.slice();
  for (const missingSrc of srcResolution.missingSrcPaths) {
    warnings.push({ kind: 'missing-src-path', path: missingSrc });
  }

  const kbDocs = [];
  const buckets = {
    flags: new Map(),
    errors: new Map(),
    labels: new Map(),
  };
  const falseCertHits = [];

  for (const absPath of kbResolution.kbFiles) {
    const relPath = toPosixRel(resolvedRoot, absPath);
    const content = readRegularFileBounded(absPath, {
      maxBytes: MAX_KB_FILE_BYTES,
      baseDir: resolvedRoot,
      label: 'KB document',
    });
    kbDocs.push({ absPath, relPath, content });
    extractKbTokensFromContent(content, relPath, buckets);
    const certHits = scanFalseCertClaims(content, relPath);
    for (const hit of certHits) {
      falseCertHits.push(hit);
    }
  }

  const allTokens = [
    ...Array.from(buckets.flags.values()),
    ...Array.from(buckets.errors.values()),
    ...Array.from(buckets.labels.values()),
  ];

  // Deterministic ordering
  allTokens.sort((a, b) => a.token.localeCompare(b.token));

  const srcCollection = collectSourceFiles(
    resolvedRoot,
    srcResolution.roots,
    kbResolution.resolvedKbRoots,
    srcResolution.explicit,
    { maxDepth: options.maxDepth, deadlineMs }
  );
  if (srcCollection.capped) {
    warnings.push({
      kind: 'source-file-cap-reached',
      detail: `Capped source file scan at ${MAX_SRC_FILES} files`,
    });
  }
  if (srcCollection.timedOut) {
    warnings.push({
      kind: 'source-scan-timeout',
      detail: `Source file discovery reached ${timeoutMs}ms wall-clock deadline`,
    });
  }

  let verifyResult;
  if (allTokens.length === 0) {
    verifyResult = {
      engine: preferPureNode ? 'node-fallback' : (findExecutableFn('rg', env) ? 'rg' : 'node-fallback'),
      foundIndices: new Set(),
      sourceFilesScanned: srcCollection.files.length,
    };
  } else {
    const rgPath = preferPureNode ? null : findExecutableFn('rg', env);
    if (rgPath && srcResolution.roots.length > 0) {
      const rgRes = verifyTokensWithRg(allTokens, {
        rgPath,
        resolvedRoot,
        sourceRoots: srcResolution.roots,
        resolvedKbRoots: kbResolution.resolvedKbRoots,
        explicitSrc: srcResolution.explicit,
        sourceFilesCount: srcCollection.files.length,
        env,
        spawnFn,
      });
      if (rgRes.ok) {
        verifyResult = rgRes;
      } else {
        warnings.push({
          kind: 'rg-fallback',
          detail: `rg failed (${rgRes.error}); fell back to pure-Node scanner`,
        });
        verifyResult = verifyTokensPureNode(allTokens, srcCollection.files, resolvedRoot, {
          deadlineMs,
          maxTotalBytes: options.maxTotalBytes,
        });
      }
    } else {
      verifyResult = verifyTokensPureNode(allTokens, srcCollection.files, resolvedRoot, {
        deadlineMs,
        maxTotalBytes: options.maxTotalBytes,
      });
    }
  }
  if (verifyResult.timedOut) {
    warnings.push({
      kind: 'verify-scan-timeout',
      detail: `Token verification reached ${timeoutMs}ms wall-clock deadline`,
    });
  }
  if (verifyResult.byteCapReached) {
    warnings.push({
      kind: 'source-byte-cap-reached',
      detail: `Token verification reached total source byte cap`,
    });
  }

  const driftedFlags = [];
  const missingErrors = [];
  const staleLabels = [];

  for (let i = 0; i < allTokens.length; i++) {
    if (verifyResult.foundIndices.has(i)) continue;
    const entry = allTokens[i];
    if (entry.category === 'flag') {
      driftedFlags.push({
        token: entry.token,
        files: entry.files,
        line: entry.line,
      });
    } else if (entry.category === 'error') {
      missingErrors.push({
        token: entry.token,
        kind: entry.kind,
        files: entry.files,
        line: entry.line,
      });
    } else {
      staleLabels.push({
        token: entry.token,
        kind: entry.kind,
        files: entry.files,
        line: entry.line,
      });
    }
  }

  const linkRes = runLinkCheck(kbDocs, {
    checkLinks,
    enclave,
    offline,
    resolvedRoot,
    env,
    spawnFn,
    findExecutableFn,
  });
  for (const w of linkRes.warnings) {
    warnings.push(w);
  }

  const readabilityRes = runReadabilitySlopLint(kbDocs, {
    env,
    spawnFn,
    findExecutableFn,
    useFoundry: options.useFoundry !== false,
    enclave,
    resolvedRoot,
  });

  const versionSkew = scanVersionSkew(kbDocs, resolvedRoot);

  const clean =
    driftedFlags.length === 0 &&
    missingErrors.length === 0 &&
    staleLabels.length === 0 &&
    falseCertHits.length === 0 &&
    linkRes.brokenLinks.length === 0 &&
    versionSkew.length === 0;

  let fullReportPath = null;
  if (options.writeReport !== false) {
    let resolvedOut;
    if (options.out) {
      resolvedOut = assertSafeEngineOutputPath(options.out, resolvedRoot, {
        env,
        flagName: '--out',
        label: 'output path',
        invalidCode: 'KB_DRIFT_INVALID_OUT',
        protectedCode: 'ENGINE_PROTECTED_OUT',
      });
    } else {
      resolvedOut = assertPathWithinRoot(resolvedRoot, DEFAULT_REPORT_REL_PATH, 'report path');
    }

    const fullReport = {
      ok: true,
      generatedAt: new Date().toISOString(),
      summary: {
        kbPathsSource: kbResolution.kbPathsSource,
        kbPathsResolved: kbResolution.resolvedKbRoots.map((p) => toPosixRel(resolvedRoot, p)),
        missingKbPaths: kbResolution.missingKbPaths,
        kbFilesScanned: kbDocs.length,
        sourceFilesScanned: verifyResult.sourceFilesScanned,
        searchEngine: verifyResult.engine,
        totalExtracted: allTokens.length,
        driftedFlagsCount: driftedFlags.length,
        missingErrorsCount: missingErrors.length,
        staleLabelsCount: staleLabels.length,
        falseCertHitsCount: falseCertHits.length,
        brokenLinksCount: linkRes.brokenLinks.length,
        versionSkewCount: versionSkew.length,
        clean,
        enclave,
        checkLinks,
        linkEngine: linkRes.engine,
        enclaveSkippedRemoteLinks: linkRes.enclaveSkippedRemoteLinks,
        foundryUsed: readabilityRes.foundryUsed,
        readability: {
          fkGrade: readabilityRes.fkGrade,
          slopHitsCount: readabilityRes.slopHitsCount,
          slopHits: readabilityRes.slopHits,
        },
        warnings,
      },
      driftedFlags,
      missingErrors,
      staleLabels,
      falseCertHits,
      brokenLinks: linkRes.brokenLinks,
      versionSkew,
    };

    writeFileAtomicSafe(resolvedOut, JSON.stringify(fullReport, null, 2) + '\n', {
      mode: 0o600,
      label: 'kb-drift report',
    });

    fullReportPath = isPathWithin(resolvedRoot, resolvedOut)
      ? toPosixRel(resolvedRoot, resolvedOut)
      : resolvedOut;
  }

  const compactPayload = {
    ok: true,
    summary: {
      kbPathsSource: kbResolution.kbPathsSource,
      kbPathsResolved: kbResolution.resolvedKbRoots.map((p) => toPosixRel(resolvedRoot, p)),
      missingKbPaths: kbResolution.missingKbPaths,
      kbFilesScanned: kbDocs.length,
      sourceFilesScanned: verifyResult.sourceFilesScanned,
      searchEngine: verifyResult.engine,
      totalExtracted: allTokens.length,
      driftedFlagsCount: driftedFlags.length,
      missingErrorsCount: missingErrors.length,
      staleLabelsCount: staleLabels.length,
      falseCertHitsCount: falseCertHits.length,
      brokenLinksCount: linkRes.brokenLinks.length,
      versionSkewCount: versionSkew.length,
      clean,
      enclave,
      checkLinks,
      linkEngine: linkRes.engine,
      enclaveSkippedRemoteLinks: linkRes.enclaveSkippedRemoteLinks,
      foundryUsed: readabilityRes.foundryUsed,
      readability: {
        fkGrade: readabilityRes.fkGrade,
        slopHitsCount: readabilityRes.slopHitsCount,
      },
    },
    driftedFlags,
    missingErrors,
    staleLabels,
    falseCertHits,
    brokenLinks: linkRes.brokenLinks,
    versionSkew,
    fullReportPath,
    truncated: false,
  };

  if (options.skipByteCap === true) {
    return compactPayload;
  }

  return enforceKbDriftByteCap(compactPayload, maxBytes);
}

function parseCliArgs(argv) {
  const opts = {
    root: process.cwd(),
    kbPaths: null,
    src: null,
    checkLinks: false,
    offline: false,
    enclave: undefined,
    noRg: false,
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
    if (val === undefined || val === '' || val.startsWith('--')) {
      throw new Error(`Missing value for ${flag}`);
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
    } else if (arg === '--check-links') {
      opts.checkLinks = true;
    } else if (arg === '--offline') {
      opts.offline = true;
    } else if (arg === '--enclave') {
      opts.enclave = true;
    } else if (arg === '--no-rg') {
      opts.noRg = true;
    } else if (arg === '--root') {
      opts.root = requireValue(arg, i);
      i += 1;
    } else if (arg.startsWith('--root=')) {
      opts.root = arg.slice('--root='.length);
      if (!opts.root) throw new Error('Missing value for --root');
    } else if (arg === '--kb-paths') {
      opts.kbPaths = requireValue(arg, i);
      i += 1;
    } else if (arg.startsWith('--kb-paths=')) {
      opts.kbPaths = arg.slice('--kb-paths='.length);
      if (!opts.kbPaths) throw new Error('Missing value for --kb-paths');
    } else if (arg === '--src') {
      opts.src = requireValue(arg, i);
      i += 1;
    } else if (arg.startsWith('--src=')) {
      opts.src = arg.slice('--src='.length);
      if (!opts.src) throw new Error('Missing value for --src');
    } else if (arg === '--out') {
      opts.out = requireValue(arg, i);
      i += 1;
    } else if (arg.startsWith('--out=')) {
      opts.out = arg.slice('--out='.length);
      if (!opts.out) throw new Error('Missing value for --out');
    } else if (arg === '--max-bytes') {
      const raw = requireValue(arg, i);
      const parsed = Number(raw);
      if (!Number.isFinite(parsed) || parsed < MIN_OUTPUT_BYTES || parsed > MAX_JSON_OUTPUT_BYTES) {
        throw new Error(`Invalid --max-bytes: expected ${MIN_OUTPUT_BYTES}..${MAX_JSON_OUTPUT_BYTES}`);
      }
      opts.maxBytes = Math.floor(parsed);
      i += 1;
    } else if (arg.startsWith('--max-bytes=')) {
      const raw = arg.slice('--max-bytes='.length);
      const parsed = Number(raw);
      if (!Number.isFinite(parsed) || parsed < MIN_OUTPUT_BYTES || parsed > MAX_JSON_OUTPUT_BYTES) {
        throw new Error(`Invalid --max-bytes: expected ${MIN_OUTPUT_BYTES}..${MAX_JSON_OUTPUT_BYTES}`);
      }
      opts.maxBytes = Math.floor(parsed);
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }

  if (!opts.help) {
    opts.outputFormat = resolveCliOutputFormat({
      json: opts.json,
      toon: opts.toon,
      format: opts.format,
    });
    opts.json = opts.outputFormat === 'json';
    opts.toon = opts.outputFormat === 'toon';
  }

  return opts;
}

function formatHelpText() {
  return [
    'Usage: node engine/kb-drift.js [options]',
    '',
    'Options:',
    '  --root <dir>          Repository root directory (default: cwd)',
    '  --kb-paths <csv>      Comma-separated repo-relative KB paths (default: .userchamp.json kbPaths)',
    '  --src <csv>           Comma-separated repo-relative source paths to verify against',
    '  --check-links         Verify KB links via lychee (or local fallback when absent)',
    '  --offline             Local-only link check when --check-links is enabled',
    '  --enclave             Refuse all remote URL checks; enforce offline-only verification',
    '  --no-rg               Force pure-Node bounded scanner fallback instead of rg',
    '  --out <path>          Write full unbounded report JSON to <path> (default: .local/kb-drift-report.json)',
    '  --max-bytes <n>       Cap compact stdout at 512..8192 UTF-8 bytes (default: 8192)',
    '  --json                Emit compact JSON (<= 8192 UTF-8 bytes)',
    '  --format <json|toon>  Emit compact JSON or encode-only TOON (<= 8192 UTF-8 bytes)',
    '  --toon                Shorthand for --format toon',
    '  -h, --help            Show this help text',
  ].join('\n');
}

function main(argv = process.argv.slice(2)) {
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
    const result = runKbDrift(
      opts.toon
        ? { ...opts, skipByteCap: true }
        : opts.json
          ? { ...opts, maxBytes: Math.max(MIN_OUTPUT_BYTES, (opts.maxBytes || MAX_JSON_OUTPUT_BYTES) - 1) }
          : opts
    );
    if (opts.toon) {
      const effectiveMax = Math.min(MAX_TOON_OUTPUT_BYTES, opts.maxBytes || MAX_TOON_OUTPUT_BYTES) - 1;
      process.stdout.write(
        capToonPayload(toToonKbDriftPayload(result), effectiveMax, { minTabularRows: 1 }) + '\n'
      );
    } else if (opts.json) {
      process.stdout.write(JSON.stringify(result) + '\n');
    } else {
      const s = result.summary;
      process.stdout.write(
        [
          `KB Drift Check (${s.clean ? 'CLEAN' : 'DRIFT DETECTED'})`,
          `  KB files scanned:     ${s.kbFilesScanned}`,
          `  Source files scanned: ${s.sourceFilesScanned} (engine: ${s.searchEngine})`,
          `  Drifted flags:        ${s.driftedFlagsCount}`,
          `  Missing errors:       ${s.missingErrorsCount}`,
          `  Stale labels/keys:    ${s.staleLabelsCount}`,
          `  False cert hits:      ${s.falseCertHitsCount}`,
          `  Broken links:         ${s.brokenLinksCount} (engine: ${s.linkEngine})`,
          `  Full report:          ${result.fullReportPath || 'none'}`,
        ].join('\n') + '\n'
      );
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
  MAX_KB_FILES,
  MAX_KB_FILE_BYTES,
  MAX_SRC_FILES,
  MAX_SRC_FILE_BYTES,
  DEFAULT_EXCLUDED_DIRS,
  POSIX_ERROR_CODES,
  resolveKbFiles,
  resolveSourceRoots,
  extractKbTokensFromContent,
  scanFalseCertClaims,
  collectSourceFiles,
  verifyTokensPureNode,
  verifyTokensWithRg,
  extractMarkdownLinks,
  extractMarkdownAnchors,
  scanVersionSkew,
  runLocalLinkCheck,
  runLinkCheck,
  runLocalReadabilitySlopLint,
  runReadabilitySlopLint,
  toToonKbDriftPayload,
  enforceKbDriftByteCap,
  runKbDrift,
  parseCliArgs,
  truncateUtf8,
};
