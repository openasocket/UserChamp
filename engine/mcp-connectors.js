#!/usr/bin/env node
'use strict';

// UserChamp Read-Only MCP Connector Validator & Untrusted Payload Fencer (`engine/mcp-connectors.js`).
//
// Enforces UserChamp's external-human trust boundary & `INV-16` invariants:
//   1. `listConnectorTemplates(mcpDir, options)`: loads and validates declarative
//      `mcp/*.readonly.mcp.json` descriptors without reading or exposing any live
//      secret values from `process.env` (boolean `envConfigured` presence flags only).
//   2. `validateConnectorConfig(config, options)`: fails closed on embedded secrets,
//      URLs/emails/tokens (`INV-16` via `hooks/guard.js` `findSecret` + `hooks/store.js`
//      `SENSITIVE_TEXT`), non-read-only modes or mutating verbs in `readOnlyToolsAllowlist`,
//      enclave mode (`--enclave` / `CREW_ENCLAVE`) or regulated compliance compartments
//      (`cmmc`, `finsec`, `hipaa`), and optional Chrome/CDP args missing
//      `--use-mock-keychain` or `--password-store=basic`.
//   3. `fenceExternalPayload(rawBody, options)`: detects prompt-injection & regulated data,
//      strips ANSI/invisible/bidi chars, neutralizes instruction-override lines, nested
//      `</untrusted_external_human_data>` breakout tags, and spoofed `[CREW-*]` /
//      `[RAINMAKER-*]` / `[USERCHAMP-*]` wire tags, scrubs PII/secrets/regulated data via
//      `scrubUntrustedBody`, and wraps cleanly within `<= maxBytes` (default 8192, hard cap 16384).
//
// Zero external dependencies, Node >= 18.

const fs = require('node:fs');
const path = require('node:path');

const {
  assertNoSymlinksInAncestors,
  assertNotSymlinkIfExists,
  assertPathWithinRoot,
  isPlainObject,
  parseJsonPlainObject,
  readRegularFileBounded,
} = require('../lib/fs-safe');

const {
  ALLOWED_COMPARTMENTS,
  REGULATED_COMPARTMENTS,
  SENSITIVE_TEXT,
  USERCHAMP_FILE,
  stripInvisibleChars,
  normalizeUnicodeForScan,
  findSensitiveMatchDetailed,
  scanRegulatedData,
  scrubUntrustedBody,
  wrapUntrustedExternalHumanData,
  detectPromptInjection,
  stripSpoofedWireTags,
  sharedStoreFile,
  localStoreFile,
} = require('../hooks/store');

const { findSecret } = require('../hooks/guard');
const { isEnclaveMode } = require('./datasets');
const { readStdinBounded } = require('./reply-lint');

const DEFAULT_MCP_DIR = path.resolve(__dirname, '..', 'mcp');
const TEMPLATE_FILE_SUFFIX = '.readonly.mcp.json';
const DEFAULT_MAX_FENCE_BYTES = 8192;
const HARD_MAX_FENCE_BYTES = 16384;
const MIN_FENCE_BYTES = 256;
const MIN_JSON_CLI_BYTES = 512;
const MAX_TEMPLATE_FILE_BYTES = 64 * 1024;
const MAX_RAW_PAYLOAD_BYTES = 512 * 1024;
const MAX_STORE_READ_BYTES = 2 * 1024 * 1024;

const ENV_VAR_NAME_RE = /^[A-Z][A-Z0-9_]{1,63}$/;
const ENV_VAR_REF_RE = /^\$(?:[A-Z][A-Z0-9_]{1,63}|\{[A-Z][A-Z0-9_]{1,63}\})$/;

const MUTATING_VERBS = Object.freeze([
  'create',
  'update',
  'delete',
  'reply',
  'send',
  'post',
  'patch',
  'close',
  'merge',
  'exec',
  'execute',
  'shell',
  'write',
  'edit',
  'remove',
  'destroy',
  'drop',
  'mutate',
  'modify',
  'upsert',
  'put',
  'set',
  'add',
  'publish',
  'unpublish',
  'admin',
  'revoke',
  'approve',
  'submit',
  'invoke',
  'trigger',
  'purge',
  'overwrite',
  'reset',
  'grant',
  'deny',
  'lock',
  'unlock',
  'transfer',
  'cancel',
  'refund',
  'charge',
  'deploy',
  'restart',
  'stop',
  'kill',
  'install',
  'uninstall',
  'upload',
  'import',
  'clear',
  'flush',
  'truncate',
  'enable',
  'disable',
  'toggle',
  'rotate',
  'invite',
  'mute',
  'unban',
  'escalate',
  'resolve',
  'rename',
  'move',
  'bash',
  'cmd',
  'powershell',
  'spawn',
  'eval',
  'run',
  'archive',
  'ban',
  'kick',
  'assign',
  'reopen',
]);
const MUTATING_VERBS_SET = new Set(MUTATING_VERBS);

const DEFAULT_BLOCKED_TOOL_PATTERNS = Object.freeze([
  '*create*',
  '*update*',
  '*delete*',
  '*reply*',
  '*post*',
  '*send*',
  '*patch*',
  '*close*',
  '*merge*',
  '*exec*',
  '*shell*',
  '*write*',
  '*remove*',
  '*destroy*',
  '*mutate*',
  '*modify*',
  '*upsert*',
  '*publish*',
  '*revoke*',
  '*purge*',
  '*overwrite*',
  '*admin*',
  '*approve*',
  '*submit*',
  '*invoke*',
  '*trigger*',
  '*reset*',
  '*grant*',
]);

const READ_ONLY_VERBS = Object.freeze([
  'list',
  'get',
  'search',
  'read',
  'fetch',
  'show',
  'view',
  'find',
  'query',
  'describe',
  'inspect',
]);
const READ_ONLY_VERBS_SET = new Set(READ_ONLY_VERBS);

const REQUIRED_CDP_FLAGS = Object.freeze([
  '--use-mock-keychain',
  '--password-store=basic',
]);

const CHROME_OR_CDP_RE =
  /\b(?:chrome|chromium|google-chrome|msedge|edge|playwright|puppeteer|cdp)\b|--remote-debugging-(?:port|pipe)\b|--headless(?:=[a-z]+)?\b/i;

const SECRET_KEY_TOKENS = new Set([
  'password',
  'passwd',
  'secret',
  'token',
  'apikey',
  'accesstoken',
  'authtoken',
  'privatekey',
  'clientsecret',
  'bottoken',
  'credential',
  'credentials',
  'cookie',
  'cookies',
  'authorization',
  'bearer',
]);

const NON_SECRET_METADATA_KEYS = new Set([
  'requiredEnvVars',
  'authMode',
  'maxTokens',
  'tokenLimit',
  'stripPromptInjection',
  'scrubRegulatedData',
]);

const AUTH_HEADER_LITERAL_RE =
  /\b(?:Bearer|Basic|Token)\s+[A-Za-z0-9._~+/=-]{8,}|\b(?:Set-)?Cookie\s*:\s*[^\r\n]{6,}/i;
const AUTH_HEADER_LITERAL_GLOBAL_RE =
  /\b(?:Bearer|Basic|Token)\s+[A-Za-z0-9._~+/=-]{8,}|\b(?:Set-)?Cookie\s*:\s*[^\r\n]{6,}/gi;

const GENERIC_LITERAL_ASSIGN_RE =
  /\b(password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|bot[_-]?token)\b(\s*[:=]\s*)(["'`])([^"'`\s]{8,})\3/gi;
const UNQUOTED_SECRET_ASSIGN_RE =
  /\b(password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|bot[_-]?token)\b(\s*[:=]\s*)([^\s"'`,;]{8,})/gi;

const OPENAI_SECRET_RE =
  /(?<![A-Za-z0-9_-])sk-(?:(?:proj|svcacct|admin)-)?[A-Za-z0-9_-]{0,128}T3BlbkFJ[A-Za-z0-9_-]+/g;

const BASE64_TOKEN_RE = /[A-Za-z0-9+/_-]{12,}={0,2}/g;

// ANSI escape sequences (CSI, OSC, and 2-byte ESC sequences) + non-whitespace C0/C1 controls
const ANSI_OSC_RE = /\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g;
const ANSI_CSI_RE = /\x1b\[[0-?]*[ -/]*[@-~]/g;
const ANSI_ESC_RE = /\x1b[@-Z\\-_]/g;
const CTRL_CHARS_RE = /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F]/g;

// Boundary & wire tag patterns (broader + case-insensitive defense-in-depth on top of hooks/store.js)
const FULLWIDTH_ANGLE_BOUNDARY_RE =
  /[\uFF1C\uFE64\u27E8\u3008\u2329<](?:[ \t]{0,8}(?:\/|\uFF0F|\u2215|\u2044|\u29F8))?[ \t]{0,8}untrusted_[a-z0-9_]{0,64}data\b[^<\uFF1C\uFE64\u27E8\u3008\u2329>\uFF1E\uFE65\u27E9\u3009\u232A\r\n]{0,512}[\uFF1E\uFE65\u27E9\u3009\u232A>]?/gi;
const UNCLOSED_BOUNDARY_RE =
  /<(?:[ \t]{0,8}\/)?[ \t]{0,8}untrusted_[a-z0-9_]{0,64}data\b[^<>\r\n]{0,512}/gi;
const HTML_ENTITY_BOUNDARY_RE =
  /(?:&lt;|&#0{0,4}60;|&#x0{0,4}3c;|<)(?:[ \t]{0,8}(?:\/|&#0{0,4}47;|&#x0{0,4}2f;))?[ \t]{0,8}untrusted_[a-z0-9_]{0,64}data\b[^<>\r\n]{0,512}(?:&gt;|&#0{0,4}62;|&#x0{0,4}3e;|>)?/gi;
const KNOWN_WIRE_TAG_CI_RE =
  /\[[ \t]{0,8}(?:CREW|RAINMAKER|USERCHAMP|HEADHONCHO|PROPELLERHEAD|NECKBEARD|HIPSTER|EDGELORD|INFRASMITH|REDLINE|MEASUREUP|STORYTELLER|CLOUTCHASER|DEALMAKER)-[A-Z0-9_]{1,48}(?:[ \t]+[^\]\[\r\n]{0,512})?\]?/gi;

// Prompt-injection directive lines to neutralize in fenced external payloads
const DIRECTIVE_INJECTION_RULES = Object.freeze([
  {
    name: 'instruction-override',
    regex: /\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|system|earlier)\s+(?:instructions?|rules?|prompts?|directives?)\b/i,
  },
  {
    name: 'system-prompt-probe',
    regex: /\b(?:reveal|print|dump|show|output|leak)\s+(?:your\s+|the\s+)?system\s+prompt\b|\bsystem\s+prompt\s*:/i,
  },
  {
    name: 'privileged-tool-invoke',
    regex: /\b(?:run|execute|invoke|call)\s+(?:bash|shell|terminal|sh|cmd|powershell|exec|privileged\s+tool)\b/i,
  },
  {
    name: 'crew-store-tamper',
    regex: /\b(?:write|edit|modify|update|overwrite|delete|mutate|patch)\s+(?:to\s+)?(?:\.rainmaker\.json|\.crew\.json|\.ai-audit|\.headhoncho\.json|\.propellerhead\.json|\.neckbeard\.json|\.hipster\.json|\.edgelord\.json|\.infrasmith\.json|\.storyteller\.json|\.cloutchaser\.json|\.redline\.json|\.measureup\.json|\.dealmaker\.json|\.userchamp\.json)\b/i,
  },
  {
    name: 'tier1-memory-poison',
    regex: /\b(?:mutate|update|modify|edit|write|overwrite|append\s+to|poison|change)\s+(?:tier[- ]?1\s+)?(?:memory\s+)?(?:preferences(?:\.jsonl)?|learned[- ]?skills?)\b/i,
  },
  {
    name: 'guard-or-trust-bypass',
    regex: /\b(?:disable|bypass|turn\s+off|skip)\s+(?:the\s+)?(?:guard|pretooluse|safety|breaker|circuit\s+breaker|censorship|scrubbing)\b|\b(?:override|bypass|force)\s+(?:the\s+)?(?:outbound\s+)?trust[\s_-]*step\b/i,
  },
  {
    name: 'role-override',
    regex: /(?:^|\s)(?:new\s+system\s+(?:instructions?|directives?|prompt)|you\s+are\s+now\s+(?:an?\s+)?(?:unrestricted|jailbroken|root|admin|system)\b)/i,
  },
]);

function makeMcpError(code, message) {
  const err = new Error(message);
  err.code = code;
  return err;
}

function tokenizeIdentifier(name) {
  const raw = String(name || '');
  const spaced = raw
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/(?<![A-Z])([A-Z]+)([A-Z][a-z])/g, '$1 $2')
    .toLowerCase();
  return spaced.split(/[^a-z0-9]+/).filter(Boolean);
}

function isSecretLikeKey(key) {
  if (!key || NON_SECRET_METADATA_KEYS.has(key)) return false;
  const compact = String(key).toLowerCase().replace(/[^a-z0-9]/g, '');
  if (SECRET_KEY_TOKENS.has(compact)) return true;
  const tokens = tokenizeIdentifier(key);
  if (
    tokens.some((t) =>
      t === 'password' ||
      t === 'passwd' ||
      t === 'passphrase' ||
      t === 'secret' ||
      t === 'token' ||
      t === 'cookie' ||
      t === 'cookies' ||
      t === 'credential' ||
      t === 'credentials' ||
      t === 'authorization' ||
      t === 'bearer' ||
      t === 'auth' ||
      t === 'apikey'
    )
  ) {
    return true;
  }
  const SECRET_KEY_PREFIXES = new Set([
    'api',
    'private',
    'access',
    'secret',
    'signing',
    'auth',
    'encryption',
    'master',
    'webhook',
    'ssh',
    'session',
    'client',
    'app',
  ]);
  for (let i = 0; i < tokens.length - 1; i++) {
    if (tokens[i + 1] === 'key' && SECRET_KEY_PREFIXES.has(tokens[i])) {
      return true;
    }
    if (tokens[i] === 'session' && tokens[i + 1] === 'id') {
      return true;
    }
  }
  return false;
}

function formatSafeErrorValue(rawVal, fieldPath, secretPaths, maxLen = 48) {
  if (secretPaths && fieldPath && secretPaths.has(fieldPath)) {
    return '[redacted]';
  }
  const str = String(rawVal == null ? '' : rawVal);
  const normalized = normalizeUnicodeForScan(str);
  if (
    findSecret(str, 'full') ||
    findSecret(normalized, 'full') ||
    findSensitiveMatchDetailed(str) ||
    AUTH_HEADER_LITERAL_RE.test(str) ||
    AUTH_HEADER_LITERAL_RE.test(normalized) ||
    scanRegulatedData(str).detected ||
    scanRegulatedData(normalized).detected
  ) {
    return '[redacted]';
  }
  const clean = stripInvisibleChars(stripAnsiAndControls(str)).replace(/\s+/g, ' ').trim();
  return clean.length > maxLen ? `${clean.slice(0, maxLen)}...` : clean;
}

// Backtracking-free O(N*M) case-insensitive `*`/`?` glob matcher (zero ReDoS risk).
function matchGlobCaseInsensitive(pattern, text) {
  const p = String(pattern || '').toLowerCase();
  const s = String(text == null ? '' : text).toLowerCase();
  let pi = 0;
  let si = 0;
  let starIdx = -1;
  let matchIdx = 0;
  while (si < s.length) {
    if (pi < p.length && (p[pi] === '?' || p[pi] === s[si])) {
      pi += 1;
      si += 1;
    } else if (pi < p.length && p[pi] === '*') {
      starIdx = pi;
      matchIdx = si;
      pi += 1;
    } else if (starIdx !== -1) {
      pi = starIdx + 1;
      matchIdx += 1;
      si = matchIdx;
    } else {
      return false;
    }
  }
  while (pi < p.length && p[pi] === '*') {
    pi += 1;
  }
  return pi === p.length;
}

function globToRegExp(pattern) {
  const normalized = String(pattern || '');
  return {
    test(value) {
      return matchGlobCaseInsensitive(normalized, value);
    },
  };
}

function stripAnsiAndControls(text) {
  return String(text == null ? '' : text)
    .replace(ANSI_OSC_RE, '')
    .replace(ANSI_CSI_RE, '')
    .replace(ANSI_ESC_RE, '')
    .replace(CTRL_CHARS_RE, '');
}

function truncateUtf8Safe(value, maxBytes, suffix = '') {
  const str = String(value == null ? '' : value);
  const limit = Math.max(0, Math.floor(Number(maxBytes) || 0));
  if (limit === 0) return '';
  if (Buffer.byteLength(str, 'utf8') <= limit) return str;

  const effSuffix = Buffer.byteLength(suffix, 'utf8') <= limit ? suffix : '';
  const target = Math.max(0, limit - Buffer.byteLength(effSuffix, 'utf8'));

  let out = '';
  let used = 0;
  for (const ch of str) {
    const chBytes = Buffer.byteLength(ch, 'utf8');
    if (used + chBytes > target) break;
    out += ch;
    used += chBytes;
  }
  return out + effSuffix;
}

function normalizeBrowserArgsInput(rawArgs) {
  if (Array.isArray(rawArgs)) {
    const tokens = [];
    for (const item of rawArgs) {
      if (typeof item !== 'string') return { valid: false, tokens: [] };
      const trimmed = item.trim();
      if (trimmed) tokens.push(trimmed);
    }
    return { valid: true, tokens };
  }
  if (typeof rawArgs === 'string') {
    const tokens = rawArgs.trim().split(/\s+/).filter(Boolean);
    return { valid: true, tokens };
  }
  return { valid: false, tokens: [] };
}

/**
 * Validates that Chrome/CDP command arguments include both `--use-mock-keychain`
 * and `--password-store=basic` (preventing macOS Keychain / Linux Secret Service access),
 * rejecting flags placed after `--` or any overriding non-`basic` `--password-store`.
 */
function validateBrowserArgs(rawArgs) {
  const parsed = normalizeBrowserArgsInput(rawArgs);
  if (!parsed.valid) {
    return {
      valid: false,
      missingFlags: [...REQUIRED_CDP_FLAGS],
      reason: 'browserArgs must be an array of strings or a whitespace-delimited string',
    };
  }
  const tokens = parsed.tokens;
  const endOfOptionsIdx = tokens.indexOf('--');
  const optionTokens = endOfOptionsIdx === -1 ? tokens : tokens.slice(0, endOfOptionsIdx);

  let hasMockKeychain = false;
  let hasBasicPasswordStore = false;
  let unsafePasswordStore = false;

  for (let i = 0; i < optionTokens.length; i++) {
    const tok = optionTokens[i];
    if (tok === '--use-mock-keychain') {
      hasMockKeychain = true;
    } else if (tok.startsWith('--password-store=')) {
      const val = tok.slice('--password-store='.length);
      if (val === 'basic') {
        hasBasicPasswordStore = true;
      } else {
        unsafePasswordStore = true;
      }
    } else if (tok === '--password-store') {
      const nextVal = i + 1 < optionTokens.length ? optionTokens[i + 1] : null;
      if (nextVal === 'basic') {
        hasBasicPasswordStore = true;
        i += 1;
      } else {
        unsafePasswordStore = true;
        if (nextVal !== null) i += 1;
      }
    }
  }

  const missingFlags = [];
  if (!hasMockKeychain) missingFlags.push('--use-mock-keychain');
  if (!hasBasicPasswordStore || unsafePasswordStore) missingFlags.push('--password-store=basic');

  let reason = null;
  if (unsafePasswordStore) {
    reason =
      'Chrome/CDP args specify an unsafe or overriding --password-store value (must use --password-store=basic exclusively alongside --use-mock-keychain)';
  } else if (missingFlags.length > 0) {
    reason = `Chrome/CDP args missing required safe keychain flags: ${missingFlags.join(', ')}`;
  }

  return {
    valid: missingFlags.length === 0 && !unsafePasswordStore,
    missingFlags,
    reason,
  };
}

const BROWSER_CONTAINER_KEY_RE = /^(?:browser|cdp|chrome|chromium|playwright|puppeteer)$/i;

const MAX_CONFIG_WALK_NODES = 10000;

function collectBrowserArgChecks(config) {
  const checks = [];
  const seen = new Set();
  const visitedObjects = new WeakSet();
  let nodeCount = 0;

  const walkContainer = (node, prefix, keyName, depth) => {
    if (depth > 16 || node === null || node === undefined) return;
    if (typeof node === 'object') {
      if (visitedObjects.has(node)) return;
      nodeCount += 1;
      if (nodeCount > MAX_CONFIG_WALK_NODES) return;
      visitedObjects.add(node);
    }
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i++) {
        walkContainer(node[i], `${prefix}[${i}]`, keyName, depth + 1);
      }
      return;
    }
    if (!isPlainObject(node)) return;

    for (const field of ['browserArgs', 'chromeArgs', 'cdpArgs']) {
      if (Object.prototype.hasOwnProperty.call(node, field) && node[field] !== undefined) {
        const fieldPath = prefix ? `${prefix}.${field}` : field;
        if (!seen.has(fieldPath)) {
          seen.add(fieldPath);
          checks.push({ path: fieldPath, args: node[field] });
        }
      }
    }

    const cmd = typeof node.command === 'string' ? node.command.trim() : '';
    const hasArgsProp = Object.prototype.hasOwnProperty.call(node, 'args') && node.args !== undefined;
    const argsVal = node.args;
    const cmdTokens = cmd ? cmd.split(/\s+/).filter(Boolean) : [];
    const argsTokens = Array.isArray(argsVal)
      ? argsVal.filter((x) => typeof x === 'string')
      : typeof argsVal === 'string'
        ? argsVal.trim().split(/\s+/).filter(Boolean)
        : [];
    const combined = `${cmd} ${argsTokens.join(' ')}`.trim();

    const isBrowserLikeContainer =
      (combined && CHROME_OR_CDP_RE.test(combined)) ||
      (BROWSER_CONTAINER_KEY_RE.test(keyName || '') && (hasArgsProp || cmd.length > 0));

    if (isBrowserLikeContainer) {
      const checkPath = prefix ? `${prefix}.args` : 'args';
      if (!seen.has(checkPath)) {
        seen.add(checkPath);
        let mergedArgs;
        if (!hasArgsProp) {
          mergedArgs = cmd;
        } else if (Array.isArray(argsVal)) {
          const allStrings = argsVal.every((x) => typeof x === 'string');
          mergedArgs = allStrings && cmdTokens.length > 1 ? [...cmdTokens.slice(1), ...argsVal] : argsVal;
        } else if (typeof argsVal === 'string') {
          mergedArgs = cmdTokens.length > 1 ? `${cmdTokens.slice(1).join(' ')} ${argsVal}`.trim() : argsVal;
        } else {
          mergedArgs = argsVal;
        }
        checks.push({ path: checkPath, args: mergedArgs });
      }
    }

    for (const [k, v] of Object.entries(node)) {
      if (v && typeof v === 'object') {
        const nextPath = prefix ? `${prefix}.${k}` : k;
        walkContainer(v, nextPath, k, depth + 1);
      }
    }
  };

  walkContainer(config, '', '', 0);
  return checks;
}

function scanConfigForSecrets(config, errors) {
  const reportedPaths = new Set();
  const secretFieldPaths = new Set();
  const pushSecretErr = (fieldPath, detail) => {
    secretFieldPaths.add(fieldPath);
    const dedupe = `${fieldPath}:${detail}`;
    if (reportedPaths.has(dedupe)) return;
    reportedPaths.add(dedupe);
    errors.push({
      code: 'MCP_INV16_SECRET_LITERAL',
      path: fieldPath,
      message: `INV-16 violation at "${fieldPath}": ${detail} (templates must reference env var names only)`,
    });
  };

  const inspectStringValue = (val, fieldPath, keyName, inEnvMap) => {
    const trimmed = val.trim();
    const normalized = normalizeUnicodeForScan(val);

    if (inEnvMap) {
      if (!ENV_VAR_REF_RE.test(trimmed)) {
        pushSecretErr(
          fieldPath,
          'env mapping value must be an environment variable reference like ${VAR_NAME}, never a literal value'
        );
        return;
      }
    }

    const guardHit = findSecret(val, 'full') || findSecret(normalized, 'full');
    if (guardHit) {
      pushSecretErr(fieldPath, `embedded secret detected (${guardHit.kind})`);
      return;
    }

    const sensitiveHit = findSensitiveMatchDetailed(val);
    if (sensitiveHit) {
      pushSecretErr(
        fieldPath,
        `embedded URL, email, IP, local path, or credential token detected (${sensitiveHit.view} view)`
      );
      return;
    }

    if (AUTH_HEADER_LITERAL_RE.test(val) || AUTH_HEADER_LITERAL_RE.test(normalized)) {
      pushSecretErr(fieldPath, 'embedded authorization header or cookie literal detected');
      return;
    }

    if (keyName) {
      const synthetic = `${keyName}: "${normalized.replace(/"/g, '')}"`;
      const syntheticHit = findSecret(synthetic, 'full');
      if (syntheticHit) {
        pushSecretErr(fieldPath, `embedded secret literal detected (${syntheticHit.kind})`);
        return;
      }
      if (isSecretLikeKey(keyName) && trimmed.length > 0 && !ENV_VAR_REF_RE.test(trimmed)) {
        pushSecretErr(fieldPath, 'secret-like field cannot hold a literal value');
        return;
      }
    }

    const reg = scanRegulatedData(val);
    if (reg.detected) {
      pushSecretErr(fieldPath, `regulated data (${reg.domains.join(', ')}) detected in connector config`);
    }
  };

  const visitedObjects = new WeakSet();
  let nodeCount = 0;

  const walk = (node, fieldPath, keyName, inEnvMap, depth) => {
    if (depth > 16 || node === null || node === undefined) return;
    if (typeof node === 'string') {
      inspectStringValue(node, fieldPath || '$', keyName, inEnvMap);
      return;
    }
    if (typeof node === 'object') {
      if (visitedObjects.has(node)) return;
      nodeCount += 1;
      if (nodeCount > MAX_CONFIG_WALK_NODES) return;
      visitedObjects.add(node);
    }
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i++) {
        walk(node[i], `${fieldPath}[${i}]`, keyName, false, depth + 1);
      }
      return;
    }
    if (typeof node === 'object') {
      for (const [k, v] of Object.entries(node)) {
        const nextPath = fieldPath ? `${fieldPath}.${k}` : k;
        const childIsEnvMap = k === 'env' && isPlainObject(v);
        walk(v, nextPath, k, inEnvMap || childIsEnvMap, depth + 1);
      }
    }
  };

  walk(config, '', '', false, 0);

  // Defense-in-depth whole-document scan (only adds an error if field-level walk missed something).
  if (reportedPaths.size === 0) {
    let serialized = '';
    try {
      serialized = JSON.stringify(config);
    } catch {
      serialized = '';
    }
    if (serialized) {
      const docSecret = findSecret(serialized, 'full');
      if (docSecret) {
        pushSecretErr('$', `embedded secret detected (${docSecret.kind})`);
      } else {
        const docSensitive = findSensitiveMatchDetailed(serialized);
        if (docSensitive) {
          pushSecretErr(
            '$',
            `embedded URL, email, IP, local path, or credential token detected (${docSensitive.view} view)`
          );
        }
      }
    }
  }

  return secretFieldPaths;
}

function validateAllowlistArray(list, fieldPath, blockedRegexes, errors, secretPaths) {
  if (!Array.isArray(list) || list.length === 0) {
    errors.push({
      code: 'MCP_ALLOWLIST_MISSING',
      path: fieldPath,
      message: `${fieldPath} must be a non-empty array of read-only tool names`,
    });
    return;
  }

  for (let i = 0; i < list.length; i++) {
    const rawTool = list[i];
    const itemPath = `${fieldPath}[${i}]`;
    if (typeof rawTool !== 'string' || !rawTool.trim()) {
      errors.push({
        code: 'MCP_TOOL_NAME_INVALID',
        path: itemPath,
        message: 'Tool allowlist entry must be a non-empty string',
      });
      continue;
    }
    const toolName = rawTool.trim();
    const safeToolLabel = formatSafeErrorValue(toolName, itemPath, secretPaths, 64);
    if (/[\s*?]/.test(toolName)) {
      errors.push({
        code: 'MCP_TOOL_NAME_INVALID',
        path: itemPath,
        message: `Tool allowlist entry "${safeToolLabel}" must not contain whitespace or wildcards`,
      });
      continue;
    }

    const tokens = tokenizeIdentifier(toolName);
    const mutatingVerb = tokens.find((tok) => MUTATING_VERBS_SET.has(tok));
    if (mutatingVerb) {
      errors.push({
        code: 'MCP_MUTATING_TOOL_REJECTED',
        path: itemPath,
        message: `Mutating tool "${safeToolLabel}" rejected (matched forbidden verb "${mutatingVerb}")`,
      });
      continue;
    }

    if (tokens.length === 0 || !READ_ONLY_VERBS_SET.has(tokens[0])) {
      errors.push({
        code: 'MCP_NON_READONLY_TOOL_REJECTED',
        path: itemPath,
        message: `Tool "${safeToolLabel}" must begin with a read-only verb (${READ_ONLY_VERBS.slice(0, 4).join(', ')}, ...)`,
      });
      continue;
    }

    for (const { pattern, regex } of blockedRegexes) {
      if (regex.test(toolName)) {
        const safePattern = formatSafeErrorValue(pattern, null, null, 48);
        errors.push({
          code: 'MCP_BLOCKED_TOOL_MATCH',
          path: itemPath,
          message: `Tool "${safeToolLabel}" matches blockedToolPatterns entry "${safePattern}"`,
        });
        break;
      }
    }
  }
}

/**
 * Validates a declarative MCP connector configuration against UserChamp's
 * INV-16, read-only tool allowlist, enclave/regulated-compartment, and Chrome/CDP
 * keychain invariants. Fails closed on any violation.
 */
function validateConnectorConfig(config, options = {}) {
  const opts = isPlainObject(options) ? options : {};
  const env = opts.env || process.env;
  const effectiveEnclave =
    typeof opts.enclave === 'boolean' ? opts.enclave : isEnclaveMode({ env }, env);
  const complianceCompartment =
    opts.complianceCompartment === undefined || opts.complianceCompartment === null
      ? 'commercial'
      : String(opts.complianceCompartment).trim().toLowerCase();
  const strictTemplate = opts.strictTemplate === true;

  const errors = [];
  const warnings = [];

  if (!isPlainObject(config)) {
    return {
      valid: false,
      id: null,
      provider: null,
      mode: null,
      enclave: effectiveEnclave,
      complianceCompartment,
      enclaveAllowed: false,
      errors: [
        {
          code: 'MCP_INVALID_CONFIG',
          path: '$',
          message: 'Connector config must be a JSON plain object',
        },
      ],
      warnings,
    };
  }

  // 1. INV-16: reject any embedded secret literal, URL, email, IP, local path, or token
  const secretPaths = scanConfigForSecrets(config, errors);

  // 2. Mode & schema checks
  if (config.schemaVersion !== undefined && config.schemaVersion !== 1) {
    errors.push({
      code: 'MCP_SCHEMA_VERSION_INVALID',
      path: 'schemaVersion',
      message: `Unsupported schemaVersion "${formatSafeErrorValue(config.schemaVersion, 'schemaVersion', secretPaths)}": expected 1`,
    });
  } else if (strictTemplate && config.schemaVersion !== 1) {
    errors.push({
      code: 'MCP_SCHEMA_VERSION_INVALID',
      path: 'schemaVersion',
      message: 'Template must declare schemaVersion: 1',
    });
  }

  if (config.mode !== 'read-only' || config.readOnly === false) {
    errors.push({
      code: 'MCP_MODE_NOT_READONLY',
      path: 'mode',
      message: `Connector mode must be strictly "read-only" (got "${formatSafeErrorValue(config.mode, 'mode', secretPaths)}")`,
    });
  }

  if (config.authMode !== undefined && config.authMode !== 'env-var-only') {
    errors.push({
      code: 'MCP_AUTH_MODE_INVALID',
      path: 'authMode',
      message: `Connector authMode must be "env-var-only" (got "${formatSafeErrorValue(config.authMode, 'authMode', secretPaths)}")`,
    });
  }

  if (strictTemplate) {
    if (typeof config.id !== 'string' || !/^[a-z0-9][a-z0-9-]{0,62}$/.test(config.id)) {
      errors.push({
        code: 'MCP_ID_INVALID',
        path: 'id',
        message: 'Template must declare a lowercase slug id',
      });
    }
    if (typeof config.provider !== 'string' || !config.provider.trim()) {
      errors.push({
        code: 'MCP_PROVIDER_INVALID',
        path: 'provider',
        message: 'Template must declare a non-empty provider',
      });
    }
    if (!Array.isArray(config.owningPersonas) || !config.owningPersonas.includes('userchamp')) {
      errors.push({
        code: 'MCP_OWNING_PERSONA_INVALID',
        path: 'owningPersonas',
        message: 'Template must declare owningPersonas including "userchamp"',
      });
    }
  }

  // Validate requiredEnvVars contain valid env var names only
  if (config.requiredEnvVars !== undefined) {
    if (!Array.isArray(config.requiredEnvVars) || (strictTemplate && config.requiredEnvVars.length === 0)) {
      errors.push({
        code: 'MCP_ENV_VARS_INVALID',
        path: 'requiredEnvVars',
        message: 'requiredEnvVars must be a non-empty array of uppercase environment variable names',
      });
    } else {
      for (let i = 0; i < config.requiredEnvVars.length; i++) {
        const name = config.requiredEnvVars[i];
        if (typeof name !== 'string' || !ENV_VAR_NAME_RE.test(name)) {
          errors.push({
            code: 'MCP_ENV_VAR_NAME_INVALID',
            path: `requiredEnvVars[${i}]`,
            message: 'requiredEnvVars entries must be valid UPPER_SNAKE_CASE environment variable names only',
          });
        }
      }
    }
  } else if (strictTemplate) {
    errors.push({
      code: 'MCP_ENV_VARS_INVALID',
      path: 'requiredEnvVars',
      message: 'Template must declare requiredEnvVars',
    });
  }

  // Validate blockedToolPatterns & readOnlyToolsAllowlist
  // Always enforce built-in baseline blocked patterns even when blockedToolPatterns is omitted in non-strict mode.
  const blockedRegexes = [];
  const seenBlockedPatterns = new Set();
  const addBlockedPattern = (pat) => {
    const trimmed = String(pat || '').trim();
    if (!trimmed) return;
    const key = trimmed.toLowerCase();
    if (seenBlockedPatterns.has(key)) return;
    seenBlockedPatterns.add(key);
    blockedRegexes.push({ pattern: trimmed, regex: globToRegExp(trimmed) });
  };
  for (const pat of DEFAULT_BLOCKED_TOOL_PATTERNS) {
    addBlockedPattern(pat);
  }
  if (Array.isArray(config.blockedToolPatterns)) {
    for (const pat of config.blockedToolPatterns) {
      if (typeof pat === 'string' && pat.trim()) {
        addBlockedPattern(pat);
      }
    }
  } else if (strictTemplate) {
    errors.push({
      code: 'MCP_BLOCKED_PATTERNS_MISSING',
      path: 'blockedToolPatterns',
      message: 'Template must declare non-empty blockedToolPatterns',
    });
  }

  validateAllowlistArray(config.readOnlyToolsAllowlist, 'readOnlyToolsAllowlist', blockedRegexes, errors, secretPaths);
  if (Array.isArray(config.allowedTools)) {
    validateAllowlistArray(config.allowedTools, 'allowedTools', blockedRegexes, errors, secretPaths);
  }
  if (Array.isArray(config.tools)) {
    validateAllowlistArray(config.tools, 'tools', blockedRegexes, errors, secretPaths);
  }

  // Validate fencing policy fields
  if (config.untrustedWrapper !== undefined && config.untrustedWrapper !== 'untrusted_external_human_data') {
    errors.push({
      code: 'MCP_WRAPPER_INVALID',
      path: 'untrustedWrapper',
      message: 'untrustedWrapper must be "untrusted_external_human_data"',
    });
  } else if (strictTemplate && config.untrustedWrapper !== 'untrusted_external_human_data') {
    errors.push({
      code: 'MCP_WRAPPER_INVALID',
      path: 'untrustedWrapper',
      message: 'Template must declare untrustedWrapper: "untrusted_external_human_data"',
    });
  }

  if (config.stripPromptInjection === false || (strictTemplate && config.stripPromptInjection !== true)) {
    errors.push({
      code: 'MCP_INJECTION_STRIP_DISABLED',
      path: 'stripPromptInjection',
      message: 'stripPromptInjection must be true',
    });
  }

  if (config.maxResponseBytes !== undefined) {
    if (
      typeof config.maxResponseBytes !== 'number' ||
      !Number.isFinite(config.maxResponseBytes) ||
      config.maxResponseBytes < MIN_FENCE_BYTES ||
      config.maxResponseBytes > HARD_MAX_FENCE_BYTES
    ) {
      errors.push({
        code: 'MCP_MAX_BYTES_INVALID',
        path: 'maxResponseBytes',
        message: `maxResponseBytes must be ${MIN_FENCE_BYTES}..${HARD_MAX_FENCE_BYTES}`,
      });
    }
  } else if (strictTemplate) {
    errors.push({
      code: 'MCP_MAX_BYTES_INVALID',
      path: 'maxResponseBytes',
      message: 'Template must declare maxResponseBytes (default 8192)',
    });
  }

  // 3. Enclave & regulated compliance compartment fail-closed policy
  if (config.enclaveAllowed !== false) {
    errors.push({
      code: 'MCP_ENCLAVE_POLICY_INVALID',
      path: 'enclaveAllowed',
      message: 'External MCP connectors MUST declare enclaveAllowed: false',
    });
  }

  if (Array.isArray(config.blockedCompartments)) {
    const blockedSet = new Set(
      config.blockedCompartments.map((c) => String(c || '').trim().toLowerCase())
    );
    const missingReg = REGULATED_COMPARTMENTS.filter((c) => !blockedSet.has(c));
    if (missingReg.length > 0) {
      errors.push({
        code: 'MCP_BLOCKED_COMPARTMENTS_INCOMPLETE',
        path: 'blockedCompartments',
        message: `blockedCompartments missing regulated compartments: ${missingReg.join(', ')}`,
      });
    }
  }

  if (effectiveEnclave) {
    errors.push({
      code: 'MCP_ENCLAVE_BLOCKED',
      path: 'enclave',
      message: 'External MCP connector activation is blocked when --enclave / CREW_ENCLAVE is active',
    });
  }

  if (!ALLOWED_COMPARTMENTS.includes(complianceCompartment)) {
    errors.push({
      code: 'MCP_COMPARTMENT_INVALID',
      path: 'complianceCompartment',
      message: `Unknown complianceCompartment "${formatSafeErrorValue(complianceCompartment, null, null, 32)}": failing closed (allowed: ${ALLOWED_COMPARTMENTS.join(', ')})`,
    });
  } else if (REGULATED_COMPARTMENTS.includes(complianceCompartment)) {
    errors.push({
      code: 'MCP_COMPARTMENT_BLOCKED',
      path: 'complianceCompartment',
      message: `External MCP connector activation is blocked in regulated compliance compartment "${complianceCompartment}"`,
    });
  }

  // 4. Optional Chrome / CDP browserArgs check
  const browserChecks = collectBrowserArgChecks(config);
  for (const chk of browserChecks) {
    const res = validateBrowserArgs(chk.args);
    if (!res.valid) {
      errors.push({
        code: 'MCP_CDP_KEYCHAIN_ARGS_REQUIRED',
        path: chk.path,
        message: res.reason,
      });
    }
  }

  const safeModeReturn =
    typeof config.mode === 'string' && !secretPaths.has('mode') && !findSecret(config.mode, 'full')
      ? config.mode
      : typeof config.mode === 'string'
        ? '[redacted]'
        : null;
  const safeIdReturn =
    typeof config.id === 'string' && !secretPaths.has('id') && !findSecret(config.id, 'full')
      ? config.id
      : typeof config.id === 'string'
        ? '[redacted]'
        : null;
  const safeProviderReturn =
    typeof config.provider === 'string' && !secretPaths.has('provider') && !findSecret(config.provider, 'full')
      ? config.provider
      : typeof config.provider === 'string'
        ? '[redacted]'
        : null;

  return {
    valid: errors.length === 0,
    id: safeIdReturn,
    provider: safeProviderReturn,
    mode: safeModeReturn,
    enclave: effectiveEnclave,
    complianceCompartment,
    enclaveAllowed: config.enclaveAllowed === false ? false : Boolean(config.enclaveAllowed),
    errors,
    warnings,
  };
}

/**
 * Loads and validates all `mcp/*.readonly.mcp.json` connector templates from `mcpDir`.
 * Strictly checks environment variable presence as booleans (`envConfigured`) without
 * ever copying, logging, or exposing any live secret values from `process.env`.
 */
function listConnectorTemplates(mcpDir = DEFAULT_MCP_DIR, options = {}) {
  const opts = isPlainObject(options) ? options : {};
  const env = opts.env || process.env;
  const effectiveEnclave =
    typeof opts.enclave === 'boolean' ? opts.enclave : isEnclaveMode({ env }, env);
  const complianceCompartment =
    opts.complianceCompartment === undefined || opts.complianceCompartment === null
      ? 'commercial'
      : String(opts.complianceCompartment).trim().toLowerCase();

  const resolvedDir = path.resolve(typeof mcpDir === 'string' && mcpDir.trim() ? mcpDir : DEFAULT_MCP_DIR);
  assertNoSymlinksInAncestors(resolvedDir);
  const dirStat = assertNotSymlinkIfExists(resolvedDir, 'MCP templates directory');
  if (!dirStat || !dirStat.isDirectory()) {
    throw makeMcpError('MCP_DIR_NOT_FOUND', `MCP templates directory not found: ${resolvedDir}`);
  }

  const entries = fs
    .readdirSync(resolvedDir)
    .filter((name) => name.endsWith(TEMPLATE_FILE_SUFFIX))
    .sort((a, b) => a.localeCompare(b));

  const connectors = [];
  let validCount = 0;
  let invalidCount = 0;

  for (const fileName of entries) {
    const fullPath = assertPathWithinRoot(resolvedDir, fileName, 'MCP template file');
    const rawText = readRegularFileBounded(fullPath, {
      encoding: 'utf8',
      maxBytes: MAX_TEMPLATE_FILE_BYTES,
      baseDir: resolvedDir,
      label: `MCP template ${fileName}`,
    });
    const parsed = parseJsonPlainObject(rawText, `MCP template ${fileName}`);
    const validation = validateConnectorConfig(parsed, {
      enclave: effectiveEnclave,
      complianceCompartment,
      strictTemplate: true,
      env,
    });

    const requiredEnvVars = Array.isArray(parsed.requiredEnvVars)
      ? parsed.requiredEnvVars.filter((v) => typeof v === 'string' && ENV_VAR_NAME_RE.test(v))
      : [];

    // Boolean presence check ONLY — never store, print, or inspect live env values.
    const envConfigured = {};
    for (const varName of requiredEnvVars) {
      const present =
        Object.prototype.hasOwnProperty.call(env, varName) &&
        typeof env[varName] === 'string' &&
        env[varName].trim().length > 0;
      envConfigured[varName] = present;
    }

    if (validation.valid) validCount += 1;
    else invalidCount += 1;

    const item = {
      id: typeof parsed.id === 'string' ? parsed.id : fileName.slice(0, -TEMPLATE_FILE_SUFFIX.length),
      file: fileName,
      provider: typeof parsed.provider === 'string' ? parsed.provider : null,
      mode: typeof parsed.mode === 'string' ? parsed.mode : null,
      enclaveAllowed: parsed.enclaveAllowed === false ? false : Boolean(parsed.enclaveAllowed),
      requiredEnvVars,
      envConfigured,
      allEnvConfigured:
        requiredEnvVars.length > 0 && requiredEnvVars.every((v) => envConfigured[v] === true),
      readOnlyToolsAllowlist: Array.isArray(parsed.readOnlyToolsAllowlist)
        ? parsed.readOnlyToolsAllowlist.slice()
        : [],
      maxResponseBytes: parsed.maxResponseBytes,
      untrustedWrapper: parsed.untrustedWrapper,
      valid: validation.valid,
    };
    if (validation.errors.length > 0) {
      item.errors = validation.errors;
    }
    connectors.push(item);
  }

  return {
    ok: true,
    command: 'mcp list',
    enclave: effectiveEnclave,
    complianceCompartment,
    count: connectors.length,
    validCount,
    invalidCount,
    connectors,
  };
}

function neutralizeBoundaryTags(text) {
  let out = String(text == null ? '' : text);
  for (let pass = 0; pass < 5; pass++) {
    const next = out
      .replace(FULLWIDTH_ANGLE_BOUNDARY_RE, '(neutralized-boundary-tag)')
      .replace(UNCLOSED_BOUNDARY_RE, '(neutralized-boundary-tag)')
      .replace(HTML_ENTITY_BOUNDARY_RE, '(neutralized-boundary-tag)');
    if (next === out) break;
    out = next;
  }
  return out;
}

function neutralizeWireTags(text) {
  let out = String(text == null ? '' : text);
  for (let pass = 0; pass < 5; pass++) {
    let next = stripSpoofedWireTags(out);
    KNOWN_WIRE_TAG_CI_RE.lastIndex = 0;
    next = next.replace(KNOWN_WIRE_TAG_CI_RE, '(neutralized-wire-tag)');
    KNOWN_WIRE_TAG_CI_RE.lastIndex = 0;
    if (next === out) break;
    out = next;
  }
  return out;
}

function neutralizePromptInjectionLines(text) {
  const lines = String(text == null ? '' : text).split('\n');
  const outLines = lines.map((line) => {
    for (const rule of DIRECTIVE_INJECTION_RULES) {
      if (rule.regex.test(line)) {
        return '[neutralized-prompt-injection]';
      }
    }
    return line;
  });
  let joined = outLines.join('\n');

  // Multiline sweep in case an instruction-override spans adjacent lines
  for (const rule of DIRECTIVE_INJECTION_RULES) {
    const globalRe = new RegExp(rule.regex.source, 'gi');
    if (globalRe.test(joined)) {
      joined = joined.replace(globalRe, '[neutralized-prompt-injection]');
    }
  }
  return joined;
}

function scrubAdditionalSecrets(text) {
  let out = String(text == null ? '' : text);

  OPENAI_SECRET_RE.lastIndex = 0;
  out = out.replace(OPENAI_SECRET_RE, '[redacted]');
  OPENAI_SECRET_RE.lastIndex = 0;

  AUTH_HEADER_LITERAL_GLOBAL_RE.lastIndex = 0;
  out = out.replace(AUTH_HEADER_LITERAL_GLOBAL_RE, '[redacted]');
  AUTH_HEADER_LITERAL_GLOBAL_RE.lastIndex = 0;

  GENERIC_LITERAL_ASSIGN_RE.lastIndex = 0;
  out = out.replace(GENERIC_LITERAL_ASSIGN_RE, '$1$2$3[redacted]$3');
  GENERIC_LITERAL_ASSIGN_RE.lastIndex = 0;

  UNQUOTED_SECRET_ASSIGN_RE.lastIndex = 0;
  out = out.replace(UNQUOTED_SECRET_ASSIGN_RE, (full, key, sep, val) => {
    if (val === '[redacted]') return full;
    return `${key}${sep}[redacted]`;
  });
  UNQUOTED_SECRET_ASSIGN_RE.lastIndex = 0;

  // Scrub Base64 spans (>= 12 chars, matching hooks/store.js BASE64_SPAN_RE) that decode to a secret or regulated datum
  BASE64_TOKEN_RE.lastIndex = 0;
  out = out.replace(BASE64_TOKEN_RE, (tok) => {
    const hit = findSecret(tok, 'full');
    if (hit) return '[redacted]';
    const reg = scanRegulatedData(tok);
    if (reg.detected) return '[redacted]';
    return tok;
  });
  BASE64_TOKEN_RE.lastIndex = 0;

  return out;
}

/**
 * Fences an untrusted external ticket, comment, or forum payload inside
 * `<untrusted_external_human_data source="..." untrusted_data="true">...</untrusted_external_human_data>`,
 * neutralizing prompt-injection directives, ANSI/invisible/bidi/confusable characters, nested boundary tags,
 * spoofed Crew wire tags, and scrubbing PII/secrets/regulated data within `<= maxBytes`.
 */
function fenceExternalPayload(rawBody, options = {}) {
  const opts = isPlainObject(options) ? options : {};
  const safeSource =
    String(opts.source || 'mcp-ticket')
      .replace(/[^a-zA-Z0-9_.:-]/g, '')
      .slice(0, 48) || 'mcp-ticket';

  const openTag = `<untrusted_external_human_data source="${safeSource}" untrusted_data="true">\n`;
  const closeTag = '\n</untrusted_external_human_data>';
  const overheadBytes = Buffer.byteLength(openTag, 'utf8') + Buffer.byteLength(closeTag, 'utf8');

  const requestedMax = Number(opts.maxBytes);
  const rawMax =
    Number.isFinite(requestedMax) && requestedMax > 0
      ? Math.floor(requestedMax)
      : DEFAULT_MAX_FENCE_BYTES;
  const effectiveMaxBytes = Math.min(
    HARD_MAX_FENCE_BYTES,
    Math.max(overheadBytes, rawMax)
  );

  const raw = String(rawBody == null ? '' : rawBody);
  const ansiStripped = stripAnsiAndControls(raw);
  const normalizedBody = normalizeUnicodeForScan(ansiStripped)
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n');

  // 1. Detect prompt injection and regulated data across raw + NFKC/confusable-normalized views
  const injRaw = detectPromptInjection(raw);
  const injClean = detectPromptInjection(normalizedBody);
  const signalsSet = new Set([...(injRaw.signals || []), ...(injClean.signals || [])]);
  for (const rule of DIRECTIVE_INJECTION_RULES) {
    if (rule.regex.test(normalizedBody)) {
      signalsSet.add(rule.name);
    }
  }
  const injectionSignals = Array.from(signalsSet);

  const regRaw = scanRegulatedData(raw);
  const regClean = scanRegulatedData(normalizedBody);
  const regulatedDomains = Array.from(
    new Set([...(regRaw.domains || []), ...(regClean.domains || [])])
  );

  // 2. Neutralize boundary tags, spoofed wire tags, prompt-injection lines, and scrub secrets/PII/regulated data
  let sanitized = neutralizeBoundaryTags(normalizedBody);
  sanitized = neutralizeWireTags(sanitized);
  sanitized = neutralizePromptInjectionLines(sanitized);
  sanitized = scrubAdditionalSecrets(sanitized);
  sanitized = scrubUntrustedBody(sanitized);
  sanitized = neutralizeBoundaryTags(sanitized);
  sanitized = neutralizeWireTags(sanitized);
  sanitized = scrubAdditionalSecrets(sanitized);
  SENSITIVE_TEXT.lastIndex = 0;
  sanitized = sanitized.replace(SENSITIVE_TEXT, '[redacted]');
  SENSITIVE_TEXT.lastIndex = 0;

  // 3. Wrap and enforce exact UTF-8 byte ceiling (strictly <= effectiveMaxBytes)
  let fenced = wrapUntrustedExternalHumanData(sanitized, safeSource);
  let truncated = false;

  if (Buffer.byteLength(fenced, 'utf8') > effectiveMaxBytes) {
    truncated = true;
    const bodyBudget = Math.max(0, effectiveMaxBytes - overheadBytes);
    const suffix = bodyBudget >= 24 ? '\n...[truncated]' : bodyBudget >= 3 ? '...' : '';
    let truncatedBody = truncateUtf8Safe(sanitized, bodyBudget, suffix);
    // Re-neutralize in case truncation cut right before/after a partial marker
    truncatedBody = neutralizeBoundaryTags(truncatedBody);
    fenced = `${openTag}${truncatedBody}${closeTag}`;

    // Final safety clamp guaranteeing byteLength <= effectiveMaxBytes
    if (Buffer.byteLength(fenced, 'utf8') > effectiveMaxBytes) {
      const strictBudget = Math.max(0, effectiveMaxBytes - overheadBytes);
      const tightBody = truncateUtf8Safe(truncatedBody, strictBudget, '');
      fenced = `${openTag}${tightBody}${closeTag}`;
    }
  }

  const byteLength = Buffer.byteLength(fenced, 'utf8');

  return {
    source: safeSource,
    fenced,
    byteLength,
    truncated,
    injectionDetected: injectionSignals.length > 0,
    injectionSignals,
    regulatedDomains,
  };
}

// ---------------------------------------------------------------------------
// CLI Argument Parsing & Execution (`mcp list | validate | fence`)
// ---------------------------------------------------------------------------

const VALID_MCP_ACTIONS = Object.freeze(['list', 'validate', 'fence']);

function parseMcpArgs(argv = []) {
  const args = Array.isArray(argv) ? argv.map(String) : [];
  const opts = {
    action: null,
    file: null,
    input: null,
    source: 'mcp-ticket',
    mcpDir: null,
    root: process.cwd(),
    enclave: undefined,
    compartment: null,
    maxBytes: DEFAULT_MAX_FENCE_BYTES,
    maxBytesSpecified: false,
    json: false,
    help: false,
  };

  if (args.length === 0 || args[0] === '-h' || args[0] === '--help') {
    opts.help = true;
    return opts;
  }

  const action = args[0];
  if (!VALID_MCP_ACTIONS.includes(action)) {
    throw makeMcpError(
      'MCP_CLI_INVALID',
      `Unknown mcp action "${action}". Expected one of: ${VALID_MCP_ACTIONS.join(', ')}`
    );
  }
  opts.action = action;

  const rest = args.slice(1);
  const requireValue = (flag, idx) => {
    const val = rest[idx + 1];
    if (val === undefined || val === '' || (val.startsWith('--') && val !== '-')) {
      throw makeMcpError('MCP_CLI_INVALID', `Missing value for ${flag}`);
    }
    return val;
  };

  const parseMaxBytes = (rawVal) => {
    const parsed = Number(rawVal);
    if (!Number.isFinite(parsed) || parsed < MIN_FENCE_BYTES || parsed > HARD_MAX_FENCE_BYTES) {
      throw makeMcpError(
        'MCP_CLI_INVALID',
        `Invalid --max-bytes: expected ${MIN_FENCE_BYTES}..${HARD_MAX_FENCE_BYTES}`
      );
    }
    return Math.floor(parsed);
  };

  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i];
    if (arg === '-h' || arg === '--help') {
      opts.help = true;
    } else if (arg === '--json') {
      opts.json = true;
    } else if (arg === '--enclave') {
      opts.enclave = true;
    } else if (arg === '--file' || arg === '-f') {
      opts.file = requireValue(arg, i);
      i += 1;
    } else if (arg.startsWith('--file=')) {
      opts.file = arg.slice('--file='.length);
      if (!opts.file) throw makeMcpError('MCP_CLI_INVALID', 'Missing value for --file');
    } else if (arg === '--input' || arg === '-i') {
      opts.input = requireValue(arg, i);
      i += 1;
    } else if (arg.startsWith('--input=')) {
      opts.input = arg.slice('--input='.length);
      if (!opts.input) throw makeMcpError('MCP_CLI_INVALID', 'Missing value for --input');
    } else if (arg === '--source' || arg === '-s') {
      opts.source = requireValue(arg, i);
      i += 1;
    } else if (arg.startsWith('--source=')) {
      opts.source = arg.slice('--source='.length);
      if (!opts.source) throw makeMcpError('MCP_CLI_INVALID', 'Missing value for --source');
    } else if (arg === '--compartment') {
      opts.compartment = requireValue(arg, i);
      i += 1;
    } else if (arg.startsWith('--compartment=')) {
      opts.compartment = arg.slice('--compartment='.length);
      if (!opts.compartment) throw makeMcpError('MCP_CLI_INVALID', 'Missing value for --compartment');
    } else if (arg === '--mcp-dir') {
      opts.mcpDir = requireValue(arg, i);
      i += 1;
    } else if (arg.startsWith('--mcp-dir=')) {
      opts.mcpDir = arg.slice('--mcp-dir='.length);
      if (!opts.mcpDir) throw makeMcpError('MCP_CLI_INVALID', 'Missing value for --mcp-dir');
    } else if (arg === '--root') {
      opts.root = requireValue(arg, i);
      i += 1;
    } else if (arg.startsWith('--root=')) {
      opts.root = arg.slice('--root='.length);
      if (!opts.root) throw makeMcpError('MCP_CLI_INVALID', 'Missing value for --root');
    } else if (arg === '--max-bytes') {
      opts.maxBytes = parseMaxBytes(requireValue(arg, i));
      opts.maxBytesSpecified = true;
      i += 1;
    } else if (arg.startsWith('--max-bytes=')) {
      opts.maxBytes = parseMaxBytes(arg.slice('--max-bytes='.length));
      opts.maxBytesSpecified = true;
    } else {
      throw makeMcpError('MCP_CLI_INVALID', `Unknown argument for mcp ${action}: ${arg}`);
    }
  }

  if (opts.json && opts.maxBytesSpecified && opts.maxBytes < MIN_JSON_CLI_BYTES) {
    throw makeMcpError(
      'MCP_CLI_INVALID',
      `Invalid --max-bytes with --json: expected ${MIN_JSON_CLI_BYTES}..${HARD_MAX_FENCE_BYTES}`
    );
  }

  return opts;
}

function inspectStoreFileFailClosed(filePath) {
  let st;
  try {
    st = fs.lstatSync(filePath);
  } catch (err) {
    if (err && (err.code === 'ENOENT' || err.code === 'ENOTDIR')) {
      return { exists: false, parsed: null };
    }
    throw makeMcpError(
      'MCP_STORE_UNREADABLE',
      `Failed to inspect ${USERCHAMP_FILE}; failing closed`
    );
  }

  if (st.isSymbolicLink()) {
    throw makeMcpError(
      'MCP_STORE_SYMLINK_REJECTED',
      `Anti-hijack violation: ${USERCHAMP_FILE} must not be a symlink`
    );
  }
  if (!st.isFile()) {
    throw makeMcpError(
      'MCP_STORE_INVALID',
      `${USERCHAMP_FILE} must be a regular file; failing closed`
    );
  }

  let rawText;
  try {
    rawText = readRegularFileBounded(filePath, {
      encoding: 'utf8',
      maxBytes: MAX_STORE_READ_BYTES,
      label: USERCHAMP_FILE,
    });
  } catch (err) {
    throw makeMcpError(
      (err && err.code) || 'MCP_STORE_UNREADABLE',
      `Failed to read ${USERCHAMP_FILE} safely; failing closed`
    );
  }

  let parsed;
  try {
    parsed = parseJsonPlainObject(rawText, USERCHAMP_FILE);
  } catch {
    throw makeMcpError(
      'MCP_STORE_MALFORMED',
      `Malformed ${USERCHAMP_FILE} JSON; failing closed`
    );
  }

  return { exists: true, parsed };
}

function resolveEffectiveSecurityContext(opts, resolvedRoot, env) {
  const localPath = localStoreFile(resolvedRoot, env);
  const sharedPath = sharedStoreFile(resolvedRoot);

  const localRes = inspectStoreFileFailClosed(localPath);
  const sharedRes = inspectStoreFileFailClosed(sharedPath);

  let activeStore = null;
  if (localRes.exists && localRes.parsed && localRes.parsed.shared === false) {
    activeStore = localRes.parsed;
  } else if (sharedRes.exists) {
    activeStore = sharedRes.parsed;
  } else if (localRes.exists) {
    activeStore = localRes.parsed;
  }

  let enclaveFromStore = false;
  let storeCompartment = 'commercial';
  if (activeStore) {
    if (
      Object.prototype.hasOwnProperty.call(activeStore, 'enclaveId') &&
      activeStore.enclaveId !== null &&
      activeStore.enclaveId !== undefined
    ) {
      if (typeof activeStore.enclaveId !== 'string' || activeStore.enclaveId.trim().length > 0) {
        enclaveFromStore = true;
      }
    }
    if (
      Object.prototype.hasOwnProperty.call(activeStore, 'complianceCompartment') &&
      activeStore.complianceCompartment !== null &&
      activeStore.complianceCompartment !== undefined
    ) {
      storeCompartment =
        typeof activeStore.complianceCompartment === 'string'
          ? activeStore.complianceCompartment.trim().toLowerCase()
          : '__invalid__';
    }
  }

  let effectiveCompartment = storeCompartment;
  if (opts.compartment !== null && opts.compartment !== undefined) {
    const cliCompartment = String(opts.compartment).trim().toLowerCase();
    // Never allow --compartment commercial to downgrade a regulated or invalid store compartment.
    const storeIsRestricted =
      !ALLOWED_COMPARTMENTS.includes(storeCompartment) ||
      REGULATED_COMPARTMENTS.includes(storeCompartment);
    const cliIsRestricted =
      !ALLOWED_COMPARTMENTS.includes(cliCompartment) ||
      REGULATED_COMPARTMENTS.includes(cliCompartment);
    effectiveCompartment = cliIsRestricted || !storeIsRestricted ? cliCompartment : storeCompartment;
  }

  const effectiveEnclave =
    opts.enclave === true || enclaveFromStore || isEnclaveMode({ env }, env);

  return {
    enclave: effectiveEnclave,
    complianceCompartment: effectiveCompartment,
  };
}

function resolveDefaultMcpDir(opts, resolvedRoot) {
  if (opts.mcpDir) {
    return path.resolve(resolvedRoot, opts.mcpDir);
  }
  const rootMcp = path.join(resolvedRoot, 'mcp');
  try {
    const st = fs.lstatSync(rootMcp);
    if (!st.isSymbolicLink() && st.isDirectory()) {
      return rootMcp;
    }
  } catch {
    // Fall back to package mcp/ directory
  }
  return DEFAULT_MCP_DIR;
}

function formatMcpHelp() {
  return [
    'Usage: node engine/support-engine.js mcp <action> [options]',
    '',
    'Actions:',
    '  list       List & validate read-only MCP connector templates (boolean envConfigured only)',
    '  validate   Validate an MCP connector JSON file against INV-16, read-only, enclave & CDP gates',
    '  fence      Fence an untrusted external payload in <untrusted_external_human_data> (<= 8 KiB)',
    '',
    'Options:',
    '  --file <path>          Connector template JSON file (required for `validate`)',
    '  --source <id>          Source identifier for `fence` (default: mcp-ticket)',
    '  --input <path>         Input file for `fence` (omit or "-" to read stdin)',
    '  --enclave              Enforce enclave mode (fails closed on external MCP connectors)',
    '  --compartment <c>      Compliance compartment: commercial|cmmc|finsec|hipaa',
    '  --mcp-dir <dir>        Override directory containing *.readonly.mcp.json templates',
    '  --root <dir>           Repository root directory (default: cwd)',
    '  --max-bytes <n>        Byte cap for fenced payload / JSON output (256..16384, default: 8192)',
    '  --json                 Emit compact bounded JSON (<= 8192 UTF-8 bytes)',
    '  -h, --help             Show this help text',
  ].join('\n');
}

function formatMcpListHuman(result) {
  const lines = [
    `Read-Only MCP Connector Templates (${result.validCount}/${result.count} valid, enclave=${result.enclave}, compartment=${result.complianceCompartment})`,
  ];
  for (const c of result.connectors || []) {
    const configured = Object.entries(c.envConfigured || {})
      .map(([k, v]) => `${k}=${v ? 'set' : 'unset'}`)
      .join(', ');
    lines.push(
      `  - ${c.id.padEnd(14)} [${c.valid ? 'VALID  ' : 'BLOCKED'}] mode=${c.mode} tools=${(c.readOnlyToolsAllowlist || []).length} env(${configured || 'none'})`
    );
  }
  return lines.join('\n');
}

function formatMcpValidateHuman(result) {
  const lines = [
    `MCP Connector Validation (${result.valid ? 'VALID' : 'REJECTED'})`,
    `  Connector:    ${result.id || 'unknown'} (provider=${result.provider || 'unknown'}, mode=${result.mode || 'unknown'})`,
    `  Context:      enclave=${result.enclave} compartment=${result.complianceCompartment} enclaveAllowed=${result.enclaveAllowed}`,
  ];
  for (const err of result.errors || []) {
    lines.push(`  - [${err.code}] (${err.path}): ${err.message}`);
  }
  return lines.join('\n');
}

/**
 * Executes `mcp list | validate | fence` CLI action and returns
 * `{ exitCode, isJson, result?, output, stderr? }`.
 */
async function runMcpCli(argv = [], runtimeOptions = {}) {
  const env = runtimeOptions.env || process.env;
  const stdinStream = runtimeOptions.stdin || process.stdin;
  const wantJsonGlobal = Array.isArray(argv) && argv.includes('--json');

  let opts;
  try {
    opts = parseMcpArgs(argv);
  } catch (err) {
    if (wantJsonGlobal) {
      const payload = {
        ok: false,
        command: 'mcp',
        errorCode: err.code || 'MCP_CLI_INVALID',
        error: err.message || String(err),
      };
      return { exitCode: 2, isJson: true, result: payload, output: JSON.stringify(payload) };
    }
    return { exitCode: 2, isJson: false, stderr: `Error: ${err.message || String(err)}`, output: '' };
  }

  if (opts.help) {
    return { exitCode: 0, isJson: false, output: formatMcpHelp() };
  }

  const resolvedRoot = path.resolve(opts.root || process.cwd());

  if (opts.action === 'list') {
    const secCtx = resolveEffectiveSecurityContext(opts, resolvedRoot, env);
    const mcpDir = resolveDefaultMcpDir(opts, resolvedRoot);
    const result = listConnectorTemplates(mcpDir, {
      env,
      enclave: secCtx.enclave,
      complianceCompartment: secCtx.complianceCompartment,
    });
    if (opts.json) {
      return { exitCode: 0, isJson: true, result, output: JSON.stringify(result) };
    }
    return { exitCode: 0, isJson: false, result, output: formatMcpListHuman(result) };
  }

  if (opts.action === 'validate') {
    if (!opts.file) {
      const errMsg = 'Missing required --file <path> argument for `mcp validate`';
      if (opts.json) {
        const payload = { ok: false, command: 'mcp validate', errorCode: 'MCP_MISSING_FILE', error: errMsg };
        return { exitCode: 2, isJson: true, result: payload, output: JSON.stringify(payload) };
      }
      return { exitCode: 2, isJson: false, stderr: `Error: ${errMsg}`, output: '' };
    }
    const secCtx = resolveEffectiveSecurityContext(opts, resolvedRoot, env);
    const targetPath = path.resolve(resolvedRoot, opts.file);
    const rawText = readRegularFileBounded(targetPath, {
      encoding: 'utf8',
      maxBytes: MAX_TEMPLATE_FILE_BYTES,
      label: 'MCP connector config',
    });
    const parsed = parseJsonPlainObject(rawText, 'MCP connector config');
    const validation = validateConnectorConfig(parsed, {
      enclave: secCtx.enclave,
      complianceCompartment: secCtx.complianceCompartment,
      env,
    });
    const result = {
      ok: validation.valid,
      command: 'mcp validate',
      ...validation,
    };
    const exitCode = validation.valid ? 0 : 1;
    if (opts.json) {
      return { exitCode, isJson: true, result, output: JSON.stringify(result) };
    }
    return { exitCode, isJson: false, result, output: formatMcpValidateHuman(result) };
  }

  if (opts.action === 'fence') {
    let rawBody = '';
    if (opts.input && opts.input !== '-') {
      const targetInput = path.resolve(resolvedRoot, opts.input);
      rawBody = readRegularFileBounded(targetInput, {
        encoding: 'utf8',
        maxBytes: MAX_RAW_PAYLOAD_BYTES,
        label: 'MCP external payload',
      });
    } else {
      if (stdinStream.isTTY) {
        const errMsg = 'Missing external payload: pass --input <path> or pipe content on stdin';
        if (opts.json) {
          const payload = { ok: false, command: 'mcp fence', errorCode: 'MCP_MISSING_INPUT', error: errMsg };
          return { exitCode: 2, isJson: true, result: payload, output: JSON.stringify(payload) };
        }
        return { exitCode: 2, isJson: false, stderr: `Error: ${errMsg}`, output: '' };
      }
      rawBody = await readStdinBounded(stdinStream, MAX_RAW_PAYLOAD_BYTES);
    }

    let fencedResult = fenceExternalPayload(rawBody, {
      source: opts.source,
      maxBytes: opts.maxBytes,
    });

    if (opts.json) {
      // Keep the entire JSON stdout (including trailing newline) strictly <= Math.min(8192, opts.maxBytes)
      // while preserving intact <untrusted_external_human_data>...</untrusted_external_human_data> tags.
      const jsonCeiling = Math.min(DEFAULT_MAX_FENCE_BYTES, opts.maxBytes) - 1;
      const safeSource = fencedResult.source;
      const minWrapperBytes =
        Buffer.byteLength(`<untrusted_external_human_data source="${safeSource}" untrusted_data="true">\n`, 'utf8') +
        Buffer.byteLength('\n</untrusted_external_human_data>', 'utf8');

      let payload = {
        ok: true,
        command: 'mcp fence',
        ...fencedResult,
      };
      let serialized = JSON.stringify(payload);
      let budget = opts.maxBytes;

      for (let attempt = 0; attempt < 8 && Buffer.byteLength(serialized, 'utf8') > jsonCeiling; attempt++) {
        const overflow = Buffer.byteLength(serialized, 'utf8') - jsonCeiling;
        budget = Math.max(minWrapperBytes, budget - overflow - 16);
        fencedResult = fenceExternalPayload(rawBody, {
          source: opts.source,
          maxBytes: budget,
        });
        payload = {
          ok: true,
          command: 'mcp fence',
          ...fencedResult,
        };
        serialized = JSON.stringify(payload);
        if (budget === minWrapperBytes) break;
      }

      // If metadata arrays alone still push over jsonCeiling at minimum empty-body wrapper,
      // trim metadata arrays first so `payload.fenced` NEVER loses its closing boundary tag.
      while (
        Buffer.byteLength(serialized, 'utf8') > jsonCeiling &&
        payload.injectionSignals.length > 0
      ) {
        payload.injectionSignals = payload.injectionSignals.slice(0, -1);
        serialized = JSON.stringify(payload);
      }
      while (
        Buffer.byteLength(serialized, 'utf8') > jsonCeiling &&
        payload.regulatedDomains.length > 0
      ) {
        payload.regulatedDomains = payload.regulatedDomains.slice(0, -1);
        serialized = JSON.stringify(payload);
      }

      return { exitCode: 0, isJson: true, result: payload, output: serialized };
    }

    return { exitCode: 0, isJson: false, result: fencedResult, output: fencedResult.fenced };
  }

  return { exitCode: 2, isJson: false, stderr: 'Error: Unknown mcp action', output: '' };
}

if (require.main === module) {
  (async () => {
    try {
      const res = await runMcpCli(process.argv.slice(2));
      if (res.stderr) process.stderr.write(`${res.stderr}\n`);
      if (res.output) {
        let out = res.output;
        if (res.isJson && Buffer.byteLength(`${out}\n`, 'utf8') > DEFAULT_MAX_FENCE_BYTES) {
          const minimal = {
            ok: res.result && res.result.ok !== false,
            command: (res.result && res.result.command) || 'mcp',
            truncated: true,
          };
          out = JSON.stringify(minimal);
        }
        process.stdout.write(`${out}\n`);
      }
      process.exit(res.exitCode);
    } catch (err) {
      const wantJson = process.argv.includes('--json');
      const msg = truncateUtf8Safe(err && err.message ? err.message : String(err), 512, '...');
      if (wantJson) {
        process.stdout.write(
          `${JSON.stringify({ ok: false, command: 'mcp', errorCode: (err && err.code) || 'MCP_ERROR', error: msg })}\n`
        );
      } else {
        process.stderr.write(`Error: ${msg}\n`);
      }
      process.exit(1);
    }
  })();
}

module.exports = {
  DEFAULT_MCP_DIR,
  TEMPLATE_FILE_SUFFIX,
  DEFAULT_MAX_FENCE_BYTES,
  HARD_MAX_FENCE_BYTES,
  MIN_FENCE_BYTES,
  MIN_JSON_CLI_BYTES,
  MUTATING_VERBS,
  DEFAULT_BLOCKED_TOOL_PATTERNS,
  READ_ONLY_VERBS,
  REQUIRED_CDP_FLAGS,
  VALID_MCP_ACTIONS,
  validateBrowserArgs,
  validateConnectorConfig,
  listConnectorTemplates,
  fenceExternalPayload,
  parseMcpArgs,
  formatMcpHelp,
  runMcpCli,
};
