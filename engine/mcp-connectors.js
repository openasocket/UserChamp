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
  stripInvisibleChars,
  findSensitiveMatchDetailed,
  scanRegulatedData,
  scrubUntrustedBody,
  wrapUntrustedExternalHumanData,
  detectPromptInjection,
  stripSpoofedWireTags,
  readStore,
} = require('../hooks/store');

const { findSecret } = require('../hooks/guard');
const { isEnclaveMode } = require('./datasets');
const { readStdinBounded } = require('./reply-lint');

const DEFAULT_MCP_DIR = path.resolve(__dirname, '..', 'mcp');
const TEMPLATE_FILE_SUFFIX = '.readonly.mcp.json';
const DEFAULT_MAX_FENCE_BYTES = 8192;
const HARD_MAX_FENCE_BYTES = 16384;
const MIN_FENCE_BYTES = 256;
const MAX_TEMPLATE_FILE_BYTES = 64 * 1024;
const MAX_RAW_PAYLOAD_BYTES = 512 * 1024;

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
  'shell',
  'write',
  'edit',
  'remove',
  'destroy',
  'drop',
  'mutate',
  'put',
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
  /\b(?:Bearer|Basic|Token)\s+[A-Za-z0-9._~+/=-]{8,}|\bCookie\s*:\s*[^\r\n;]{6,}/i;

const GENERIC_LITERAL_ASSIGN_RE =
  /\b(password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|bot[_-]?token)\b(\s*[:=]\s*)(["'`])([^"'`\s]{8,})\3/gi;

const OPENAI_SECRET_RE =
  /\bsk-(?:(?:proj|svcacct|admin)-)?[A-Za-z0-9_-]*T3BlbkFJ[A-Za-z0-9_-]+/g;

const BASE64_TOKEN_RE = /[A-Za-z0-9+/_-]{20,}={0,2}/g;

// ANSI escape sequences (CSI, OSC, and 2-byte ESC sequences) + non-whitespace C0/C1 controls
const ANSI_OSC_RE = /\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g;
const ANSI_CSI_RE = /\x1b\[[0-?]*[ -/]*[@-~]/g;
const ANSI_ESC_RE = /\x1b[@-Z\\-_]/g;
const CTRL_CHARS_RE = /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F]/g;

// Boundary & wire tag patterns (broader + case-insensitive defense-in-depth on top of hooks/store.js)
const FULLWIDTH_ANGLE_BOUNDARY_RE =
  /[\uFF1C<]\s*\/?\s*untrusted_[a-z0-9_]*data\b[^>\uFF1E]*[\uFF1E>]?/gi;
const UNCLOSED_BOUNDARY_RE =
  /<\s*\/?\s*untrusted_[a-z0-9_]*data\b[^\n>]*/gi;
const KNOWN_WIRE_TAG_CI_RE =
  /\[\s*(?:CREW|RAINMAKER|USERCHAMP|HEADHONCHO|PROPELLERHEAD|NECKBEARD|HIPSTER|EDGELORD|INFRASMITH|REDLINE|MEASUREUP|STORYTELLER|CLOUTCHASER|DEALMAKER)-[A-Z0-9_]+(?:\s+[^\]]*)?\]?/gi;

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
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
    .toLowerCase();
  return spaced.split(/[^a-z0-9]+/).filter(Boolean);
}

function isSecretLikeKey(key) {
  if (!key || NON_SECRET_METADATA_KEYS.has(key)) return false;
  const compact = String(key).toLowerCase().replace(/[^a-z0-9]/g, '');
  if (SECRET_KEY_TOKENS.has(compact)) return true;
  const tokens = tokenizeIdentifier(key);
  return tokens.some((t) =>
    t === 'password' ||
    t === 'passwd' ||
    t === 'secret' ||
    t === 'token' ||
    t === 'cookie' ||
    t === 'credential' ||
    t === 'credentials' ||
    t === 'authorization'
  );
}

function globToRegExp(pattern) {
  const escaped = String(pattern || '').replace(/[.+^${}()|[\]\\]/g, '\\$&');
  const regexStr = `^${escaped.replace(/\*/g, '.*').replace(/\?/g, '.')}$`;
  return new RegExp(regexStr, 'i');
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
 * and `--password-store=basic` (preventing macOS Keychain / Linux Secret Service access).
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
  const hasMockKeychain = tokens.includes('--use-mock-keychain');
  let hasBasicPasswordStore = tokens.includes('--password-store=basic');
  if (!hasBasicPasswordStore) {
    for (let i = 0; i < tokens.length - 1; i++) {
      if (tokens[i] === '--password-store' && tokens[i + 1] === 'basic') {
        hasBasicPasswordStore = true;
        break;
      }
    }
  }

  const missingFlags = [];
  if (!hasMockKeychain) missingFlags.push('--use-mock-keychain');
  if (!hasBasicPasswordStore) missingFlags.push('--password-store=basic');

  return {
    valid: missingFlags.length === 0,
    missingFlags,
    reason:
      missingFlags.length === 0
        ? null
        : `Chrome/CDP args missing required safe keychain flags: ${missingFlags.join(', ')}`,
  };
}

function collectBrowserArgChecks(config) {
  const checks = [];
  const inspectContainer = (obj, prefix) => {
    if (!isPlainObject(obj)) return;
    for (const field of ['browserArgs', 'chromeArgs', 'cdpArgs']) {
      if (Object.prototype.hasOwnProperty.call(obj, field) && obj[field] !== undefined) {
        checks.push({ path: prefix ? `${prefix}.${field}` : field, args: obj[field] });
      }
    }

    const cmd = typeof obj.command === 'string' ? obj.command : '';
    const argsVal = obj.args;
    const argsTokens = Array.isArray(argsVal)
      ? argsVal.filter((x) => typeof x === 'string')
      : typeof argsVal === 'string'
        ? argsVal.trim().split(/\s+/).filter(Boolean)
        : [];
    const combined = `${cmd} ${argsTokens.join(' ')}`.trim();

    if (combined && CHROME_OR_CDP_RE.test(combined)) {
      checks.push({
        path: prefix ? `${prefix}.args` : 'args',
        args: argsVal !== undefined ? argsVal : cmd,
      });
    } else if (
      (prefix === 'browser' || prefix === 'cdp') &&
      Object.prototype.hasOwnProperty.call(obj, 'args') &&
      obj.args !== undefined
    ) {
      checks.push({ path: `${prefix}.args`, args: obj.args });
    }
  };

  inspectContainer(config, '');
  if (isPlainObject(config.browser)) inspectContainer(config.browser, 'browser');
  if (isPlainObject(config.cdp)) inspectContainer(config.cdp, 'cdp');
  if (isPlainObject(config.server)) inspectContainer(config.server, 'server');
  return checks;
}

function scanConfigForSecrets(config, errors) {
  const reportedPaths = new Set();
  const pushSecretErr = (fieldPath, detail) => {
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

    if (inEnvMap) {
      if (!ENV_VAR_REF_RE.test(trimmed)) {
        pushSecretErr(
          fieldPath,
          'env mapping value must be an environment variable reference like ${VAR_NAME}, never a literal value'
        );
        return;
      }
    }

    const guardHit = findSecret(val, 'full');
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

    if (AUTH_HEADER_LITERAL_RE.test(val)) {
      pushSecretErr(fieldPath, 'embedded authorization header or cookie literal detected');
      return;
    }

    if (keyName) {
      const synthetic = `${keyName}: "${val.replace(/"/g, '')}"`;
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

  const walk = (node, fieldPath, keyName, inEnvMap, depth) => {
    if (depth > 16 || node === null || node === undefined) return;
    if (typeof node === 'string') {
      inspectStringValue(node, fieldPath || '$', keyName, inEnvMap);
      return;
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
}

function validateAllowlistArray(list, fieldPath, blockedRegexes, errors) {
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
    if (/[\s*?]/.test(toolName)) {
      errors.push({
        code: 'MCP_TOOL_NAME_INVALID',
        path: itemPath,
        message: `Tool allowlist entry "${toolName.slice(0, 64)}" must not contain whitespace or wildcards`,
      });
      continue;
    }

    const tokens = tokenizeIdentifier(toolName);
    const mutatingVerb = tokens.find((tok) => MUTATING_VERBS_SET.has(tok));
    if (mutatingVerb) {
      errors.push({
        code: 'MCP_MUTATING_TOOL_REJECTED',
        path: itemPath,
        message: `Mutating tool "${toolName}" rejected (matched forbidden verb "${mutatingVerb}")`,
      });
      continue;
    }

    if (tokens.length === 0 || !READ_ONLY_VERBS_SET.has(tokens[0])) {
      errors.push({
        code: 'MCP_NON_READONLY_TOOL_REJECTED',
        path: itemPath,
        message: `Tool "${toolName}" must begin with a read-only verb (${READ_ONLY_VERBS.slice(0, 4).join(', ')}, ...)`,
      });
      continue;
    }

    for (const { pattern, regex } of blockedRegexes) {
      if (regex.test(toolName)) {
        errors.push({
          code: 'MCP_BLOCKED_TOOL_MATCH',
          path: itemPath,
          message: `Tool "${toolName}" matches blockedToolPatterns entry "${pattern}"`,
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
  const rawCompartment =
    opts.complianceCompartment == null ? 'commercial' : String(opts.complianceCompartment);
  const complianceCompartment = rawCompartment.trim().toLowerCase() || 'commercial';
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
  scanConfigForSecrets(config, errors);

  // 2. Mode & schema checks
  if (config.schemaVersion !== undefined && config.schemaVersion !== 1) {
    errors.push({
      code: 'MCP_SCHEMA_VERSION_INVALID',
      path: 'schemaVersion',
      message: `Unsupported schemaVersion "${String(config.schemaVersion)}": expected 1`,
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
      message: `Connector mode must be strictly "read-only" (got "${String(config.mode)}")`,
    });
  }

  if (config.authMode !== undefined && config.authMode !== 'env-var-only') {
    errors.push({
      code: 'MCP_AUTH_MODE_INVALID',
      path: 'authMode',
      message: `Connector authMode must be "env-var-only" (got "${String(config.authMode)}")`,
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
  const blockedRegexes = [];
  if (Array.isArray(config.blockedToolPatterns)) {
    for (const pat of config.blockedToolPatterns) {
      if (typeof pat === 'string' && pat.trim()) {
        blockedRegexes.push({ pattern: pat.trim(), regex: globToRegExp(pat.trim()) });
      }
    }
  } else if (strictTemplate) {
    errors.push({
      code: 'MCP_BLOCKED_PATTERNS_MISSING',
      path: 'blockedToolPatterns',
      message: 'Template must declare non-empty blockedToolPatterns',
    });
  }

  validateAllowlistArray(config.readOnlyToolsAllowlist, 'readOnlyToolsAllowlist', blockedRegexes, errors);
  if (Array.isArray(config.allowedTools)) {
    validateAllowlistArray(config.allowedTools, 'allowedTools', blockedRegexes, errors);
  }
  if (Array.isArray(config.tools)) {
    validateAllowlistArray(config.tools, 'tools', blockedRegexes, errors);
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
      message: `Unknown complianceCompartment "${complianceCompartment}": failing closed (allowed: ${ALLOWED_COMPARTMENTS.join(', ')})`,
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

  return {
    valid: errors.length === 0,
    id: typeof config.id === 'string' ? config.id : null,
    provider: typeof config.provider === 'string' ? config.provider : null,
    mode: typeof config.mode === 'string' ? config.mode : null,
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
    opts.complianceCompartment == null
      ? 'commercial'
      : String(opts.complianceCompartment).trim().toLowerCase() || 'commercial';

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
      .replace(UNCLOSED_BOUNDARY_RE, '(neutralized-boundary-tag)');
    if (next === out) break;
    out = next;
  }
  return out;
}

function neutralizeWireTags(text) {
  let out = stripSpoofedWireTags(String(text == null ? '' : text));
  KNOWN_WIRE_TAG_CI_RE.lastIndex = 0;
  out = out.replace(KNOWN_WIRE_TAG_CI_RE, '(neutralized-wire-tag)');
  KNOWN_WIRE_TAG_CI_RE.lastIndex = 0;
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

  GENERIC_LITERAL_ASSIGN_RE.lastIndex = 0;
  out = out.replace(GENERIC_LITERAL_ASSIGN_RE, '$1$2$3[redacted]$3');
  GENERIC_LITERAL_ASSIGN_RE.lastIndex = 0;

  // Scrub Base64 spans that decode to a known secret pattern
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
 * neutralizing prompt-injection directives, ANSI/invisible/bidi characters, nested boundary tags,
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
    Math.max(overheadBytes + 32, rawMax)
  );

  const raw = String(rawBody == null ? '' : rawBody);
  const ansiStripped = stripAnsiAndControls(raw);
  const invisibleStripped = stripInvisibleChars(ansiStripped)
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n');

  // 1. Detect prompt injection and regulated data across raw + de-obfuscated views
  const injRaw = detectPromptInjection(raw);
  const injClean = detectPromptInjection(invisibleStripped);
  const signalsSet = new Set([...(injRaw.signals || []), ...(injClean.signals || [])]);
  for (const rule of DIRECTIVE_INJECTION_RULES) {
    if (rule.regex.test(invisibleStripped)) {
      signalsSet.add(rule.name);
    }
  }
  const injectionSignals = Array.from(signalsSet);

  const regRaw = scanRegulatedData(raw);
  const regClean = scanRegulatedData(invisibleStripped);
  const regulatedDomains = Array.from(
    new Set([...(regRaw.domains || []), ...(regClean.domains || [])])
  );

  // 2. Neutralize boundary tags, spoofed wire tags, prompt-injection lines, and scrub secrets/PII/regulated data
  let sanitized = neutralizeBoundaryTags(invisibleStripped);
  sanitized = neutralizeWireTags(sanitized);
  sanitized = neutralizePromptInjectionLines(sanitized);
  sanitized = scrubAdditionalSecrets(sanitized);
  sanitized = scrubUntrustedBody(sanitized);
  sanitized = neutralizeBoundaryTags(sanitized);
  sanitized = neutralizeWireTags(sanitized);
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

  return opts;
}

function resolveEffectiveCompartment(opts, resolvedRoot, env) {
  if (typeof opts.compartment === 'string' && opts.compartment.trim()) {
    return opts.compartment.trim().toLowerCase();
  }
  try {
    const store = readStore(resolvedRoot, env);
    if (store && typeof store.complianceCompartment === 'string' && store.complianceCompartment.trim()) {
      return store.complianceCompartment.trim().toLowerCase();
    }
  } catch {
    // Fall back to commercial if store is absent or unreadable
  }
  return 'commercial';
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
  const effectiveCompartment = resolveEffectiveCompartment(opts, resolvedRoot, env);

  if (opts.action === 'list') {
    const mcpDir = resolveDefaultMcpDir(opts, resolvedRoot);
    const result = listConnectorTemplates(mcpDir, {
      env,
      enclave: opts.enclave,
      complianceCompartment: effectiveCompartment,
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
    const targetPath = path.resolve(resolvedRoot, opts.file);
    const rawText = readRegularFileBounded(targetPath, {
      encoding: 'utf8',
      maxBytes: MAX_TEMPLATE_FILE_BYTES,
      label: 'MCP connector config',
    });
    const parsed = parseJsonPlainObject(rawText, 'MCP connector config');
    const validation = validateConnectorConfig(parsed, {
      enclave: opts.enclave,
      complianceCompartment: effectiveCompartment,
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
      // Keep the entire JSON stdout strictly <= 8192 bytes (or --max-bytes if smaller)
      // while preserving intact <untrusted_external_human_data>...</untrusted_external_human_data> tags.
      const jsonCeiling = Math.min(DEFAULT_MAX_FENCE_BYTES - 1, opts.maxBytes);
      let payload = {
        ok: true,
        command: 'mcp fence',
        ...fencedResult,
      };
      let serialized = JSON.stringify(payload);
      let budget = opts.maxBytes;

      for (let attempt = 0; attempt < 6 && Buffer.byteLength(serialized, 'utf8') > jsonCeiling; attempt++) {
        const overflow = Buffer.byteLength(serialized, 'utf8') - jsonCeiling;
        budget = Math.max(MIN_FENCE_BYTES, budget - overflow - 32);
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
      if (res.output) process.stdout.write(`${res.output}\n`);
      process.exit(res.exitCode);
    } catch (err) {
      const wantJson = process.argv.includes('--json');
      const msg = err && err.message ? err.message : String(err);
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
  MUTATING_VERBS,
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
