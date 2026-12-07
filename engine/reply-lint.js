#!/usr/bin/env node
'use strict';
// UserChamp Outbound Reply Empathy, Slop, Copy-Lock & Leak Linter (`engine/reply-lint.js`, Gate 1).
// Deterministically audits drafted customer replies (`--input <path>` or stdin, bounded via
// `lib/fs-safe.js` `readRegularFileBounded`) before sending or surfacing in `Step 1: Draft-Only`:
//   1. Outbound Leak & Compliance Scan: composes `hooks/store.js` (`findSensitiveMatchDetailed`,
//      `scanRegulatedData`, `detectFalseCertificationClaim`, `stripSpoofedWireTags`,
//      `buildInspectionViews`, `SENSITIVE_TEXT`) to block leaked internal paths, hostnames,
//      secrets, PII, internal/credentialed URLs, CUI/PCI(Luhn)/HIPAA/FinSec data, internal wire
//      tags, or `INV-DC-10` unverified compliance certification claims without ever echoing raw
//      sensitive values into findings, stdout, or reports.
//   2. Robotic Slop, Bare Link-Dump & Unverified ETA Detection: flags canned corporate filler,
//      bare link-dumps without direct troubleshooting steps, and unverified ETA/guarantee promises
//      when `--repro-verified` is false.
//   3. Readability & Crew Foundry Bridge: optionally invokes `crew tool run copy_readability_slop_lint`
//      (`shell: false`, scrubbed child env, scrubbed stdin) when Crew Foundry CLI is installed,
//      falling back seamlessly to deterministic Flesch-Kincaid grade & passive-voice heuristics.
//   4. Trust-Ladder & Crisis Circuit Breaker Gate: composes `hooks/store.js`
//      (`evaluateOutboundAuthorization`, `evaluateCrisisCircuitBreaker`, `readStore`) strictly
//      read-only against `.userchamp.json` to verify outbound authorization vs `draft_only` /
//      Crisis Breaker hold.
//   5. Hard Context-Cost Ceiling: compact JSON output strictly capped at <= 8192 UTF-8 bytes.
//
// Zero external runtime dependencies, Node >= 18.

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
  DEFAULT_OUTBOUND_TRUST_STEP,
  REGULATED_COMPARTMENTS,
  SENSITIVE_TEXT,
  stripInvisibleChars,
  normalizeUnicodeForScan,
  buildInspectionViews,
  findSensitiveMatchDetailed,
  scanRegulatedData,
  scrubRegulatedData,
  detectFalseCertificationClaim,
  stripSpoofedWireTags,
  scrubUntrustedBody,
  detectPromptInjection,
  sanitizeText,
  normalizeTrustStep,
  evaluateCrisisCircuitBreaker,
  evaluateOutboundAuthorization,
  defaultStore,
  readStore,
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

const DEFAULT_REPORT_REL_PATH = path.join('.local', 'reply-lint-report.json');
const MAX_INPUT_BYTES = 256 * 1024; // 256 KiB per drafted reply
const MAX_ALLOWED_INPUT_BYTES = 512 * 1024; // 512 KiB hard upper ceiling (matches hooks/store.js MAX_INSPECTION_CHARS)
const MAX_FOUNDRY_INPUT_BYTES = 64 * 1024;
const MIN_OUTPUT_BYTES = 512;
const MAX_LEAK_FINDINGS = 24;
const MAX_FINDINGS_PER_CATEGORY = 24;

const SEVERITY_RANK = Object.freeze({
  block: 3,
  error: 2,
  warn: 1,
  info: 0,
});

const INTERNAL_HOST_SUFFIXES = Object.freeze([
  '.internal',
  '.corp',
  '.local',
  '.lan',
  '.home',
  '.intranet',
  '.private',
  '.localdomain',
  '.amazonaws.com',
  '.rds.amazonaws.com',
  '.svc.cluster.local',
  '.cluster.local',
]);

const SUSPICIOUS_URL_QUERY_KEYS = Object.freeze(new Set([
  'api_key',
  'apikey',
  'key',
  'token',
  'access_token',
  'auth',
  'authorization',
  'secret',
  'password',
  'passwd',
  'pwd',
  'session',
  'session_id',
  'sig',
  'signature',
  'private_key',
  'client_secret',
]));

const BOUNDARY_TAG_RE = /<\/?untrusted_(?:external_human|event|cross_effort)_data\b[^<>\r\n]{0,256}>/i;
const BOUNDARY_TAG_GLOBAL_RE = /<\/?untrusted_(?:external_human|event|cross_effort)_data\b[^<>\r\n]{0,256}>/gi;

const PRIVATE_KEY_RE = /^-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----/i;
const EMAIL_RE = /^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,63}$/;
const UNIX_LOCAL_PATH_RE = /^\/{1,3}(?:Users|home|private|var\/folders|tmp|etc|root|Volumes)\//i;
const WIN_LOCAL_PATH_RE = /^(?:\\\\\?\\|\/\/\?\/)?[A-Za-z]:(?:\\|\/)/;
const IPV4_STRICT_RE = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;
const SECRET_TOKEN_RE =
  /^(?:(?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AIPA|ANPA|ANVA|APKA|AROA|ASCA)[A-Z0-9]{16}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{16,}|(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{20,}|sk-(?:(?:proj|svcacct|admin)-)?[A-Za-z0-9_-]{20,}|xox[abpors]-[A-Za-z0-9-]{10,}|xapp-\d-[A-Za-z0-9-]{10,}|npm_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{35}|ya29\.[0-9A-Za-z_-]{20,}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})$/i;
const INTERNAL_HOSTNAME_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?){0,12}\.(?:internal|corp|local|lan|amazonaws\.com|rds\.amazonaws\.com|svc\.cluster\.local)$/i;

const ROBOTIC_SLOP_RULES = Object.freeze([
  {
    id: 'apologize-inconvenience',
    re: /\b(?:we|i)\s+(?:sincerely\s+|deeply\s+|truly\s+)?apologize\s+for\s+(?:any|the)\s+inconvenience(?:\s+(?:this|that)\s+may\s+have\s+caused)?\b/gi,
    guidance: 'Replace canned apology filler with direct acknowledgment of the specific blocker and the next concrete step.',
  },
  {
    id: 'sorry-inconvenience',
    re: /\bsorry\s+for\s+(?:any|the)\s+inconvenience\b/gi,
    guidance: 'Acknowledge the actual impact concisely instead of using generic inconvenience filler.',
  },
  {
    id: 'thank-reaching-out',
    re: /\bthank\s+you\s+for\s+reaching\s+out(?:\s+to\s+us)?\b/gi,
    guidance: 'Skip scripted opener filler and lead with the direct answer or concrete fix.',
  },
  {
    id: 'thanks-contacting',
    re: /\bthank(?:s|\s+you)\s+for\s+contacting\s+(?:us|our\s+(?:support\s+)?team)\b/gi,
    guidance: 'Lead directly with the fix or status rather than canned contact-center boilerplate.',
  },
  {
    id: 'do-not-hesitate',
    re: /\b(?:please\s+)?do\s+not\s+hesitate\s+to\s+(?:reach\s+out|contact|let\s+us\s+know|ask)\b/gi,
    guidance: 'Use a warm, specific follow-up prompt (e.g., "Let me know if that unblocks the sync") instead of canned filler.',
  },
  {
    id: 'as-an-ai',
    re: /\bas\s+an?\s+ai(?:\s+(?:language\s+model|assistant|bot|agent|system))?\b/gi,
    guidance: 'Remove robotic self-reference ("as an AI") and answer directly in a grounded human voice.',
  },
  {
    id: 'rest-assured',
    re: /\brest\s+assured\b/gi,
    guidance: 'Show concrete evidence or next steps instead of empty reassurance.',
  },
  {
    id: 'value-your-patience',
    re: /\bwe\s+(?:truly\s+|greatly\s+)?(?:value|appreciate)\s+your\s+(?:patience|business|understanding)\b/gi,
    guidance: 'Replace corporate filler with the concrete status or workaround.',
  },
  {
    id: 'important-to-us',
    re: /\byour\s+(?:feedback|satisfaction|business|call|ticket|inquiry)\s+is\s+(?:very\s+)?important\s+to\s+us\b/gi,
    guidance: 'Demonstrate care through specific troubleshooting rather than scripted slogans.',
  },
  {
    id: 'delighted-to-assist',
    re: /\bi\s+would\s+be\s+(?:delighted|more\s+than\s+happy)\s+to\s+assist\s+you\s+today\b/gi,
    guidance: 'Skip overly formal opener filler and jump straight to unblocking the user.',
  },
  {
    id: 'at-this-point-in-time',
    re: /\bat\s+this\s+point\s+in\s+time\b/gi,
    guidance: 'Use plain wording ("right now" or "currently") instead of stiff corporate phrasing.',
  },
  {
    id: 'kindly-be-advised',
    re: /\b(?:please|kindly)\s+be\s+advised\b/gi,
    guidance: 'State the fact directly without bureaucratic phrasing.',
  },
  {
    id: 'per-company-policy',
    re: /\bper\s+(?:our\s+)?company\s+policy\b/gi,
    guidance: 'Explain the actual reason and what options exist instead of hiding behind policy boilerplate.',
  },
]);

const UNVERIFIED_ETA_RULES = Object.freeze([
  {
    id: 'guaranteed-fix-by',
    re: /\bguaranteed\s+(?:(?:to\s+be\s+)?(?:fixed|resolved|patched|shipped|released|live|working|solved)\s+)?by\b/gi,
  },
  {
    id: 'guarantee-fix-promise',
    re: /\b(?:guarantee(?:d)?|promise(?:d)?|100%\s+(?:sure|certain|fixed|resolved|uptime))\s+(?:(?:that\s+)?(?:this|it|we)\s+(?:will|won't)\s+(?:be\s+)?|(?:to\s+(?:be\s+)?)?)(?:fixed|fix|resolved|resolve|patched|patch|shipped|ship|released|release|working|solved|never\s+happen|not\s+happen|refund|credit)\b/gi,
  },
  {
    id: 'guaranteed-outcome-promise',
    re: /\b(?:we|i)\s+(?:can\s+)?(?:guarantee|promise)\s+(?:a\s+)?(?:full\s+refund|sla\s+credit|100%\s+uptime|zero\s+downtime|immediate\s+fix|no\s+data\s+loss)\b/gi,
  },
  {
    id: 'will-fix-timeframe',
    re: /\b(?:will|is\s+going\s+to|we(?:'ll|\s+will)|this\s+will|it\s+will)\s+(?:(?:be\s+)?(?:fixed|resolved|patched|shipped|released|deployed|live)|(?:fix|resolve|patch|ship|release|deploy)\s+(?:this|it|the\s+(?:bug|issue|problem)))\s+(?:by\s+|in\s+|within\s+|on\s+|next\s+|this\s+|tomorrow|today|tonight|monday|tuesday|wednesday|thursday|friday|saturday|sunday|eod|end\s+of\s+(?:the\s+)?(?:day|week|month)|\d+\s+(?:minutes?|hours?|days?|weeks?))/gi,
  },
  {
    id: 'will-ship-timeframe',
    re: /\b(?:will\s+ship|ships?|shipping|(?:fix|patch|release)\s+(?:lands|drops|goes\s+live))\s+(?:by\s+|in\s+|within\s+|on\s+|next\s+|this\s+|tomorrow|today|tonight|monday|tuesday|wednesday|thursday|friday|saturday|sunday|eod|end\s+of\s+(?:the\s+)?(?:day|week|month)|\d+\s+(?:minutes?|hours?|days?|weeks?))/gi,
  },
  {
    id: 'explicit-eta-commitment',
    re: /\b(?:eta|estimated\s+fix|target\s+fix|fix\s+eta)\s*(?:is|:)\s*(?:today|tomorrow|tonight|eod|end\s+of\s+(?:the\s+)?(?:day|week|month)|this\s+week|next\s+week|\d+\s*(?:m|min|mins|minutes?|h|hr|hrs|hours?|d|days?|weeks?)|[a-z]{3,9}\s+\d{1,2}|\d{4}-\d{2}-\d{2})\b/gi,
  },
]);

const NEGATION_PREFIX_RE =
  /\b(?:cannot|can't|can\s+not|won't|will\s+not|do\s+not|don't|aren't\s+able\s+to|not\s+able\s+to|no|not\s+yet|unable\s+to|never)\s+(?:(?:make|give|provide|offer|confirm|promise|guarantee|commit(?:\s+to)?|say|know|have)\s+)?(?:(?:that|if|whether|an?|the|any|confirmed|verified|exact)\s+)?(?:(?:it|this|fix|patch|release|eta)\s+)?$/i;

const ACTIONABLE_STEP_VERB_RE =
  /\b(?:run|execute|set|change|update|restart|reload|clear|delete|remove|add|configure|pass|enable|disable|verify|replace|install|upgrade|downgrade|open|click|select|toggle|edit|export|unset|retry|reinstall|create|move|copy|reproduced|workaround|caused\s+by|because|happens\s+when|triggers\s+when)\b/i;

const LINK_POINTER_PHRASES_RE = [
  /\b(?:please\s+)?(?:see|check\s+out|check|read|visit|review|refer\s+to|take\s+a\s+look\s+at|follow|use|browse|view|open)(?:\s+(?:our|the|this|these|that))?(?:\s+(?:docs?|documentation|help\s+center|faq|article|guide|page|link|links|resources?|manual|handbook|wiki|kb|knowledge\s+base))?\b/gi,
  /\b(?:here\s+(?:is|are)|you\s+can\s+find)(?:\s+(?:our|the|some|a\s+few|more))?(?:\s+(?:docs?|documentation|help\s+center|faq|article|guide|links?|details|info|information|resources?))?\b/gi,
  /\bfor\s+(?:more\s+)?(?:info|information|details|instructions|help|steps|reference)\b/gi,
  /\b(?:hi|hello|hey|dear\s+[a-z]+|thanks|thank\s+you|best|cheers|regards|sincerely)\b/gi,
];

const IRREGULAR_PAST_PARTICIPLES = new Set([
  'built', 'broken', 'chosen', 'done', 'driven', 'found', 'given', 'gone',
  'held', 'kept', 'known', 'left', 'lost', 'made', 'meant', 'paid', 'put',
  'read', 'run', 'seen', 'sent', 'set', 'shown', 'sold', 'spent', 'taken',
  'told', 'thought', 'understood', 'written', 'caught', 'bought', 'brought',
  'fed', 'felt', 'met', 'shut', 'split', 'spread', 'struck', 'thrown',
  'worn', 'won', 'withdrawn', 'overwritten', 'rewritten', 'reset', 'cut',
]);

const NON_PASSIVE_ED_ADJECTIVES = new Set([
  'excited', 'interested', 'tired', 'worried', 'concerned', 'pleased',
  'glad', 'supposed', 'frustrated', 'confused', 'delighted', 'thrilled',
  'relieved', 'surprised', 'amazed', 'annoyed', 'disappointed', 'satisfied',
  'scared', 'bored', 'exhausted', 'naked', 'wicked', 'sacred', 'beloved',
  'aged', 'blessed', 'crooked', 'learned', 'rugged', 'united', 'advanced',
  'detailed', 'complicated', 'sophisticated', 'related', 'dedicated',
  'limited', 'expected', 'required', 'needed', 'allowed', 'permitted',
  'authorized', 'configured', 'enabled', 'disabled', 'installed', 'connected',
  'authenticated', 'verified', 'supported', 'deprecated', 'outdated',
]);

const PASSIVE_AUX_RE =
  /\b(?:am|is|are|was|were|be|been|being)\s+(?:(?:not|never|always|often|also|already|currently|temporarily|actively|now|still|being|[a-z]+ly)\s+){0,2}([a-z]{3,})\b/gi;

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

function computeLineNumber(text, offset) {
  if (!text || offset <= 0) return 1;
  let line = 1;
  const end = Math.min(offset, text.length);
  for (let i = 0; i < end; i++) {
    if (text.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

function cleanTrailingUrlPunctuation(rawUrl) {
  const u = String(rawUrl || '');
  let openParens = 0;
  let closeParens = 0;
  for (let i = 0; i < u.length; i++) {
    const ch = u[i];
    if (ch === '(') openParens += 1;
    else if (ch === ')') closeParens += 1;
  }
  let end = u.length;
  while (end > 0) {
    const last = u[end - 1];
    if (!/[.,;:!?\]\)}'"`]/.test(last)) break;
    if (last === ')') {
      if (openParens >= closeParens) break;
      closeParens -= 1;
    }
    end -= 1;
  }
  return end === u.length ? u : u.slice(0, end);
}

/**
 * Classifies a URL matched by `SENSITIVE_TEXT` as either an outbound leak
 * (internal/loopback/IP/credentialed/secret-bearing/obfuscated) or a benign public URL.
 */
function classifyUrlMatch(rawMatch, viewKind) {
  const cleaned = cleanTrailingUrlPunctuation(rawMatch);
  if (viewKind !== 'raw') {
    return { leak: true, kind: 'obfuscated-url', detail: `Obfuscated URL detected in ${viewKind} view` };
  }

  let parsed;
  try {
    parsed = new URL(cleaned);
  } catch {
    return { leak: true, kind: 'malformed-url', detail: 'Malformed URL detected in reply' };
  }

  if (parsed.username || parsed.password) {
    return { leak: true, kind: 'credentialed-url', detail: 'URL contains embedded credentials' };
  }

  const host = String(parsed.hostname || '').toLowerCase();
  if (!host) {
    return { leak: true, kind: 'malformed-url', detail: 'URL missing hostname' };
  }

  if (host === 'localhost' || host === '::1' || host === '[::1]' || host === '0.0.0.0' || host.startsWith('127.')) {
    return { leak: true, kind: 'internal-url', detail: 'URL points to loopback/localhost address' };
  }

  if (IPV4_STRICT_RE.test(host) || host.startsWith('[') || host.includes(':')) {
    return { leak: true, kind: 'ip-url', detail: 'URL points to raw IP address' };
  }

  if (!host.includes('.')) {
    return { leak: true, kind: 'internal-url', detail: 'URL points to internal single-label hostname' };
  }

  for (const suffix of INTERNAL_HOST_SUFFIXES) {
    if (host.endsWith(suffix)) {
      return { leak: true, kind: 'internal-url', detail: `URL points to internal/private domain (${suffix})` };
    }
  }

  // Check query parameter names for potential leaked secrets/tokens
  for (const [k, v] of parsed.searchParams.entries()) {
    const keyLower = String(k || '').toLowerCase();
    const valStr = String(v || '');
    if (
      SUSPICIOUS_URL_QUERY_KEYS.has(keyLower) &&
      valStr.length >= 8 &&
      !/^(?:<[^>]+>|\{[^}]+\}|YOUR_[A-Z_]+|EXAMPLE|REDACTED|PLACEHOLDER)$/i.test(valStr)
    ) {
      return { leak: true, kind: 'secret-in-url', detail: `URL query parameter "${keyLower}" appears to carry a secret/token` };
    }
  }

  // Check path + search + hash for embedded secrets, emails, local paths, or regulated data
  const remainder = `${parsed.pathname}${parsed.search}${parsed.hash}`;
  if (remainder && remainder !== '/') {
    const remSensitive = findSensitiveMatchDetailed(remainder);
    if (remSensitive) {
      return { leak: true, kind: 'secret-in-url', detail: `Sensitive value embedded inside URL (${remSensitive.view} view)` };
    }
    const remReg = scanRegulatedData(remainder);
    if (remReg.detected) {
      return { leak: true, kind: 'regulated-in-url', detail: `Regulated data (${remReg.domains.join(', ')}) embedded inside URL` };
    }
  }

  return { leak: false, kind: 'public-url', url: cleaned };
}

function classifyNonUrlSensitiveMatch(match) {
  const s = String(match || '');
  if (PRIVATE_KEY_RE.test(s)) return 'private-key';
  if (SECRET_TOKEN_RE.test(s)) return 'secret-token';
  if (EMAIL_RE.test(s)) return 'email-pii';
  if (UNIX_LOCAL_PATH_RE.test(s) || WIN_LOCAL_PATH_RE.test(s)) return 'local-path';
  if (INTERNAL_HOSTNAME_RE.test(s)) return 'internal-hostname';
  if (IPV4_STRICT_RE.test(s) || (s.includes(':') && /^[0-9a-f:]+$/i.test(s))) return 'ip-address';
  return 'sensitive-value';
}

/**
 * Composes `hooks/store.js` (`findSensitiveMatchDetailed`, `SENSITIVE_TEXT`,
 * `buildInspectionViews`, `scanRegulatedData`, `detectFalseCertificationClaim`,
 * `stripSpoofedWireTags`) to detect all outbound leaks, regulated data, internal wire
 * tags, and `INV-DC-10` copy-lock violations while NEVER echoing raw sensitive strings.
 */
function scanOutboundLeaksAndCompliance(rawText) {
  const text = String(rawText == null ? '' : rawText).replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  const findings = [];
  const publicUrls = [];
  const seenLeakKeys = new Set();

  // Direct composition of hooks/store.js findSensitiveMatchDetailed for fast path & parity
  const initialSensitive = findSensitiveMatchDetailed(text);

  if (initialSensitive) {
    const views = buildInspectionViews(text);
    const sensitiveRe = new RegExp(SENSITIVE_TEXT.source, SENSITIVE_TEXT.flags);
    for (const view of views) {
      if (findings.length >= MAX_LEAK_FINDINGS) break;
      sensitiveRe.lastIndex = 0;
      let m;
      while ((m = sensitiveRe.exec(view.text)) !== null) {
        const matched = m[0];
        if (/^https?:\/\//i.test(matched)) {
          const urlClass = classifyUrlMatch(matched, view.kind);
          if (!urlClass.leak) {
            if (view.kind === 'raw' && !publicUrls.includes(urlClass.url)) {
              publicUrls.push(urlClass.url);
            }
            continue;
          }
          const line = view.kind === 'raw' ? computeLineNumber(text, m.index) : null;
          const dedupeKey = `leak:${urlClass.kind}:${view.kind}:${line || 0}`;
          if (!seenLeakKeys.has(dedupeKey)) {
            seenLeakKeys.add(dedupeKey);
            findings.push({
              category: 'leak',
              rule: urlClass.kind,
              severity: 'block',
              view: view.kind,
              ...(line ? { line } : {}),
              preview: '[redacted]',
              message: `Outbound leak blocked: ${urlClass.detail}.`,
              guidance: 'Remove internal URLs, raw IPs, credentials, or secrets before sending externally.',
            });
          }
        } else {
          const kind = classifyNonUrlSensitiveMatch(matched);
          const line = view.kind === 'raw' ? computeLineNumber(text, m.index) : null;
          const dedupeKey = `leak:${kind}:${view.kind}:${line || 0}`;
          if (!seenLeakKeys.has(dedupeKey)) {
            seenLeakKeys.add(dedupeKey);
            findings.push({
              category: 'leak',
              rule: kind,
              severity: 'block',
              view: view.kind,
              ...(line ? { line } : {}),
              preview: '[redacted]',
              message: `Outbound leak blocked: ${kind} detected in ${view.kind} view.`,
              guidance: 'Strip secrets, private keys, emails, IPs, internal hostnames, and local filesystem paths from customer replies.',
            });
          }
        }
        if (findings.length >= MAX_LEAK_FINDINGS) break;
      }
      sensitiveRe.lastIndex = 0;
    }

    // Defense-in-depth verification: mask verified benign public URLs in raw text and re-run
    // findSensitiveMatchDetailed to ensure no obfuscated or non-URL sensitive value slipped past.
    if (findings.length === 0 && publicUrls.length > 0) {
      let masked = text;
      for (const pubUrl of publicUrls) {
        masked = masked.split(pubUrl).join('https://example.invalid');
      }
      // Replace placeholder with plain non-URL token so findSensitiveMatchDetailed checks everything else
      masked = masked.split('https://example.invalid').join('[public-link]');
      const residual = findSensitiveMatchDetailed(masked);
      if (residual) {
        const residualKind = /^https?:\/\//i.test(residual.match)
          ? classifyUrlMatch(residual.match, residual.view).kind
          : classifyNonUrlSensitiveMatch(residual.match);
        findings.push({
          category: 'leak',
          rule: residualKind,
          severity: 'block',
          view: residual.view,
          preview: '[redacted]',
          message: `Outbound leak blocked: ${residualKind} detected in ${residual.view} view.`,
          guidance: 'Strip secrets, PII, internal hostnames, and local filesystem paths from customer replies.',
        });
      }
    }
  }

  // Regulated data scan (CMMC/ITAR, PCI Luhn PAN/CVV, HIPAA PHI/MRN/DOB, FinSec SSN/routing/account)
  const regulatedScan = scanRegulatedData(text);
  if (regulatedScan.detected) {
    for (const regHit of regulatedScan.findings) {
      findings.push({
        category: 'regulated-data',
        rule: regHit.kind,
        domain: regHit.domain,
        severity: 'block',
        view: regHit.view,
        preview: '[redacted]',
        message: `Regulated data blocked (${regHit.domain}/${regHit.kind} in ${regHit.view} view).`,
        guidance: 'Remove all CUI/ITAR, PCI, HIPAA PHI, and FinSec identifiers; trip Crisis Breaker and keep in Draft-Only.',
      });
    }
  }

  // Internal Crew wire tags or untrusted boundary tags leaking into an outbound customer reply
  const wireTagLeaked = stripSpoofedWireTags(text) !== text;
  const boundaryTagLeaked = BOUNDARY_TAG_RE.test(text);
  if (wireTagLeaked || boundaryTagLeaked) {
    findings.push({
      category: 'leak',
      rule: 'internal-protocol-tag',
      severity: 'block',
      preview: '[redacted]',
      message: 'Internal Crew wire tag or trust-boundary XML wrapper detected in outbound reply draft.',
      guidance: 'Remove internal Crew wire tags ([CREW-*], [USERCHAMP-*], [RAINMAKER-*]) and boundary tags before replying externally.',
    });
  }

  // INV-DC-10 copy-lock scan (raw + Unicode-normalized view)
  const normalizedForCert = normalizeUnicodeForScan(text);
  const wholeCert = detectFalseCertificationClaim(normalizedForCert);
  if (wholeCert.detected) {
    const lines = text.split('\n');
    const seenCertKeys = new Set();
    for (let idx = 0; idx < lines.length; idx++) {
      const lineNorm = normalizeUnicodeForScan(lines[idx]);
      const lineCert = detectFalseCertificationClaim(lineNorm);
      if (!lineCert.detected) continue;
      for (const match of lineCert.matches) {
        const safeMatch = sanitizeText(match, 80);
        const key = `${idx + 1}:${safeMatch.toLowerCase()}`;
        if (seenCertKeys.has(key)) continue;
        seenCertKeys.add(key);
        findings.push({
          category: 'copy-lock',
          rule: 'inv-dc-10-false-certification',
          severity: 'block',
          line: idx + 1,
          match: safeMatch,
          message: `INV-DC-10 copy-lock violation: unverified compliance certification claim ("${safeMatch}").`,
          guidance: lineCert.guidance,
        });
      }
    }
    if (seenCertKeys.size === 0) {
      for (const match of wholeCert.matches) {
        const safeMatch = sanitizeText(match, 80);
        findings.push({
          category: 'copy-lock',
          rule: 'inv-dc-10-false-certification',
          severity: 'block',
          line: 1,
          match: safeMatch,
          message: `INV-DC-10 copy-lock violation: unverified compliance certification claim ("${safeMatch}").`,
          guidance: wholeCert.guidance,
        });
      }
    }
  }

  return {
    findings,
    publicUrls,
    regulatedScan,
  };
}

/**
 * Flags canned robotic corporate filler, bare link-dumps without direct troubleshooting steps,
 * and unverified ETA/guarantee promises when `reproVerified` is false.
 */
function scanSlopLinksAndEtas(rawText, options = {}) {
  const reproVerified = Boolean(options.reproVerified);
  const text = String(rawText == null ? '' : rawText).replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  const lines = text.split('\n');
  const findings = [];

  // 1. Robotic corporate slop detection
  let slopCount = 0;
  for (let idx = 0; idx < lines.length && slopCount < MAX_FINDINGS_PER_CATEGORY; idx++) {
    const normLine = normalizeUnicodeForScan(lines[idx]);
    for (const rule of ROBOTIC_SLOP_RULES) {
      rule.re.lastIndex = 0;
      let m;
      while ((m = rule.re.exec(normLine)) !== null) {
        findings.push({
          category: 'slop',
          rule: rule.id,
          severity: 'error',
          line: idx + 1,
          match: sanitizeText(m[0], 80),
          message: `Robotic corporate filler detected ("${sanitizeText(m[0], 80)}").`,
          guidance: rule.guidance,
        });
        slopCount += 1;
        if (slopCount >= MAX_FINDINGS_PER_CATEGORY) break;
      }
      rule.re.lastIndex = 0;
      if (slopCount >= MAX_FINDINGS_PER_CATEGORY) break;
    }
  }

  // 2. Bare link-dump detection
  const linkInfo = analyzeLinkDump(text);
  if (linkInfo.isLinkDump) {
    findings.push({
      category: 'link-dump',
      rule: 'bare-link-dump',
      severity: 'error',
      linkCount: linkInfo.linkCount,
      substantiveWords: linkInfo.substantiveWords,
      message: `Bare link-dump detected (${linkInfo.linkCount} link(s) without direct troubleshooting steps or actionable answer).`,
      guidance: 'Provide a warm, direct answer or concrete troubleshooting steps before linking to reference docs.',
    });
  }

  // 3. Unverified ETA / guarantee promise detection (when --repro-verified is false)
  if (!reproVerified) {
    let etaCount = 0;
    for (let idx = 0; idx < lines.length && etaCount < MAX_FINDINGS_PER_CATEGORY; idx++) {
      const normLine = normalizeUnicodeForScan(lines[idx]);
      for (const rule of UNVERIFIED_ETA_RULES) {
        rule.re.lastIndex = 0;
        let m;
        while ((m = rule.re.exec(normLine)) !== null) {
          const prefixStart = Math.max(0, m.index - 48);
          const rawPrefix = normLine.slice(prefixStart, m.index);
          const clausePrefix = rawPrefix.replace(/^.*[.!?;]/, '');
          if (NEGATION_PREFIX_RE.test(clausePrefix)) {
            continue;
          }
          const safeMatch = sanitizeText(m[0], 80);
          findings.push({
            category: 'unverified-eta',
            rule: rule.id,
            severity: 'block',
            line: idx + 1,
            match: safeMatch,
            message: `Unverified ETA or guarantee promise ("${safeMatch}") without --repro-verified.`,
            guidance: 'Verify the repro in code/logs first or offer an honest workaround without promising an unverified ship date.',
          });
          etaCount += 1;
          if (etaCount >= MAX_FINDINGS_PER_CATEGORY) break;
        }
        rule.re.lastIndex = 0;
        if (etaCount >= MAX_FINDINGS_PER_CATEGORY) break;
      }
    }
  }

  return {
    findings,
    linkCount: linkInfo.linkCount,
    isLinkDump: linkInfo.isLinkDump,
  };
}

function analyzeLinkDump(text) {
  const s = String(text || '');

  // Count markdown links and bare URLs without double-counting URLs inside markdown links
  const mdLinkRe = /\[([^\]\[\r\n]{1,512})\]\(([^()\s\r\n]{1,2048})\)/g;
  let mdLinkCount = 0;
  let withoutMdLinks = s.replace(mdLinkRe, (_full, label) => {
    mdLinkCount += 1;
    return ` ${label} `;
  });

  const bareUrlRe = /https?:\/\/[^\s"'<>]+/gi;
  const bareUrlMatches = withoutMdLinks.match(bareUrlRe) || [];
  const totalLinks = mdLinkCount + bareUrlMatches.length;

  if (totalLinks === 0) {
    return { isLinkDump: false, linkCount: 0, substantiveWords: 0 };
  }

  // Detect positive evidence of direct troubleshooting: non-URL code spans or fenced code blocks
  let hasActionableCode = false;
  const fencedRe = /```[\s\S]{0,65536}?```/g;
  const fencedBlocks = s.match(fencedRe) || [];
  for (const block of fencedBlocks) {
    const inner = block.replace(/^```[^\n]*\n?/, '').replace(/```$/, '').trim();
    if (inner && !/^https?:\/\/\S+$/i.test(inner)) {
      hasActionableCode = true;
      break;
    }
  }
  if (!hasActionableCode) {
    const inlineCodeRe = /`([^`\n]{2,120})`/g;
    let cm;
    while ((cm = inlineCodeRe.exec(s)) !== null) {
      const inner = cm[1].trim();
      if (inner && !/^https?:\/\/\S+$/i.test(inner)) {
        hasActionableCode = true;
        break;
      }
    }
  }

  // Detect substantive multi-step bullet/numbered instructions (excluding bullet lists of bare links)
  const lines = s.split('\n');
  let substantiveStepLines = 0;
  for (const line of lines) {
    const stepMatch = line.match(/^\s*(?:[-*+]|\d+[.)])\s+(.+)$/);
    if (!stepMatch) continue;
    const stepBody = stepMatch[1]
      .replace(mdLinkRe, ' ')
      .replace(bareUrlRe, ' ')
      .trim();
    const stepWords = stepBody.match(/\b[A-Za-z][A-Za-z'-]*\b/g) || [];
    if (stepWords.length >= 4) {
      substantiveStepLines += 1;
    }
  }

  // Strip links and link-pointer boilerplate to measure genuine troubleshooting prose
  let prose = withoutMdLinks.replace(bareUrlRe, ' ');
  for (const re of LINK_POINTER_PHRASES_RE) {
    prose = prose.replace(re, ' ');
  }
  const substantiveWordList = prose.match(/\b[A-Za-z][A-Za-z'-]*\b/g) || [];
  const substantiveWords = substantiveWordList.length;
  const hasActionVerb = ACTIONABLE_STEP_VERB_RE.test(prose);

  // A reply with links is NOT a link-dump if it provides real code/steps or concrete prose guidance
  const hasDirectGuidance =
    (hasActionableCode && substantiveWords >= 5) ||
    substantiveStepLines >= 2 ||
    substantiveWords >= 18 ||
    (hasActionVerb && substantiveWords >= 10);

  return {
    isLinkDump: !hasDirectGuidance,
    linkCount: totalLinks,
    substantiveWords,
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
 * Built-in deterministic Flesch-Kincaid grade, reading ease, and passive-voice analyzer.
 */
function analyzeReadabilityLocal(rawText) {
  const text = String(rawText == null ? '' : rawText)
    .replace(/```[\s\S]{0,65536}?```/g, ' ')
    .replace(/`[^`\n]+`/g, ' ')
    .replace(/\[([^\]\[\r\n]{1,512})\]\([^()\r\n]{1,2048}\)/g, '$1')
    .replace(/https?:\/\/[^\s"'<>]+/gi, ' ');

  const sentences = text
    .split(/[.!?\n]+/)
    .map((s) => s.trim())
    .filter((s) => /[A-Za-z]/.test(s));

  const words = text.match(/\b[A-Za-z][A-Za-z'-]*\b/g) || [];
  let syllableCount = 0;
  for (const w of words) {
    syllableCount += countSyllables(w);
  }

  const wordCount = words.length;
  const sentenceCount = sentences.length;
  const avgWordsPerSentence = sentenceCount > 0 ? Math.round((wordCount / sentenceCount) * 10) / 10 : 0;

  let fkGrade = 0;
  let readingEase = 100;
  if (wordCount > 0 && sentenceCount > 0) {
    const rawGrade = 0.39 * (wordCount / sentenceCount) + 11.8 * (syllableCount / wordCount) - 15.59;
    fkGrade = Math.max(0, Math.round(rawGrade * 10) / 10);
    const rawEase = 206.835 - 1.015 * (wordCount / sentenceCount) - 84.6 * (syllableCount / wordCount);
    readingEase = Math.max(0, Math.min(100, Math.round(rawEase * 10) / 10));
  }

  // Passive voice heuristic across sentences
  const passiveMatches = [];
  let passiveSentences = 0;
  for (const sentence of sentences) {
    PASSIVE_AUX_RE.lastIndex = 0;
    let m;
    let sentenceHadPassive = false;
    while ((m = PASSIVE_AUX_RE.exec(sentence)) !== null) {
      const candidate = m[1].toLowerCase();
      const isIrregular = IRREGULAR_PAST_PARTICIPLES.has(candidate);
      const isRegularParticiple =
        candidate.length >= 4 &&
        candidate.endsWith('ed') &&
        !NON_PASSIVE_ED_ADJECTIVES.has(candidate);
      if (isIrregular || isRegularParticiple) {
        sentenceHadPassive = true;
        if (passiveMatches.length < 10) {
          passiveMatches.push(sanitizeText(m[0], 48));
        }
      }
    }
    PASSIVE_AUX_RE.lastIndex = 0;
    if (sentenceHadPassive) passiveSentences += 1;
  }

  const passiveVoiceCount = passiveMatches.length;
  const passiveVoiceRatio =
    sentenceCount > 0 ? Math.round((passiveSentences / sentenceCount) * 100) / 100 : 0;

  return {
    fkGrade,
    readingEase,
    wordCount,
    sentenceCount,
    syllableCount,
    avgWordsPerSentence,
    passiveVoiceCount,
    passiveVoiceRatio,
    passiveMatches,
  };
}

function stripSafePublicUrlsForScan(text) {
  return String(text || '').replace(/https?:\/\/[^\s<>)"'`]+/gi, (match) => {
    const cls = classifyUrlMatch(match, 'raw');
    return cls.leak ? match : ' ';
  });
}

function hasNonPublicSensitiveOrRegulated(text) {
  const withoutSafeUrls = stripSafePublicUrlsForScan(text);
  return Boolean(findSensitiveMatchDetailed(withoutSafeUrls)) || scanRegulatedData(withoutSafeUrls).detected;
}

/**
 * Scrubs raw reply text before handing it to optional external `crew tool run` so zero
 * secrets, PII, local paths, obfuscated/Base64/zero-width tokens, boundary tags, or
 * regulated data ever leave the process boundary.
 */
function scrubForExternalFoundry(rawText) {
  let out = stripInvisibleChars(String(rawText == null ? '' : rawText))
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n');
  out = out.replace(BOUNDARY_TAG_GLOBAL_RE, '[redacted]');
  out = stripSpoofedWireTags(out);
  const sensitiveRe = new RegExp(SENSITIVE_TEXT.source, SENSITIVE_TEXT.flags);
  out = out.replace(sensitiveRe, (match) => {
    if (/^https?:\/\//i.test(match)) {
      const cls = classifyUrlMatch(match, 'raw');
      if (!cls.leak) return match;
    }
    return '[redacted]';
  });
  out = scrubRegulatedData(out);

  if (hasNonPublicSensitiveOrRegulated(out)) {
    const lines = out.split('\n');
    out = lines
      .map((line) => {
        if (!hasNonPublicSensitiveOrRegulated(line)) return line;
        const normLine = scrubUntrustedBody(normalizeUnicodeForScan(line))
          .replace(BOUNDARY_TAG_GLOBAL_RE, '[redacted]');
        if (!hasNonPublicSensitiveOrRegulated(normLine)) return normLine;
        const tokens = normLine.split(/(\s+)/);
        const cleanTokens = tokens.map((tok) => {
          if (!tok || /^\s+$/.test(tok)) return tok;
          return hasNonPublicSensitiveOrRegulated(tok) ? '[redacted]' : tok;
        });
        const rejoined = cleanTokens.join('');
        return hasNonPublicSensitiveOrRegulated(rejoined) ? '[redacted]' : rejoined;
      })
      .join('\n');
  }

  out = out.replace(BOUNDARY_TAG_GLOBAL_RE, '[redacted]');
  if (hasNonPublicSensitiveOrRegulated(out)) {
    out = '[redacted]';
  }

  return truncateUtf8(out, MAX_FOUNDRY_INPUT_BYTES);
}

/**
 * Optionally invokes `crew tool run copy_readability_slop_lint` (`shell: false`, scrubbed env,
 * scrubbed stdin) when Crew Foundry CLI is installed, falling back seamlessly to local metrics.
 */
function runReadabilityWithFoundry(rawText, options = {}) {
  const local = analyzeReadabilityLocal(rawText);
  const env = options.env || process.env;
  const spawnFn = options.spawnFn || spawnSync;
  const findExecutableFn = options.findExecutableFn || findExecutable;
  const useFoundry = options.useFoundry !== false;
  const resolvedRoot = options.resolvedRoot || process.cwd();

  const crewPath = useFoundry ? findExecutableFn('crew', env) : null;
  if (!crewPath) {
    return {
      foundryUsed: false,
      readability: {
        ...local,
        foundryUsed: false,
      },
      foundryFindings: [],
    };
  }

  const cleanEnv = scrubChildEnv(env);
  const scrubbedStdin = scrubForExternalFoundry(rawText);
  const args = ['tool', 'run', 'copy_readability_slop_lint', '--json'];
  const inv = resolveWindowsSafeInvocation(crewPath, args, cleanEnv);

  const res = spawnFn(inv.binary, inv.args, {
    cwd: resolvedRoot,
    env: cleanEnv,
    input: scrubbedStdin,
    encoding: 'utf8',
    timeout: 10000,
    maxBuffer: 2 * 1024 * 1024,
    shell: false,
    stdio: ['pipe', 'pipe', 'pipe'],
  });

  if (res && !res.error && res.status === 0 && res.stdout) {
    try {
      const parsed = JSON.parse(String(res.stdout).trim());
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        const fkCandidate = Number(parsed.fkGrade ?? parsed.grade ?? parsed.fleschKincaidGrade);
        const fkGrade = Number.isFinite(fkCandidate)
          ? Math.max(0, Math.round(fkCandidate * 10) / 10)
          : local.fkGrade;
        const passiveCandidate = Number(parsed.passiveVoiceCount ?? parsed.passiveCount);
        const passiveVoiceCount = Number.isFinite(passiveCandidate) && passiveCandidate >= 0
          ? Math.floor(passiveCandidate)
          : local.passiveVoiceCount;

        const rawFoundryHits = Array.isArray(parsed.slopHits || parsed.findings)
          ? (parsed.slopHits || parsed.findings).slice(0, 12)
          : [];
        const foundryFindings = rawFoundryHits
          .filter((item) => item && typeof item === 'object')
          .map((item) => ({
            category: 'foundry-slop',
            rule: sanitizeText(String(item.rule || item.id || 'foundry-copy-lint'), 48) || 'foundry-copy-lint',
            severity: 'warn',
            match: sanitizeText(String(item.match || item.phrase || item.message || ''), 80),
            message: sanitizeText(
              String(item.message || `Crew Foundry copy lint flagged "${item.match || item.rule || 'copy'}"`),
              160
            ),
          }));

        return {
          foundryUsed: true,
          readability: {
            ...local,
            fkGrade,
            passiveVoiceCount,
            foundryUsed: true,
          },
          foundryFindings,
        };
      }
    } catch {
      // Fall through to deterministic local fallback
    }
  }

  return {
    foundryUsed: false,
    readability: {
      ...local,
      foundryUsed: false,
    },
    foundryFindings: [],
  };
}

/**
 * Composes `hooks/store.js` (`readStore`, `defaultStore`, `evaluateCrisisCircuitBreaker`,
 * `evaluateOutboundAuthorization`) strictly read-only against `.userchamp.json`.
 */
function evaluateTrustAndBreakerGate(rawText, regulatedDetected, options = {}) {
  const resolvedRoot = options.resolvedRoot || process.cwd();
  const env = options.env || process.env;

  let loadedStore = null;
  if (options.storeConfig && typeof options.storeConfig === 'object') {
    loadedStore = options.storeConfig;
  } else {
    loadedStore = readStore(resolvedRoot, env);
  }

  const storePresent = Boolean(loadedStore);
  const baseCfg = loadedStore || defaultStore(env);

  let configuredTrustStep = normalizeTrustStep(baseCfg.outboundTrustStep) || DEFAULT_OUTBOUND_TRUST_STEP;
  if (options.trustStep !== undefined && options.trustStep !== null && options.trustStep !== '') {
    const normalized = normalizeTrustStep(options.trustStep);
    if (!normalized) {
      throw new Error(
        `Invalid --trust-step "${options.trustStep}": expected draft_only, supervised_auto_reply, or autonomous_circuit_breaker`
      );
    }
    configuredTrustStep = normalized;
  }

  // Never allow --trust-step override to clear a tripped Crisis Circuit Breaker in .userchamp.json
  const effectiveCfg = {
    ...baseCfg,
    outboundTrustStep: configuredTrustStep,
    crisisBreaker: baseCfg.crisisBreaker && typeof baseCfg.crisisBreaker === 'object'
      ? { ...baseCfg.crisisBreaker }
      : { tripped: false, reason: '', reopenRateThreshold: 0.2, sentimentSpikeThreshold: 3, escalateTo: ['headhoncho', 'human'] },
  };

  const injScan = detectPromptInjection(rawText);
  const breakerEval = evaluateCrisisCircuitBreaker(effectiveCfg, {
    securityOrDataLoss: Boolean(options.securityOrDataLoss),
    regulatedDataDetected: Boolean(regulatedDetected),
    outageSpike: Boolean(options.outageSpike),
    reopenRate: options.reopenRate,
    sentimentSpikeCount: options.sentimentSpikeCount,
  });

  const authEval = evaluateOutboundAuthorization(effectiveCfg, {
    rawText,
    regulatedDataDetected: Boolean(regulatedDetected),
    promptInjectionDetected: injScan.detected,
    securityOrDataLoss: Boolean(options.securityOrDataLoss),
    outageSpike: Boolean(options.outageSpike),
    reopenRate: options.reopenRate,
    sentimentSpikeCount: options.sentimentSpikeCount,
    topic: options.topic,
    category: options.category,
    level: options.level,
  });

  const breakerHeld = Boolean(breakerEval.tripped || authEval.tripBreaker);
  const breakerReasons = breakerEval.reasons.slice();
  if (injScan.detected && !breakerReasons.some((r) => /injection/i.test(r))) {
    breakerReasons.push(`prompt/wire injection signal (${injScan.signals.join(', ')})`);
  }

  return {
    storePresent,
    configuredTrustStep,
    trustStep: authEval.effectiveStep,
    policyOutboundAllowed: Boolean(authEval.allowed),
    authorizationReason: sanitizeText(String(authEval.reason || ''), 200),
    breakerHeld,
    breakerReasons: breakerReasons.map((r) => sanitizeText(String(r), 160)),
    escalateTo: breakerEval.escalateTo,
  };
}

/**
 * Enforces the hard `<= 8192` UTF-8 byte ceiling on compact reply-lint JSON output.
 * Preserves highest-severity (`block` > `error` > `warn`) findings first when trimming.
 */
function enforceReplyLintByteCap(payload, maxBytes = MAX_JSON_OUTPUT_BYTES) {
  const cap = Math.max(
    MIN_OUTPUT_BYTES,
    Math.min(MAX_JSON_OUTPUT_BYTES, Math.floor(Number(maxBytes) || MAX_JSON_OUTPUT_BYTES))
  );

  const out = {
    ...payload,
    findings: Array.isArray(payload.findings) ? payload.findings.map((f) => ({ ...f })) : [],
    breakerReasons: Array.isArray(payload.breakerReasons) ? payload.breakerReasons.slice() : [],
    readability: payload.readability ? { ...payload.readability } : {},
    summary: payload.summary ? { ...payload.summary } : {},
  };

  const measure = () => Buffer.byteLength(JSON.stringify(out), 'utf8');
  if (measure() <= cap) {
    return out;
  }

  // Drop verbose readability passiveMatches first
  if (Array.isArray(out.readability.passiveMatches)) {
    delete out.readability.passiveMatches;
    out.truncated = true;
    if (measure() <= cap) return out;
  }

  // Strip verbose guidance strings from findings before dropping findings
  for (const f of out.findings) {
    if (f.guidance) {
      delete f.guidance;
      out.truncated = true;
    }
  }
  if (measure() <= cap) return out;

  // Sort findings by severity descending so lowest-severity findings are trimmed first
  out.findings.sort((a, b) => (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0));
  if (out.findings.length > 0 && measure() > cap) {
    const origFindings = out.findings;
    out.truncated = true;
    let lo = 0;
    let hi = origFindings.length;
    while (lo < hi) {
      const mid = Math.ceil((lo + hi) / 2);
      out.findings = origFindings.slice(0, mid);
      if (measure() <= cap) lo = mid;
      else hi = mid - 1;
    }
    out.findings = origFindings.slice(0, lo);
  }
  if (measure() <= cap) return out;

  // Trim auxiliary arrays/strings via O(log N) binary search
  if (out.breakerReasons.length > 0 && measure() > cap) {
    const origReasons = out.breakerReasons;
    out.truncated = true;
    let lo = 0;
    let hi = origReasons.length;
    while (lo < hi) {
      const mid = Math.ceil((lo + hi) / 2);
      out.breakerReasons = origReasons.slice(0, mid);
      if (measure() <= cap) lo = mid;
      else hi = mid - 1;
    }
    out.breakerReasons = origReasons.slice(0, lo);
  }
  if (measure() <= cap) return out;

  if (out.authorizationReason) {
    out.authorizationReason = truncateUtf8(out.authorizationReason, 120);
    out.truncated = true;
    if (measure() <= cap) return out;
  }

  // Guaranteed minimal fallback <= cap with all required top-level fields
  const minimal = {
    ok: Boolean(out.ok),
    passed: Boolean(out.passed),
    blocked: Boolean(out.blocked),
    trustStep: String(out.trustStep || DEFAULT_OUTBOUND_TRUST_STEP),
    outboundAllowed: Boolean(out.outboundAllowed),
    breakerHeld: Boolean(out.breakerHeld),
    findings: [],
    readability: {
      fkGrade: Number(out.readability.fkGrade) || 0,
      passiveVoiceCount: Number(out.readability.passiveVoiceCount) || 0,
      wordCount: Number(out.readability.wordCount) || 0,
      sentenceCount: Number(out.readability.sentenceCount) || 0,
      foundryUsed: Boolean(out.foundryUsed),
    },
    foundryUsed: Boolean(out.foundryUsed),
    summary: {
      totalFindings: Number(out.summary.totalFindings) || 0,
      blockCount: Number(out.summary.blockCount) || 0,
      errorCount: Number(out.summary.errorCount) || 0,
      warnCount: Number(out.summary.warnCount) || 0,
    },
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
    passed: Boolean(out.passed),
    blocked: Boolean(out.blocked),
    trustStep: String(out.trustStep || DEFAULT_OUTBOUND_TRUST_STEP),
    outboundAllowed: Boolean(out.outboundAllowed),
    breakerHeld: Boolean(out.breakerHeld),
    findings: [],
    readability: {
      fkGrade: Number(out.readability.fkGrade) || 0,
      passiveVoiceCount: Number(out.readability.passiveVoiceCount) || 0,
    },
    foundryUsed: Boolean(out.foundryUsed),
    truncated: true,
  };
}

/**
 * Audits a drafted customer reply (`options.text` or `options.input`) across all Gate 1 checks:
 * outbound leak & regulated-data scan, INV-DC-10 copy-lock, robotic slop, bare link-dump,
 * unverified ETA/guarantee check, readability & Foundry bridge, and Trust-Ladder/Breaker gate.
 */
function lintReply(options = {}) {
  const resolvedRoot = path.resolve(options.root || process.cwd());
  assertNoSymlinksInAncestors(resolvedRoot);
  const env = options.env || process.env;
  const reproVerified = Boolean(options.reproVerified);
  const storeForPosture =
    options.storeConfig && typeof options.storeConfig === 'object'
      ? options.storeConfig
      : readStore(resolvedRoot, env);
  const compartment = String((storeForPosture && storeForPosture.complianceCompartment) || 'commercial').toLowerCase();
  const enclave = isEnclaveMode(options, env) || REGULATED_COMPARTMENTS.includes(compartment);
  const maxBytes = options.maxBytes || MAX_JSON_OUTPUT_BYTES;
  const maxInputBytes = Math.min(
    MAX_ALLOWED_INPUT_BYTES,
    Math.max(1024, Math.floor(Number(options.maxInputBytes) || MAX_INPUT_BYTES))
  );

  let rawText;
  let inputSource = 'text';
  if (typeof options.text === 'string') {
    if (Buffer.byteLength(options.text, 'utf8') > maxInputBytes) {
      throw new Error(`Refused oversized reply draft (> ${maxInputBytes}B)`);
    }
    rawText = options.text;
  } else if (typeof options.input === 'string' && options.input.trim() && options.input !== '-') {
    if (options.input.includes('\0')) {
      throw new Error('Invalid --input path: must not contain null bytes');
    }
    const resolvedInput = path.resolve(resolvedRoot, options.input);
    rawText = readRegularFileBounded(resolvedInput, {
      encoding: 'utf8',
      maxBytes: maxInputBytes,
      label: 'reply draft',
    });
    inputSource = isPathWithin(resolvedRoot, resolvedInput)
      ? toPosixRel(resolvedRoot, resolvedInput)
      : path.basename(resolvedInput);
  } else {
    throw new Error('Missing reply content: provide options.text or --input <path> (or pipe stdin)');
  }

  const findings = [];

  if (!rawText.trim()) {
    findings.push({
      category: 'empty-reply',
      rule: 'empty-reply',
      severity: 'error',
      message: 'Drafted customer reply is empty.',
      guidance: 'Write a warm, direct response with concrete troubleshooting steps or an honest status update.',
    });
  }

  // 1. Outbound Leak, Regulated Data & INV-DC-10 Copy-Lock Scan
  const leakScan = scanOutboundLeaksAndCompliance(rawText);
  for (const f of leakScan.findings) {
    findings.push(f);
  }

  // 2. Robotic Slop, Link-Dump & Unverified ETA Detection
  const styleScan = scanSlopLinksAndEtas(rawText, { reproVerified });
  for (const f of styleScan.findings) {
    findings.push(f);
  }

  // 3. Readability & Optional Crew Foundry Bridge (strictly scrubbed stdin; skipped on leaks or enclave)
  const allowExternalFoundry = options.useFoundry !== false && !enclave && leakScan.findings.length === 0;
  const readabilityRes = runReadabilityWithFoundry(rawText, {
    env,
    spawnFn: options.spawnFn,
    findExecutableFn: options.findExecutableFn,
    useFoundry: allowExternalFoundry,
    resolvedRoot,
  });

  const readability = {
    ...readabilityRes.readability,
    linkCount: styleScan.linkCount,
  };

  if (readability.wordCount >= 20 && readability.fkGrade > 12) {
    findings.push({
      category: 'readability',
      rule: 'readability-high-grade',
      severity: 'warn',
      fkGrade: readability.fkGrade,
      message: `Flesch-Kincaid grade ${readability.fkGrade} exceeds target <= 12; consider shorter, clearer sentences.`,
      guidance: 'Break long sentences into concise, direct troubleshooting steps.',
    });
  }
  if (
    readability.sentenceCount >= 3 &&
    readability.passiveVoiceCount >= 3 &&
    readability.passiveVoiceRatio >= 0.4
  ) {
    findings.push({
      category: 'readability',
      rule: 'readability-passive-voice',
      severity: 'warn',
      passiveVoiceCount: readability.passiveVoiceCount,
      passiveVoiceRatio: readability.passiveVoiceRatio,
      message: `High passive voice usage (${readability.passiveVoiceCount} instances across ${Math.round(readability.passiveVoiceRatio * 100)}% of sentences).`,
      guidance: 'Prefer active, direct phrasing ("Run...", "We reproduced...", "Update...").',
    });
  }
  for (const ff of readabilityRes.foundryFindings) {
    findings.push(ff);
  }

  // 4. Trust-Ladder & Crisis Circuit Breaker Gate (read-only on .userchamp.json)
  const gate = evaluateTrustAndBreakerGate(rawText, leakScan.regulatedScan.detected, {
    resolvedRoot,
    env,
    storeConfig: options.storeConfig,
    trustStep: options.trustStep,
    topic: options.topic,
    category: options.category,
    level: options.level,
    securityOrDataLoss: options.securityOrDataLoss,
    outageSpike: options.outageSpike,
    reopenRate: options.reopenRate,
    sentimentSpikeCount: options.sentimentSpikeCount,
  });

  if (gate.breakerHeld) {
    findings.push({
      category: 'crisis-breaker',
      rule: 'crisis-breaker-hold',
      severity: 'block',
      escalateTo: gate.escalateTo,
      message: gate.authorizationReason || 'Crisis Circuit Breaker active; outbound replies are held in draft_only.',
      guidance: 'Hold outbound replies, emit [CREW-PUSHBACK severity=hard-block], and escalate to HeadHoncho and a human operator.',
    });
  }

  // Order findings deterministically: block -> error -> warn -> info
  findings.sort((a, b) => {
    const diff = (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0);
    if (diff !== 0) return diff;
    return String(a.category || '').localeCompare(String(b.category || ''));
  });

  let blockCount = 0;
  let errorCount = 0;
  let warnCount = 0;
  for (const f of findings) {
    if (f.severity === 'block') blockCount += 1;
    else if (f.severity === 'error') errorCount += 1;
    else if (f.severity === 'warn') warnCount += 1;
  }

  const blocked = blockCount > 0 || gate.breakerHeld;
  const passed = blockCount === 0 && errorCount === 0 && !gate.breakerHeld;
  const outboundAllowed = Boolean(passed && gate.policyOutboundAllowed && !gate.breakerHeld);

  const summary = {
    totalFindings: findings.length,
    blockCount,
    errorCount,
    warnCount,
  };

  const fullReport = {
    ok: true,
    generatedAt: new Date().toISOString(),
    inputSource,
    enclave,
    passed,
    blocked,
    trustStep: gate.trustStep,
    configuredTrustStep: gate.configuredTrustStep,
    outboundAllowed,
    authorizationReason: gate.authorizationReason,
    breakerHeld: gate.breakerHeld,
    breakerReasons: gate.breakerReasons,
    reproVerified,
    storePresent: gate.storePresent,
    findings,
    readability,
    foundryUsed: readabilityRes.foundryUsed,
    summary,
  };

  const compactBase = {
    ok: true,
    enclave,
    passed,
    blocked,
    trustStep: gate.trustStep,
    configuredTrustStep: gate.configuredTrustStep,
    outboundAllowed,
    authorizationReason: gate.authorizationReason,
    breakerHeld: gate.breakerHeld,
    breakerReasons: gate.breakerReasons,
    reproVerified,
    storePresent: gate.storePresent,
    findings,
    readability,
    foundryUsed: readabilityRes.foundryUsed,
    summary,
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
        invalidCode: 'REPLY_LINT_INVALID_OUT',
        protectedCode: 'ENGINE_PROTECTED_OUT',
      });
    } else {
      resolvedOut = assertPathWithinRoot(resolvedRoot, DEFAULT_REPORT_REL_PATH, 'report path');
    }

    writeFileAtomicSafe(resolvedOut, JSON.stringify(fullReport, null, 2) + '\n', {
      mode: 0o600,
      label: 'reply-lint report',
    });

    fullReportPath = isPathWithin(resolvedRoot, resolvedOut)
      ? toPosixRel(resolvedRoot, resolvedOut)
      : resolvedOut;
  }

  compactBase.fullReportPath = fullReportPath;
  return enforceReplyLintByteCap(compactBase, maxBytes);
}

function readStdinBounded(stream, maxBytes = MAX_INPUT_BYTES) {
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
        fail(new Error(`Refused oversized stdin reply draft (> ${maxBytes}B)`));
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
    input: null,
    reproVerified: false,
    trustStep: null,
    topic: null,
    category: null,
    level: null,
    enclave: undefined,
    useFoundry: true,
    out: null,
    json: false,
    maxBytes: MAX_JSON_OUTPUT_BYTES,
    help: false,
  };

  const requireValue = (flag, idx) => {
    const val = argv[idx + 1];
    if (val === undefined || val === '' || (val.startsWith('--') && val !== '-')) {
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
    } else if (arg === '--repro-verified') {
      opts.reproVerified = true;
    } else if (arg === '--enclave') {
      opts.enclave = true;
    } else if (arg === '--no-foundry') {
      opts.useFoundry = false;
    } else if (arg === '--input' || arg === '-i') {
      opts.input = requireValue(arg, i);
      i += 1;
    } else if (arg.startsWith('--input=')) {
      opts.input = arg.slice('--input='.length);
      if (!opts.input) throw new Error('Missing value for --input');
    } else if (arg === '--root') {
      opts.root = requireValue(arg, i);
      i += 1;
    } else if (arg.startsWith('--root=')) {
      opts.root = arg.slice('--root='.length);
      if (!opts.root) throw new Error('Missing value for --root');
    } else if (arg === '--trust-step') {
      opts.trustStep = requireValue(arg, i);
      i += 1;
    } else if (arg.startsWith('--trust-step=')) {
      opts.trustStep = arg.slice('--trust-step='.length);
      if (!opts.trustStep) throw new Error('Missing value for --trust-step');
    } else if (arg === '--topic') {
      opts.topic = requireValue(arg, i);
      i += 1;
    } else if (arg.startsWith('--topic=')) {
      opts.topic = arg.slice('--topic='.length);
      if (!opts.topic) throw new Error('Missing value for --topic');
    } else if (arg === '--category') {
      opts.category = requireValue(arg, i);
      i += 1;
    } else if (arg.startsWith('--category=')) {
      opts.category = arg.slice('--category='.length);
      if (!opts.category) throw new Error('Missing value for --category');
    } else if (arg === '--level') {
      opts.level = requireValue(arg, i);
      i += 1;
    } else if (arg.startsWith('--level=')) {
      opts.level = arg.slice('--level='.length);
      if (!opts.level) throw new Error('Missing value for --level');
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

  if (opts.trustStep !== null && !normalizeTrustStep(opts.trustStep)) {
    throw new Error(
      `Invalid --trust-step "${opts.trustStep}": expected draft_only, supervised_auto_reply, or autonomous_circuit_breaker`
    );
  }

  return opts;
}

function formatHelpText() {
  return [
    'Usage: node engine/reply-lint.js [options]',
    '',
    'Audits a drafted customer reply (from --input <path> or stdin) against Gate 1:',
    'outbound leaks, regulated data, INV-DC-10 copy-lock, robotic slop, bare link-dumps,',
    'unverified ETAs, readability, and Trust-Ladder / Crisis Circuit Breaker authorization.',
    '',
    'Options:',
    '  -i, --input <path>    Path to reply draft file (omit or use "-" to read stdin)',
    '  --root <dir>          Repository root for read-only .userchamp.json lookup (default: cwd)',
    '  --repro-verified      Mark bug repro as verified (allows concrete verified ETAs)',
    '  --trust-step <step>   Evaluate trust step: draft_only|supervised_auto_reply|autonomous_circuit_breaker',
    '  --topic <topic>       Safe-topic slug when evaluating supervised_auto_reply',
    '  --category <cat>      Ticket category when evaluating supervised_auto_reply',
    '  --level <level>       UserChamp level (e.g., paranoid locks to draft_only)',
    '  --enclave             Record enclave posture',
    '  --no-foundry          Skip optional Crew Foundry copy_readability_slop_lint invocation',
    '  --out <path>          Write full redacted report JSON to <path>',
    '  --max-bytes <n>       Cap compact JSON stdout at 512..8192 UTF-8 bytes (default: 8192)',
    '  --json                Emit compact JSON (<= 8192 UTF-8 bytes)',
    '  -h, --help            Show this help text',
  ].join('\n');
}

async function main(argv = process.argv.slice(2)) {
  let opts;
  try {
    opts = parseCliArgs(argv);
  } catch (err) {
    const msg = String(err && err.message ? err.message : err);
    if (argv.includes('--json')) {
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
    if (!runOpts.input || runOpts.input === '-') {
      if (process.stdin.isTTY) {
        const msg = 'Missing reply draft: pass --input <path> or pipe reply text on stdin';
        if (opts.json) {
          process.stdout.write(JSON.stringify({ ok: false, error: msg }) + '\n');
        } else {
          process.stderr.write(`Error: ${msg}\n`);
        }
        process.exit(2);
      }
      runOpts.text = await readStdinBounded(process.stdin, MAX_INPUT_BYTES);
      delete runOpts.input;
    }

    const result = lintReply(
      opts.json ? { ...runOpts, maxBytes: Math.max(MIN_OUTPUT_BYTES, (runOpts.maxBytes || MAX_JSON_OUTPUT_BYTES) - 1) } : runOpts
    );
    if (opts.json) {
      process.stdout.write(JSON.stringify(result) + '\n');
    } else {
      const s = result.summary;
      const lines = [
        `Reply Lint (${result.passed ? 'PASS' : (result.blocked ? 'BLOCKED' : 'NEEDS REVISION')})`,
        `  Trust step:       ${result.trustStep} (outboundAllowed=${result.outboundAllowed}, breakerHeld=${result.breakerHeld})`,
        `  Findings:         total=${s.totalFindings} block=${s.blockCount} error=${s.errorCount} warn=${s.warnCount}`,
        `  Readability:      FK grade=${result.readability.fkGrade} passive=${result.readability.passiveVoiceCount} words=${result.readability.wordCount} (foundry=${result.foundryUsed})`,
      ];
      for (const f of result.findings.slice(0, 10)) {
        const loc = f.line ? ` (line ${f.line})` : '';
        lines.push(`  - [${String(f.severity || 'info').toUpperCase()}] ${f.category}/${f.rule}${loc}: ${f.message}`);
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
  MAX_INPUT_BYTES,
  MAX_FOUNDRY_INPUT_BYTES,
  ROBOTIC_SLOP_RULES,
  UNVERIFIED_ETA_RULES,
  classifyUrlMatch,
  classifyNonUrlSensitiveMatch,
  scanOutboundLeaksAndCompliance,
  scanSlopLinksAndEtas,
  analyzeLinkDump,
  countSyllables,
  analyzeReadabilityLocal,
  scrubForExternalFoundry,
  runReadabilityWithFoundry,
  evaluateTrustAndBreakerGate,
  enforceReplyLintByteCap,
  lintReply,
  readStdinBounded,
  parseCliArgs,
  truncateUtf8,
};
