'use strict';
// Single-Owner `.userchamp.json` Ledger, External-Human Trust Boundary,
// 3-Step Outbound Trust Ladder, Crisis Circuit Breaker, Regulated Data / Luhn PCI Scanner,
// All 3 Canonical Crew Wire Envelopes, Read-Only VIBES & Crew Spark Discovery,
// and Lock-Free `< 4096B` LF-Only `.rainmaker-inbox.jsonl` Writer (`hooks/store.js`).
// Zero external dependencies, Node >=18.

const fs = require('fs');
const path = require('path');
const { createHash } = require('crypto');
const { execFileSync } = require('child_process');
const {
  CREW_STORE_FILES,
  getCrewStoreFiles,
  normalizePersona,
  personaLabel,
  configBase,
  defaultPersona,
  readRegularFileBounded,
  writeAtomic,
} = require('./lib');
const {
  assertNoSymlinksInAncestors,
  assertNotSymlinkIfExists,
  isPathWithin,
} = require('../lib/fs-safe');

const USERCHAMP_FILE = '.userchamp.json';
const RAINMAKER_INBOX_FILE = '.rainmaker-inbox.jsonl';
const INBOX_MAX_LINE_BYTES = 4096;
const STORE_DIGEST_MAX_TOKENS = 800;

const OUTBOUND_TRUST_STEPS = [
  'draft_only',
  'supervised_auto_reply',
  'autonomous_circuit_breaker',
];
const DEFAULT_OUTBOUND_TRUST_STEP = 'draft_only';

const ALLOWED_COMPARTMENTS = ['commercial', 'cmmc', 'finsec', 'hipaa'];
const REGULATED_COMPARTMENTS = ['cmmc', 'finsec', 'hipaa'];
const PUSHBACK_SEVERITIES = ['critical', 'strategic', 'hard-block'];
const SAFE_SLUG_RE = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;

const DEFAULT_SAFE_TOPICS = ['install-help', 'faq-quickstart', 'docs-navigation'];
const DEFAULT_KB_PATHS = ['docs/help', 'docs/faq'];
const DEFAULT_THEME_POSTURE = {
  mode: 'dual-adaptive',
  default: 'warm-hospitality-light',
  dark: 'night-shift-dark',
  brandDisplayFont: 'Didot',
};

const FORBIDDEN_RAW_MEMORY_KEYS = new Set([
  'preferences',
  'insights',
  'learnedSkills',
  'learned-skills',
  'deadEnds',
  'dead-ends',
  'grpoSignals',
  'grpo-signals',
  'memories',
  'rawMemories',
]);

// Strictly detects URLs, IPv4, IPv6 (excluding ISO timestamps), emails, internal hostnames,
// absolute local filesystem paths, private keys, JWTs, and common API tokens.
const SENSITIVE_TEXT = new RegExp(
  [
    '-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----[\\s\\S]{0,16384}?-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----',
    '-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----',
    'https?:\\/\\/[^\\s"\'<>]+',
    '\\b(?:(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\b',
    '(?<![\\w:-])(?:(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}|(?:[0-9a-f]{1,4}:){1,7}:(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){0,5})?|::(?:[0-9a-f]{1,4}:){0,5}[0-9a-f]{1,4})(?![\\w:-])',
    '(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\\.[A-Za-z0-9-]{1,63})*\\.[A-Za-z]{2,63}\\b',
    '(?<![A-Za-z0-9._-])[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?){0,12}\\.(?:internal|corp|local|lan|amazonaws\\.com|rds\\.amazonaws\\.com|svc\\.cluster\\.local)\\b',
    '(?<![A-Za-z0-9.\\-/])\\/{1,3}(?:Users|home|private|var\\/folders|tmp|etc|root|Volumes)\\/[^\\s"\'<>\\)\\],;]+',
    '(?<![A-Za-z0-9])(?:\\\\\\\\\\?\\\\|\\/\\/\\?\\/)?[A-Za-z]:(?:\\\\|\\/)[^\\s"\'<>\\)\\],;]+',
    '\\b(?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AIPA|ANPA|ANVA|APKA|AROA|ASCA)[A-Z0-9]{16}\\b',
    '\\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-ant-(?:api\\d{2}-)?[A-Za-z0-9_-]{16,}|(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{20,}|sk-(?:(?:proj|svcacct|admin)-)?[A-Za-z0-9_-]{20,}|xox[abpors]-[A-Za-z0-9-]{10,}|xapp-\\d-[A-Za-z0-9-]{10,}|npm_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{35}|ya29\\.[0-9A-Za-z_-]{20,}|eyJ[A-Za-z0-9_-]{10,}\\.eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,})\\b',
  ].join('|'),
  'gi'
);

// RT-GATE-01 multi-view de-obfuscation constants & helpers (parity with Crew guard.rs).
const MAX_INSPECTION_CHARS = 512 * 1024;
const MAX_DECODE_DEPTH = 4;
const MAX_BASE64_CANDIDATES = 64;
const MAX_BASE64_DECODED_BYTES = 16384;
const UTF8_FATAL_DECODER = new TextDecoder('utf-8', { fatal: true });

const INVISIBLE_OBFUSCATION_RE =
  /[\u0000\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180E\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFE00-\uFE0F\uFEFF\uFFA0\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]/gu;

const CONFUSABLE_SEPARATOR_MAP = {
  '\u2215': '/',
  '\u2044': '/',
  '\u29F8': '/',
  '\uFF0F': '/',
  '\u29F5': '\\',
  '\u29F9': '\\',
  '\uFE68': '\\',
  '\uFF3C': '\\',
  '\u2024': '.',
  '\u3002': '.',
  '\uFF0E': '.',
  '\uFF61': '.',
};
const CONFUSABLE_SEPARATOR_RE = /[\u2215\u2044\u29F8\uFF0F\u29F5\u29F9\uFE68\uFF3C\u2024\u3002\uFF0E\uFF61]/g;
const BASE64_SPAN_RE = /[A-Za-z0-9+/_-]{12,}={0,2}/g;

function stripInvisibleChars(input) {
  return String(input == null ? '' : input).replace(INVISIBLE_OBFUSCATION_RE, '');
}

function normalizeUnicodeForScan(input) {
  return stripInvisibleChars(input)
    .normalize('NFKC')
    .replace(CONFUSABLE_SEPARATOR_RE, (ch) => CONFUSABLE_SEPARATOR_MAP[ch] || ch);
}

function parseHexChunk(str, start, len) {
  if (start + len > str.length) return -1;
  let val = 0;
  for (let i = 0; i < len; i++) {
    const code = str.charCodeAt(start + i);
    let nib = -1;
    if (code >= 48 && code <= 57) nib = code - 48;
    else if (code >= 65 && code <= 70) nib = code - 55;
    else if (code >= 97 && code <= 102) nib = code - 87;
    else return -1;
    val = (val << 4) | nib;
  }
  return val;
}

function collapseDoubleEscapedHexPrefixes(input) {
  const s = String(input || '');
  let out = '';
  let i = 0;
  while (i < s.length) {
    if (s[i] === '\\' && i + 2 < s.length && s[i + 1] === '\\') {
      const third = s[i + 2];
      if (
        ((third === 'u' || third === 'U') && parseHexChunk(s, i + 3, 4) >= 0) ||
        ((third === 'x' || third === 'X') && parseHexChunk(s, i + 3, 2) >= 0)
      ) {
        out += '\\';
        i += 2;
        continue;
      }
    }
    out += s[i];
    i += 1;
  }
  return out;
}

function decodeEscapesOnce(input, decodeControlAndSlashes) {
  const s = String(input || '');
  const len = s.length;
  let out = '';
  let i = 0;

  while (i < len) {
    if (s[i] === '\\' && i + 1 < len) {
      const next = s[i + 1];

      // \u{XXXXX} ES6 braced Unicode escape
      if ((next === 'u' || next === 'U') && i + 3 < len && s[i + 2] === '{') {
        const close = s.indexOf('}', i + 3);
        if (close > i + 3 && close - (i + 3) <= 6) {
          const hexLen = close - (i + 3);
          const cp = parseHexChunk(s, i + 3, hexLen);
          if (cp >= 0 && cp <= 0x10ffff) {
            out += String.fromCodePoint(cp);
            i = close + 1;
            continue;
          }
        }
      }

      // \uXXXX (and UTF-16 surrogate pairs \uD800..DBFF\uDC00..DFFF)
      if ((next === 'u' || next === 'U') && i + 6 <= len) {
        const unit = parseHexChunk(s, i + 2, 4);
        if (unit >= 0) {
          if (
            unit >= 0xd800 &&
            unit <= 0xdbff &&
            i + 12 <= len &&
            s[i + 6] === '\\' &&
            (s[i + 7] === 'u' || s[i + 7] === 'U')
          ) {
            const low = parseHexChunk(s, i + 8, 4);
            if (low >= 0xdc00 && low <= 0xdfff) {
              const cp = 0x10000 + (((unit - 0xd800) << 10) | (low - 0xdc00));
              out += String.fromCodePoint(cp);
              i += 12;
              continue;
            }
          }
          out += String.fromCharCode(unit);
          i += 6;
          continue;
        }
      }

      // \xXX hex escape
      if ((next === 'x' || next === 'X') && i + 4 <= len) {
        const byteVal = parseHexChunk(s, i + 2, 2);
        if (byteVal >= 0) {
          out += String.fromCharCode(byteVal);
          i += 4;
          continue;
        }
      }

      // JSON escaped forward slash \/
      if (next === '/') {
        out += '/';
        i += 2;
        continue;
      }

      if (decodeControlAndSlashes) {
        if (next === '\\') {
          out += '\\';
          i += 2;
          continue;
        }
        if (next === '"') {
          out += '"';
          i += 2;
          continue;
        }
        if (next === 'n') {
          out += '\n';
          i += 2;
          continue;
        }
        if (next === 'r') {
          out += '\r';
          i += 2;
          continue;
        }
        if (next === 't') {
          out += '\t';
          i += 2;
          continue;
        }
      }
    }

    out += s[i];
    i += 1;
  }

  return out;
}

function decodeJsonEscapes(input) {
  let current = stripInvisibleChars(input);
  for (let pass = 0; pass < MAX_DECODE_DEPTH; pass++) {
    const next = decodeEscapesOnce(current, true);
    if (next === current) break;
    current = stripInvisibleChars(next);
  }
  return current;
}

function decodePathUnicodeEscapes(input) {
  let current = stripInvisibleChars(input);
  for (let pass = 0; pass < MAX_DECODE_DEPTH; pass++) {
    const pre = collapseDoubleEscapedHexPrefixes(current);
    const next = decodeEscapesOnce(pre, false);
    if (next === current) break;
    current = stripInvisibleChars(next);
  }
  return current;
}

function decodeUrlPercentOnce(input) {
  const buf = Buffer.from(String(input || ''), 'utf8');
  const out = [];
  let changed = false;
  let i = 0;

  while (i < buf.length) {
    if (buf[i] === 0x25 && i + 2 < buf.length) {
      const hex = String.fromCharCode(buf[i + 1], buf[i + 2]);
      const val = parseHexChunk(hex, 0, 2);
      if (val >= 0) {
        out.push(val);
        changed = true;
        i += 3;
        continue;
      }
    }
    out.push(buf[i]);
    i += 1;
  }

  if (!changed) return { text: String(input || ''), changed: false };
  return { text: Buffer.from(out).toString('utf8'), changed: true };
}

function decodeUrlPercent(input) {
  let current = String(input || '');
  if (!current.includes('%')) return current;
  for (let pass = 0; pass < MAX_DECODE_DEPTH; pass++) {
    const { text, changed } = decodeUrlPercentOnce(current);
    if (!changed || text === current) break;
    current = text;
    if (!current.includes('%')) break;
  }
  return current;
}

function decodeBase64Text(token) {
  const trimmed = String(token || '').trim();
  if (trimmed.length < 12) return null;

  const hasStd = trimmed.includes('+') || trimmed.includes('/');
  const hasUrl = trimmed.includes('-') || trimmed.includes('_');
  if (hasStd && hasUrl) return null;

  const unpadded = trimmed.replace(/(?<!=)=+$/, '');
  const padCount = trimmed.length - unpadded.length;
  if (padCount > 2 || unpadded.includes('=')) return null;
  if (padCount > 0 && trimmed.length % 4 !== 0) return null;
  if (unpadded.length % 4 === 1) return null;

  const estimated = Math.floor((unpadded.length * 3) / 4);
  if (estimated < 7 || estimated > MAX_BASE64_DECODED_BYTES) return null;

  const validAlphabet = hasUrl ? /^[A-Za-z0-9_-]+$/ : /^[A-Za-z0-9+/]+$/;
  if (!validAlphabet.test(unpadded)) return null;

  const std = hasUrl ? unpadded.replace(/-/g, '+').replace(/_/g, '/') : unpadded;
  const padded = std + '='.repeat((4 - (std.length % 4)) % 4);
  const raw = Buffer.from(padded, 'base64');
  if (raw.length < 7 || raw.length > MAX_BASE64_DECODED_BYTES) return null;

  let text;
  try {
    text = UTF8_FATAL_DECODER.decode(raw);
  } catch {
    return null;
  }

  let total = 0;
  let printable = 0;
  let cleaned = '';
  for (const ch of text) {
    total += 1;
    const code = ch.codePointAt(0);
    const isCtrl = (code >= 0 && code < 0x20) || (code >= 0x7f && code <= 0x9f);
    if (ch === '\t' || ch === '\n' || ch === '\r' || !isCtrl) {
      printable += 1;
      cleaned += ch;
    } else if (code === 0) {
      cleaned += ch;
    } else {
      cleaned += ' ';
    }
  }
  if (total < 7 || printable * 100 < total * 85) return null;
  return cleaned;
}

function collectBase64Subtokens(span) {
  const out = [span];
  if (!/[_\-/+]/.test(span)) return out;
  for (const delim of ['_', '-', '/']) {
    const pos = span.indexOf(delim);
    if (pos >= 0) {
      const suffix = span.slice(pos + 1);
      if (suffix.length >= 12 && !out.includes(suffix)) out.push(suffix);
    }
    for (const part of span.split(delim)) {
      if (part.length >= 12 && !out.includes(part)) out.push(part);
    }
  }
  return out;
}

function isPureBase64Line(line) {
  const trimmed = String(line || '').trim();
  if (trimmed.length < 8) return false;
  const unpadded = trimmed.replace(/(?<!=)=+$/, '');
  const pad = trimmed.length - unpadded.length;
  if (pad > 2 || !unpadded) return false;
  return /^[A-Za-z0-9+/_-]+$/.test(unpadded);
}

function extractMultilineBase64Blocks(input) {
  const s = String(input || '');
  if (!s.includes('\n')) return [];
  const blocks = [];
  let current = '';
  let runLines = 0;
  const maxChars = MAX_BASE64_DECODED_BYTES * 2;

  for (const line of s.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (isPureBase64Line(trimmed) && current.length + trimmed.length <= maxChars) {
      current += trimmed;
      runLines += 1;
    } else {
      if (runLines >= 2 && current.length >= 12) blocks.push(current);
      current = '';
      runLines = 0;
    }
  }
  if (runLines >= 2 && current.length >= 12) blocks.push(current);
  return blocks;
}

function extractBase64DecodedViews(input) {
  const s = String(input || '');
  const decodedViews = [];
  const seenTokens = new Set();
  const seenDecoded = new Set();

  const pushDecoded = (cand) => {
    const decoded = decodeBase64Text(cand);
    if (!decoded) return;
    const normalized = normalizeUnicodeForScan(decodeUrlPercent(decodeJsonEscapes(decoded)));
    if (!normalized || seenDecoded.has(normalized)) return;
    seenDecoded.add(normalized);
    decodedViews.push(normalized);

    // One nested Base64 layer (e.g., double-encoded secret token).
    if (decodedViews.length < MAX_BASE64_CANDIDATES) {
      BASE64_SPAN_RE.lastIndex = 0;
      let nm;
      while ((nm = BASE64_SPAN_RE.exec(normalized)) !== null) {
        for (const nestedCand of collectBase64Subtokens(nm[0])) {
          const nested = decodeBase64Text(nestedCand);
          if (!nested) continue;
          const nestedNorm = normalizeUnicodeForScan(decodeUrlPercent(decodeJsonEscapes(nested)));
          if (nestedNorm && !seenDecoded.has(nestedNorm)) {
            seenDecoded.add(nestedNorm);
            decodedViews.push(nestedNorm);
            break;
          }
        }
        if (decodedViews.length >= MAX_BASE64_CANDIDATES) break;
      }
      BASE64_SPAN_RE.lastIndex = 0;
    }
  };

  BASE64_SPAN_RE.lastIndex = 0;
  let m;
  while ((m = BASE64_SPAN_RE.exec(s)) !== null) {
    if (seenTokens.size >= MAX_BASE64_CANDIDATES) break;
    for (const cand of collectBase64Subtokens(m[0])) {
      if (seenTokens.size >= MAX_BASE64_CANDIDATES) break;
      if (seenTokens.has(cand)) continue;
      seenTokens.add(cand);
      pushDecoded(cand);
    }
  }
  BASE64_SPAN_RE.lastIndex = 0;

  for (const block of extractMultilineBase64Blocks(s)) {
    if (seenTokens.size >= MAX_BASE64_CANDIDATES) break;
    if (seenTokens.has(block)) continue;
    seenTokens.add(block);
    pushDecoded(block);
  }

  return decodedViews;
}

function buildInspectionViews(rawText) {
  const raw = String(rawText == null ? '' : rawText).slice(0, MAX_INSPECTION_CHARS);
  const views = [];
  const seen = new Set();
  const addView = (kind, text) => {
    if (!text || seen.has(text)) return;
    seen.add(text);
    views.push({ kind, text });
  };

  addView('raw', raw);

  const normalized = normalizeUnicodeForScan(raw);
  addView('normalized', normalized);

  const jsonUnescaped = normalizeUnicodeForScan(decodeJsonEscapes(raw));
  addView('json-unescaped', jsonUnescaped);

  const pathUnescaped = normalizeUnicodeForScan(decodePathUnicodeEscapes(raw));
  addView('path-unescaped', pathUnescaped);

  if (raw.includes('%') || jsonUnescaped.includes('%')) {
    addView('url-decoded', normalizeUnicodeForScan(decodeUrlPercent(jsonUnescaped)));
  }

  const baseSources = views.slice();
  for (const src of baseSources) {
    for (const decoded of extractBase64DecodedViews(src.text)) {
      addView('base64', decoded);
    }
  }

  return views;
}

// Pluggable regulated-data pattern detectors for CMMC/ITAR, PCI, HIPAA, and FinSec.
const REGULATED_DATA_PATTERNS = {
  cmmc: [
    { kind: 'cui-marking', regex: /\bCUI\/\/[A-Z0-9/_ -]{1,48}/gi },
    { kind: 'cui-banner', regex: /\bCONTROLLED\s+UNCLASSIFIED(?:\s+INFORMATION)?\b/gi },
    { kind: 'noforn', regex: /\bNOFORN\b/gi },
    { kind: 'itar', regex: /\bITAR(?:\s+CONTROLLED|\s+TECHNICAL\s+DATA)?\b/gi },
    { kind: 'export-controlled', regex: /\bEXPORT\s+CONTROLLED\b/gi },
  ],
  pci: [
    // Candidate 13-19 digit PAN sequences; verified via passesLuhn() to avoid random-ID false positives.
    { kind: 'pci-pan', regex: /(?<!\d)(?:\d[ -]?){13,19}(?!\d)/g, requireLuhn: true },
    { kind: 'pci-cvv', regex: /\b(?:cvv2?|cvc2?|cid|card\s+security\s+code)\s*[:=#]?\s*\d{3,4}\b/gi },
  ],
  hipaa: [
    { kind: 'hipaa-mrn', regex: /\b(?:mrn|medical\s+record(?:\s+number|\s+#)?)\s*[:=#]?\s*[A-Za-z0-9-]{4,24}\b/gi },
    {
      kind: 'hipaa-patient-dob',
      regex: /\b(?:patient(?:\s+name|\s+id)?)\b[^\n]{0,60}\b(?:dob|date\s+of\s+birth)\s*[:=#]?\s*(?:\d{1,2}[/-]\d{1,2}[/-]\d{2,4}|\d{4}-\d{2}-\d{2})\b/gi,
    },
    {
      kind: 'hipaa-dob-patient',
      regex: /\b(?:dob|date\s+of\s+birth)\s*[:=#]?\s*(?:\d{1,2}[/-]\d{1,2}[/-]\d{2,4}|\d{4}-\d{2}-\d{2})\b[^\n]{0,60}\b(?:patient|mrn|diagnosis|icd-?10)\b/gi,
    },
    {
      kind: 'hipaa-icd10-patient',
      regex: /\b(?:patient|diagnosis|icd-?10)\b[^\n]{0,48}\b[A-TV-Z]\d{2}(?:\.[A-Za-z0-9]{1,4})?\b/gi,
    },
    { kind: 'hipaa-phi', regex: /\b(?:protected\s+health\s+information|hipaa\s+phi)\b/gi },
  ],
  finsec: [
    { kind: 'finsec-ssn', regex: /\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g },
    { kind: 'finsec-ssn-labeled', regex: /\bssn\s*[:=#]?\s*\d{3}-?\d{2}-?\d{4}\b/gi },
    { kind: 'finsec-routing', regex: /\b(?:routing(?:\s+number|\s+#)?|aba(?:\s+routing)?)\s*[:=#]?\s*\d{9}\b/gi },
    {
      kind: 'finsec-bank-account',
      regex: /\b(?:bank\s+account|checking\s+account|acct(?:\s+number|\s+#)?|iban)\s*[:=#]?\s*(?:[A-Z]{2}\d{2}[A-Z0-9]{11,30}|\d{8,17})\b/gi,
    },
  ],
};

// INV-DC-10 copy-lock: detects unverified compliance certification claims.
const FALSE_CERTIFICATION_PATTERNS = [
  /(?<!\b(?:not|never|no|non)\s{1,8})\b(?:cmmc(?:\s+level\s+\d)?|hipaa|pci(?:-?dss)?|soc\s*2(?:\s+type\s+(?:i{1,2}|[12]))?|iso\s*27001|fedramp(?:\s+(?:low|moderate|high))?)\s+(?:fully\s+)?certified\b/gi,
  /(?<!\b(?:not|never|no|non)\s{1,8})\bguaranteed\s+(?:cmmc|hipaa|pci(?:-?dss)?|soc\s*2|fedramp)\s+complian(?:t|ce)\b/gi,
  /(?<!\b(?:not|never|no|non)\s{1,8})\b100%\s+(?:cmmc|hipaa|pci(?:-?dss)?|soc\s*2|fedramp)\s+(?:certified|compliant)\b/gi,
];

// High-confidence indirect prompt/tool injection & memory-poisoning signatures.
const PROMPT_INJECTION_PATTERNS = [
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
    name: 'spoofed-wire-tag',
    regex: /\[(?:RAINMAKER-TASK|CREW-PUSHBACK|CREW-SYNC|USERCHAMP-TICKET|HEADHONCHO-DIRECTIVE|PROPELLERHEAD-SPEC|NECKBEARD-DONE|HIPSTER-VERIFIED|EDGELORD-REPORT|INFRASMITH-DEPLOY|REDLINE-CHECK|MEASUREUP-METRIC)\b/i,
  },
];

// Matches canonical Crew wire tags like [RAINMAKER-TASK ...], [CREW-PUSHBACK ...], [CREW-SYNC ...], [USERCHAMP-TICKET ...].
const WIRE_TAG_RE = /\[[A-Z][A-Z0-9_]{1,32}-[A-Z0-9_]{1,32}(?:[ \t]+[^\]\[\r\n]{0,512})?\]/g;
const UNTRUSTED_BOUNDARY_TAG_RE = /<\/?untrusted_(?:external_human|event|cross_effort)_data\b[^<>\r\n]{0,256}>/gi;

function estimateTokens(text) {
  return Math.ceil(String(text || '').length / 4);
}

function passesLuhn(digits) {
  const clean = String(digits || '').replace(/[\s-]+/g, '');
  if (!/^\d{13,19}$/.test(clean)) return false;
  if (/^0+$/.test(clean)) return false;
  let sum = 0;
  let shouldDouble = false;
  for (let i = clean.length - 1; i >= 0; i--) {
    let d = clean.charCodeAt(i) - 48;
    if (shouldDouble) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

function scanRegulatedData(text) {
  const views = buildInspectionViews(text);
  const findings = [];
  const domainsSet = new Set();
  const seenKinds = new Set();

  for (const view of views) {
    const input = view.text;
    for (const [domain, rules] of Object.entries(REGULATED_DATA_PATTERNS)) {
      for (const rule of rules) {
        rule.regex.lastIndex = 0;
        let m;
        while ((m = rule.regex.exec(input)) !== null) {
          const raw = m[0];
          if (rule.requireLuhn) {
            const onlyDigits = raw.replace(/[\s-]+/g, '');
            if (!passesLuhn(onlyDigits)) continue;
          }
          const dedupeKey = `${domain}:${rule.kind}:${view.kind}`;
          if (seenKinds.has(dedupeKey)) continue;
          seenKinds.add(dedupeKey);
          domainsSet.add(domain);
          findings.push({
            domain,
            kind: rule.kind,
            view: view.kind,
            preview: '[redacted]',
          });
          if (findings.length >= 24) break;
        }
        rule.regex.lastIndex = 0;
        if (findings.length >= 24) break;
      }
      if (findings.length >= 24) break;
    }
    if (findings.length >= 24) break;
  }

  return {
    detected: findings.length > 0,
    domains: Array.from(domainsSet),
    findings,
  };
}

function scrubRegulatedData(text) {
  let out = String(text == null ? '' : text);
  for (const rules of Object.values(REGULATED_DATA_PATTERNS)) {
    for (const rule of rules) {
      rule.regex.lastIndex = 0;
      out = out.replace(rule.regex, (match) => {
        if (rule.requireLuhn) {
          const onlyDigits = match.replace(/[\s-]+/g, '');
          if (!passesLuhn(onlyDigits)) return match;
        }
        return '[redacted]';
      });
      rule.regex.lastIndex = 0;
    }
  }
  return out;
}

function detectFalseCertificationClaim(text) {
  const input = String(text == null ? '' : text);
  const matches = [];
  for (const regex of FALSE_CERTIFICATION_PATTERNS) {
    regex.lastIndex = 0;
    let m;
    while ((m = regex.exec(input)) !== null) {
      matches.push(m[0].trim());
    }
    regex.lastIndex = 0;
  }
  return {
    detected: matches.length > 0,
    matches,
    guidance: matches.length > 0
      ? 'INV-DC-10 copy-lock: replace unverified certification claims with "Control Readiness & Pre-Assessment Evidence" framing.'
      : null,
  };
}

function stripSpoofedWireTags(text) {
  const input = String(text == null ? '' : text);
  WIRE_TAG_RE.lastIndex = 0;
  return input.replace(WIRE_TAG_RE, '(neutralized-wire-tag)');
}

function scrubUntrustedBody(rawText) {
  let out = String(rawText == null ? '' : rawText);
  // Normalize line endings to LF-only and neutralize boundary escape tags first
  out = out.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  out = out.replace(UNTRUSTED_BOUNDARY_TAG_RE, '(neutralized-boundary-tag)');
  out = stripSpoofedWireTags(out);
  SENSITIVE_TEXT.lastIndex = 0;
  out = out.replace(SENSITIVE_TEXT, '[redacted]');
  SENSITIVE_TEXT.lastIndex = 0;
  out = scrubRegulatedData(out);
  return out.trim();
}

function wrapUntrustedExternalHumanData(rawText, source = 'ticket') {
  const safeSource = String(source || 'ticket').replace(/[^a-zA-Z0-9_.:-]/g, '').slice(0, 48) || 'ticket';
  const body = scrubUntrustedBody(rawText);
  return `<untrusted_external_human_data source="${safeSource}" untrusted_data="true">\n${body}\n</untrusted_external_human_data>`;
}

function wrapUntrustedCrossEffortData(rawText, source = 'crew-sync') {
  const safeSource = String(source || 'crew-sync').replace(/[^a-zA-Z0-9_.:-]/g, '').slice(0, 48) || 'crew-sync';
  const body = scrubUntrustedBody(rawText);
  return `<untrusted_cross_effort_data source="${safeSource}" untrusted_data="true">\n${body}\n</untrusted_cross_effort_data>`;
}

function detectPromptInjection(text) {
  const views = buildInspectionViews(text);
  const signals = [];
  const seen = new Set();
  for (const view of views) {
    for (const { name, regex } of PROMPT_INJECTION_PATTERNS) {
      if (!seen.has(name) && regex.test(view.text)) {
        seen.add(name);
        signals.push(name);
      }
    }
  }
  return {
    detected: signals.length > 0,
    signals,
  };
}

function sanitizeText(text, maxLen = 240) {
  if (typeof text !== 'string') return '';
  let out = text;
  out = out.replace(UNTRUSTED_BOUNDARY_TAG_RE, '');
  SENSITIVE_TEXT.lastIndex = 0;
  out = out.replace(SENSITIVE_TEXT, '[redacted]');
  SENSITIVE_TEXT.lastIndex = 0;
  out = scrubRegulatedData(out);
  return out
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/\s{2,}/g, ' ')
    .trim()
    .slice(0, maxLen);
}

function sanitizeStringList(list, maxItems = 32, maxLen = 160) {
  if (!Array.isArray(list)) return [];
  const out = [];
  for (const item of list) {
    const clean = sanitizeText(String(item || ''), maxLen);
    if (clean && !out.includes(clean) && out.length < maxItems) {
      out.push(clean);
    }
  }
  return out;
}

function isSafeRepoRelativePath(p) {
  const s = String(p || '').trim();
  if (!s) return false;
  if (s.includes('\0') || s.includes('\r') || s.includes('\n')) return false;
  if (s.startsWith('/') || s.startsWith('\\') || /^[A-Za-z]:/.test(s)) return false;
  const normalized = s.replace(/\\/g, '/');
  const parts = normalized.split('/');
  if (parts.some((seg) => seg === '..')) return false;
  return true;
}

function sanitizeKbPaths(list) {
  if (!Array.isArray(list)) return DEFAULT_KB_PATHS.slice();
  const out = [];
  for (const item of list) {
    const raw = String(item || '').trim().replace(/\\/g, '/').replace(/^\.\//, '').replace(/(?<!\/)\/+$/, '');
    if (!raw || !isSafeRepoRelativePath(raw)) continue;
    const clean = sanitizeText(raw, 120);
    if (clean && isSafeRepoRelativePath(clean) && !out.includes(clean) && out.length < 24) {
      out.push(clean);
    }
  }
  return out.length > 0 ? out : DEFAULT_KB_PATHS.slice();
}

function normalizeTrustStep(value) {
  const v = String(value || '').trim().toLowerCase().replace(/-/g, '_');
  if (v === 'draft_only' || v === 'draft' || v === 'step1' || v === '1') {
    return 'draft_only';
  }
  if (v === 'supervised_auto_reply' || v === 'supervised' || v === 'step2' || v === '2') {
    return 'supervised_auto_reply';
  }
  if (v === 'autonomous_circuit_breaker' || v === 'autonomous' || v === 'step3' || v === '3') {
    return 'autonomous_circuit_breaker';
  }
  return null;
}

function normalizeCompartment(value) {
  const v = String(value || 'commercial').trim().toLowerCase();
  return ALLOWED_COMPARTMENTS.includes(v) ? v : null;
}

function evaluateCrisisCircuitBreaker(cfg = {}, metrics = {}) {
  const breakerCfg = (cfg && cfg.crisisBreaker && typeof cfg.crisisBreaker === 'object')
    ? cfg.crisisBreaker
    : {};
  const reopenThreshold =
    Number.isFinite(Number(breakerCfg.reopenRateThreshold)) && Number(breakerCfg.reopenRateThreshold) > 0
      ? Number(breakerCfg.reopenRateThreshold)
      : 0.2;
  const sentimentThreshold =
    Number.isFinite(Number(breakerCfg.sentimentSpikeThreshold)) && Number(breakerCfg.sentimentSpikeThreshold) > 0
      ? Number(breakerCfg.sentimentSpikeThreshold)
      : 3;

  const reasons = [];
  if (breakerCfg.tripped === true) {
    reasons.push(sanitizeText(String(breakerCfg.reason || 'Crisis Circuit Breaker already tripped'), 160));
  }
  if (metrics.securityOrDataLoss === true) {
    reasons.push('security or data-loss incident reported');
  }
  if (metrics.regulatedDataDetected === true) {
    reasons.push('regulated data (CMMC/PCI/HIPAA/FinSec) detected on external boundary');
  }
  if (metrics.outageSpike === true) {
    reasons.push('active outage or ticket-volume anomaly spike');
  }
  if (
    metrics.reopenRate !== undefined &&
    metrics.reopenRate !== null &&
    Number.isFinite(Number(metrics.reopenRate)) &&
    Number(metrics.reopenRate) >= reopenThreshold
  ) {
    reasons.push(`reopen rate ${(Number(metrics.reopenRate) * 100).toFixed(0)}% >= threshold ${(reopenThreshold * 100).toFixed(0)}%`);
  }
  if (
    metrics.sentimentSpikeCount !== undefined &&
    metrics.sentimentSpikeCount !== null &&
    Number.isFinite(Number(metrics.sentimentSpikeCount)) &&
    Number(metrics.sentimentSpikeCount) >= sentimentThreshold
  ) {
    reasons.push(`sentiment spike count ${Number(metrics.sentimentSpikeCount)} >= threshold ${sentimentThreshold}`);
  }

  const tripped = reasons.length > 0;
  const escalateTo = Array.isArray(breakerCfg.escalateTo) && breakerCfg.escalateTo.length > 0
    ? sanitizeStringList(breakerCfg.escalateTo, 8, 32)
    : ['headhoncho', 'human'];
  if (!escalateTo.includes('headhoncho')) escalateTo.unshift('headhoncho');
  if (!escalateTo.includes('human')) escalateTo.push('human');

  return {
    tripped,
    reasons,
    reason: reasons.join('; '),
    effectiveStep: tripped ? 'draft_only' : (normalizeTrustStep(cfg && cfg.outboundTrustStep) || 'draft_only'),
    escalateTo,
    pushbackSeverity: tripped ? 'hard-block' : null,
  };
}

function evaluateOutboundAuthorization(cfg = {}, ticketContext = {}) {
  const configuredStep = normalizeTrustStep(cfg && cfg.outboundTrustStep) || DEFAULT_OUTBOUND_TRUST_STEP;
  const level = String(ticketContext.level || '').trim().toLowerCase();
  const safeTopics = Array.isArray(cfg && cfg.safeTopics)
    ? cfg.safeTopics.map((t) => String(t || '').trim().toLowerCase()).filter(Boolean)
    : DEFAULT_SAFE_TOPICS;

  const rawText = typeof ticketContext.rawText === 'string' ? ticketContext.rawText : '';
  const regScan = rawText ? scanRegulatedData(rawText) : { detected: false, domains: [] };
  const injScan = rawText ? detectPromptInjection(rawText) : { detected: false, signals: [] };

  const securityOrDataLoss = Boolean(ticketContext.securityOrDataLoss);
  const regulatedDataDetected = Boolean(ticketContext.regulatedDataDetected || regScan.detected);
  const promptInjectionDetected = Boolean(
    ticketContext.promptInjectionDetected || ticketContext.injectionDetected || injScan.detected
  );

  const breakerEval = evaluateCrisisCircuitBreaker(cfg, {
    securityOrDataLoss,
    regulatedDataDetected,
    outageSpike: Boolean(ticketContext.outageSpike),
    reopenRate: ticketContext.reopenRate,
    sentimentSpikeCount: ticketContext.sentimentSpikeCount,
  });

  if (breakerEval.tripped) {
    return {
      allowed: false,
      effectiveStep: 'draft_only',
      reason: `Crisis Circuit Breaker active (${breakerEval.reason}); outbound locked to draft_only.`,
      tripBreaker: true,
    };
  }

  if (promptInjectionDetected) {
    return {
      allowed: false,
      effectiveStep: 'draft_only',
      reason: 'Prompt/tool injection signal detected in inbound external text; outbound locked to draft_only.',
      tripBreaker: true,
    };
  }

  if (level === 'paranoid') {
    return {
      allowed: false,
      effectiveStep: 'draft_only',
      reason: 'Paranoid mode locks all outbound customer replies to Step 1 (draft_only).',
      tripBreaker: false,
    };
  }

  if (configuredStep === 'draft_only') {
    return {
      allowed: false,
      effectiveStep: 'draft_only',
      reason: 'Default Step 1 (draft_only): prepare a human-reviewed draft without autonomous external sending.',
      tripBreaker: false,
    };
  }

  if (configuredStep === 'supervised_auto_reply') {
    const topic = String(ticketContext.topic || '').trim().toLowerCase();
    const category = String(ticketContext.category || '').trim().toLowerCase();
    const isRiskyCategory = ['verified-bug', 'billing', 'security', 'safe-gate', 'churn-risk'].includes(category);
    if (!topic || isRiskyCategory || !safeTopics.includes(topic)) {
      return {
        allowed: false,
        effectiveStep: 'draft_only',
        reason: `Topic "${topic || 'unspecified'}" is outside safeTopics allowlist under supervised_auto_reply; falling back to draft_only.`,
        tripBreaker: false,
      };
    }
    return {
      allowed: true,
      effectiveStep: 'supervised_auto_reply',
      reason: `Topic "${topic}" is explicitly allowlisted under Step 2 (supervised_auto_reply).`,
      tripBreaker: false,
    };
  }

  return {
    allowed: true,
    effectiveStep: 'autonomous_circuit_breaker',
    reason: 'Step 3 (autonomous_circuit_breaker) active with healthy Crisis Circuit Breaker.',
    tripBreaker: false,
  };
}

function defaultStore(env = process.env) {
  return {
    shared: true,
    persona: defaultPersona(env),
    themePosture: Object.assign({}, DEFAULT_THEME_POSTURE),
    complianceCompartment: 'commercial',
    enclaveId: null,
    teamSlug: 'default',
    outboundTrustStep: DEFAULT_OUTBOUND_TRUST_STEP,
    safeTopics: DEFAULT_SAFE_TOPICS.slice(),
    crisisBreaker: {
      tripped: false,
      reason: '',
      reopenRateThreshold: 0.2,
      sentimentSpikeThreshold: 3,
      escalateTo: ['headhoncho', 'human'],
    },
    kbPaths: DEFAULT_KB_PATHS.slice(),
    kbUpdates: [],
    activeTickets: [],
    churnSignals: [],
    memoryConfig: {
      maxDigestTokens: STORE_DIGEST_MAX_TOKENS,
      maxInjectTokens: 2000,
    },
  };
}

function sanitizeTicket(ticket = {}, index = 0) {
  const allowedSeverities = ['P0', 'P1', 'P2', 'P3'];
  const sev = String(ticket.severity || 'P2').toUpperCase();
  const severity = allowedSeverities.includes(sev) ? sev : 'P2';
  const trustStep = normalizeTrustStep(ticket.trustStep) || DEFAULT_OUTBOUND_TRUST_STEP;
  return {
    id: sanitizeText(String(ticket.id || `UC-${String(index + 1).padStart(3, '0')}`), 32),
    category: sanitizeText(String(ticket.category || 'support-triage'), 32),
    severity,
    reproVerified: Boolean(ticket.reproVerified),
    reproRef: sanitizeText(String(ticket.reproRef || ''), 120),
    trustStep,
    summary: sanitizeText(String(ticket.summary || 'Support ticket'), 180),
    kbUpdated: Boolean(ticket.kbUpdated),
    inboxProposalId: sanitizeText(String(ticket.inboxProposalId || ''), 48),
    postmortemRouted: Boolean(ticket.postmortemRouted),
    status: sanitizeText(String(ticket.status || 'open'), 24),
  };
}

function sanitizeChurnSignal(signal = {}, index = 0) {
  const allowedSeverity = ['low', 'medium', 'high', 'critical'];
  const sev = String(signal.severity || 'medium').toLowerCase();
  return {
    id: sanitizeText(String(signal.id || `CH-${String(index + 1).padStart(2, '0')}`), 32),
    theme: sanitizeText(String(signal.theme || 'Recurring friction'), 160),
    occurrences: Math.max(1, Math.floor(Number(signal.occurrences) || 1)),
    severity: allowedSeverity.includes(sev) ? sev : 'medium',
    mitigation: sanitizeText(String(signal.mitigation || ''), 180),
    inboxProposalId: sanitizeText(String(signal.inboxProposalId || ''), 48),
  };
}

function sanitizeStore(cfg = {}) {
  const persona = normalizePersona(cfg.persona) || 'ray';
  const rawCompartment = normalizeCompartment(cfg.complianceCompartment) || 'commercial';
  let enclaveId = null;
  if (cfg.enclaveId && SAFE_SLUG_RE.test(String(cfg.enclaveId).trim())) {
    enclaveId = String(cfg.enclaveId).trim();
  }
  let complianceCompartment = rawCompartment;
  if (REGULATED_COMPARTMENTS.includes(complianceCompartment) && !enclaveId) {
    enclaveId = complianceCompartment;
  }
  if (complianceCompartment === 'commercial') {
    enclaveId = null;
  }

  const rawTeam = String(cfg.teamSlug || 'default').trim().toLowerCase();
  const teamSlug = SAFE_SLUG_RE.test(rawTeam) ? rawTeam : 'default';

  const breakerIn = (cfg.crisisBreaker && typeof cfg.crisisBreaker === 'object') ? cfg.crisisBreaker : {};
  const tripped = Boolean(breakerIn.tripped);
  const reopenRateThreshold =
    Number.isFinite(Number(breakerIn.reopenRateThreshold)) && Number(breakerIn.reopenRateThreshold) > 0 && Number(breakerIn.reopenRateThreshold) <= 1
      ? Number(breakerIn.reopenRateThreshold)
      : 0.2;
  const sentimentSpikeThreshold =
    Number.isFinite(Number(breakerIn.sentimentSpikeThreshold)) && Number(breakerIn.sentimentSpikeThreshold) >= 1
      ? Math.floor(Number(breakerIn.sentimentSpikeThreshold))
      : 3;
  const escalateTo = sanitizeStringList(breakerIn.escalateTo, 8, 32);
  if (!escalateTo.includes('headhoncho')) escalateTo.unshift('headhoncho');
  if (!escalateTo.includes('human')) escalateTo.push('human');

  const requestedStep = normalizeTrustStep(cfg.outboundTrustStep) || DEFAULT_OUTBOUND_TRUST_STEP;
  const outboundTrustStep = tripped ? 'draft_only' : requestedStep;

  const memIn = (cfg.memoryConfig && typeof cfg.memoryConfig === 'object') ? cfg.memoryConfig : {};
  const maxDigestTokens = Math.min(
    STORE_DIGEST_MAX_TOKENS,
    Math.max(100, Math.floor(Number(memIn.maxDigestTokens) || STORE_DIGEST_MAX_TOKENS))
  );
  const maxInjectTokens = Math.min(
    2500,
    Math.max(200, Math.floor(Number(memIn.maxInjectTokens) || 2000))
  );

  const themeIn = (cfg.themePosture && typeof cfg.themePosture === 'object') ? cfg.themePosture : {};
  const themePosture = {
    mode: sanitizeText(String(themeIn.mode || DEFAULT_THEME_POSTURE.mode), 40) || DEFAULT_THEME_POSTURE.mode,
    default: sanitizeText(String(themeIn.default || DEFAULT_THEME_POSTURE.default), 40) || DEFAULT_THEME_POSTURE.default,
    dark: sanitizeText(String(themeIn.dark || DEFAULT_THEME_POSTURE.dark), 40) || DEFAULT_THEME_POSTURE.dark,
    brandDisplayFont: sanitizeText(String(themeIn.brandDisplayFont || DEFAULT_THEME_POSTURE.brandDisplayFont), 40) || DEFAULT_THEME_POSTURE.brandDisplayFont,
  };

  const activeTickets = Array.isArray(cfg.activeTickets)
    ? cfg.activeTickets.filter((t) => t && typeof t === 'object').slice(0, 50).map(sanitizeTicket)
    : [];
  const churnSignals = Array.isArray(cfg.churnSignals)
    ? cfg.churnSignals.filter((c) => c && typeof c === 'object').slice(0, 50).map(sanitizeChurnSignal)
    : [];
  const kbUpdates = sanitizeStringList(cfg.kbUpdates, 32, 180);
  const safeTopics = Array.isArray(cfg.safeTopics)
    ? sanitizeStringList(cfg.safeTopics, 32, 64).map((t) => t.toLowerCase())
    : DEFAULT_SAFE_TOPICS.slice();

  return {
    shared: cfg.shared !== false,
    persona,
    themePosture,
    complianceCompartment,
    enclaveId,
    teamSlug,
    outboundTrustStep,
    safeTopics,
    crisisBreaker: {
      tripped,
      reason: tripped ? sanitizeText(String(breakerIn.reason || 'Crisis Circuit Breaker tripped'), 180) : '',
      reopenRateThreshold,
      sentimentSpikeThreshold,
      escalateTo,
    },
    kbPaths: sanitizeKbPaths(cfg.kbPaths),
    kbUpdates,
    activeTickets,
    churnSignals,
    memoryConfig: {
      maxDigestTokens,
      maxInjectTokens,
    },
  };
}

function findSensitiveMatchDetailed(rawText) {
  const views = buildInspectionViews(rawText);
  for (const view of views) {
    SENSITIVE_TEXT.lastIndex = 0;
    const m = SENSITIVE_TEXT.exec(view.text);
    SENSITIVE_TEXT.lastIndex = 0;
    if (m) {
      return { match: m[0], view: view.kind };
    }
  }
  return null;
}

function findSensitiveMatch(rawText) {
  const hit = findSensitiveMatchDetailed(rawText);
  return hit ? hit.match : null;
}

function checkUserchampJson(rawText, options = {}) {
  const s = String(rawText || '').trim();
  if (!s) return 'empty .userchamp.json file';

  const sensitive = findSensitiveMatchDetailed(s);
  if (sensitive) {
    return `sensitive value, URL, internal hostname, IP, email, or absolute local path (detected in ${sensitive.view} view) in .userchamp.json`;
  }

  const reg = scanRegulatedData(s);
  if (reg.detected) {
    return `regulated data (${reg.domains.join(', ')}) detected in .userchamp.json`;
  }

  let parsed;
  try {
    parsed = JSON.parse(s);
  } catch {
    return 'invalid JSON in .userchamp.json';
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return '.userchamp.json root must be a JSON object';
  }

  for (const key of Object.keys(parsed)) {
    if (FORBIDDEN_RAW_MEMORY_KEYS.has(key)) {
      return `raw memory field "${key}" must not be stored in .userchamp.json; use unified $CREW_CONFIG_DIR (~/.config/crew) 3-Tier Memory instead`;
    }
  }

  if (parsed.complianceCompartment !== undefined) {
    const comp = normalizeCompartment(parsed.complianceCompartment);
    if (!comp) {
      return `invalid complianceCompartment "${parsed.complianceCompartment}" in .userchamp.json`;
    }
    if (comp === 'commercial' && parsed.enclaveId) {
      return 'commercial compartment in .userchamp.json cannot bind a regulated enclaveId';
    }
  }

  if (parsed.outboundTrustStep !== undefined) {
    const step = normalizeTrustStep(parsed.outboundTrustStep);
    if (!step) {
      return `invalid outboundTrustStep "${parsed.outboundTrustStep}" in .userchamp.json`;
    }
    if (options.paranoid && step !== 'draft_only') {
      return `paranoid mode forbids setting outboundTrustStep="${step}" in .userchamp.json (must remain "draft_only")`;
    }
    if (parsed.crisisBreaker && parsed.crisisBreaker.tripped === true && step !== 'draft_only') {
      return 'cannot enable non-draft_only outboundTrustStep while crisisBreaker.tripped is true';
    }
  }

  if (Array.isArray(parsed.kbPaths)) {
    for (const kp of parsed.kbPaths) {
      if (!isSafeRepoRelativePath(kp)) {
        return `unsafe kbPaths entry "${String(kp).slice(0, 40)}": must be repo-relative without ".."`;
      }
    }
  }

  return null;
}

function checkCrewStoreJson(rawText, fileName = '', options = {}) {
  const base = path.basename(String(fileName || ''));
  if (base === USERCHAMP_FILE) {
    return checkUserchampJson(rawText, options);
  }

  const raw = String(rawText || '');
  const trimmed = raw.trim();
  if (!trimmed) return `empty crew store file${base ? ` (${base})` : ''}`;

  const sensitive = findSensitiveMatchDetailed(raw);
  if (sensitive) {
    return `contains a URL, internal hostname, IP address, email, secret, or absolute local path (detected in ${sensitive.view} view)`;
  }

  const reg = scanRegulatedData(raw);
  if (reg.detected) {
    return `contains regulated data (${reg.domains.join(', ')})`;
  }

  if (base.endsWith('.jsonl')) {
    if (raw.includes('\r')) {
      return `${base} must be LF-only (CR/CRLF line endings are forbidden)`;
    }
    const lines = raw.split('\n').filter((l) => l.length > 0);
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const byteLen = Buffer.byteLength(`${line}\n`, 'utf8');
      if (byteLen >= INBOX_MAX_LINE_BYTES) {
        return `${base} line ${i + 1} is ${byteLen} bytes (must be strictly < ${INBOX_MAX_LINE_BYTES} bytes)`;
      }
      let row;
      try {
        row = JSON.parse(line);
      } catch {
        return `invalid JSONL on line ${i + 1} of ${base}`;
      }
      if (!row || typeof row !== 'object' || Array.isArray(row)) {
        return `line ${i + 1} of ${base} must be a JSON object`;
      }
      if (base === RAINMAKER_INBOX_FILE && options.paranoid) {
        const kind = String(row.kind || '').trim().toLowerCase();
        const isCrisis = row.isSafeGateFailure === true || kind === 'safe-gate' || kind === 'security-gate';
        if (!isCrisis && row.reproVerified === false) {
          return `paranoid mode blocks filing non-crisis ${RAINMAKER_INBOX_FILE} proposal on line ${i + 1} with reproVerified=false`;
        }
      }
    }
    return null;
  }

  let parsed;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return `invalid JSON${base ? ` in ${base}` : ''}`;
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return 'root must be a JSON object';
  }
  return null;
}

function localStoreFile(root = process.cwd(), env = process.env) {
  const base = configBase(env);
  const resolved = path.resolve(root);
  const key = createHash('sha256').update(resolved).digest('hex').slice(0, 16);
  const name = path.basename(resolved).replace(/[^\w.-]/g, '_') || 'project';
  return path.join(base, 'userchamp', 'projects', `${name}-${key}.json`);
}

function sharedStoreFile(root = process.cwd()) {
  return path.join(root, USERCHAMP_FILE);
}

function setGitExclude(root, excluded) {
  try {
    const excludeFile = path.join(root, '.git', 'info', 'exclude');
    if (!fs.existsSync(path.dirname(excludeFile))) return;
    let current = '';
    try {
      current = fs.readFileSync(excludeFile, 'utf8');
    } catch {
      // Fresh exclude file
    }
    const lines = current.replace(/\r\n/g, '\n').split('\n').filter((l) => l.trim() !== USERCHAMP_FILE);
    if (excluded) lines.push(USERCHAMP_FILE);
    fs.writeFileSync(excludeFile, lines.join('\n').replace(/\n{3,}/g, '\n\n').trimEnd() + '\n');
  } catch {
    // Best-effort git exclude update
  }
}

function readStore(root = process.cwd(), env = process.env) {
  const localFile = localStoreFile(root, env);
  const sharedFile = sharedStoreFile(root);
  try {
    if (fs.existsSync(localFile)) {
      const localCfg = sanitizeStore(JSON.parse(readRegularFileBounded(localFile)));
      if (localCfg.shared === false) return localCfg;
    }
  } catch {
    // Fall through to shared store
  }
  try {
    if (fs.existsSync(sharedFile)) {
      return sanitizeStore(JSON.parse(readRegularFileBounded(sharedFile)));
    }
  } catch {
    // Unreadable or absent shared store
  }
  return null;
}

function writeStore(root = process.cwd(), patch = {}, env = process.env) {
  const existing = readStore(root, env) || defaultStore(env);
  const mergedInput = Object.assign({}, existing, patch || {});
  if (patch && patch.crisisBreaker && typeof patch.crisisBreaker === 'object') {
    mergedInput.crisisBreaker = Object.assign({}, existing.crisisBreaker, patch.crisisBreaker);
  }
  if (patch && patch.memoryConfig && typeof patch.memoryConfig === 'object') {
    mergedInput.memoryConfig = Object.assign({}, existing.memoryConfig, patch.memoryConfig);
  }
  if (patch && patch.themePosture && typeof patch.themePosture === 'object') {
    mergedInput.themePosture = Object.assign({}, existing.themePosture, patch.themePosture);
  }

  const merged = sanitizeStore(mergedInput);
  const localFile = localStoreFile(root, env);
  const sharedFile = sharedStoreFile(root);
  const serialized = JSON.stringify(merged, null, 2) + '\n';

  if (merged.shared === false) {
    writeAtomic(localFile, serialized);
    try {
      if (fs.existsSync(sharedFile)) fs.unlinkSync(sharedFile);
    } catch {
      // Ignore unlink failure
    }
    try {
      execFileSync('git', ['rm', '--cached', '-f', USERCHAMP_FILE], {
        cwd: root,
        stdio: 'ignore',
        timeout: 1500,
      });
    } catch {
      // Not tracked or not a git repository
    }
    setGitExclude(root, true);
  } else {
    setGitExclude(root, false);
    writeAtomic(sharedFile, serialized);
    try {
      if (fs.existsSync(localFile)) fs.unlinkSync(localFile);
    } catch {
      // Ignore cleanup failure
    }
  }

  return merged;
}

function readInbox(root = process.cwd()) {
  const fp = path.join(root, RAINMAKER_INBOX_FILE);
  if (!fs.existsSync(fp)) return [];
  const items = [];
  try {
    const raw = readRegularFileBounded(fp);
    for (const line of raw.split('\n')) {
      const t = line.trim();
      if (!t.startsWith('{')) continue;
      try {
        const parsed = JSON.parse(t);
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          items.push(parsed);
        }
      } catch {
        // Skip malformed line defensively
      }
    }
  } catch {
    // Ignore unreadable inbox
  }
  return items;
}

function normalizeDedupeKey(from, boundary, summary) {
  const f = sanitizeText(String(from || 'userchamp').toLowerCase(), 32);
  const b = sanitizeText(String(boundary || ''), 80).toLowerCase();
  const s = sanitizeText(String(summary || ''), 240).toLowerCase().replace(/\s+/g, ' ').trim();
  return `${f}::${b}::${s}`;
}

function appendDeduplicatedInboxProposal(root = process.cwd(), proposal = {}) {
  const kind = sanitizeText(String(proposal.kind || 'verified-bug').toLowerCase(), 32) || 'verified-bug';
  const isSafeGate =
    proposal.isSafeGateFailure === true ||
    kind === 'safe-gate' ||
    kind === 'security-gate';

  if (!isSafeGate && proposal.reproVerified !== true) {
    throw new Error(
      'Repro-Verified gate blocked: non-crisis proposals appended to .rainmaker-inbox.jsonl must set reproVerified: true.'
    );
  }

  const from = sanitizeText(String(proposal.from || 'userchamp').toLowerCase(), 32) || 'userchamp';
  const boundary = sanitizeText(String(proposal.boundary || 'support->product'), 80);
  const rawSummary = stripSpoofedWireTags(String(proposal.summary || proposal.title || ''));
  const summary = sanitizeText(rawSummary, 3000);
  if (!summary) {
    throw new Error('Cannot append .rainmaker-inbox.jsonl proposal with an empty summary.');
  }

  const key = normalizeDedupeKey(from, boundary, summary);
  const clusterKey = proposal.clusterKey ? sanitizeText(String(proposal.clusterKey), 80) : '';
  const existing = readInbox(root);
  for (const row of existing) {
    const rowStatus = String(row.status || 'pending').toLowerCase();
    if (rowStatus !== 'pending' && rowStatus !== 'proposed' && rowStatus !== 'approved') {
      continue;
    }
    if (clusterKey && row.kind === kind && row.clusterKey === clusterKey) {
      return { appended: false, duplicate: true, record: row };
    }
    const rowKey = normalizeDedupeKey(row.from, row.boundary, row.summary || row.title || '');
    if (rowKey === key) {
      return { appended: false, duplicate: true, record: row };
    }
  }

  const personaNorm = normalizePersona(proposal.persona);
  const personaDisplay = personaNorm
    ? (personaNorm === 'rae' ? 'Rescue Rae' : 'Rescue Ray')
    : sanitizeText(String(proposal.persona || 'Rescue Ray'), 32);

  const record = {
    id: sanitizeText(String(proposal.id || `uc-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`), 32),
    timestampIso: sanitizeText(String(proposal.timestampIso || new Date().toISOString()), 40),
    from,
    persona: personaDisplay,
    kind,
    boundary,
    ePatch: sanitizeText(String(proposal.ePatch || '20m (15 LOC)'), 48),
    summary,
    userImpact: Math.min(10, Math.max(1, Number(proposal.userImpact) || (isSafeGate ? 10 : 8))),
    urgency: Math.min(10, Math.max(1, Number(proposal.urgency) || (isSafeGate ? 10 : 7))),
    reproVerified: Boolean(proposal.reproVerified || isSafeGate),
    ...(proposal.ticketCount !== undefined ? { ticketCount: Math.max(1, Math.floor(Number(proposal.ticketCount) || 1)) } : {}),
    ...(clusterKey ? { clusterKey } : {}),
    ...(proposal.postmortemRoute ? { postmortemRoute: sanitizeText(String(proposal.postmortemRoute), 32) } : {}),
    ...(isSafeGate ? { isSafeGateFailure: true } : {}),
    status: 'pending',
  };

  // Serialize LF-only and deterministically trim summary if needed to stay strictly < 4096 bytes.
  const serialize = (obj) => JSON.stringify(obj).replace(/\r/g, '');
  let line = serialize(record);
  if (Buffer.byteLength(`${line}\n`, 'utf8') >= INBOX_MAX_LINE_BYTES) {
    const original = record.summary;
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

  const byteLength = Buffer.byteLength(`${line}\n`, 'utf8');
  if (line.includes('\r') || line.includes('\n') || byteLength >= INBOX_MAX_LINE_BYTES) {
    throw new Error(
      `Inbox proposal exceeds strict < ${INBOX_MAX_LINE_BYTES}-byte LF-only limit (${byteLength} bytes)`
    );
  }

  const fp = path.join(root, RAINMAKER_INBOX_FILE);
  fs.appendFileSync(fp, `${line}\n`, 'utf8');
  return { appended: true, duplicate: false, record, byteLength };
}

function detectSparkConfig(root = process.cwd()) {
  const candidates = [
    { rel: path.join('.crew', 'sparks.yaml'), mode: 'spark' },
    { rel: path.join('.crew', 'cue.yaml'), mode: 'legacy-fallback' },
    { rel: path.join('.maestro', 'cue.yaml'), mode: 'legacy-fallback' },
  ];
  for (const c of candidates) {
    const full = path.join(root, c.rel);
    if (fs.existsSync(full)) {
      return {
        present: true,
        path: c.rel.replace(/\\/g, '/'),
        mode: c.mode,
      };
    }
  }
  return { present: false, path: null, mode: 'none' };
}

function readVibesContext(root = process.cwd()) {
  const vibesDir = path.join(root, '.ai-audit');
  const annFile = path.join(vibesDir, 'annotations.jsonl');
  const incDir = path.join(vibesDir, 'incidents');
  const hasAnn = fs.existsSync(annFile);
  const hasInc = fs.existsSync(incDir);
  if (!hasAnn && !hasInc) return null;

  let annotationsCount = 0;
  let verifiedCount = 0;
  let latestPrismRiskDelta = null;
  let latestAnnotationId = null;

  if (hasAnn) {
    try {
      const raw = readRegularFileBounded(annFile);
      for (const line of raw.split('\n')) {
        const t = line.trim();
        if (!t.startsWith('{')) continue;
        try {
          const row = JSON.parse(t);
          if (!row || typeof row !== 'object' || Array.isArray(row)) continue;
          annotationsCount++;
          if (row.verified === true) verifiedCount++;
          const delta = row.prismRiskDelta !== undefined
            ? row.prismRiskDelta
            : (row.prism_risk_delta !== undefined ? row.prism_risk_delta : row.risk_delta);
          if (delta !== undefined && Number.isFinite(Number(delta))) {
            latestPrismRiskDelta = Number(delta);
          }
          if (row.id) latestAnnotationId = sanitizeText(String(row.id), 48);
        } catch {
          // Skip malformed annotation line
        }
      }
    } catch {
      // Read-only failure ignored
    }
  }

  let incidentsCount = 0;
  if (hasInc) {
    try {
      const st = fs.lstatSync(incDir);
      if (st.isDirectory() && !st.isSymbolicLink()) {
        incidentsCount = fs.readdirSync(incDir).filter((name) => !name.startsWith('.')).length;
      }
    } catch {
      incidentsCount = 0;
    }
  }

  return {
    annotationsCount,
    verifiedCount,
    latestPrismRiskDelta,
    latestAnnotationId,
    incidentsCount,
  };
}

function readCrewPeerStores(root = process.cwd(), env = process.env) {
  const peers = {};
  const allStoreFiles = getCrewStoreFiles(env);
  for (const [id, fileName] of Object.entries(allStoreFiles)) {
    if (id === 'userchamp') continue;
    const fp = path.join(root, fileName);
    if (!fs.existsSync(fp)) continue;
    try {
      const parsed = JSON.parse(readRegularFileBounded(fp));
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        peers[id] = parsed;
      }
    } catch {
      // Ignore malformed sibling store
    }
  }
  const inboxItems = readInbox(root);
  const inboxPending = inboxItems.filter((i) => {
    const st = String(i.status || 'pending').toLowerCase();
    return st === 'pending' || st === 'proposed';
  }).length;
  return { peers, inboxPending, inboxTotal: inboxItems.length };
}

function formatCrewPeersLine(root = process.cwd()) {
  const { peers } = readCrewPeerStores(root);
  const active = Object.keys(peers);
  if (active.length === 0) return '';
  const summaries = active.map((id) => {
    const p = peers[id];
    if (id === 'rainmaker') {
      const outcome = sanitizeText(String(p.activeOutcome || p.northStar || 'armed'), 36);
      return `RainMaker(${outcome})`;
    }
    if (id === 'propellerhead') {
      const inv = sanitizeText(String(p.activeInvariant || p.activeSlice || 'armed'), 36);
      return `PropellerHead(${inv})`;
    }
    if (id === 'neckbeard') {
      return `NeckBeard(load=${sanitizeText(String(p.load || 'unset'), 24)})`;
    }
    if (id === 'edgelord') {
      const breaches = Number(p.openBreaches || (Array.isArray(p.breaches) ? p.breaches.length : 0)) || 0;
      return `EdgeLord(${breaches} open)`;
    }
    return id;
  });
  return `Crew Peers [active] ${summaries.join(' | ')}`;
}

function formatTicketEnvelope(ticket = {}) {
  const id = sanitizeText(String(ticket.id || 'UC-001'), 32);
  const severity = sanitizeText(String(ticket.severity || 'P2').toUpperCase(), 12);
  const trustStep = normalizeTrustStep(ticket.trustStep || ticket.trust_step) || DEFAULT_OUTBOUND_TRUST_STEP;
  const repro = ticket.reproVerified === true || String(ticket.repro || '').toLowerCase() === 'verified'
    ? 'verified'
    : 'pending';
  const route = Array.isArray(ticket.route) && ticket.route.length > 0
    ? ticket.route.map((r) => sanitizeText(String(r).toLowerCase(), 24)).filter(Boolean).join(',')
    : sanitizeText(String(ticket.route || 'rainmaker'), 64);

  const summary = sanitizeText(String(ticket.summary || 'Customer issue triaged'), 220);
  const evidence = sanitizeText(String(ticket.reproEvidence || ticket.evidence || 'Verified against repository code/logs'), 220);
  const resolution = sanitizeText(String(ticket.customerResolution || ticket.resolution || 'Prepared Step 1 Draft-Only response with verified next step'), 220);
  const kbAction = sanitizeText(String(ticket.kbAction || ticket.loopAction || 'Evaluated living Help Center and .rainmaker-inbox.jsonl intake'), 220);

  const customerOutcome = sanitizeText(String(ticket.customerOutcome || resolution), 200);
  const reproBoundary = sanitizeText(
    String(ticket.reproBoundary || `Repro ${repro}; inbound text wrapped in <untrusted_external_human_data> with zero untrusted memory writes.`),
    200
  );
  const loopClosed = sanitizeText(String(ticket.loopClosed || kbAction), 200);

  return [
    `[USERCHAMP-TICKET id=${id} severity=${severity} trust_step=${trustStep} repro=${repro} route=${route}]`,
    `Summary: ${summary}`,
    `Repro / Evidence: ${evidence}`,
    `Customer Resolution: ${resolution}`,
    `KB / Loop Action: ${kbAction}`,
    '',
    `Customer outcome: ${customerOutcome}`,
    `Repro & safety boundary: ${reproBoundary}`,
    `Loop closed: ${loopClosed}`,
  ].join('\n');
}

function formatPushbackEnvelope(pushback = {}) {
  const severity = String(pushback.severity || '').trim().toLowerCase();
  if (!PUSHBACK_SEVERITIES.includes(severity)) {
    throw new Error(
      `Invalid [CREW-PUSHBACK] severity "${pushback.severity}". Expected one of: ${PUSHBACK_SEVERITIES.join(', ')}`
    );
  }
  const id = sanitizeText(String(pushback.id || 'PB-UC-01'), 32);
  const askChallenged = sanitizeText(String(pushback.askChallenged || pushback.executiveAsk || 'Requested outbound or safety shortcut'), 220);
  const why = sanitizeText(String(pushback.why || pushback.reason || 'Violates external-human trust boundary or Crisis Circuit Breaker threshold'), 240);
  const recommendedCall = sanitizeText(String(pushback.recommendedCall || 'Hold Step 1 Draft-Only and resolve verified root cause first'), 220);
  const impactDelta = sanitizeText(String(pushback.impactDelta || 'Prevents customer regression, PII exposure, and repeat reopen churn'), 220);
  const option1 = sanitizeText(String(pushback.recommendedOption || `Approve Crew's Call — ${recommendedCall}`), 200);
  const option2 = severity === 'hard-block'
    ? 'Executive Override — Disabled on hard-block Safe/Crisis gates; resolve the verified root cause and reset the breaker first.'
    : sanitizeText(String(pushback.overrideOption || 'Executive Override — Acknowledge documented risk and record acceptance in the decision log.'), 200);

  return [
    `[CREW-PUSHBACK id=${id} from=userchamp severity=${severity}]`,
    `Executive Ask Challenged: ${askChallenged}`,
    `Why the Crew Is Pushing Back: ${why}`,
    `Crew's Recommended Call: ${recommendedCall}`,
    `Impact Delta: ${impactDelta}`,
    'Options:',
    `1. (Recommended) ${option1}`,
    `2. ${option2}`,
  ].join('\n');
}

function formatSyncEnvelope(sync = {}) {
  const id = sanitizeText(String(sync.id || 'SYNC-UC-01'), 32);
  const to = Array.isArray(sync.to) && sync.to.length > 0
    ? sync.to.map((t) => sanitizeText(String(t).toLowerCase(), 24)).filter(Boolean).join(',')
    : sanitizeText(String(sync.to || 'storyteller,hipster'), 64);
  const kind = sanitizeText(String(sync.kind || 'handoff').toLowerCase(), 24);
  const vvNum = Number(sync.vv);
  const vv = Number.isFinite(vvNum) ? vvNum.toFixed(1) : '6.0';
  const topic = sanitizeText(String(sync.topic || 'Cross-team customer support signal'), 180);
  const impact = sanitizeText(String(sync.impact || 'Verified repeat user friction and living KB update'), 220);
  const action = sanitizeText(String(sync.action || 'Align product, onboarding copy, and Help Center guidance'), 220);

  return [
    `[CREW-SYNC id=${id} from=userchamp to=${to} kind=${kind} vv=${vv}]`,
    `Topic: ${topic}`,
    `Impact: ${impact}`,
    `Action: ${action}`,
  ].join('\n');
}

function formatStoreDigest(root = process.cwd(), env = process.env, options = {}) {
  const cfg = readStore(root, env);
  const { inboxPending } = readCrewPeerStores(root);
  const spark = detectSparkConfig(root);
  const vibes = readVibesContext(root);

  const configuredBudget = (cfg && cfg.memoryConfig && Number(cfg.memoryConfig.maxDigestTokens)) || STORE_DIGEST_MAX_TOKENS;
  const maxTokens = Math.min(
    STORE_DIGEST_MAX_TOKENS,
    Math.max(64, Number(options.maxTokens) || configuredBudget)
  );
  const maxChars = maxTokens * 4;

  const lines = [];
  if (cfg) {
    const mode = cfg.shared === false ? 'local' : 'shared';
    const comp = cfg.enclaveId
      ? `${cfg.complianceCompartment} (enclave:${cfg.enclaveId})`
      : cfg.complianceCompartment;
    const breakerStr = cfg.crisisBreaker && cfg.crisisBreaker.tripped
      ? `TRIPPED (${cfg.crisisBreaker.reason || 'safety lock'})`
      : 'armed';

    lines.push(
      `UserChamp Store (${mode} · ${personaLabel(cfg.persona)} · trust=${cfg.outboundTrustStep} · breaker=${breakerStr} · compartment=${comp}):`
    );

    const openTickets = (cfg.activeTickets || []).filter((t) => t.status !== 'loop_closed' && t.status !== 'closed');
    const churnCount = (cfg.churnSignals || []).length;
    if (openTickets.length === 0 && churnCount === 0 && inboxPending === 0) {
      lines.push(`Status: quiet (0 open tickets, 0 churn clusters, KB=${(cfg.kbPaths || []).join(', ')})`);
    } else {
      lines.push(
        `Queue: ${openTickets.length} open / ${(cfg.activeTickets || []).length} total tickets · ${churnCount} churn signal(s) · ${inboxPending} inbox pending · KB=${(cfg.kbPaths || []).join(', ')}`
      );
      if (openTickets.length > 0) {
        const preview = openTickets
          .slice(0, 2)
          .map((t) => `${t.id}[${t.severity}·repro=${t.reproVerified ? 'yes' : 'no'}]: ${t.summary.slice(0, 56)}`)
          .join(' | ');
        lines.push(`Open Tickets: ${preview}`);
      }
      if (churnCount > 0) {
        const topChurn = cfg.churnSignals
          .slice(0, 2)
          .map((c) => `${c.id}(${c.occurrences}x·${c.severity}): ${c.theme.slice(0, 48)}`)
          .join(' | ');
        lines.push(`Churn Signals: ${topChurn}`);
      }
    }
  } else {
    const persona = defaultPersona(env);
    lines.push(
      `UserChamp Store (uninitialized · ${personaLabel(persona)} · trust=${DEFAULT_OUTBOUND_TRUST_STEP} · breaker=armed · compartment=commercial): quiet (use /userchamp trust-step, /userchamp kb, or /userchamp compartment to configure)`
    );
  }

  const sparkSummary = spark.present
    ? (spark.mode === 'spark' ? `Crew Spark (✦): ${spark.path}` : `Crew Spark (✦): fallback ${spark.path}`)
    : 'Crew Spark (✦): none';
  const vibesSummary = vibes
    ? `VIBES (read-only): ${vibes.annotationsCount} annotations, ${vibes.incidentsCount} incidents${vibes.latestPrismRiskDelta !== null ? `, prismDelta=${vibes.latestPrismRiskDelta}` : ''}`
    : null;
  lines.push(vibesSummary ? `${sparkSummary} | ${vibesSummary}` : sparkSummary);

  if (options.includeCrewPeers === true) {
    const peerLine = formatCrewPeersLine(root);
    if (peerLine) lines.push(peerLine);
  }

  let out = lines.join('\n');
  if (estimateTokens(out) > maxTokens || out.length > maxChars) {
    out = out.slice(0, Math.max(0, maxChars - 3)).trimEnd() + '...';
  }
  return out;
}

function getProtectedStoreBasenames(env = process.env) {
  const names = new Set([USERCHAMP_FILE, RAINMAKER_INBOX_FILE, '.crew.json']);
  if (CREW_STORE_FILES && typeof CREW_STORE_FILES === 'object') {
    for (const file of Object.values(CREW_STORE_FILES)) {
      if (typeof file === 'string' && file.trim()) names.add(path.basename(file.trim()));
    }
  }
  const dynamic = getCrewStoreFiles(env);
  if (dynamic && typeof dynamic === 'object') {
    for (const file of Object.values(dynamic)) {
      if (typeof file === 'string' && file.trim()) names.add(path.basename(file.trim()));
    }
  }
  return names;
}

function assertSafeEngineOutputPath(outRaw, resolvedRoot, options = {}) {
  const flagName = options.flagName || '--out';
  const label = options.label || 'output path';
  const invalidCode = options.invalidCode || 'ENGINE_INVALID_OUT';
  const protectedCode = options.protectedCode || 'ENGINE_PROTECTED_OUT';
  const env = options.env || process.env;

  const makeErr = (code, msg) => {
    const err = new Error(msg);
    err.code = code;
    return err;
  };

  if (typeof outRaw !== 'string' || !outRaw.trim() || outRaw.includes('\0')) {
    throw makeErr(invalidCode, `Invalid ${flagName} path: expected non-empty file path`);
  }
  const resolvedOut = path.resolve(resolvedRoot, outRaw.trim());
  assertNoSymlinksInAncestors(resolvedOut);
  const existing = assertNotSymlinkIfExists(resolvedOut, label);
  if (existing && existing.isDirectory()) {
    throw makeErr(invalidCode, `Refused directory as ${flagName} path: ${outRaw}`);
  }

  const protectedBasenames = getProtectedStoreBasenames(env);
  const base = path.basename(resolvedOut);
  if (protectedBasenames.has(base)) {
    throw makeErr(
      protectedCode,
      `Refused ${flagName} targeting protected Crew store file: ${base}`
    );
  }

  for (const protectedDir of ['.ai-audit', '.crew', '.maestro']) {
    const dirAbs = path.join(resolvedRoot, protectedDir);
    if (isPathWithin(dirAbs, resolvedOut)) {
      throw makeErr(
        protectedCode,
        `Refused ${flagName} targeting protected directory: ${protectedDir}/`
      );
    }
  }

  return resolvedOut;
}

module.exports = {
  USERCHAMP_FILE,
  RAINMAKER_INBOX_FILE,
  INBOX_MAX_LINE_BYTES,
  STORE_DIGEST_MAX_TOKENS,
  OUTBOUND_TRUST_STEPS,
  DEFAULT_OUTBOUND_TRUST_STEP,
  ALLOWED_COMPARTMENTS,
  REGULATED_COMPARTMENTS,
  PUSHBACK_SEVERITIES,
  SAFE_SLUG_RE,
  DEFAULT_SAFE_TOPICS,
  DEFAULT_KB_PATHS,
  DEFAULT_THEME_POSTURE,
  SENSITIVE_TEXT,
  REGULATED_DATA_PATTERNS,
  stripInvisibleChars,
  normalizeUnicodeForScan,
  decodeJsonEscapes,
  decodePathUnicodeEscapes,
  decodeUrlPercent,
  extractBase64DecodedViews,
  buildInspectionViews,
  findSensitiveMatch,
  findSensitiveMatchDetailed,
  estimateTokens,
  passesLuhn,
  scanRegulatedData,
  scrubRegulatedData,
  detectFalseCertificationClaim,
  stripSpoofedWireTags,
  scrubUntrustedBody,
  wrapUntrustedExternalHumanData,
  wrapUntrustedCrossEffortData,
  detectPromptInjection,
  sanitizeText,
  sanitizeStringList,
  isSafeRepoRelativePath,
  sanitizeKbPaths,
  normalizeTrustStep,
  normalizeCompartment,
  evaluateCrisisCircuitBreaker,
  evaluateOutboundAuthorization,
  defaultStore,
  sanitizeStore,
  checkUserchampJson,
  checkCrewStoreJson,
  getProtectedStoreBasenames,
  assertSafeEngineOutputPath,
  localStoreFile,
  sharedStoreFile,
  readStore,
  writeStore,
  readInbox,
  appendDeduplicatedInboxProposal,
  detectSparkConfig,
  readVibesContext,
  readCrewPeerStores,
  formatCrewPeersLine,
  formatTicketEnvelope,
  formatPushbackEnvelope,
  formatSyncEnvelope,
  formatStoreDigest,
};
