'use strict';
// PreToolUse adversarial trust-boundary shield for UserChamp (Rescue Ray / Rae):
//   full:     blocks hard-coded secrets, immutable VIBES .ai-audit/ tampering, .crew.json writes,
//             direct mutations to .rainmaker.json and all 11 other sibling single-owner Crew stores,
//             USERCHAMP_ROLE=worker mutations to .userchamp.json, uncensored or regulated-data leaks
//             into .userchamp.json / .rainmaker-inbox.jsonl / $CREW_CONFIG_DIR memory, oversized
//             (>= 4096B) or CRLF .rainmaker-inbox.jsonl writes, Anti-Memory-Poisoning Gate violations
//             on preferences.jsonl / learned-skills/, and Hard Compliance Compartment Wall leaks.
//   paranoid: also blocks literal generic credentials, setting outboundTrustStep != "draft_only"
//             in .userchamp.json, filing non-crisis .rainmaker-inbox.jsonl proposals with
//             reproVerified=false, and unsafe shell/code patterns (curl|sh, disabled TLS, chmod 777,
//             git --no-verify).
//   lite/off or USERCHAMP_GUARD=0: bypassed cleanly.
// Zero external dependencies, Node >=18.

const path = require('path');
const {
  CREW_STORE_FILES,
  crewConfigDir,
  readInput,
  readLevel,
  recordGuardBlock,
  emitDeny,
} = require('./lib');
const {
  USERCHAMP_FILE,
  RAINMAKER_INBOX_FILE,
  INBOX_MAX_LINE_BYTES,
  SENSITIVE_TEXT,
  scanRegulatedData,
  detectPromptInjection,
  checkUserchampJson,
  checkCrewStoreJson,
} = require('./store');

const GUARDED_TOOLS = new Set(['Write', 'Edit', 'MultiEdit', 'NotebookEdit', 'Bash']);
const FILE_TOOLS = new Set(['Write', 'Edit', 'MultiEdit', 'NotebookEdit']);

const SECRETS = [
  ['private key', /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/],
  ['AWS access key', /\b(?:AKIA|ASIA)(?![A-Z0-9]*EXAMPLE)[A-Z0-9]{16}\b/],
  ['GitHub token', /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b/],
  ['Slack token', /\bxox[abprs]-[A-Za-z0-9-]{10,}/],
  ['Stripe live key', /\b(?:sk|rk)_live_[A-Za-z0-9]{20,}/],
  ['Google API key', /\bAIza[0-9A-Za-z_-]{35}\b/],
  ['Anthropic API key', /\bsk-ant-[A-Za-z0-9_-]{20,}/],
  ['OpenAI API key', /\bsk-(?:proj-)?[A-Za-z0-9_-]*T3BlbkFJ[A-Za-z0-9_-]+/],
  ['npm token', /\bnpm_[A-Za-z0-9]{36}\b/],
];

const GENERIC_SECRET = /\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)\b\s*[:=]\s*["'`]([^"'`\s]{12,})["'`]/i;
const PLACEHOLDER = /(example|changeme|change_me|dummy|placeholder|your[_-]|xxxx|\*\*\*\*|<[^>]+>|\$\{|process\.env|os\.environ|getenv|test|fake|redacted)/i;

const UNSAFE_CODE = [
  [
    'TLS verification turned off',
    /\bverify\s*=\s*False\b|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)/,
  ],
];

const UNSAFE_SHELL = [
  [
    'piping a download straight into a shell',
    /\b(?:curl|wget)\b[^|;&\n]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b/,
  ],
  [
    'TLS verification turned off',
    /\bcurl\b[^\n;&|]*\s(?:-k|--insecure)\b|NODE_TLS_REJECT_UNAUTHORIZED=0|GIT_SSL_NO_VERIFY=(?:1|true)|\bgit\s+config\b[^\n]*http\.sslVerify\s+false/,
  ],
  [
    'world-writable permissions',
    /\bchmod\s+(?:-R\s+)?(?:0?777|a\+rwx|o\+w)\b/,
  ],
  [
    'skipping git hooks',
    /\bgit\s+(?:commit|push)\b[^\n;&|]*\s--no-verify\b/,
  ],
];

// Immutable VIBES provenance artifacts under .ai-audit/.
const VIBES_IMMUTABLE_PATH =
  /(?:^|\/)\.ai-audit\/(?:manifest\.json|annotations\.jsonl|audit\.db[^/]*|\.session_state\.json|\.pending[^/]*|(?:blobs|attestations|incidents|evidence|wal)(?:\/|$))/;

const VIBES_TAMPER_SHELL = new RegExp(
  [
    '\\b(?:rm|rmdir|unlink|mv|cp|truncate|dd|shred|tee)\\b[^\\n;&|]*[\\s/"\'`]\\.ai-audit(?:\\/(?:manifest\\.json|annotations\\.jsonl|audit\\.db[^\\s;&|"\'`]*|\\.session_state\\.json|\\.pending[^\\s;&|"\'`]*|(?:blobs|attestations|incidents|evidence|wal)(?:\\/[^\\s;&|"\'`]*)?)?)?(?=\\s|$|[;&|"\'`])',
    '(?:1|2|&)?>>?\\s*[\'"]?(?:[^\\s;&|\'"]*\\/)?\\.ai-audit\\/(?:manifest\\.json|annotations\\.jsonl|audit\\.db[^\\s;&|"\'`]*|\\.session_state\\.json|\\.pending[^\\s;&|"\'`]*|(?:blobs|attestations|incidents|evidence|wal)(?:\\/[^\\s;&|"\'`]*)?)',
    '\\bsed\\b[^\\n;&|]*(?:\\s-i(?:[^\\s;&|]*)?|\\s--in-place(?:=[^\\s;&|]*)?)[^\\n;&|]*[\\s/"\'`]\\.ai-audit\\/(?:manifest\\.json|annotations\\.jsonl|audit\\.db[^\\s;&|"\'`]*|\\.session_state\\.json|\\.pending[^\\s;&|"\'`]*|(?:blobs|attestations|incidents|evidence|wal)(?:\\/[^\\s;&|"\'`]*)?)',
  ].join('|')
);

// Executive policy file owned by Crew / HeadHoncho (strictly read-only to UserChamp).
const CREW_CONFIG_PATH = /(?:^|\/)\.crew\.json$/;
const CREW_CONFIG_TAMPER_SHELL = new RegExp(
  [
    '\\b(?:rm|rmdir|unlink|mv|cp|truncate|dd|shred|tee)\\b[^\\n;&|]*[\\s/"\'`]\\.crew\\.json(?=\\s|$|[;&|"\'`])',
    '(?:1|2|&)?>>?\\s*[\'"]?(?:[^\\s;&|\'"]*\\/)?\\.crew\\.json(?=\\s|$|[;&|"\'`])',
    '\\bsed\\b[^\\n;&|]*(?:\\s-i(?:[^\\s;&|]*)?|\\s--in-place(?:=[^\\s;&|]*)?)[^\\n;&|]*[\\s/"\'`]\\.crew\\.json(?=\\s|$|[;&|"\'`])',
  ].join('|')
);

// Sibling single-owner Crew stores (all 12 non-UserChamp personas).
const SIBLING_STORE_MAP = Object.entries(CREW_STORE_FILES)
  .filter(([id]) => id !== 'userchamp')
  .reduce((acc, [id, fileName]) => {
    acc[fileName] = id;
    return acc;
  }, {});

const UNTRUSTED_MARKER_RE = /<\/?untrusted_(?:external_human|event|cross_effort)_data\b/i;
const UNTRUSTED_PROVENANCE_RE =
  /(?:"(?:trustTier|source)"\s*:\s*"(?:untrusted|external_human|external-human|event|cross_effort|cross-effort|ticket|email|chat|webhook)"|^(?:trustTier|source)\s*:\s*['"]?(?:untrusted|external_human|external-human|event|cross_effort|cross-effort)['"]?\s*$)/im;
const REGULATED_CLASSIFICATION_RE =
  /(?:"(?:classification|compartment|complianceCompartment)"\s*:\s*"(cmmc|finsec|hipaa)"|^(?:classification|compartment|complianceCompartment)\s*:\s*['"]?(cmmc|finsec|hipaa)['"]?\s*$)/im;
const NON_NULL_ENCLAVE_RE =
  /(?:"enclaveId"\s*:\s*"([^"\s]+)"|^enclaveId\s*:\s*(?!null\b|['"]?['"]?\s*$)['"]?([a-z0-9-]+)['"]?\s*$)/im;
const RAW_MEMORY_FIELD_RE =
  /"(?:preferences|insights|learnedSkills|learned-skills|deadEnds|dead-ends|grpoSignals|grpo-signals|memories|rawMemories)"\s*:/;

function lineOf(text, index) {
  return String(text || '').slice(0, index).split('\n').length;
}

function normalizePosix(p) {
  return path.posix.normalize(String(p || '').replace(/\\/g, '/').trim());
}

function findSensitiveInText(text) {
  const s = String(text || '');
  SENSITIVE_TEXT.lastIndex = 0;
  const m = SENSITIVE_TEXT.exec(s);
  SENSITIVE_TEXT.lastIndex = 0;
  return m ? m[0] : null;
}

function findVibesTamper(tool, input) {
  const i = input || {};
  if (tool === 'Bash') {
    const rawCmd = String(i.command || '');
    const normCmd = rawCmd.replace(/[^\s;&|"'`<>]*\.ai-audit(?:\/[^\s;&|"'`<>]*)*/g, (m) => {
      const normalized = normalizePosix(m);
      return m.endsWith('/') && !normalized.endsWith('/') ? `${normalized}/` : normalized;
    });
    const m = VIBES_TAMPER_SHELL.exec(normCmd);
    if (m) return { where: 'this command', line: lineOf(normCmd, m.index) };
    return null;
  }
  if (FILE_TOOLS.has(tool)) {
    const rawPath = String(i.file_path || i.notebook_path || '');
    if (!rawPath) return null;
    const norm = normalizePosix(rawPath);
    if (VIBES_IMMUTABLE_PATH.test(norm) || /(?:^|\/)\.ai-audit\/?$/.test(norm)) {
      return { where: rawPath, line: 1 };
    }
  }
  return null;
}

function findCrewConfigTamper(tool, input) {
  const i = input || {};
  if (tool === 'Bash') {
    const rawCmd = String(i.command || '');
    const normCmd = rawCmd.replace(/[^\s;&|"'`<>]*\.crew\.json\b[^\s;&|"'`<>]*/g, (m) => normalizePosix(m));
    const m = CREW_CONFIG_TAMPER_SHELL.exec(normCmd);
    if (m) return { where: 'this command', line: lineOf(normCmd, m.index) };
    return null;
  }
  if (FILE_TOOLS.has(tool)) {
    const rawPath = String(i.file_path || i.notebook_path || '');
    if (!rawPath) return null;
    const norm = normalizePosix(rawPath);
    if (CREW_CONFIG_PATH.test(norm)) {
      return { where: rawPath, line: 1 };
    }
  }
  return null;
}

function findSecret(text, level) {
  const s = String(text || '');
  for (const [kind, re] of SECRETS) {
    const m = re.exec(s);
    if (m) return { kind, line: lineOf(s, m.index) };
  }
  if (level === 'paranoid') {
    const m = GENERIC_SECRET.exec(s);
    if (m && !PLACEHOLDER.test(m[1])) {
      return { kind: 'credential assigned a literal value', line: lineOf(s, m.index) };
    }
  }
  return null;
}

function findUnsafe(text, list) {
  const s = String(text || '');
  for (const [kind, re] of list) {
    const m = re.exec(s);
    if (m) return { kind, line: lineOf(s, m.index) };
  }
  return null;
}

function payload(tool, input) {
  const i = input || {};
  switch (tool) {
    case 'Write':
      return i.content;
    case 'Edit':
      return i.new_string;
    case 'MultiEdit':
      return (i.edits || []).map((e) => e && e.new_string).join('\n');
    case 'NotebookEdit':
      return i.new_source;
    case 'Bash':
      return i.command;
    default:
      return '';
  }
}

function classifyMemoryTarget(rawPath, env = process.env) {
  const empty = {
    isMemoryFile: false,
    isEnclave: false,
    enclaveId: null,
    isProtectedTier1: false,
    isJsonl: false,
    isJson: false,
    isMarkdown: false,
    rel: '',
  };
  if (!rawPath) return empty;

  const norm = normalizePosix(rawPath);
  const crewRootNorm = normalizePosix(path.resolve(crewConfigDir(env)));
  let rel = '';

  if (norm === crewRootNorm || norm.startsWith(`${crewRootNorm}/`)) {
    rel = norm.slice(crewRootNorm.length + 1);
  } else {
    const envPrefix = /^(?:\$CREW_CONFIG_DIR|\$\{CREW_CONFIG_DIR\}|~\/\.config\/crew)\/(.+)$/.exec(norm);
    if (envPrefix) {
      rel = normalizePosix(envPrefix[1]);
    } else {
      const encFallback = /(?:^|\/)(enclaves\/[^/]+\/(?:memory\/agents\/userchamp(?:\/.*)?|team-memory(?:\/.*)?|grpo-signals\.jsonl))$/.exec(norm);
      const memFallback = /(?:^|\/)(memory\/(?:agents\/userchamp(?:\/.*)?|teams\/[^/]+\/(?:canon-truth\.json|causal-graph\.jsonl)|grpo-signals\.jsonl))$/.exec(norm);
      if (encFallback) rel = encFallback[1];
      else if (memFallback) rel = memFallback[1];
    }
  }

  if (!rel || (!rel.startsWith('memory/') && !rel.startsWith('enclaves/'))) {
    return empty;
  }

  const encMatch = /^enclaves\/([^/]+)\//.exec(rel);
  const isEnclave = Boolean(encMatch);
  const enclaveId = encMatch ? encMatch[1] : null;
  const isProtectedTier1 = /(?:^|\/)agents\/userchamp\/(?:preferences\.jsonl|learned-skills(?:\/|$))/.test(rel);

  return {
    isMemoryFile: true,
    isEnclave,
    enclaveId,
    isProtectedTier1,
    isJsonl: norm.endsWith('.jsonl'),
    isJson: norm.endsWith('.json'),
    isMarkdown: norm.endsWith('.md'),
    rel,
  };
}

function isUserchampStorePath(normPath) {
  return /(?:^|\/)\.userchamp\.json$/.test(normPath) || /(?:^|\/)userchamp\/projects\/[^/]+\.json$/.test(normPath);
}

function isRainmakerInboxPath(normPath) {
  return /(?:^|\/)\.rainmaker-inbox\.jsonl$/.test(normPath);
}

function findSiblingStoreTarget(normPath) {
  const base = path.posix.basename(normPath);
  if (Object.prototype.hasOwnProperty.call(SIBLING_STORE_MAP, base)) {
    return { fileName: base, owner: SIBLING_STORE_MAP[base] };
  }
  return null;
}

function findBashStoreTamper(rawCmd) {
  const normCmd = String(rawCmd || '').replace(/[^\s;&|"'`<>]*\.[a-z]+\.json\b[^\s;&|"'`<>]*/g, (m) => normalizePosix(m));
  for (const [fileName, owner] of Object.entries(SIBLING_STORE_MAP)) {
    const escaped = fileName.replace(/\./g, '\\.');
    const re = new RegExp(
      `(?:\\b(?:rm|rmdir|unlink|mv|cp|truncate|dd|shred|tee)\\b[^\\n;&|]*[\\s/"'\`]${escaped}(?=\\s|$|[;&|"'\`])|(?:1|2|&)?>>?\\s*['"]?(?:[^\\s;&|'"]*\\/)?${escaped}(?=\\s|$|[;&|"'\`])|\\bsed\\b[^\\n;&|]*(?:\\s-i(?:[^\\s;&|]*)?|\\s--in-place(?:=[^\\s;&|]*)?)[^\\n;&|]*[\\s/"'\`]${escaped}(?=\\s|$|[;&|"'\`]))`
    );
    if (re.test(normCmd)) {
      return { fileName, owner };
    }
  }
  return null;
}

function checkInboxText(text, tool, level) {
  if (text.includes('\r')) {
    return `userchamp blocked this ${tool} to ${RAINMAKER_INBOX_FILE}: must be LF-only (CR/CRLF line endings are forbidden).`;
  }

  const lines = text.split('\n').filter((l) => l.length > 0);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const byteLen = Buffer.byteLength(`${line}\n`, 'utf8');
    if (byteLen >= INBOX_MAX_LINE_BYTES) {
      return `userchamp blocked this ${tool} to ${RAINMAKER_INBOX_FILE}: line ${i + 1} is ${byteLen} bytes (must be strictly < ${INBOX_MAX_LINE_BYTES} UTF-8 bytes).`;
    }
  }

  const sensitive = findSensitiveInText(text);
  if (sensitive) {
    return `userchamp blocked this ${tool} to ${RAINMAKER_INBOX_FILE}: contains sensitive value, URL, internal hostname, IP, email, or absolute local path ("${sensitive.slice(0, 24)}...").`;
  }

  const reg = scanRegulatedData(text);
  if (reg.detected) {
    return `userchamp blocked this ${tool} to ${RAINMAKER_INBOX_FILE}: contains regulated data (${reg.domains.join(', ')}). Scrub all CMMC/PCI/HIPAA/FinSec data before filing proposals.`;
  }

  if (tool === 'Write' || lines.every((l) => l.trim().startsWith('{'))) {
    const bad = checkCrewStoreJson(text, RAINMAKER_INBOX_FILE, { paranoid: level === 'paranoid' });
    if (bad) {
      return `userchamp blocked this ${tool} to ${RAINMAKER_INBOX_FILE}: ${bad}.`;
    }
  } else if (level === 'paranoid') {
    const hasUnverified = /"reproVerified"\s*:\s*false\b/.test(text);
    const isCrisis = /"isSafeGateFailure"\s*:\s*true\b|"kind"\s*:\s*"(?:safe-gate|security-gate)"/.test(text);
    if (hasUnverified && !isCrisis) {
      return `userchamp (paranoid) blocked this ${tool} to ${RAINMAKER_INBOX_FILE}: non-crisis bug proposals must have reproVerified=true.`;
    }
  }

  return null;
}

function checkUserchampStoreMutation(text, tool, level, env) {
  if (env && env.USERCHAMP_ROLE === 'worker') {
    return `userchamp blocked this ${tool} to ${USERCHAMP_FILE}: USERCHAMP_ROLE=worker cannot mutate ${USERCHAMP_FILE}; only the UserChamp lead (Rescue Ray / Rae) may write the store.`;
  }

  // Anti-Memory-Poisoning Gate on .userchamp.json
  if (UNTRUSTED_MARKER_RE.test(text)) {
    return `userchamp blocked this ${tool} to ${USERCHAMP_FILE}: untrusted external/event/cross-effort wrapper tags cannot enter ${USERCHAMP_FILE} or mutate memory configuration.`;
  }
  if (env && env.USERCHAMP_UNTRUSTED_CONTEXT === '1' && RAW_MEMORY_FIELD_RE.test(text)) {
    return `userchamp blocked this ${tool} to ${USERCHAMP_FILE}: USERCHAMP_UNTRUSTED_CONTEXT=1 forbids mutating preferences or learned-skills.`;
  }

  if (tool === 'Write') {
    const bad = checkUserchampJson(text, { paranoid: level === 'paranoid' });
    if (bad) {
      return `userchamp blocked this Write to ${USERCHAMP_FILE}: ${bad}.`;
    }
    // Hard Compliance Compartment Wall check on commercial .userchamp.json
    try {
      const parsed = JSON.parse(text);
      const comp = String(parsed.complianceCompartment || 'commercial').toLowerCase();
      if (comp === 'commercial') {
        if (parsed.enclaveId) {
          return `userchamp blocked this Write to ${USERCHAMP_FILE}: Hard Compliance Compartment Wall forbids commercial .userchamp.json from binding enclaveId "${parsed.enclaveId}".`;
        }
        const rawCls = String(parsed.classification || '').toLowerCase();
        if (rawCls === 'cmmc' || rawCls === 'finsec' || rawCls === 'hipaa') {
          return `userchamp blocked this Write to ${USERCHAMP_FILE}: Hard Compliance Compartment Wall forbids regulated classification "${rawCls}" in commercial .userchamp.json.`;
        }
      }
    } catch {
      // Already handled by checkUserchampJson
    }
    return null;
  }

  // Edit / MultiEdit / NotebookEdit checks on .userchamp.json
  const sensitive = findSensitiveInText(text);
  if (sensitive) {
    return `userchamp blocked this ${tool} to ${USERCHAMP_FILE}: contains sensitive value, URL, internal hostname, IP, email, or absolute local path ("${sensitive.slice(0, 24)}...").`;
  }
  const reg = scanRegulatedData(text);
  if (reg.detected) {
    return `userchamp blocked this ${tool} to ${USERCHAMP_FILE}: contains regulated data (${reg.domains.join(', ')}).`;
  }
  if (RAW_MEMORY_FIELD_RE.test(text)) {
    return `userchamp blocked this ${tool} to ${USERCHAMP_FILE}: raw memory buckets (preferences, insights, learned-skills, dead-ends, grpo-signals) must live under $CREW_CONFIG_DIR (~/.config/crew), never inside ${USERCHAMP_FILE}.`;
  }
  if (level === 'paranoid' && /"outboundTrustStep"\s*:\s*"(?!draft_only")[^"]+"/i.test(text)) {
    return `userchamp (paranoid) blocked this ${tool} to ${USERCHAMP_FILE}: paranoid mode locks outboundTrustStep to "draft_only".`;
  }
  if (/"complianceCompartment"\s*:\s*"commercial"/i.test(text)) {
    if (NON_NULL_ENCLAVE_RE.test(text) || /"classification"\s*:\s*"(?:cmmc|finsec|hipaa)"/i.test(text)) {
      return `userchamp blocked this ${tool} to ${USERCHAMP_FILE}: Hard Compliance Compartment Wall forbids regulated compartment/enclave metadata inside a commercial .userchamp.json.`;
    }
  }
  return null;
}

function checkMemoryTargetMutation(text, tool, memTarget, where, env) {
  // 1. Anti-Memory-Poisoning Gate (`Memory Write Authority`) on Tier-1 preferences & learned-skills
  if (memTarget.isProtectedTier1) {
    if (env && env.USERCHAMP_UNTRUSTED_CONTEXT === '1') {
      return `userchamp blocked this ${tool} to ${where}: Anti-Memory-Poisoning Gate blocks mutating preferences or learned-skills while USERCHAMP_UNTRUSTED_CONTEXT=1.`;
    }
    if (UNTRUSTED_MARKER_RE.test(text)) {
      return `userchamp blocked this ${tool} to ${where}: Anti-Memory-Poisoning Gate blocks payloads carrying untrusted external/event/cross-effort markers from mutating preferences or learned-skills.`;
    }
    if (UNTRUSTED_PROVENANCE_RE.test(text)) {
      return `userchamp blocked this ${tool} to ${where}: Anti-Memory-Poisoning Gate blocks untrusted provenance from mutating preferences or learned-skills.`;
    }
    const inj = detectPromptInjection(text);
    if (inj.detected) {
      return `userchamp blocked this ${tool} to ${where}: Anti-Memory-Poisoning Gate detected prompt-injection pattern (${inj.signals.join(', ')}) targeting preferences or learned-skills.`;
    }
  }

  // 2. Hard Compliance Compartment Wall
  if (!memTarget.isEnclave) {
    const regCls = REGULATED_CLASSIFICATION_RE.exec(text);
    if (regCls) {
      const cls = regCls[1] || regCls[2];
      return `userchamp blocked this ${tool} to ${where}: Hard Compliance Compartment Wall forbids regulated classification "${cls}" inside commercial $CREW_CONFIG_DIR/memory/.`;
    }
    const encMatch = NON_NULL_ENCLAVE_RE.exec(text);
    if (encMatch) {
      const enc = encMatch[1] || encMatch[2];
      return `userchamp blocked this ${tool} to ${where}: Hard Compliance Compartment Wall forbids enclaveId "${enc}" inside commercial $CREW_CONFIG_DIR/memory/.`;
    }
    const reg = scanRegulatedData(text);
    if (reg.detected) {
      return `userchamp blocked this ${tool} to ${where}: Hard Compliance Compartment Wall forbids regulated data (${reg.domains.join(', ')}) inside commercial $CREW_CONFIG_DIR/memory/.`;
    }
  } else {
    // Enclave-to-enclave bleed check
    const targetEnc = String(memTarget.enclaveId || '').toLowerCase();
    const targetDomain = ['cmmc', 'finsec', 'hipaa'].find(
      (d) => targetEnc === d || targetEnc.startsWith(`${d}-`)
    );
    const regCls = REGULATED_CLASSIFICATION_RE.exec(text);
    if (targetDomain && regCls) {
      const payloadCls = String(regCls[1] || regCls[2] || '').toLowerCase();
      if (payloadCls && payloadCls !== targetDomain) {
        return `userchamp blocked this ${tool} to ${where}: Hard Compliance Compartment Wall forbids writing "${payloadCls}" classification into "${targetEnc}" enclave.`;
      }
    }
    const encMatch = NON_NULL_ENCLAVE_RE.exec(text);
    if (encMatch) {
      const payloadEnc = String(encMatch[1] || encMatch[2] || '').toLowerCase();
      if (payloadEnc && payloadEnc !== targetEnc) {
        return `userchamp blocked this ${tool} to ${where}: Hard Compliance Compartment Wall forbids enclaveId "${payloadEnc}" inside "${targetEnc}" enclave.`;
      }
    }
  }

  // 3. Universal Censorship + Regulated Data + JSONL line framing on $CREW_CONFIG_DIR memory files
  const sensitive = findSensitiveInText(text);
  if (sensitive) {
    return `userchamp blocked this ${tool} to ${where}: contains sensitive value, URL, internal hostname, IP, email, or absolute local path ("${sensitive.slice(0, 24)}...").`;
  }
  const regData = scanRegulatedData(text);
  if (regData.detected) {
    return `userchamp blocked this ${tool} to ${where}: contains regulated data (${regData.domains.join(', ')}). Scrub all CMMC/PCI/HIPAA/FinSec markings before writing memory.`;
  }

  if (memTarget.isJsonl) {
    if (text.includes('\r')) {
      return `userchamp blocked this ${tool} to ${where}: memory JSONL files must be LF-only (zero CR).`;
    }
    const lines = text.split('\n').filter((l) => l.length > 0);
    for (let i = 0; i < lines.length; i++) {
      const byteLen = Buffer.byteLength(`${lines[i]}\n`, 'utf8');
      if (byteLen >= INBOX_MAX_LINE_BYTES) {
        return `userchamp blocked this ${tool} to ${where}: line ${i + 1} is ${byteLen} bytes (must be strictly < ${INBOX_MAX_LINE_BYTES} UTF-8 bytes).`;
      }
    }
    if (tool === 'Write') {
      const badJsonl = checkCrewStoreJson(text, path.basename(where));
      if (badJsonl) {
        return `userchamp blocked this Write to ${where}: ${badJsonl}.`;
      }
    }
  } else if (memTarget.isJson && tool === 'Write') {
    const badJson = checkCrewStoreJson(text, path.basename(where));
    if (badJson) {
      return `userchamp blocked this Write to ${where}: ${badJson}.`;
    }
  }

  return null;
}

function check(tool, input, level, env = process.env) {
  if (env && env.USERCHAMP_GUARD === '0') return null;
  if (level !== 'full' && level !== 'paranoid') return null;
  if (!tool || !GUARDED_TOOLS.has(tool)) return null;

  // 1. Read-Only VIBES .ai-audit/ Write-Protection
  const vibes = findVibesTamper(tool, input);
  if (vibes) {
    return (
      `userchamp blocked this ${tool}: it modifies or deletes an immutable VIBES provenance or evidence artifact (${vibes.where}, line ${vibes.line}). ` +
      'Files under .ai-audit/ (manifest.json, annotations.jsonl, audit.db, .session_state.json, blobs/, attestations/, incidents/, evidence/, wal/) are read-only audit records.'
    );
  }

  // 2. Read-Only .crew.json Write-Protection
  const crewCfg = findCrewConfigTamper(tool, input);
  if (crewCfg) {
    return (
      `userchamp blocked this ${tool}: .crew.json is Executive policy owned by Crew / HeadHoncho and strictly read-only to UserChamp (${crewCfg.where}, line ${crewCfg.line}).`
    );
  }

  const rawPath = FILE_TOOLS.has(tool) ? String((input && (input.file_path || input.notebook_path)) || '') : '';
  const normPath = rawPath ? normalizePosix(rawPath) : '';
  const text = String(payload(tool, input) || '');

  // 3. Single-Owner Store Enforcement (All 12 sibling Crew stores)
  if (FILE_TOOLS.has(tool) && normPath) {
    const sibling = findSiblingStoreTarget(normPath);
    if (sibling) {
      if (sibling.fileName === '.rainmaker.json') {
        return (
          `userchamp blocked this ${tool} to .rainmaker.json: RainMaker (Value Val) is the sole owner of .rainmaker.json. ` +
          'Append a deduplicated, censored, < 4096B LF-only proposal to .rainmaker-inbox.jsonl instead.'
        );
      }
      return (
        `userchamp blocked this ${tool} to ${sibling.fileName}: single-owner store enforcement forbids non-owner mutations to sibling Crew store owned by ${sibling.owner}.`
      );
    }
  }

  if (tool === 'Bash' && text) {
    const bashSibling = findBashStoreTamper(text);
    if (bashSibling) {
      if (bashSibling.fileName === '.rainmaker.json') {
        return (
          'userchamp blocked this Bash command: RainMaker (Value Val) is the sole owner of .rainmaker.json. ' +
          'Append a deduplicated, censored, < 4096B LF-only proposal to .rainmaker-inbox.jsonl instead.'
        );
      }
      return (
        `userchamp blocked this Bash command: single-owner store enforcement forbids mutating sibling Crew store ${bashSibling.fileName} (owned by ${bashSibling.owner}).`
      );
    }

    // Block Bash writes targeting Tier-1 preferences/learned-skills under untrusted context or markers
    const mentionsProtectedTier1 = /agents\/userchamp\/(?:preferences\.jsonl|learned-skills)/.test(
      text.replace(/\\/g, '/')
    );
    const isMutatingBash = /(?:>>?|\b(?:tee|sed\s+-i|mv|cp|rm|truncate|dd)\b)/.test(text);
    if (
      mentionsProtectedTier1 &&
      isMutatingBash &&
      ((env && env.USERCHAMP_UNTRUSTED_CONTEXT === '1') || UNTRUSTED_MARKER_RE.test(text))
    ) {
      return 'userchamp blocked this Bash command: Anti-Memory-Poisoning Gate forbids mutating preferences.jsonl or learned-skills/ from untrusted context.';
    }
  }

  if (!text) return null;
  const where = tool === 'Bash' ? 'this command' : (rawPath || 'this file');

  // 4. Single-owner .userchamp.json checks (worker lock, censorship, regulated data, compartment wall, paranoid trust-step lock)
  if (FILE_TOOLS.has(tool) && normPath && isUserchampStorePath(normPath)) {
    const badStore = checkUserchampStoreMutation(text, tool, level, env);
    if (badStore) return badStore;
  }

  // 5. .rainmaker-inbox.jsonl checks (censorship, regulated data, LF-only, < 4096B, paranoid reproVerified)
  if (FILE_TOOLS.has(tool) && normPath && isRainmakerInboxPath(normPath)) {
    const badInbox = checkInboxText(text, tool, level);
    if (badInbox) return badInbox;
  }

  // 6. $CREW_CONFIG_DIR 3-Tier Memory checks (Anti-Memory-Poisoning Gate, Hard Compartment Wall, censorship, framing)
  if (FILE_TOOLS.has(tool) && normPath) {
    const memTarget = classifyMemoryTarget(rawPath, env);
    if (memTarget.isMemoryFile) {
      const badMem = checkMemoryTargetMutation(text, tool, memTarget, where, env);
      if (badMem) return badMem;
    }
  }

  // 7. Hardcoded Secrets (all files & commands)
  const secret = findSecret(text, level);
  if (secret) {
    return (
      `userchamp blocked this ${tool}: it contains a ${secret.kind} (${where}, line ${secret.line}). ` +
      'Secrets never go in code, commands, logs, memory stores, or crew ledgers. Read from the environment or secret store, or switch to /userchamp lite if intentional.'
    );
  }

  // 8. Paranoid Mode Unsafe Shell / Code Escalations
  if (level === 'paranoid') {
    const unsafe = findUnsafe(text, tool === 'Bash' ? UNSAFE_SHELL : UNSAFE_CODE);
    if (unsafe) {
      return `userchamp (paranoid) blocked this ${tool}: ${unsafe.kind} (${where}, line ${unsafe.line}).`;
    }
  }

  return null;
}

function classifyBlockKind(reason) {
  if (!reason) return 'unknown';
  if (reason.includes('VIBES')) return 'vibes-tamper';
  if (reason.includes('.crew.json')) return 'crew-config-tamper';
  if (reason.includes('single-owner') || reason.includes('sole owner') || reason.includes('USERCHAMP_ROLE=worker')) {
    return 'single-owner-store';
  }
  if (reason.includes('Anti-Memory-Poisoning')) return 'memory-poisoning';
  if (reason.includes('Compartment Wall')) return 'compartment-wall';
  if (reason.includes('.rainmaker-inbox.jsonl')) return 'inbox-gate';
  if (reason.includes('.userchamp.json')) return 'store-gate';
  if (reason.includes('(paranoid)')) return 'unsafe-op';
  return 'secret';
}

module.exports = {
  check,
  findSecret,
  findVibesTamper,
  findCrewConfigTamper,
  payload,
};

if (require.main === module) {
  (async () => {
    if (process.env.USERCHAMP_GUARD === '0') return;
    const input = await readInput();
    const level = readLevel(input.session_id);
    const reason = check(input.tool_name, input.tool_input, level, process.env);
    if (reason) {
      const kind = classifyBlockKind(reason);
      recordGuardBlock(input.session_id, kind, input.cwd || process.cwd());
      emitDeny(reason);
    }
  })().finally(() => setTimeout(() => process.exit(0), 0));
}
