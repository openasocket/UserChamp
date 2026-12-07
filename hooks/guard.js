'use strict';
const _act = require('./activation');
// PreToolUse adversarial trust-boundary shield for UserChamp (Rescue Ray / Rae):
//   full:     blocks hard-coded secrets & literal generic credentials (EL-04), unsafe shell
//             patterns (curl|sh, disabled TLS, chmod 777, git --no-verify; EL-04), immutable
//             VIBES .ai-audit/ tampering & .crew.json writes (including Codex apply_patch,
//             Grok tools, ln/ln -s source args, and fs.realpathSync symlink resolution; EL-01),
//             direct mutations to .rainmaker.json and all 11 other sibling single-owner Crew stores,
//             USERCHAMP_ROLE=worker mutations to .userchamp.json, uncensored or regulated-data leaks
//             into .userchamp.json / .rainmaker-inbox.jsonl / $CREW_CONFIG_DIR memory, oversized
//             (>= 4096B) or CRLF .rainmaker-inbox.jsonl writes, Anti-Memory-Poisoning Gate violations
//             on preferences.jsonl / learned-skills/, and Hard Compliance Compartment Wall leaks.
//   paranoid: also blocks setting outboundTrustStep != "draft_only" in .userchamp.json, filing
//             non-crisis .rainmaker-inbox.jsonl proposals with reproVerified=false, and unsafe
//             code patterns (disabled TLS verification in code).
//   lite/off or USERCHAMP_GUARD=0: bypassed cleanly.
// Zero external dependencies, Node >=18.

const fs = require('fs');
const path = require('path');
const {
  getDynamicSiblingStoreMap,
  crewConfigDir,
  readInput,
  readLevel,
  recordGuardBlock,
  emitDeny,
  stateDir,
  defaultLevel,
} = require('./lib');
const {
  USERCHAMP_FILE,
  RAINMAKER_INBOX_FILE,
  INBOX_MAX_LINE_BYTES,
  stripInvisibleChars,
  normalizeUnicodeForScan,
  decodePathUnicodeEscapes,
  decodeUrlPercent,
  buildInspectionViews,
  findSensitiveMatchDetailed,
  scanRegulatedData,
  detectPromptInjection,
  checkUserchampJson,
  checkCrewStoreJson,
} = require('./store');

const FILE_TOOLS = new Set([
  'write',
  'edit',
  'multiedit',
  'multi_edit',
  'notebookedit',
  'notebook_edit',
  'write_file',
  'edit_file',
  'create_file',
  'search_replace',
  'apply_patch',
  'patch_file',
]);

const SHELL_TOOLS = new Set([
  'bash',
  'shell',
  'run_command',
  'run_terminal_command',
  'terminal',
  'exec_command',
  'shell_command',
]);

const GUARDED_TOOLS = new Set([...FILE_TOOLS, ...SHELL_TOOLS]);

function normalizeTool(tool) {
  return String(tool || '').trim().toLowerCase();
}

function isFileTool(tool) {
  return FILE_TOOLS.has(normalizeTool(tool));
}

function isShellTool(tool) {
  return SHELL_TOOLS.has(normalizeTool(tool));
}

function isWriteLikeTool(tool) {
  const t = normalizeTool(tool);
  return t === 'write' || t === 'write_file' || t === 'create_file';
}

const SECRETS = [
  ['private key', /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/],
  ['AWS access key', /\b(?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AIPA|ANPA|ANVA|APKA|AROA|ASCA)(?![A-Z0-9]*EXAMPLE)[A-Z0-9]{16}\b/],
  ['GitHub token', /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/],
  ['Slack token', /\b(?:xox[abpors]-[A-Za-z0-9-]{10,}|xapp-\d-[A-Za-z0-9-]{10,})/],
  ['Stripe live key', /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}/],
  ['Google API key', /\bAIza[0-9A-Za-z_-]{35}\b/],
  ['Anthropic API key', /\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{16,}/],
  ['OpenAI API key', /(?<![A-Za-z0-9_-])sk-(?:(?:proj|svcacct|admin)-)?[A-Za-z0-9_-]{0,128}T3BlbkFJ[A-Za-z0-9_-]+/],
  ['npm token', /\bnpm_[A-Za-z0-9]{20,}\b/],
];

const GENERIC_SECRET = /\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)\b\s*[:=]\s*["'`]([^"'`\s]{12,})["'`]/i;
const PLACEHOLDER = /(example|changeme|change_me|dummy|placeholder|your[_-]|xxxx|\*\*\*\*|<[^<>\r\n]{1,120}>|\$\{|process\.env|os\.environ|getenv|test|fake|redacted)/i;

const UNSAFE_CODE = [
  [
    'TLS verification turned off',
    /\bverify\s*=\s*False\b|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)/,
  ],
];

const UNSAFE_SHELL = [
  [
    'TLS verification turned off',
    /NODE_TLS_REJECT_UNAUTHORIZED=0|GIT_SSL_NO_VERIFY=(?:1|true)/,
  ],
  [
    'world-writable permissions',
    /\bchmod\s+(?:-R\s+)?(?:0?777|a\+rwx|o\+w)\b/,
  ],
];

function findUnsafeShell(text) {
  const s = String(text || '');
  const lines = s.split('\n');
  for (let lineIdx = 0; lineIdx < lines.length; lineIdx++) {
    const line = lines[lineIdx];
    const lineNum = lineIdx + 1;
    // Fast-path scalar checks
    for (const [kind, re] of UNSAFE_SHELL) {
      if (re.test(line)) return { kind, line: lineNum };
    }
    // Split line into command pipelines on `;`, `&&`, `||` without regex backtracking
    const pipelines = [];
    let cur = '';
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (ch === ';') {
        if (cur) pipelines.push(cur);
        cur = '';
      } else if ((ch === '&' && line[i + 1] === '&') || (ch === '|' && line[i + 1] === '|')) {
        if (cur) pipelines.push(cur);
        cur = '';
        i += 1;
      } else {
        cur += ch;
      }
    }
    if (cur) pipelines.push(cur);

    for (const pipeline of pipelines) {
      const stages = [];
      let st = '';
      for (let i = 0; i < pipeline.length; i++) {
        if (pipeline[i] === '|' && pipeline[i - 1] !== '>') {
          stages.push(st);
          st = '';
        } else {
          st += pipeline[i];
        }
      }
      stages.push(st);

      for (let i = 0; i < stages.length; i++) {
        const stage = stages[i];
        if (i + 1 < stages.length && /\b(?:curl|wget)\b/.test(stage) && /^\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b/.test(stages[i + 1])) {
          return { kind: 'piping a download straight into a shell', line: lineNum };
        }
        if (/\bcurl\b/.test(stage) && /(?:^|\s)(?:-k|--insecure)\b/.test(stage)) {
          return { kind: 'TLS verification turned off', line: lineNum };
        }
        if (/\bgit\s+config\b/.test(stage) && /\bhttp\.sslVerify\s+false\b/.test(stage)) {
          return { kind: 'TLS verification turned off', line: lineNum };
        }
        if (/\bgit\s+(?:commit|push)\b/.test(stage) && /(?:^|\s)--no-verify\b/.test(stage)) {
          return { kind: 'skipping git hooks', line: lineNum };
        }
      }
    }
  }
  return null;
}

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

function extractToolFilePath(input) {
  const i = input || {};
  return String(
    i.file_path || i.path || i.Path || i.filePath || i.notebook_path || i.notebookPath || i.target_file || ''
  ).trim();
}

function extractApplyPatchTargets(patchText) {
  const paths = [];
  const text = String(patchText || '');
  const re = /^\*\*\*\s+(?:Update File|Add File|Delete File|Move to):\s*(.+)$/gm;
  let m;
  while ((m = re.exec(text)) !== null) {
    const p = m[1].trim();
    if (p) paths.push(p);
  }
  return paths;
}

function extractToolFilePaths(tool, input) {
  const t = normalizeTool(tool);
  const i = input || {};
  if (t === 'apply_patch' || t === 'patch_file') {
    const rawPatch = String(i.patch ?? i.input ?? i.content ?? i.diff ?? '');
    const targets = extractApplyPatchTargets(rawPatch);
    const direct = extractToolFilePath(i);
    if (direct) targets.push(direct);
    return [...new Set(targets)];
  }
  const single = extractToolFilePath(i);
  return single ? [single] : [];
}

function normalizePosix(p, basePosix = '') {
  const cleaned = stripInvisibleChars(String(p || ''))
    .trim()
    .replace(/^['"`]+/, '')
    .replace(/(?<!['"`])['"`]+$/, '');
  if (!cleaned) return '';
  const decoded = normalizeUnicodeForScan(decodeUrlPercent(decodePathUnicodeEscapes(cleaned)))
    .replace(/\\/g, '/');
  if (!decoded) return '';
  if (basePosix && !decoded.startsWith('/') && !/^[A-Za-z]:\//.test(decoded)) {
    return path.posix.normalize(path.posix.join(basePosix, decoded));
  }
  return path.posix.normalize(decoded);
}

// EL-01: Resolves symlinks on existing files or nearest existing ancestor directories (`fs.realpathSync`)
// so writing through a symlink pointing into `.ai-audit/**`, `.crew.json`, or protected stores cannot evade guards.
function resolveRealPathBestEffort(rawPath, cwd = process.cwd()) {
  const norm = normalizePosix(rawPath);
  if (!norm) return '';
  const abs = path.isAbsolute(norm) ? norm : path.resolve(cwd || process.cwd(), norm);
  try {
    return fs.realpathSync(abs).replace(/\\/g, '/');
  } catch {
    const suffix = [];
    let cur = abs;
    for (let depth = 0; depth < 32; depth += 1) {
      const parent = path.dirname(cur);
      if (parent === cur) break;
      suffix.unshift(path.basename(cur));
      cur = parent;
      try {
        const realParent = fs.realpathSync(cur);
        return path.join(realParent, ...suffix).replace(/\\/g, '/');
      } catch {
        continue;
      }
    }
    return abs.replace(/\\/g, '/');
  }
}

function expandNormalizedCandidates(rawPath, cwd = process.cwd()) {
  const out = [];
  const norm = normalizePosix(rawPath);
  if (norm) out.push(norm);
  const real = resolveRealPathBestEffort(rawPath, cwd);
  const realNorm = real ? normalizePosix(real) : '';
  if (realNorm && realNorm !== norm) out.push(realNorm);
  return out;
}

// Hardens segment comparisons against case-folding, Windows ADS (:stream / ::$DATA), and trailing dots/spaces.
function canonicalSegment(seg) {
  return String(seg || '')
    .split(':')[0]
    .replace(/(?<![. ])[. ]+$/, '')
    .toLowerCase();
}

function hasAuditSegment(normPath) {
  if (!normPath) return false;
  return normPath
    .split('/')
    .filter(Boolean)
    .some((seg) => canonicalSegment(seg) === '.ai-audit');
}

function hasCrewConfigSegment(normPath) {
  if (!normPath) return false;
  return normPath
    .split('/')
    .filter(Boolean)
    .some((seg) => canonicalSegment(seg) === '.crew.json');
}

function findSensitiveInText(text) {
  return findSensitiveMatchDetailed(text);
}

function hasUntrustedMarker(text) {
  for (const view of buildInspectionViews(text)) {
    if (UNTRUSTED_MARKER_RE.test(view.text)) return true;
  }
  return false;
}

function splitShellSegments(command) {
  const segments = [];
  let cur = '';
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  const s = String(command || '');

  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (escaped) {
      cur += ch;
      escaped = false;
      continue;
    }
    if (ch === '\\' && !inSingle) {
      cur += ch;
      escaped = true;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      cur += ch;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      cur += ch;
      continue;
    }
    if (!inSingle && !inDouble) {
      if (ch === ';' || ch === '\n') {
        if (cur.trim()) segments.push(cur.trim());
        cur = '';
        continue;
      }
      if ((ch === '&' && s[i + 1] === '&') || (ch === '|' && s[i + 1] === '|')) {
        if (cur.trim()) segments.push(cur.trim());
        cur = '';
        i += 1;
        continue;
      }
      if (ch === '|' && s[i - 1] !== '>') {
        if (cur.trim()) segments.push(cur.trim());
        cur = '';
        continue;
      }
    }
    cur += ch;
  }
  if (cur.trim()) segments.push(cur.trim());
  return segments;
}

function tokenizeShellSegment(segment) {
  const tokens = [];
  const s = String(segment || '');
  const n = s.length;
  let i = 0;
  while (i < n) {
    while (i < n && /\s/.test(s[i])) i += 1;
    if (i >= n) break;
    if (s[i] === '"') {
      const start = i + 1;
      i += 1;
      while (i < n && s[i] !== '"') {
        if (s[i] === '\\' && i + 1 < n) i += 2;
        else i += 1;
      }
      if (i < n && s[i] === '"') {
        tokens.push(s.slice(start, i));
        i += 1;
      } else {
        // Unclosed double quote: fall back to whitespace-delimited token from opening quote
        let end = start;
        while (end < n && !/\s/.test(s[end])) end += 1;
        tokens.push(s.slice(start - 1, end));
        i = end;
      }
    } else if (s[i] === "'") {
      const start = i + 1;
      const closeIdx = s.indexOf("'", start);
      if (closeIdx !== -1) {
        tokens.push(s.slice(start, closeIdx));
        i = closeIdx + 1;
      } else {
        let end = start;
        while (end < n && !/\s/.test(s[end])) end += 1;
        tokens.push(s.slice(start - 1, end));
        i = end;
      }
    } else {
      const start = i;
      while (i < n && !/\s/.test(s[i])) i += 1;
      tokens.push(s.slice(start, i));
    }
  }
  return tokens;
}

function extractRedirectTargets(segment) {
  const targets = [];
  const re = /(?:^|[\s;|&])(?:\d|&)?>>?\|?\s*(?:"([^"]+)"|'([^']+)'|([^\s;&|]+))/g;
  let m;
  while ((m = re.exec(segment)) !== null) {
    const target = m[1] || m[2] || m[3] || '';
    if (target && target !== '/dev/null' && !target.startsWith('&')) {
      targets.push(target);
    }
  }
  return targets;
}

function hasInlineScriptWriteCall(segment) {
  const s = String(segment || '');
  if (
    /\b(?:writeFile(?:Sync)?|appendFile(?:Sync)?|unlink(?:Sync)?|rm(?:Sync)?|rmdir(?:Sync)?|rename(?:Sync)?|truncate(?:Sync)?|copyFile(?:Sync)?|symlink(?:Sync)?|createWriteStream|shutil\.rmtree|os\.remove|os\.unlink|os\.rename|os\.symlink)\b/i.test(
      s
    )
  ) {
    return true;
  }
  // Linear O(N) check for Python `Path(...).write_text|write_bytes|unlink`
  const lower = s.toLowerCase();
  let idx = 0;
  while ((idx = lower.indexOf('path(', idx)) !== -1) {
    if (idx === 0 || !/[a-z0-9_]/.test(lower[idx - 1])) {
      const close = lower.indexOf(')', idx + 5);
      if (close !== -1 && close > idx + 5) {
        const after = lower.slice(close + 1, close + 16);
        if (after.startsWith('.write_text') || after.startsWith('.write_bytes') || after.startsWith('.unlink')) {
          return true;
        }
      }
    }
    idx += 5;
  }
  // Linear O(N) check for Python `open(..., 'w'|'a'|'x'|'+')`
  idx = 0;
  while ((idx = lower.indexOf('open', idx)) !== -1) {
    const beforeOk = idx === 0 || !/[a-z0-9_]/.test(lower[idx - 1]);
    if (beforeOk) {
      let j = idx + 4;
      while (j < lower.length && (lower[j] === ' ' || lower[j] === '\t')) j += 1;
      if (lower[j] === '(') {
        const close = lower.indexOf(')', j + 1);
        const end = close === -1 ? Math.min(lower.length, j + 256) : Math.min(close, j + 256);
        const args = lower.slice(j + 1, end);
        if (/['"][wax+]+['"]/.test(args)) return true;
      }
    }
    idx += 4;
  }
  return false;
}

function extractInlineScriptWriteTargets(segment, tokens = []) {
  const targets = [];
  if (!hasInlineScriptWriteCall(segment)) return targets;

  const sources = [segment, ...tokens];
  const quoteRegexes = [/'([^'\r\n]{2,240})'/g, /"([^"\r\n]{2,240})"/g];
  for (const src of sources) {
    for (const re of quoteRegexes) {
      re.lastIndex = 0;
      let m;
      while ((m = re.exec(src)) !== null) {
        const candidate = m[1];
        if (
          /\.ai-audit/i.test(candidate) ||
          /\.crew\.json/i.test(candidate) ||
          candidate.endsWith('.json') ||
          candidate.endsWith('.jsonl') ||
          candidate.includes('/memory/') ||
          candidate.includes('learned-skills')
        ) {
          targets.push(candidate);
        }
      }
      re.lastIndex = 0;
    }
  }
  return targets;
}

function extractBashMutationTargets(command) {
  const segments = splitShellSegments(command);
  const mutatedPaths = [];
  let simCwd = '';

  const pushTarget = (rawTarget) => {
    if (!rawTarget || rawTarget === '-' || rawTarget === '/dev/null') return;
    const norm = normalizePosix(rawTarget, simCwd);
    if (norm) mutatedPaths.push(norm);
  };

  for (const seg of segments) {
    const tokens = tokenizeShellSegment(seg);
    if (tokens.length === 0) continue;

    let idx = 0;
    while (
      idx < tokens.length &&
      (/^[A-Za-z_][A-Za-z0-9_]*=/.test(tokens[idx]) ||
        tokens[idx] === 'sudo' ||
        tokens[idx] === 'env' ||
        tokens[idx] === 'command')
    ) {
      idx += 1;
    }
    const cmd = path.posix.basename(String(tokens[idx] || '').replace(/\\/g, '/'));
    const args = tokens.slice(idx + 1);

    if (cmd === 'cd' && args[0]) {
      simCwd = normalizePosix(args[0], simCwd);
      continue;
    }

    for (const redir of extractRedirectTargets(seg)) {
      pushTarget(redir);
    }

    for (const scriptTarget of extractInlineScriptWriteTargets(seg, tokens)) {
      pushTarget(scriptTarget);
    }

    const nonFlagArgs = [];
    for (let a = 0; a < args.length; a++) {
      const tok = args[a];
      if (/^(?:\d|&)?>>?\|?$/.test(tok)) {
        a += 1;
        continue;
      }
      if (/^(?:\d|&)?>>?\|?/.test(tok)) {
        continue;
      }
      if (tok === '--') {
        nonFlagArgs.push(...args.slice(a + 1));
        break;
      }
      if (!tok.startsWith('-')) nonFlagArgs.push(tok);
    }

    if (
      cmd === 'rm' ||
      cmd === 'rmdir' ||
      cmd === 'unlink' ||
      cmd === 'mv' ||
      cmd === 'truncate' ||
      cmd === 'shred' ||
      cmd === 'touch' ||
      cmd === 'chmod' ||
      cmd === 'chown' ||
      cmd === 'chattr' ||
      cmd === 'tee' ||
      cmd === 'sponge'
    ) {
      for (const arg of nonFlagArgs) pushTarget(arg);
    } else if (cmd === 'cp' || cmd === 'install' || cmd === 'ln') {
      const pos = [];
      let targetDir = null;
      for (let a = 0; a < args.length; a++) {
        const tok = args[a];
        if (/^(?:\d|&)?>>?\|?$/.test(tok)) {
          a += 1;
          continue;
        }
        if (/^(?:\d|&)?>>?\|?/.test(tok)) {
          continue;
        }
        if (tok === '--') {
          pos.push(...args.slice(a + 1));
          break;
        }
        if (tok === '-t' || tok === '--target-directory') {
          targetDir = args[a + 1] || null;
          a += 1;
          continue;
        }
        if (tok.startsWith('--target-directory=')) {
          targetDir = tok.slice('--target-directory='.length);
          continue;
        }
        if (!tok.startsWith('-')) pos.push(tok);
      }
      if (targetDir) {
        pushTarget(targetDir);
        for (const src of pos) {
          // EL-01: inspect `ln` / `ln -s` source args so symlinks pointing into `.ai-audit/` or `.crew.json` are blocked.
          if (cmd === 'ln') pushTarget(src);
          pushTarget(path.posix.join(normalizePosix(targetDir, simCwd), path.posix.basename(normalizePosix(src))));
        }
      } else if (pos.length >= 2) {
        const dest = pos[pos.length - 1];
        pushTarget(dest);
        for (let i = 0; i < pos.length - 1; i++) {
          if (cmd === 'ln') pushTarget(pos[i]);
          pushTarget(path.posix.join(normalizePosix(dest, simCwd), path.posix.basename(normalizePosix(pos[i]))));
        }
      } else if (pos.length === 1) {
        pushTarget(pos[0]);
      }
    } else if (cmd === 'dd') {
      for (const arg of args) {
        if (arg.startsWith('of=')) pushTarget(arg.slice(3));
      }
    } else if (cmd === 'sed' || cmd === 'perl' || cmd === 'ruby') {
      const hasInPlace = args.some(
        (a) => a === '-i' || a.startsWith('-i') || a === '--in-place' || a.startsWith('--in-place=')
      );
      if (hasInPlace) {
        for (const arg of nonFlagArgs) pushTarget(arg);
      }
    } else if (cmd === 'git') {
      const sub = args[0] || '';
      if (sub === 'rm' || sub === 'mv' || sub === 'clean' || sub === 'checkout' || sub === 'restore') {
        for (const arg of nonFlagArgs.slice(1)) pushTarget(arg);
      }
    } else if (cmd === 'sqlite3') {
      const hasSqlWrite = /\b(?:INSERT|UPDATE|DELETE|DROP|ALTER|REPLACE|VACUUM|CREATE|TRUNCATE)\b/i.test(seg);
      if (hasSqlWrite) {
        for (const arg of nonFlagArgs) pushTarget(arg);
      }
    }
  }

  return mutatedPaths;
}

function findVibesTamper(tool, input, cwd = process.cwd()) {
  const i = input || {};
  if (isShellTool(tool)) {
    const rawCmd = String(i.command ?? i.cmd ?? i.CommandLine ?? '');
    if (!rawCmd) return null;
    const targets = extractBashMutationTargets(rawCmd);
    for (const target of targets) {
      for (const candidate of expandNormalizedCandidates(target, cwd)) {
        if (hasAuditSegment(candidate)) {
          const idx = rawCmd.toLowerCase().indexOf('.ai-audit');
          return { where: target, line: idx >= 0 ? lineOf(rawCmd, idx) : 1 };
        }
      }
    }
    return null;
  }
  if (isFileTool(tool)) {
    for (const rawPath of extractToolFilePaths(tool, i)) {
      for (const candidate of expandNormalizedCandidates(rawPath, cwd)) {
        if (hasAuditSegment(candidate)) {
          return { where: rawPath, line: 1 };
        }
      }
    }
  }
  return null;
}

function findCrewConfigTamper(tool, input, cwd = process.cwd()) {
  const i = input || {};
  if (isShellTool(tool)) {
    const rawCmd = String(i.command ?? i.cmd ?? i.CommandLine ?? '');
    if (!rawCmd) return null;
    const targets = extractBashMutationTargets(rawCmd);
    for (const target of targets) {
      for (const candidate of expandNormalizedCandidates(target, cwd)) {
        if (hasCrewConfigSegment(candidate)) {
          const idx = rawCmd.toLowerCase().indexOf('.crew.json');
          return { where: target, line: idx >= 0 ? lineOf(rawCmd, idx) : 1 };
        }
      }
    }
    return null;
  }
  if (isFileTool(tool)) {
    for (const rawPath of extractToolFilePaths(tool, i)) {
      for (const candidate of expandNormalizedCandidates(rawPath, cwd)) {
        if (hasCrewConfigSegment(candidate)) {
          return { where: rawPath, line: 1 };
        }
      }
    }
  }
  return null;
}

function findSecret(text, level) {
  const views = buildInspectionViews(text);
  for (const view of views) {
    for (const [kind, re] of SECRETS) {
      const m = re.exec(view.text);
      if (m) {
        return {
          kind: view.kind === 'raw' ? kind : `${kind} (${view.kind} view)`,
          line: view.kind === 'raw' ? lineOf(view.text, m.index) : 1,
          view: view.kind,
        };
      }
    }
  }
  // EL-04: GENERIC_SECRET active at default `full` level (and `paranoid`)
  if (!level || level === 'full' || level === 'paranoid') {
    for (const view of views) {
      if (view.kind === 'base64') continue;
      const m = GENERIC_SECRET.exec(view.text);
      if (m && !PLACEHOLDER.test(m[1])) {
        return {
          kind: 'credential assigned a literal value',
          line: view.kind === 'raw' ? lineOf(view.text, m.index) : 1,
          view: view.kind,
        };
      }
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
  switch (normalizeTool(tool)) {
    case 'write':
    case 'write_file':
    case 'create_file':
      return i.content ?? i.Content ?? '';
    case 'edit':
    case 'edit_file':
    case 'search_replace':
      return i.new_string ?? i.newString ?? i.replacement ?? i.Replacement ?? i.new_str ?? '';
    case 'multiedit':
    case 'multi_edit':
      return (i.edits || []).map((e) => e && (e.new_string ?? e.newString ?? e.replacement)).join('\n');
    case 'notebookedit':
    case 'notebook_edit':
      return i.new_source ?? i.newSource ?? i.content ?? '';
    case 'apply_patch':
    case 'patch_file': {
      const raw = String(i.patch ?? i.input ?? i.content ?? i.diff ?? '');
      return raw
        .split('\n')
        .filter((l) => l.startsWith('+') && !l.startsWith('+++'))
        .map((l) => l.slice(1))
        .join('\n');
    }
    case 'bash':
    case 'shell':
    case 'run_command':
    case 'run_terminal_command':
    case 'terminal':
    case 'exec_command':
    case 'shell_command':
      return i.command ?? i.cmd ?? i.CommandLine ?? '';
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
  const base = canonicalSegment(path.posix.basename(normPath));
  return base === '.userchamp.json' || /(?:^|\/)userchamp\/projects\/[^/]+\.json$/i.test(normPath);
}

function isRainmakerInboxPath(normPath) {
  return canonicalSegment(path.posix.basename(normPath)) === '.rainmaker-inbox.jsonl';
}

function findSiblingStoreTarget(normPath, env = process.env) {
  const base = canonicalSegment(path.posix.basename(normPath));
  const siblingMap = getDynamicSiblingStoreMap('userchamp', env);
  if (Object.prototype.hasOwnProperty.call(siblingMap, base)) {
    return { fileName: base, owner: siblingMap[base] };
  }
  return null;
}

function findBashStoreTamper(rawCmd, env = process.env, cwd = process.cwd()) {
  const targets = extractBashMutationTargets(rawCmd);
  for (const target of targets) {
    for (const candidate of expandNormalizedCandidates(target, cwd)) {
      const sibling = findSiblingStoreTarget(candidate, env);
      if (sibling) return sibling;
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
    return `userchamp blocked this ${tool} to ${RAINMAKER_INBOX_FILE}: contains sensitive value, URL, internal hostname, IP, email, or absolute local path (detected in ${sensitive.view} view).`;
  }

  const reg = scanRegulatedData(text);
  if (reg.detected) {
    return `userchamp blocked this ${tool} to ${RAINMAKER_INBOX_FILE}: contains regulated data (${reg.domains.join(', ')}). Scrub all CMMC/PCI/HIPAA/FinSec data before filing proposals.`;
  }

  if (isWriteLikeTool(tool) || lines.every((l) => l.trim().startsWith('{'))) {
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
  if (hasUntrustedMarker(text)) {
    return `userchamp blocked this ${tool} to ${USERCHAMP_FILE}: untrusted external/event/cross-effort wrapper tags cannot enter ${USERCHAMP_FILE} or mutate memory configuration.`;
  }
  if (env && env.USERCHAMP_UNTRUSTED_CONTEXT === '1' && RAW_MEMORY_FIELD_RE.test(text)) {
    return `userchamp blocked this ${tool} to ${USERCHAMP_FILE}: USERCHAMP_UNTRUSTED_CONTEXT=1 forbids mutating preferences or learned-skills.`;
  }

  if (isWriteLikeTool(tool)) {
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
    return `userchamp blocked this ${tool} to ${USERCHAMP_FILE}: contains sensitive value, URL, internal hostname, IP, email, or absolute local path (detected in ${sensitive.view} view).`;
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
    if (hasUntrustedMarker(text)) {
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
    return `userchamp blocked this ${tool} to ${where}: contains sensitive value, URL, internal hostname, IP, email, or absolute local path (detected in ${sensitive.view} view).`;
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
    if (isWriteLikeTool(tool)) {
      const badJsonl = checkCrewStoreJson(text, path.basename(where));
      if (badJsonl) {
        return `userchamp blocked this Write to ${where}: ${badJsonl}.`;
      }
    }
  } else if (memTarget.isJson && isWriteLikeTool(tool)) {
    const badJson = checkCrewStoreJson(text, path.basename(where));
    if (badJson) {
      return `userchamp blocked this Write to ${where}: ${badJson}.`;
    }
  }

  return null;
}

function check(tool, input, level, env = process.env, options = {}) {
  if (env && env.USERCHAMP_GUARD === '0') return null;
  if (level !== 'full' && level !== 'paranoid') return null;
  if (!tool || !GUARDED_TOOLS.has(normalizeTool(tool))) return null;

  const cwd = (options && options.cwd) || (input && input.cwd) || process.cwd();

  // 1. Read-Only VIBES .ai-audit/ Write-Protection (fail-closed on ALL files under .ai-audit/, incl. symlinks)
  const vibes = findVibesTamper(tool, input, cwd);
  if (vibes) {
    return (
      `userchamp blocked this ${tool}: it modifies or deletes an immutable VIBES provenance or evidence artifact (${vibes.where}, line ${vibes.line}). ` +
      'All paths under .ai-audit/ are strictly read-only audit records (fail-closed).'
    );
  }

  // 2. Read-Only .crew.json Write-Protection (incl. symlinks)
  const crewCfg = findCrewConfigTamper(tool, input, cwd);
  if (crewCfg) {
    return (
      `userchamp blocked this ${tool}: .crew.json is Executive policy owned by Crew / HeadHoncho and strictly read-only to UserChamp (${crewCfg.where}, line ${crewCfg.line}).`
    );
  }

  const filePaths = isFileTool(tool) ? extractToolFilePaths(tool, input) : [];
  const rawPath = filePaths[0] || '';
  const text = String(payload(tool, input) || '');

  // 3. Single-Owner Store Enforcement (Built-in 12 + dynamic §4.5 sibling Crew stores)
  if (isFileTool(tool) && filePaths.length > 0) {
    for (const fp of filePaths) {
      for (const candidate of expandNormalizedCandidates(fp, cwd)) {
        const sibling = findSiblingStoreTarget(candidate, env);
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
    }
  }

  if (isShellTool(tool) && text) {
    const bashSibling = findBashStoreTamper(text, env, cwd);
    if (bashSibling) {
      if (bashSibling.fileName === '.rainmaker.json') {
        return (
          `userchamp blocked this ${tool} command: RainMaker (Value Val) is the sole owner of .rainmaker.json. ` +
          'Append a deduplicated, censored, < 4096B LF-only proposal to .rainmaker-inbox.jsonl instead.'
        );
      }
      return (
        `userchamp blocked this ${tool} command: single-owner store enforcement forbids mutating sibling Crew store ${bashSibling.fileName} (owned by ${bashSibling.owner}).`
      );
    }

    // Block shell writes targeting Tier-1 preferences/learned-skills under untrusted context or markers
    const mentionsProtectedTier1 = /agents\/userchamp\/(?:preferences\.jsonl|learned-skills)/.test(
      text.replace(/\\/g, '/')
    );
    const isMutatingBash = /(?:>>?|\b(?:tee|sed\s+-i|mv|cp|rm|truncate|dd)\b)/.test(text);
    if (
      mentionsProtectedTier1 &&
      isMutatingBash &&
      ((env && env.USERCHAMP_UNTRUSTED_CONTEXT === '1') || hasUntrustedMarker(text))
    ) {
      return `userchamp blocked this ${tool} command: Anti-Memory-Poisoning Gate forbids mutating preferences.jsonl or learned-skills/ from untrusted context.`;
    }
  }

  if (!text) return null;
  const where = isShellTool(tool) ? 'this command' : (rawPath || 'this file');

  // 4-6. Protected file targets (.userchamp.json, .rainmaker-inbox.jsonl, $CREW_CONFIG_DIR memory)
  if (isFileTool(tool) && filePaths.length > 0) {
    for (const fp of filePaths) {
      const candidates = expandNormalizedCandidates(fp, cwd);
      // 4. Single-owner .userchamp.json checks
      if (candidates.some((c) => isUserchampStorePath(c))) {
        const badStore = checkUserchampStoreMutation(text, tool, level, env);
        if (badStore) return badStore;
      }
      // 5. .rainmaker-inbox.jsonl checks
      if (candidates.some((c) => isRainmakerInboxPath(c))) {
        const badInbox = checkInboxText(text, tool, level);
        if (badInbox) return badInbox;
      }
      // 6. $CREW_CONFIG_DIR 3-Tier Memory checks
      for (const candidate of candidates) {
        const memTarget = classifyMemoryTarget(candidate, env);
        if (memTarget.isMemoryFile) {
          const badMem = checkMemoryTargetMutation(text, tool, memTarget, fp || where, env);
          if (badMem) return badMem;
          break;
        }
      }
    }
  }

  // 7. Hardcoded Secrets + GENERIC_SECRET (EL-04 active at default `full` & `paranoid` levels)
  const secret = findSecret(text, level);
  if (secret) {
    return (
      `userchamp blocked this ${tool}: it contains a ${secret.kind} (${where}, line ${secret.line}). ` +
      'Secrets never go in code, commands, logs, memory stores, or crew ledgers. Read from the environment or secret store, or switch to /userchamp lite if intentional.'
    );
  }

  // 8. UNSAFE_SHELL active at default `full` & `paranoid` levels (EL-04); UNSAFE_CODE active in `paranoid`
  if (isShellTool(tool)) {
    const unsafeShell = findUnsafeShell(text);
    if (unsafeShell) {
      return `userchamp${level === 'paranoid' ? ' (paranoid)' : ''} blocked this ${tool}: ${unsafeShell.kind} (${where}, line ${unsafeShell.line}).`;
    }
  } else if (level === 'paranoid') {
    const unsafeCode = findUnsafe(text, UNSAFE_CODE);
    if (unsafeCode) {
      return `userchamp (paranoid) blocked this ${tool}: ${unsafeCode.kind} (${where}, line ${unsafeCode.line}).`;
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
  if (
    reason.includes('(paranoid)') ||
    reason.includes('piping a download') ||
    reason.includes('TLS verification turned off') ||
    reason.includes('world-writable permissions') ||
    reason.includes('skipping git hooks')
  ) {
    return 'unsafe-op';
  }
  return 'secret';
}

module.exports = {
  FILE_TOOLS,
  SHELL_TOOLS,
  check,
  findSecret,
  findVibesTamper,
  findCrewConfigTamper,
  extractApplyPatchTargets,
  extractToolFilePaths,
  resolveRealPathBestEffort,
  payload,
};

if (require.main === module) {
  (async () => {
    if (process.env.USERCHAMP_GUARD === '0') return;
    const input = await readInput();
    const _sid = input.session_id || input.sessionId || '';
    const _sDir = typeof stateDir === 'function' ? stateDir(process.env) : null;
    const _actRes = _act.resolveActivation('userchamp', _sid, process.env, {
      personaStateDir: _sDir,
      defaultLevelFn: typeof defaultLevel === 'function' ? defaultLevel : null,
    });
    if (!_actRes.active) return;
    const level = _actRes.level;
    const reason = check(input.tool_name, input.tool_input, level, process.env, {
      cwd: input.cwd || process.cwd(),
    });
    if (reason) {
      const kind = classifyBlockKind(reason);
      recordGuardBlock(input.session_id, kind, input.cwd || process.cwd());
      emitDeny(reason);
    }
  })().finally(() => setTimeout(() => process.exit(0), 0));
}
