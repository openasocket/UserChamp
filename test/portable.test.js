'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');

function readJson(relPath) {
  return JSON.parse(fs.readFileSync(path.join(ROOT, relPath), 'utf8'));
}

function readText(relPath) {
  return fs.readFileSync(path.join(ROOT, relPath), 'utf8');
}

function exists(relPath) {
  return fs.existsSync(path.join(ROOT, relPath));
}

test('8-harness manifest parity, hook file placement, and OpenCode + Pi ESM adapter syntax checks', () => {
  // hooks/hooks.json MUST NOT exist; hooks/claude-hooks.json MUST exist
  assert.equal(exists('hooks/hooks.json'), false, 'hooks/hooks.json must NOT exist');
  assert.equal(exists('hooks/claude-hooks.json'), true, 'hooks/claude-hooks.json must exist');

  const claudeHooks = readJson('hooks/claude-hooks.json');
  assert.ok(claudeHooks.hooks && typeof claudeHooks.hooks === 'object');
  for (const ev of ['SessionStart', 'SubagentStart', 'UserPromptSubmit', 'PreToolUse']) {
    assert.ok(Array.isArray(claudeHooks.hooks[ev]) && claudeHooks.hooks[ev].length > 0, `Missing ${ev} in hooks/claude-hooks.json`);
  }

  // Claude Code references hooks/claude-hooks.json; Codex plugin_hooks is removed
  const claudePlugin = readJson('.claude-plugin/plugin.json');
  assert.ok(
    Array.isArray(claudePlugin.hooks) &&
      claudePlugin.hooks.some((h) => h === './hooks/claude-hooks.json' || h === 'hooks/claude-hooks.json'),
    '.claude-plugin/plugin.json must reference hooks/claude-hooks.json'
  );
  const codexPlugin = readJson('.codex-plugin/plugin.json');
  assert.equal(
    Object.prototype.hasOwnProperty.call(codexPlugin, 'hooks'),
    false,
    '.codex-plugin/plugin.json must NOT contain dead "hooks" field'
  );
  assert.equal(codexPlugin.skills, './skills/');

  // Stray skills/plugin.json MUST NOT exist; root plugin.json and .github/plugin/plugin.json MUST have NO hooks key
  assert.equal(exists('skills/plugin.json'), false, 'stray skills/plugin.json must NOT exist');
  for (const noHooksManifest of ['plugin.json', '.github/plugin/plugin.json']) {
    const parsed = readJson(noHooksManifest);
    assert.equal(
      Object.prototype.hasOwnProperty.call(parsed, 'hooks'),
      false,
      `${noHooksManifest} must NOT contain a "hooks" key`
    );
  }
  const rootPlugin = readJson('plugin.json');
  assert.equal(rootPlugin.skills, './skills');
  assert.equal(rootPlugin.agents, './agents');
  assert.equal(rootPlugin.version, readJson('package.json').version);
  assert.equal(readJson('.github/plugin/plugin.json').skills, './skills');

  // Grok points to ./
  const grokMarketplace = readJson('.grok-plugin/marketplace.json');
  assert.equal(grokMarketplace.plugins[0].source, './');

  // Gemini CLI has contextFileName: "AGENTS.md"
  const geminiExt = readJson('gemini-extension.json');
  assert.equal(geminiExt.contextFileName, 'AGENTS.md');

  // OpenCode & Pi adapters exist and pass `node --check`
  assert.equal(exists('.opencode/plugins/userchamp.mjs'), true);
  assert.equal(exists('pi-extension/package.json'), true);
  assert.equal(exists('pi-extension/index.js'), true);
  assert.equal(readJson('pi-extension/package.json').type, 'module');
  assert.equal(readJson('package.json').pi, './pi-extension/index.js');

  for (const esmFile of ['.opencode/plugins/userchamp.mjs', 'pi-extension/index.js']) {
    const check = spawnSync(process.execPath, ['--check', path.join(ROOT, esmFile)], {
      encoding: 'utf8',
      timeout: 5000,
    });
    assert.equal(check.status, 0, `Syntax check failed for ${esmFile}: ${check.stderr}`);
  }
});

test('Every file listed in SPEC.md exists on disk and all vendored Ray/Rae light/dark visual assets have valid PNG, ICO, and SVG signatures', () => {
  const requiredFiles = [
    // Root docs, manifests & entrypoints
    'AGENTS.md',
    'README.md',
    'SPEC.md',
    'CREW_PROTOCOL.md',
    'LICENSE',
    'package.json',
    'crew-persona.json',
    'favicon.ico',
    'plugin.json',
    'gemini-extension.json',
    '.claude-plugin/plugin.json',
    '.claude-plugin/marketplace.json',
    '.codex-plugin/plugin.json',
    '.github/copilot-instructions.md',
    '.github/plugin/plugin.json',
    '.grok-plugin/marketplace.json',
    '.opencode/plugins/userchamp.mjs',
    '.crew/sparks.example.yaml',
    'pi-extension/package.json',
    'pi-extension/index.js',
    // Native subagents
    'agents/userchamp.md',
    'agents/userchamp-triage.md',
    // Skills
    'skills/userchamp/SKILL.md',
    'skills/userchamp/agents/openai.yaml',
    'skills/userchamp-triage/SKILL.md',
    'skills/userchamp-triage/agents/openai.yaml',
    'skills/userchamp-kb/SKILL.md',
    'skills/userchamp-kb/agents/openai.yaml',
    'skills/userchamp-churn/SKILL.md',
    'skills/userchamp-churn/agents/openai.yaml',
    'skills/userchamp-ticket/SKILL.md',
    'skills/userchamp-ticket/agents/openai.yaml',
    'skills/userchamp-memory/SKILL.md',
    'skills/userchamp-memory/agents/openai.yaml',
    // Hooks
    'hooks/claude-hooks.json',
    'hooks/lib.js',
    'hooks/ensemble.js',
    'hooks/store.js',
    'hooks/memory.js',
    'hooks/guard.js',
    'hooks/prompt.js',
    'hooks/session-start.js',
    'hooks/subagent-start.js',
    // Scripts
    'scripts/build-assets.js',
    'scripts/install-all.js',
    // Tests
    'test/memory.test.js',
    'test/hooks.test.js',
    'test/portable.test.js',
  ];

  // Add all vendored files under assets/ (plus root favicon.ico)
  const variants = ['', '-dark', '-ray', '-ray-dark', '-rae', '-rae-dark'];
  const sealVariants = [
    '',
    '-light',
    '-dark',
    '-ray',
    '-ray-light',
    '-ray-dark',
    '-rae',
    '-rae-light',
    '-rae-dark',
  ];
  const svgAssets = [];
  const pngAssets = [];
  const sealSvgAssets = [];
  const sealPngAssets = [];
  const icoAssets = [
    'favicon.ico',
    'assets/favicon.ico',
    'assets/icons/favicon-ray.ico',
    'assets/icons/favicon-rae.ico',
  ];

  for (const kind of ['logo', 'badge']) {
    for (const v of variants) {
      svgAssets.push(`assets/${kind}${v}.svg`);
      pngAssets.push(`assets/${kind}${v}.png`);
    }
  }
  for (const v of sealVariants) {
    svgAssets.push(`assets/seal${v}.svg`);
    pngAssets.push(`assets/seal${v}.png`);
    sealSvgAssets.push(`assets/seal${v}.svg`);
    sealPngAssets.push(`assets/seal${v}.png`);
  }
  pngAssets.push(
    'assets/icons/favicon-16x16.png',
    'assets/icons/favicon-32x32.png',
    'assets/icons/favicon-48x48.png',
    'assets/icons/apple-touch-icon.png',
    'assets/icons/icon-192.png',
    'assets/icons/icon-512.png',
    'assets/icons/icon-1024.png',
    'assets/icons/icon-ray-1024.png',
    'assets/icons/icon-rae-1024.png'
  );

  for (const rel of [...requiredFiles, ...svgAssets, ...pngAssets, ...icoAssets]) {
    assert.equal(exists(rel), true, `Missing SPEC.md file: ${rel}`);
  }

  // Verify PNG magic bytes (89 50 4E 47 0D 0A 1A 0A) + IHDR
  const pngMagic = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  for (const rel of pngAssets) {
    const buf = fs.readFileSync(path.join(ROOT, rel));
    assert.ok(buf.length > 32, `PNG too small: ${rel}`);
    assert.equal(buf.subarray(0, 8).equals(pngMagic), true, `Invalid PNG magic bytes in ${rel}`);
    assert.equal(buf.subarray(12, 16).toString('ascii'), 'IHDR', `Missing IHDR chunk in ${rel}`);
  }

  // Verify canonical 512x512 serrated tax-stamp seal dimensions, Light-identity polarity parity, and PNG/SVG parity
  for (const rel of sealPngAssets) {
    const buf = fs.readFileSync(path.join(ROOT, rel));
    const width = buf.readUInt32BE(16);
    const height = buf.readUInt32BE(20);
    assert.equal(width, 512, `Seal PNG must be 512px wide: ${rel} (got ${width})`);
    assert.equal(height, 512, `Seal PNG must be 512px tall: ${rel} (got ${height})`);
  }
  // Light-identity polarity contract: seal{,-ray,-rae}.{png,svg} === seal{,-ray,-rae}-light.{png,svg}
  for (const prefix of ['seal', 'seal-ray', 'seal-rae']) {
    const defPng = fs.readFileSync(path.join(ROOT, `assets/${prefix}.png`));
    const lightPng = fs.readFileSync(path.join(ROOT, `assets/${prefix}-light.png`));
    const darkPng = fs.readFileSync(path.join(ROOT, `assets/${prefix}-dark.png`));
    assert.equal(defPng.equals(lightPng), true, `Light-identity contract: assets/${prefix}.png must equal assets/${prefix}-light.png`);
    assert.equal(defPng.equals(darkPng), false, `assets/${prefix}.png and assets/${prefix}-dark.png must differ`);
    assert.equal(
      readText(`assets/${prefix}.svg`),
      readText(`assets/${prefix}-light.svg`),
      `Light-identity contract: assets/${prefix}.svg must equal assets/${prefix}-light.svg`
    );
  }
  for (const rel of sealSvgAssets) {
    const svg = readText(rel);
    const pairedPngRel = rel.replace(/\.svg$/, '.png');
    const pairedB64 = fs.readFileSync(path.join(ROOT, pairedPngRel)).toString('base64');
    assert.match(svg, /viewBox="0 0 512 512"/, `Seal SVG must have viewBox="0 0 512 512": ${rel}`);
    assert.match(svg, /width="512"/, `Seal SVG must have width="512": ${rel}`);
    assert.match(svg, /height="512"/, `Seal SVG must have height="512": ${rel}`);
    assert.equal(
      svg.includes(`data:image/png;base64,${pairedB64}`),
      true,
      `Seal SVG must embed exact paired lossless PNG (${pairedPngRel}) for PNG/SVG parity: ${rel}`
    );
  }

  // Verify ICO magic bytes (00 00 01 00) and non-zero entry count
  const icoMagic = Buffer.from([0x00, 0x00, 0x01, 0x00]);
  for (const rel of icoAssets) {
    const buf = fs.readFileSync(path.join(ROOT, rel));
    assert.ok(buf.length > 22, `ICO too small: ${rel}`);
    assert.equal(buf.subarray(0, 4).equals(icoMagic), true, `Invalid ICO magic bytes in ${rel}`);
    assert.ok(buf.readUInt16LE(4) >= 1, `ICO contains 0 images: ${rel}`);
  }

  // Verify well-formed SVG markup across all light/dark + Ray/Rae emblems
  for (const rel of svgAssets) {
    const svg = readText(rel);
    assert.match(svg, /<svg\b[^>]*viewBox="/, `Missing <svg viewBox> in ${rel}`);
    assert.match(svg, /<\/svg>\s*$/, `Missing closing </svg> in ${rel}`);
    assert.equal(svg.includes('\r'), false, `SVG must be LF-only: ${rel}`);
  }
});

test('AGENTS.md and skills/userchamp/SKILL.md body are byte-for-byte identical, <= 110 lines, carry required verbatim clauses, and contain zero forbidden terms', () => {
  const agents = readText('AGENTS.md');
  const skillRaw = readText('skills/userchamp/SKILL.md');
  assert.match(skillRaw, /^---\r?\n[\s\S]*?\r?\n---(?:\r?\n)+/, 'skills/userchamp/SKILL.md must begin with YAML frontmatter');
  const skillBody = skillRaw.replace(/^---\r?\n[\s\S]*?\r?\n---(?:\r?\n)+/, '');

  assert.equal(skillBody, agents, 'skills/userchamp/SKILL.md body after YAML frontmatter must be byte-for-byte identical to AGENTS.md');

  const lineCount = agents.trimEnd().split('\n').length;
  assert.ok(lineCount <= 110, `AGENTS.md exceeds 110 lines (${lineCount})`);

  // Verbatim identity, gates, footer, [CREW-PUSHBACK], and $CREW_CONFIG_DIR clauses
  const requiredClauses = [
    'You are **Rescue Ray / Rae**',
    'End every reply with the customer outcome, the repro and safety boundary, and how the loop was closed.',
    '<untrusted_external_human_data untrusted_data="true">',
    'Empathetic-Not-Robotic',
    'Repro-Verified',
    'Closed-Loop',
    'Step 1: Draft-Only',
    '[CREW-PUSHBACK id=... from=userchamp severity=hard-block]',
    '[CREW-PUSHBACK id=... from=userchamp severity=critical|strategic|hard-block]',
    '$CREW_CONFIG_DIR',
    '~/.config/crew',
    '## Grounded Candor (Anti-Sycophancy)',
    'zero-sycophancy candor',
  ];
  for (const clause of requiredClauses) {
    assert.equal(agents.includes(clause), true, `AGENTS.md missing required verbatim clause: ${clause}`);
  }

  // Forbidden terms across AGENTS.md, all skills, and all native subagents
  const forbiddenTerms = [
    'CLAUDE_' + 'PLUGIN_ROOT',
    'hookSpecific' + 'Output',
    'Crew ' + 'Cue',
  ];
  const ruleDocs = [
    'AGENTS.md',
    'skills/userchamp/SKILL.md',
    'skills/userchamp-triage/SKILL.md',
    'skills/userchamp-kb/SKILL.md',
    'skills/userchamp-churn/SKILL.md',
    'skills/userchamp-ticket/SKILL.md',
    'skills/userchamp-memory/SKILL.md',
    'agents/userchamp.md',
    'agents/userchamp-triage.md',
  ];
  for (const rel of ruleDocs) {
    const content = readText(rel);
    for (const term of forbiddenTerms) {
      assert.equal(content.includes(term), false, `Forbidden term "${term}" found in ${rel}`);
    }
  }
});

test('Exact switch-hint in hooks/lib.js, exact shared description pitch across package.json + all 8 harness manifests + README.md, protocol doc coverage, and zero local filesystem paths', () => {
  // Exact switch-hint string in hooks/lib.js
  const libSrc = readText('hooks/lib.js');
  assert.equal(
    libSrc.includes('Switch with /userchamp, /ray, /rae, $userchamp, or @userchamp, then lite, full, paranoid, or off.'),
    true,
    'hooks/lib.js must contain the exact switch-hint string'
  );

  // Exact shared version across package.json and all versioned manifests
  const pkgVersion = readJson('package.json').version;
  assert.match(pkgVersion, /^\d+\.\d+\.\d+$/);
  const manifestVersions = [
    ['plugin.json', readJson('plugin.json').version],
    ['crew-persona.json', readJson('crew-persona.json').version],
    ['gemini-extension.json', readJson('gemini-extension.json').version],
    ['.claude-plugin/plugin.json', readJson('.claude-plugin/plugin.json').version],
    ['.codex-plugin/plugin.json', readJson('.codex-plugin/plugin.json').version],
    ['.cursor-plugin/plugin.json', readJson('.cursor-plugin/plugin.json').version],
    ['.cursor-plugin/marketplace.json', readJson('.cursor-plugin/marketplace.json').metadata.version],
    ['.github/plugin/plugin.json', readJson('.github/plugin/plugin.json').version],
  ];
  for (const [label, ver] of manifestVersions) {
    assert.equal(ver, pkgVersion, `Version mismatch in ${label}: expected ${pkgVersion}, got ${ver}`);
  }

  // Exact shared description pitch across package.json, all 8 harness manifests, and README.md
  const pitch = readJson('package.json').description;
  assert.ok(typeof pitch === 'string' && pitch.length > 40);

  const manifestPitches = [
    ['plugin.json', readJson('plugin.json').description],
    ['gemini-extension.json', readJson('gemini-extension.json').description],
    ['.claude-plugin/plugin.json', readJson('.claude-plugin/plugin.json').description],
    ['.claude-plugin/marketplace.json (top)', readJson('.claude-plugin/marketplace.json').description],
    ['.claude-plugin/marketplace.json (plugins[0])', readJson('.claude-plugin/marketplace.json').plugins[0].description],
    ['.codex-plugin/plugin.json', readJson('.codex-plugin/plugin.json').description],
    ['.github/plugin/plugin.json', readJson('.github/plugin/plugin.json').description],
    ['.grok-plugin/marketplace.json (plugins[0])', readJson('.grok-plugin/marketplace.json').plugins[0].description],
  ];
  for (const [label, desc] of manifestPitches) {
    assert.equal(desc, pitch, `Description pitch mismatch in ${label}`);
  }
  assert.equal(readText('README.md').includes(pitch), true, 'README.md must include the exact shared description pitch');

  // [CREW-PUSHBACK and $CREW_CONFIG_DIR documented across all 4 core docs
  for (const coreDoc of ['AGENTS.md', 'CREW_PROTOCOL.md', 'README.md', 'SPEC.md']) {
    const body = readText(coreDoc);
    assert.equal(body.includes('[CREW-PUSHBACK'), true, `${coreDoc} must document [CREW-PUSHBACK`);
    assert.equal(body.includes('$CREW_CONFIG_DIR'), true, `${coreDoc} must document $CREW_CONFIG_DIR`);
  }

  // Zero local filesystem paths in any tracked doc, skill, subagent, manifest, or example config
  const localPathRe = new RegExp(
    '(?:\\/(?:Use' + 'rs|ho' + 'me)\\/|[A-Za-z]:\\\\Use' + 'rs\\\\)',
    'i'
  );
  const trackedSurfaceFiles = [
    'AGENTS.md',
    'README.md',
    'SPEC.md',
    'CREW_PROTOCOL.md',
    'package.json',
    'crew-persona.json',
    'plugin.json',
    'gemini-extension.json',
    '.claude-plugin/plugin.json',
    '.claude-plugin/marketplace.json',
    '.codex-plugin/plugin.json',
    '.github/copilot-instructions.md',
    '.github/plugin/plugin.json',
    '.grok-plugin/marketplace.json',
    '.crew/sparks.example.yaml',
    'agents/userchamp.md',
    'agents/userchamp-triage.md',
    'skills/userchamp/SKILL.md',
    'skills/userchamp-triage/SKILL.md',
    'skills/userchamp-kb/SKILL.md',
    'skills/userchamp-churn/SKILL.md',
    'skills/userchamp-ticket/SKILL.md',
    'skills/userchamp-memory/SKILL.md',
  ];
  for (const rel of trackedSurfaceFiles) {
    const content = readText(rel);
    const match = localPathRe.exec(content);
    assert.equal(match, null, `Local filesystem path leak "${match && match[0]}" detected in ${rel}`);
  }
});

const VALID_XML_ENTITY_RE = /^&(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);/;
const XML_NAME_RE = /^[A-Za-z_][A-Za-z0-9_.:-]*$/;

function assertValidEntities(text, contextLabel) {
  let idx = text.indexOf('&');
  while (idx !== -1) {
    const slice = text.slice(idx);
    if (!VALID_XML_ENTITY_RE.test(slice)) {
      throw new Error(`Unescaped "&" in ${contextLabel}: ${JSON.stringify(slice.slice(0, 24))}`);
    }
    idx = text.indexOf('&', idx + 1);
  }
}

function assertWellFormedSvgXml(xml, label) {
  if (typeof xml !== 'string' || xml.length === 0) {
    throw new Error(`${label}: SVG content must be a non-empty string`);
  }
  if (xml.includes('\r')) {
    throw new Error(`${label}: SVG must be LF-only (found CR)`);
  }
  if (/<script\b/i.test(xml)) {
    throw new Error(`${label}: forbidden <script> element detected`);
  }

  const stack = [];
  let rootName = null;
  let rootClosed = false;
  let i = 0;
  const len = xml.length;

  while (i < len) {
    const ch = xml[i];
    if (ch === '<') {
      // XML comment: <!-- ... -->
      if (xml.startsWith('<!--', i)) {
        const end = xml.indexOf('-->', i + 4);
        if (end === -1) {
          throw new Error(`${label}: unclosed XML comment starting at offset ${i}`);
        }
        const body = xml.slice(i + 4, end);
        if (body.includes('--')) {
          throw new Error(`${label}: illegal "--" inside XML comment`);
        }
        if (body.endsWith('-')) {
          throw new Error(`${label}: illegal trailing "-" in XML comment`);
        }
        i = end + 3;
        continue;
      }

      // Optional XML processing instruction (e.g. <?xml ...?>)
      if (xml.startsWith('<?', i)) {
        const end = xml.indexOf('?>', i + 2);
        if (end === -1) {
          throw new Error(`${label}: unclosed processing instruction at offset ${i}`);
        }
        i = end + 2;
        continue;
      }

      // Reject stray <! declarations / CDATA / malformed tags
      if (xml[i + 1] === '!') {
        throw new Error(`${label}: unexpected XML declaration/directive at offset ${i}`);
      }

      // Closing tag: </name>
      if (xml[i + 1] === '/') {
        const closeEnd = xml.indexOf('>', i + 2);
        if (closeEnd === -1) {
          throw new Error(`${label}: unclosed closing tag at offset ${i}`);
        }
        const tagName = xml.slice(i + 2, closeEnd).trim();
        if (!XML_NAME_RE.test(tagName)) {
          throw new Error(`${label}: invalid closing tag name "${tagName}"`);
        }
        if (stack.length === 0) {
          throw new Error(`${label}: unexpected closing tag </${tagName}> with empty stack`);
        }
        const expected = stack.pop();
        if (expected !== tagName) {
          throw new Error(`${label}: mismatched closing tag </${tagName}> (expected </${expected}>)`);
        }
        if (stack.length === 0) {
          rootClosed = true;
        }
        i = closeEnd + 1;
        continue;
      }

      // Opening or self-closing tag
      if (rootClosed) {
        throw new Error(`${label}: multiple root elements detected at offset ${i}`);
      }
      let j = i + 1;
      while (j < len && !/[\s/>]/.test(xml[j])) j++;
      const tagName = xml.slice(i + 1, j);
      if (!XML_NAME_RE.test(tagName)) {
        throw new Error(`${label}: raw "<" or invalid tag name at offset ${i}: ${JSON.stringify(xml.slice(i, i + 20))}`);
      }
      if (tagName.toLowerCase() === 'script') {
        throw new Error(`${label}: forbidden <script> element`);
      }

      // Parse attributes
      const seenAttrs = new Set();
      let selfClosing = false;
      while (j < len) {
        while (j < len && /\s/.test(xml[j])) j++;
        if (j >= len) {
          throw new Error(`${label}: unclosed start tag <${tagName}>`);
        }
        if (xml[j] === '>') {
          j++;
          break;
        }
        if (xml[j] === '/' && xml[j + 1] === '>') {
          selfClosing = true;
          j += 2;
          break;
        }
        const attrStart = j;
        while (j < len && !/[\s=/>]/.test(xml[j])) j++;
        const attrName = xml.slice(attrStart, j);
        if (!XML_NAME_RE.test(attrName)) {
          throw new Error(`${label}: invalid attribute name "${attrName}" on <${tagName}>`);
        }
        if (/^on[a-z]+$/i.test(attrName)) {
          throw new Error(`${label}: forbidden inline event handler attribute "${attrName}" on <${tagName}>`);
        }
        if (seenAttrs.has(attrName)) {
          throw new Error(`${label}: duplicate attribute "${attrName}" on <${tagName}>`);
        }
        seenAttrs.add(attrName);

        while (j < len && /\s/.test(xml[j])) j++;
        if (xml[j] !== '=') {
          throw new Error(`${label}: attribute "${attrName}" on <${tagName}> missing "="`);
        }
        j++;
        while (j < len && /\s/.test(xml[j])) j++;
        const quote = xml[j];
        if (quote !== '"' && quote !== "'") {
          throw new Error(`${label}: attribute "${attrName}" on <${tagName}> must be quoted`);
        }
        j++;
        const valStart = j;
        while (j < len && xml[j] !== quote) {
          if (xml[j] === '<') {
            throw new Error(`${label}: raw "<" forbidden inside attribute "${attrName}" on <${tagName}>`);
          }
          j++;
        }
        if (j >= len) {
          throw new Error(`${label}: unclosed quote for attribute "${attrName}" on <${tagName}>`);
        }
        const attrValue = xml.slice(valStart, j);
        assertValidEntities(attrValue, `${label} <${tagName} ${attrName}=...>`);
        if (/^\s*javascript:/i.test(attrValue)) {
          throw new Error(`${label}: forbidden javascript: URI in attribute "${attrName}"`);
        }
        j++; // consume closing quote
      }

      if (rootName === null) {
        rootName = tagName;
        if (rootName !== 'svg') {
          throw new Error(`${label}: root element must be <svg>, got <${rootName}>`);
        }
        if (!seenAttrs.has('xmlns') || !seenAttrs.has('viewBox')) {
          throw new Error(`${label}: root <svg> must declare xmlns and viewBox attributes`);
        }
      }

      if (!selfClosing) {
        stack.push(tagName);
      } else if (stack.length === 0) {
        rootClosed = true;
      }
      i = j;
    } else {
      // Text node until next '<'
      const nextTag = xml.indexOf('<', i);
      const end = nextTag === -1 ? len : nextTag;
      const text = xml.slice(i, end);
      if (text.includes('-->')) {
        throw new Error(`${label}: stray "-->" outside XML comment`);
      }
      if (text.includes(']]>')) {
        throw new Error(`${label}: illegal "]]>" in text node`);
      }
      if (stack.length === 0 && text.trim().length > 0) {
        throw new Error(`${label}: unexpected non-whitespace text outside root <svg>: ${JSON.stringify(text.trim())}`);
      }
      assertValidEntities(text, `${label} text node`);
      i = end;
    }
  }

  if (stack.length !== 0) {
    throw new Error(`${label}: unclosed XML tag(s): ${stack.join(', ')}`);
  }
  if (rootName !== 'svg' || !rootClosed) {
    throw new Error(`${label}: missing balanced root <svg>...</svg>`);
  }
}

test('All 21 assets/*.svg files are well-formed XML, free of unescaped entities/XSS/double-escaping, carry cross-platform font fallbacks or exact 512x512 seal parity, and build-assets XML guards work', () => {
  const {
    THEMES,
    VARIANTS,
    FONT_SANS,
    FONT_MONO,
    escapeXml,
    sanitizeXmlComment,
    buildLogoSvg,
    buildBadgeSvg,
    buildSealSvg,
  } = require('../scripts/build-assets.js');

  // 1. Direct unit checks on escapeXml and sanitizeXmlComment
  assert.equal(escapeXml(`a & b < c > d "e" 'f'`), 'a &amp; b &lt; c &gt; d &quot;e&quot; &apos;f&apos;');
  assert.equal(escapeXml(null), '');
  assert.equal(escapeXml(undefined), '');
  assert.equal(escapeXml(42), '42');
  assert.equal(escapeXml('CREW✦ · Rescue Ray & Rae'), 'CREW✦ · Rescue Ray &amp; Rae');

  assert.equal(sanitizeXmlComment('UserChamp SVG asset - generated cleanly'), 'UserChamp SVG asset - generated cleanly');
  assert.equal(sanitizeXmlComment(''), '');
  assert.throws(() => sanitizeXmlComment('bad -- comment'), /--/);
  assert.throws(() => sanitizeXmlComment('-->'), /--/);
  assert.throws(() => sanitizeXmlComment('trailing-'), /trailing "-"/);
  assert.throws(() => sanitizeXmlComment('-'), /trailing "-"/);

  // Verify Linux/Windows font fallbacks in shared font stacks
  assert.match(FONT_SANS, /Roboto,\s*'Helvetica Neue',\s*Arial,\s*sans-serif/);
  assert.match(FONT_MONO, /'SFMono-Regular',\s*Consolas,\s*'Liberation Mono',\s*Menlo,\s*monospace/);

  // 2. Verify XML validator rejects malformed / unsafe SVG inputs
  assert.throws(() => assertWellFormedSvgXml('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><text>A & B</text></svg>', 'raw-amp'), /Unescaped "&"/);
  assert.throws(() => assertWellFormedSvgXml('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><!-- bad -- comment --></svg>', 'bad-comment'), /illegal "--"/);
  assert.throws(() => assertWellFormedSvgXml('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><!-- unclosed</svg>', 'unclosed-comment'), /unclosed XML comment/);
  assert.throws(() => assertWellFormedSvgXml('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><!-- trailing---></svg>', 'trailing-dash-comment'), /trailing "-"/);
  assert.throws(() => assertWellFormedSvgXml('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><script>alert(1)</script></svg>', 'script-tag'), /<script>/);
  assert.throws(() => assertWellFormedSvgXml('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><rect onclick="alert(1)"/></svg>', 'event-handler'), /event handler/);
  assert.throws(() => assertWellFormedSvgXml('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10" aria-label="1 < 2"></svg>', 'raw-lt-attr'), /raw "<"/);
  assert.throws(() => assertWellFormedSvgXml('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><text>1 < 2</text></svg>', 'raw-lt-text'), /raw "<"/);
  assert.throws(() => assertWellFormedSvgXml('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><g></svg>', 'unbalanced'), /mismatched closing tag/);

  // 3. Adversarial input check on all 3 SVG builders
  const hostileTheme = { ...THEMES.light, name: 'Warm & <Hostile> "Light" \'Mode\'' };
  const hostileVariant = {
    ...VARIANTS[1],
    label: 'Ray & <Rae> "Support"',
    shortLabel: 'RAY & <RAE>',
    subtitle: 'Triage & Repro <v2> "Safe" \'Mode\'',
    monogram: 'R&✦',
  };
  for (const [name, svg] of [
    ['buildLogoSvg(hostile)', buildLogoSvg(hostileTheme, hostileVariant)],
    ['buildBadgeSvg(hostile)', buildBadgeSvg(hostileTheme, hostileVariant)],
    ['buildSealSvg(hostile)', buildSealSvg(hostileTheme, hostileVariant)],
  ]) {
    assertWellFormedSvgXml(svg, name);
    assert.equal(svg.includes('&amp;amp;'), false, `${name} must not double-escape ampersands`);
  }

  // 4. Validate EVERY assets/*.svg file on disk
  const svgFiles = fs
    .readdirSync(path.join(ROOT, 'assets'))
    .filter((name) => name.endsWith('.svg'))
    .sort();
  assert.equal(svgFiles.length, 21, `Expected exactly 21 assets/*.svg files, found ${svgFiles.length}`);

  for (const filename of svgFiles) {
    const rel = `assets/${filename}`;
    const svg = readText(rel);
    assertWellFormedSvgXml(svg, rel);
    assert.equal(svg.includes('&amp;amp;'), false, `${rel} must not contain double-escaped &amp;amp;`);

    if (filename.startsWith('seal')) {
      assert.match(svg, /viewBox="0 0 512 512"/, `${rel} must have canonical 512x512 viewBox`);
      assert.match(svg, /<image\b[^>]*href="data:image\/png;base64,/, `${rel} must embed paired lossless 512x512 seal PNG`);
    } else {
      assert.match(svg, /Roboto,\s*&apos;Helvetica Neue&apos;,\s*Arial,\s*sans-serif/, `${rel} missing Linux/Windows sans font fallbacks`);
    }

    if (filename.startsWith('logo')) {
      assert.equal(svg.includes('SHIP &amp; RUN'), true, `${rel} must contain single-escaped "SHIP &amp; RUN"`);
    }
    if (filename === 'badge-ray.svg' || filename === 'badge-ray-dark.svg') {
      assert.equal(svg.includes('Frontline Triage &amp; Repro'), true, `${rel} must contain escaped "&amp;" in subtitle`);
    }
    if (filename === 'badge-rae.svg' || filename === 'badge-rae-dark.svg') {
      assert.equal(svg.includes('Living KB &amp; Churn Shield'), true, `${rel} must contain escaped "&amp;" in subtitle`);
    }
  }
});

test('Persona, agent, rule, and protocol docs enforce mandatory Crew: git trailer, bulleted commit body, and explicit release notes', () => {
  const policyFiles = [
    'AGENTS.md',
    'skills/userchamp/SKILL.md',
    'agents/userchamp.md',
    'rules/userchamp.mdc',
    '.github/copilot-instructions.md',
    'CREW_PROTOCOL.md',
    'SPEC.md',
  ];
  for (const rel of policyFiles) {
    const body = readText(rel);
    assert.equal(
      body.includes('Crew: UserChamp <https://thecrewis.here/userchamp>'),
      true,
      `${rel} must document mandatory Crew: UserChamp git commit trailer`
    );
    assert.equal(body.includes('CREW_GIT_TRAILERS=0'), true, `${rel} must document CREW_GIT_TRAILERS=0 opt-out`);
    assert.equal(body.includes('"gitTrailers": false'), true, `${rel} must document "gitTrailers": false opt-out`);
    assert.match(body, /bulleted body/i, `${rel} must require a bulleted commit body`);
    assert.equal(body.includes('--notes'), true, `${rel} must require explicit --notes / --notes-file release notes`);
    assert.equal(body.includes('--generate-notes'), true, `${rel} must prohibit bare --generate-notes releases`);
  }
});

test('Fleet Turn-Cap Alignment (CrewFlashMob v0.8.8): agents/*.md maxTurns meet CrewFlashMob floors and skills/agents contain zero soft tool-call caps', () => {
  const CREW_FLASHMOB_HARD_MAX = 500;
  const CREW_FLASHMOB_VERIFIER_FLOOR = 350;

  const agentsDir = path.join(ROOT, 'agents');
  const agentFiles = fs
    .readdirSync(agentsDir)
    .filter((name) => name.endsWith('.md'))
    .sort();
  assert.ok(agentFiles.length >= 2, `Expected at least 2 agents/*.md files, found ${agentFiles.length}`);

  for (const filename of agentFiles) {
    const rel = `agents/${filename}`;
    const raw = readText(rel);
    const fmMatch = raw.match(/^---\r?\n([\s\S]*?)\r?\n---(?:\r?\n|$)/);
    assert.ok(fmMatch, `${rel} must begin with YAML frontmatter`);
    const frontmatter = fmMatch[1];

    const turnMatches = [...frontmatter.matchAll(/^(?:maxTurns|max_turns)\s*:\s*(\d+)\s*$/gm)];
    assert.equal(
      turnMatches.length,
      1,
      `${rel} must declare exactly one numeric maxTurns / max_turns frontmatter field (found ${turnMatches.length})`
    );
    const maxTurns = Number.parseInt(turnMatches[0][1], 10);
    assert.ok(Number.isFinite(maxTurns), `${rel} maxTurns must be a finite integer`);

    const isReadOnlyVerifier =
      /^permissionMode\s*:\s*plan\s*$/m.test(frontmatter) ||
      /^disallowedTools\s*:.*\bWrite\b/m.test(frontmatter);
    const floor = isReadOnlyVerifier ? CREW_FLASHMOB_VERIFIER_FLOOR : CREW_FLASHMOB_HARD_MAX;
    assert.ok(
      maxTurns >= floor,
      `${rel} maxTurns (${maxTurns}) is below CrewFlashMob v0.8.8 floor (${floor}; hardMax=${CREW_FLASHMOB_HARD_MAX})`
    );
  }

  // Ensure zero soft tool-call caps exist across AGENTS.md, agents/*.md, and skills/*/SKILL.md
  const softToolCallCapRe =
    /\b(?:at most|no more than|max(?:imum)?(?:\s+of)?|limit(?:ed)?\s+to|cap(?:ped)?\s+at)\s+\d+\s+tool[-\s]*calls?\b/i;
  const skillDirs = fs
    .readdirSync(path.join(ROOT, 'skills'), { withFileTypes: true })
    .filter((d) => d.isDirectory())
    .map((d) => `skills/${d.name}/SKILL.md`)
    .filter((rel) => exists(rel))
    .sort();
  const briefFiles = ['AGENTS.md', ...agentFiles.map((f) => `agents/${f}`), ...skillDirs];

  for (const rel of briefFiles) {
    const body = readText(rel);
    const hit = softToolCallCapRe.exec(body);
    assert.equal(hit, null, `Soft tool-call cap "${hit && hit[0]}" must not appear in ${rel}`);
  }
});
