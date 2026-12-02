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

  // Add all 48 vendored files under assets/ (plus root favicon.ico = 49 total assets)
  const variants = ['', '-dark', '-ray', '-ray-dark', '-rae', '-rae-dark'];
  const assetKinds = ['logo', 'badge', 'seal'];
  const svgAssets = [];
  const pngAssets = [];
  const icoAssets = [
    'favicon.ico',
    'assets/favicon.ico',
    'assets/icons/favicon-ray.ico',
    'assets/icons/favicon-rae.ico',
  ];

  for (const kind of assetKinds) {
    for (const v of variants) {
      svgAssets.push(`assets/${kind}${v}.svg`);
      pngAssets.push(`assets/${kind}${v}.png`);
    }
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
  assert.match(skillRaw, /^---\r?\n[\s\S]*?\r?\n---\r?\n+/, 'skills/userchamp/SKILL.md must begin with YAML frontmatter');
  const skillBody = skillRaw.replace(/^---\r?\n[\s\S]*?\r?\n---\r?\n+/, '');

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
    '(?:\\/(?:Use' + 'rs|ho' + 'me)\\/|[A-Za-z]:\\\\Use' + 'rs\\\\|dev-sh' + 'it)',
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
