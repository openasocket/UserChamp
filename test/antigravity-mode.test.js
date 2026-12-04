'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const agyMode = require('../scripts/antigravity-mode');
const installer = require('../scripts/install-all');

function makeSandbox(t, prefix = 'userchamp-agy-mode-') {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => fs.rmSync(tmpRoot, { recursive: true, force: true }));

  const homeDir = path.join(tmpRoot, 'home');
  const xdgConfig = path.join(tmpRoot, 'xdg-config');
  const crewDir = path.join(xdgConfig, 'crew');

  fs.mkdirSync(homeDir, { recursive: true });
  fs.mkdirSync(xdgConfig, { recursive: true });

  const env = {
    ...process.env,
    HOME: homeDir,
    USERPROFILE: homeDir,
    XDG_CONFIG_HOME: xdgConfig,
    CREW_CONFIG_DIR: crewDir,
    PATH: '',
  };
  delete env.CREW_ANTIGRAVITY_MODE;

  return { tmpRoot, homeDir, xdgConfig, crewDir, env };
}

test('normalizeAntigravityMode and resolveAntigravityMode support defaults, aliases, CLI > env precedence, and fail-closed errors', () => {
  assert.equal(agyMode.normalizeAntigravityMode(undefined), 'skills');
  assert.equal(agyMode.normalizeAntigravityMode(null), 'skills');
  assert.equal(agyMode.normalizeAntigravityMode(''), 'skills');

  for (const s of ['skills', 'skill', '1x', 'off', 'disabled', 'false', '0', '  1X  ']) {
    assert.equal(agyMode.normalizeAntigravityMode(s), 'skills');
  }
  for (const a of ['agents', 'agent', 'custom', '4x', 'on', 'enabled', 'true', '1', '  CUSTOM ']) {
    assert.equal(agyMode.normalizeAntigravityMode(a), 'agents');
  }

  assert.throws(
    () => agyMode.normalizeAntigravityMode('', '--antigravity-mode', { requireValue: true }),
    /Invalid --antigravity-mode: expected skills or agents/
  );
  assert.throws(
    () => agyMode.normalizeAntigravityMode(undefined, '--antigravity-mode', { requireValue: true }),
    /Invalid --antigravity-mode: expected skills or agents/
  );
  assert.throws(
    () => agyMode.normalizeAntigravityMode('bogus', '--antigravity-mode'),
    /Invalid --antigravity-mode: expected skills or agents/
  );

  assert.equal(agyMode.resolveAntigravityMode({}, {}), 'skills');
  assert.equal(
    agyMode.resolveAntigravityMode({}, { CREW_ANTIGRAVITY_MODE: 'agents' }),
    'agents'
  );
  assert.equal(
    agyMode.resolveAntigravityMode({ antigravityMode: '1x' }, { CREW_ANTIGRAVITY_MODE: 'agents' }),
    'skills'
  );
  assert.equal(
    agyMode.resolveAntigravityMode({ antigravityMode: '4x' }, { CREW_ANTIGRAVITY_MODE: 'skills' }),
    'agents'
  );

  // Re-exported from scripts/install-all.js
  assert.equal(installer.normalizeAntigravityMode, agyMode.normalizeAntigravityMode);
  assert.equal(installer.resolveAntigravityMode, agyMode.resolveAntigravityMode);
  assert.equal(installer.applyAntigravityPluginMode, agyMode.applyAntigravityPluginMode);
  assert.equal(installer.syncAntigravityGlobalRule, agyMode.syncAntigravityGlobalRule);
});

test('Installer CLI parses --antigravity-mode, --antigravity-skills, --antigravity-agents, documents help, and keeps --dry-run side-effect-free', (t) => {
  const { homeDir, env } = makeSandbox(t, 'userchamp-agy-cli-');
  const agyPluginsRoot = path.join(homeDir, '.gemini', 'config', 'plugins');
  fs.mkdirSync(agyPluginsRoot, { recursive: true });

  assert.equal(installer.parseCliArgs([]).antigravityMode, undefined);
  assert.equal(installer.parseCliArgs(['--antigravity-skills']).antigravityMode, 'skills');
  assert.equal(installer.parseCliArgs(['--antigravity-agents']).antigravityMode, 'agents');
  assert.equal(installer.parseCliArgs(['--antigravity-mode=skills']).antigravityMode, 'skills');
  assert.equal(installer.parseCliArgs(['--antigravity-mode=agents']).antigravityMode, 'agents');
  assert.equal(installer.parseCliArgs(['--antigravity-mode=4x']).antigravityMode, 'agents');
  assert.equal(installer.parseCliArgs(['--antigravity-mode=1x']).antigravityMode, 'skills');

  for (const badArgs of [
    ['--antigravity-mode'],
    ['--antigravity-mode='],
    ['--antigravity-mode=invalid'],
  ]) {
    assert.throws(
      () => installer.parseCliArgs(badArgs),
      /Invalid --antigravity-mode: expected skills or agents/
    );
  }

  const helpCli = spawnSync(
    process.execPath,
    [path.join(ROOT, 'scripts', 'install-all.js'), '--help'],
    { env, encoding: 'utf8', timeout: 10000 }
  );
  assert.equal(helpCli.status, 0, helpCli.stderr);
  assert.match(helpCli.stdout, /--antigravity-mode=<skills\|agents>/);
  assert.match(helpCli.stdout, /--antigravity-skills/);
  assert.match(helpCli.stdout, /--antigravity-agents/);

  const badCli = spawnSync(
    process.execPath,
    [path.join(ROOT, 'scripts', 'install-all.js'), '--dry-run', '--antigravity-mode=nope'],
    { env, encoding: 'utf8', timeout: 10000 }
  );
  assert.notEqual(badCli.status, 0);
  assert.match(badCli.stderr, /Invalid --antigravity-mode: expected skills or agents/);

  // Dry-run defaults to skills, reports mode=skills, and creates zero files
  const dryCli = spawnSync(
    process.execPath,
    [path.join(ROOT, 'scripts', 'install-all.js'), '--dry-run', '--json', '--no-pull'],
    { env, encoding: 'utf8', timeout: 10000 }
  );
  assert.equal(dryCli.status, 0, dryCli.stderr);
  const dryReport = JSON.parse(dryCli.stdout);
  assert.equal(dryReport.antigravityMode, 'skills');
  const agyRow = dryReport.results.find((r) => r.harness === 'Antigravity CLI');
  assert.ok(agyRow && agyRow.detected);
  assert.match(agyRow.action, /mode=skills/);
  assert.equal(fs.existsSync(path.join(agyPluginsRoot, 'userchamp')), false);
  assert.equal(fs.existsSync(path.join(homeDir, '.gemini', 'GEMINI.md')), false);

  // formatSyncReport prints Antigravity mode
  const formatted = installer.formatSyncReport(dryReport);
  assert.match(formatted, /Antigravity mode\s*:\s*skills/);
});

test('syncAllHarnesses round-trips Antigravity skills -> agents in isolated HOME without mutating sibling harnesses or repo agents/', (t) => {
  const { homeDir, env } = makeSandbox(t, 'userchamp-agy-roundtrip-');
  const geminiDir = path.join(homeDir, '.gemini');
  const agyPluginsRoot = path.join(geminiDir, 'config', 'plugins');
  const agyPluginDir = path.join(agyPluginsRoot, 'userchamp');
  const geminiMdPath = path.join(geminiDir, 'GEMINI.md');
  const cursorDir = path.join(homeDir, '.cursor');

  fs.mkdirSync(agyPluginsRoot, { recursive: true });
  fs.mkdirSync(cursorDir, { recursive: true });
  const originalUserRule = '# User Global Instructions\n\nKeep answers concise.\n';
  fs.writeFileSync(geminiMdPath, originalUserRule, 'utf8');

  // 1. Default sync -> 'skills' (1x) mode
  const skillsReport = installer.syncAllHarnesses({ env, dryRun: false });
  assert.equal(skillsReport.antigravityMode, 'skills');
  assert.equal(fs.existsSync(path.join(agyPluginDir, 'agents')), false);
  assert.equal(fs.existsSync(path.join(agyPluginDir, 'agents.disabled', 'userchamp.md')), true);
  assert.equal(fs.existsSync(path.join(agyPluginDir, 'agents.disabled', 'userchamp-triage.md')), true);
  assert.equal(fs.existsSync(path.join(agyPluginDir, 'skills', 'userchamp', 'SKILL.md')), true);

  // Dangling "agents" manifest entries must be stripped in skills mode
  const agyRootManifestSkills = JSON.parse(fs.readFileSync(path.join(agyPluginDir, 'plugin.json'), 'utf8'));
  const agyCursorManifestSkills = JSON.parse(
    fs.readFileSync(path.join(agyPluginDir, '.cursor-plugin', 'plugin.json'), 'utf8')
  );
  assert.equal(Object.prototype.hasOwnProperty.call(agyRootManifestSkills, 'agents'), false);
  assert.equal(Object.prototype.hasOwnProperty.call(agyCursorManifestSkills, 'agents'), false);

  // Sibling harness (Cursor) keeps its agents/ intact
  assert.equal(fs.existsSync(path.join(cursorDir, 'agents', 'userchamp.md')), true);
  // Source repo agents/ remains untouched
  assert.equal(fs.existsSync(path.join(ROOT, 'agents', 'userchamp.md')), true);
  assert.equal(fs.existsSync(path.join(ROOT, 'agents', 'userchamp-triage.md')), true);

  const mdAfterSkills = fs.readFileSync(geminiMdPath, 'utf8');
  assert.ok(mdAfterSkills.includes('# User Global Instructions\n\nKeep answers concise.'));
  assert.ok(mdAfterSkills.includes(agyMode.RULE_START));
  assert.ok(mdAfterSkills.includes(agyMode.RULE_END));
  assert.match(mdAfterSkills, /define_subagent/);
  assert.match(mdAfterSkills, /agents\.disabled/);
  assert.match(mdAfterSkills, /--antigravity-mode=agents/);

  // 2. Switch back to 'agents' (4x) via env override -> cleanly restores agents/, manifests, and strips fenced block
  const agentsReport = installer.syncAllHarnesses({
    env: { ...env, CREW_ANTIGRAVITY_MODE: 'agents' },
    dryRun: false,
  });
  assert.equal(agentsReport.antigravityMode, 'agents');
  assert.equal(fs.existsSync(path.join(agyPluginDir, 'agents', 'userchamp.md')), true);
  assert.equal(fs.existsSync(path.join(agyPluginDir, 'agents', 'userchamp-triage.md')), true);
  assert.equal(fs.existsSync(path.join(agyPluginDir, 'agents.disabled')), false);

  const agyRootManifestAgents = JSON.parse(fs.readFileSync(path.join(agyPluginDir, 'plugin.json'), 'utf8'));
  const agyCursorManifestAgents = JSON.parse(
    fs.readFileSync(path.join(agyPluginDir, '.cursor-plugin', 'plugin.json'), 'utf8')
  );
  assert.equal(agyRootManifestAgents.agents, './agents');
  assert.equal(agyCursorManifestAgents.agents, './agents');

  // Standalone applyAntigravityPluginMode toggle (without re-copying) also strips and restores manifest "agents"
  const standaloneSkills = agyMode.applyAntigravityPluginMode(agyPluginDir, 'skills');
  assert.equal(standaloneSkills.changed, true);
  assert.equal(
    Object.prototype.hasOwnProperty.call(
      JSON.parse(fs.readFileSync(path.join(agyPluginDir, 'plugin.json'), 'utf8')),
      'agents'
    ),
    false
  );
  const standaloneAgents = agyMode.applyAntigravityPluginMode(agyPluginDir, 'agents');
  assert.equal(standaloneAgents.changed, true);
  assert.equal(
    JSON.parse(fs.readFileSync(path.join(agyPluginDir, 'plugin.json'), 'utf8')).agents,
    './agents'
  );
  assert.equal(
    JSON.parse(fs.readFileSync(path.join(agyPluginDir, '.cursor-plugin', 'plugin.json'), 'utf8')).agents,
    './agents'
  );

  const mdAfterAgents = fs.readFileSync(geminiMdPath, 'utf8');
  assert.equal(mdAfterAgents, originalUserRule);
});

test('syncAllHarnesses does not create GEMINI.md when Antigravity is not installed', (t) => {
  const { homeDir, env } = makeSandbox(t, 'userchamp-agy-absent-');
  const report = installer.syncAllHarnesses({ env, dryRun: false });
  const agyRow = report.results.find((r) => r.harness === 'Antigravity CLI');
  assert.equal(agyRow.detected, false);
  assert.equal(fs.existsSync(path.join(homeDir, '.gemini', 'GEMINI.md')), false);
});

test('applyAntigravityPluginMode and syncAntigravityGlobalRule fail closed on symlinks', (t) => {
  const { tmpRoot, homeDir } = makeSandbox(t, 'userchamp-agy-symlink-');
  const decoyDir = path.join(tmpRoot, 'decoy-dir');
  const decoyFile = path.join(tmpRoot, 'decoy-file.md');
  fs.mkdirSync(decoyDir, { recursive: true });
  fs.writeFileSync(decoyFile, '# decoy\n', 'utf8');

  // Symlinked pluginDir
  const symPlugin = path.join(tmpRoot, 'sym-plugin');
  fs.symlinkSync(decoyDir, symPlugin);
  assert.throws(
    () => agyMode.applyAntigravityPluginMode(symPlugin, 'skills'),
    /Anti-hijack violation: Antigravity pluginDir must not be a symlink/
  );

  // Symlinked agents/
  const pluginWithSymAgents = path.join(tmpRoot, 'plugin-sym-agents');
  fs.mkdirSync(pluginWithSymAgents, { recursive: true });
  fs.symlinkSync(decoyDir, path.join(pluginWithSymAgents, 'agents'));
  assert.throws(
    () => agyMode.applyAntigravityPluginMode(pluginWithSymAgents, 'skills'),
    /Anti-hijack violation: Antigravity agents must not be a symlink/
  );

  // Symlinked agents.disabled/
  const pluginWithSymDisabled = path.join(tmpRoot, 'plugin-sym-disabled');
  fs.mkdirSync(path.join(pluginWithSymDisabled, 'agents'), { recursive: true });
  fs.symlinkSync(decoyDir, path.join(pluginWithSymDisabled, 'agents.disabled'));
  assert.throws(
    () => agyMode.applyAntigravityPluginMode(pluginWithSymDisabled, 'skills'),
    /Anti-hijack violation: Antigravity agents\.disabled must not be a symlink/
  );

  // Symlinked .gemini directory
  const symGeminiHome = path.join(tmpRoot, 'home-sym-gemini');
  fs.mkdirSync(symGeminiHome, { recursive: true });
  fs.symlinkSync(decoyDir, path.join(symGeminiHome, '.gemini'));
  assert.throws(
    () => agyMode.syncAntigravityGlobalRule(symGeminiHome, 'skills'),
    /Anti-hijack violation: \.gemini directory must not be a symlink/
  );

  // Symlinked GEMINI.md file
  fs.mkdirSync(path.join(homeDir, '.gemini'), { recursive: true });
  fs.symlinkSync(decoyFile, path.join(homeDir, '.gemini', 'GEMINI.md'));
  assert.throws(
    () => agyMode.syncAntigravityGlobalRule(homeDir, 'skills'),
    /Anti-hijack violation: GEMINI\.md must not be a symlink/
  );

  // Nested symlink inside agents.disabled/ (destination symlink escape) must be blocked
  const pluginWithNestedSym = path.join(tmpRoot, 'plugin-nested-sym');
  fs.mkdirSync(path.join(pluginWithNestedSym, 'agents'), { recursive: true });
  fs.mkdirSync(path.join(pluginWithNestedSym, 'agents.disabled'), { recursive: true });
  fs.writeFileSync(path.join(pluginWithNestedSym, 'agents', 'userchamp.md'), '# real\n', 'utf8');
  fs.symlinkSync(decoyFile, path.join(pluginWithNestedSym, 'agents.disabled', 'userchamp.md'));
  assert.throws(
    () => agyMode.applyAntigravityPluginMode(pluginWithNestedSym, 'skills'),
    /Anti-hijack violation:.*symlink/i
  );
  assert.equal(fs.readFileSync(decoyFile, 'utf8'), '# decoy\n', 'decoy file must remain untouched');
});
