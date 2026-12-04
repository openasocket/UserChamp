'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const INSTALL_SCRIPT = path.join(ROOT, 'scripts', 'install-all.js');
const installer = require('../scripts/install-all');

const EXPECTED_CANONICAL_HARNESSES = [
  'claude',
  'codex',
  'copilot',
  'grok',
  'antigravity',
  'gemini',
  'pi',
  'opencode',
  'cursor',
];

function makeIsolatedHome(t, prefix = 'userchamp-targets-') {
  const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => fs.rmSync(tmpHome, { recursive: true, force: true }));
  const xdgConfig = path.join(tmpHome, '.config');
  const crewConfigDir = path.join(xdgConfig, 'crew');
  const env = {
    ...process.env,
    HOME: tmpHome,
    USERPROFILE: tmpHome,
    XDG_CONFIG_HOME: xdgConfig,
    CREW_CONFIG_DIR: crewConfigDir,
    PATH: '',
  };
  delete env.CLAUDE_CONFIG_DIR;
  delete env.CODEX_HOME;
  delete env.CURSOR_CONFIG_DIR;
  delete env.CREW_ANTIGRAVITY_MODE;
  delete env.CREW_SLOPTIMIZE_MODE;
  delete env.CREW_GRAPH_NAVIGATION_MODE;
  return { tmpHome, xdgConfig, crewConfigDir, env };
}

function seedAllHarnesses(tmpHome, xdgConfig) {
  const paths = {
    claude: path.join(tmpHome, '.claude'),
    codex: path.join(tmpHome, '.codex'),
    grok: path.join(tmpHome, '.grok'),
    antigravity: path.join(tmpHome, '.gemini', 'config', 'plugins'),
    gemini: path.join(tmpHome, '.gemini', 'extensions'),
    copilot: path.join(tmpHome, '.copilot'),
    pi: path.join(tmpHome, '.pi', 'agent', 'extensions'),
    opencode: path.join(xdgConfig, 'opencode'),
    cursor: path.join(tmpHome, '.cursor'),
  };
  for (const dir of Object.values(paths)) {
    fs.mkdirSync(dir, { recursive: true });
  }
  fs.mkdirSync(path.join(paths.grok, 'installed-plugins'), { recursive: true });

  const sentinels = {
    codexConfig: path.join(paths.codex, 'config.toml'),
    grokConfig: path.join(paths.grok, 'config.toml'),
    cursorHooks: path.join(paths.cursor, 'hooks.json'),
  };
  fs.writeFileSync(sentinels.codexConfig, 'model = "gpt-5"\n', 'utf8');
  fs.writeFileSync(sentinels.grokConfig, '[plugins]\nenabled = ["existing"]\n', 'utf8');
  fs.writeFileSync(
    sentinels.cursorHooks,
    JSON.stringify({ version: 1, hooks: { sessionStart: [{ command: 'node "/keep.js"' }] } }, null, 2) + '\n',
    'utf8'
  );
  return { paths, sentinels };
}

test('crew-persona.json declares installerTargets with all 9 canonical harnesses', () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'crew-persona.json'), 'utf8'));
  assert.deepEqual(manifest.installerTargets, {
    schemaVersion: 1,
    flag: '--harness',
    format: 'csv',
    harnesses: EXPECTED_CANONICAL_HARNESSES,
  });

  const validated = installer.validatePersonaManifest();
  assert.deepEqual(validated.installerTargets, manifest.installerTargets);
});

test('parseCliArgs supports --harness / --harnesses (csv, equals, repeatable) and fails closed on invalid or empty values', () => {
  assert.equal(installer.parseCliArgs([]).harnesses, null);
  assert.deepEqual(installer.parseCliArgs(['--harness', 'claude']).harnesses, ['claude']);
  assert.deepEqual(installer.parseCliArgs(['--harness=claude,codex']).harnesses, ['claude', 'codex']);
  assert.deepEqual(installer.parseCliArgs(['--harnesses', 'gemini,pi']).harnesses, ['gemini', 'pi']);
  assert.deepEqual(
    installer.parseCliArgs(['--harness', 'claude', '--harnesses=codex,claude,cursor']).harnesses,
    ['claude', 'codex', 'cursor']
  );

  const invalidCases = [
    ['--harness'],
    ['--harnesses'],
    ['--harness', '--dry-run'],
    ['--harnesses', '--json'],
    ['--harness='],
    ['--harnesses='],
    ['--harness', '   '],
    ['--harness=claude,,codex'],
    ['--harness=,claude'],
    ['--harness=claude,'],
    ['--harness', 'bogus'],
    ['--harness=claude,bogus'],
    ['--harnesses=unknown'],
  ];
  for (const args of invalidCases) {
    assert.throws(
      () => installer.parseCliArgs(args),
      /Invalid --harness/i,
      `Expected parseCliArgs(${JSON.stringify(args)}) to fail closed`
    );
  }

  const help = installer.formatHelpText();
  assert.match(help, /--harness <id\[,id\.\.\.\]>/);
  assert.deepEqual([...installer.CANONICAL_HARNESSES], EXPECTED_CANONICAL_HARNESSES);
  for (const id of EXPECTED_CANONICAL_HARNESSES) {
    assert.equal(
      typeof installer.HARNESS_DISPLAY_LABELS[id],
      'string',
      `Missing display label for ${id}`
    );
    assert.ok(installer.HARNESS_DISPLAY_LABELS[id].length > 0);
  }
});

test('scripts/install-all.js --harness claude targets ONLY claude, leaves all unselected harnesses untouched, and strips installerTargets from drop-in registry JSON', (t) => {
  const { tmpHome, xdgConfig, crewConfigDir, env } = makeIsolatedHome(t, 'userchamp-claude-only-');
  const { paths, sentinels } = seedAllHarnesses(tmpHome, xdgConfig);
  const pkgVersion = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version;

  const codexBefore = fs.readFileSync(sentinels.codexConfig, 'utf8');
  const grokBefore = fs.readFileSync(sentinels.grokConfig, 'utf8');
  const cursorHooksBefore = fs.readFileSync(sentinels.cursorHooks, 'utf8');

  const run = spawnSync(
    process.execPath,
    [INSTALL_SCRIPT, '--harness', 'claude', '--no-pull', '--json'],
    { cwd: ROOT, env, encoding: 'utf8', timeout: 15000 }
  );
  assert.equal(run.status, 0, `Expected exit 0, got ${run.status}: ${run.stderr}`);

  const report = JSON.parse(run.stdout);
  assert.deepEqual(report.selectedHarnesses, ['claude']);

  // Only claude was synced
  const claudeRow = report.results.find((r) => r.id === 'claude');
  assert.ok(claudeRow && claudeRow.detected === true && claudeRow.selected === true);
  assert.equal(
    fs.existsSync(path.join(paths.claude, 'plugins', 'cache', 'userchamp', 'userchamp', pkgVersion, 'AGENTS.md')),
    true,
    'Expected claude plugin cache to be synced'
  );
  assert.equal(
    fs.existsSync(path.join(paths.claude, 'plugins', 'marketplaces', 'userchamp', 'AGENTS.md')),
    true,
    'Expected claude marketplace to be synced'
  );

  // Every unselected harness was skipped with zero side effects
  for (const row of report.results) {
    assert.ok(typeof row.harness === 'string' && !row.harness.includes('undefined'), `Bad label: ${row.harness}`);
    if (row.id !== 'claude') {
      assert.equal(row.detected, false, `Unselected harness ${row.id} must not be detected/synced`);
      assert.equal(row.selected, false, `Unselected harness ${row.id} must have selected=false`);
      assert.match(row.action, /skipped \(not selected\)/);
    }
  }

  assert.equal(fs.readFileSync(sentinels.codexConfig, 'utf8'), codexBefore, 'codex config.toml must be untouched');
  assert.equal(fs.existsSync(path.join(paths.codex, 'plugins')), false, 'codex plugins dir must not be created');
  assert.equal(fs.readFileSync(sentinels.grokConfig, 'utf8'), grokBefore, 'grok config.toml must be untouched');
  assert.deepEqual(fs.readdirSync(path.join(paths.grok, 'installed-plugins')), [], 'grok installed-plugins must remain empty');
  assert.equal(fs.existsSync(path.join(paths.antigravity, 'userchamp')), false, 'antigravity plugin dir must not be created');
  assert.equal(fs.existsSync(path.join(tmpHome, '.gemini', 'GEMINI.md')), false, 'antigravity GEMINI.md must not be created');
  assert.equal(fs.existsSync(path.join(paths.gemini, 'userchamp')), false, 'gemini extension dir must not be created');
  assert.equal(fs.existsSync(path.join(paths.copilot, 'plugins')), false, 'copilot plugins dir must not be created');
  assert.equal(fs.existsSync(path.join(paths.pi, 'userchamp')), false, 'pi extension dir must not be created');
  assert.equal(fs.existsSync(path.join(paths.opencode, 'plugins')), false, 'opencode plugins dir must not be created');
  assert.equal(fs.existsSync(path.join(paths.cursor, 'plugins')), false, 'cursor plugins dir must not be created');
  assert.equal(fs.readFileSync(sentinels.cursorHooks, 'utf8'), cursorHooksBefore, 'cursor hooks.json must be untouched');

  // Drop-in registry descriptor MUST strip installerTargets for Rust #[serde(deny_unknown_fields)] compatibility
  const dropInPath = path.join(crewConfigDir, 'registry', 'personas', 'userchamp.json');
  assert.equal(fs.existsSync(dropInPath), true, 'Drop-in registry persona JSON must exist');
  const dropIn = JSON.parse(fs.readFileSync(dropInPath, 'utf8'));
  assert.equal(dropIn.id, 'userchamp');
  assert.equal(
    Object.prototype.hasOwnProperty.call(dropIn, 'installerTargets'),
    false,
    'Drop-in registry descriptor must NOT contain installerTargets'
  );

  // Repo crew-persona.json MUST keep installerTargets intact
  const repoManifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'crew-persona.json'), 'utf8'));
  assert.ok(repoManifest.installerTargets && Array.isArray(repoManifest.installerTargets.harnesses));

  // Formatted text report never prints "undefined"
  const formatted = installer.formatSyncReport(report);
  assert.equal(formatted.includes('undefined'), false, `Formatted report must not contain "undefined":\n${formatted}`);
  assert.match(formatted, /Cursor\s+: skipped \(not selected\)/);
});

test('scripts/install-all.js CLI fails closed with exit 1 on --harness bogus and supports --harnesses repeatable targeting', (t) => {
  const { tmpHome, xdgConfig, env } = makeIsolatedHome(t, 'userchamp-cli-harness-');
  const { paths } = seedAllHarnesses(tmpHome, xdgConfig);

  for (const badArgs of [['--harness', 'bogus'], ['--harness='], ['--harnesses', 'claude,bogus']]) {
    const failRes = spawnSync(process.execPath, [INSTALL_SCRIPT, ...badArgs], {
      cwd: ROOT,
      env,
      encoding: 'utf8',
      timeout: 10000,
    });
    assert.equal(failRes.status, 1, `Expected exit 1 for ${JSON.stringify(badArgs)}`);
    assert.match(failRes.stderr, /Error:.*Invalid --harness/i);
  }

  // Repeatable + alias targeting: --harnesses=pi --harness cursor leaves opencode and claude untouched
  const okRes = spawnSync(
    process.execPath,
    [INSTALL_SCRIPT, '--harnesses=pi', '--harness', 'cursor', '--no-pull'],
    { cwd: ROOT, env, encoding: 'utf8', timeout: 15000 }
  );
  assert.equal(okRes.status, 0, `Expected exit 0, got ${okRes.status}: ${okRes.stderr}`);
  assert.equal(okRes.stdout.includes('undefined'), false, `Output must never contain "undefined":\n${okRes.stdout}`);
  assert.match(okRes.stdout, /Pi \/ Oh My Pi\s+: synced pi-extension/);
  assert.match(okRes.stdout, /Cursor\s+: synced plugin/);
  assert.match(okRes.stdout, /OpenCode \/ Kilo Code\s+: skipped \(not selected\)/);

  assert.equal(fs.existsSync(path.join(paths.pi, 'userchamp', 'AGENTS.md')), true);
  assert.equal(fs.existsSync(path.join(paths.cursor, 'plugins', 'userchamp', 'AGENTS.md')), true);
  assert.equal(fs.existsSync(path.join(paths.opencode, 'plugins')), false, 'opencode must remain untouched when only pi is targeted');
  assert.equal(fs.existsSync(path.join(paths.claude, 'plugins')), false, 'claude must remain untouched');
});
