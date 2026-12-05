'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '..');
const fsSafe = require('../lib/fs-safe');
const installer = require('../scripts/install-all');
const { findCursorBinary, mergeCursorHooksJson } = require('../scripts/cursor-sync');
const { migrateCodexConfig } = require('../scripts/codex-config');

function makeSandbox(t, prefix = 'userchamp-hardening-') {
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
  delete env.CLAUDE_CONFIG_DIR;
  delete env.CODEX_HOME;
  delete env.CURSOR_CONFIG_DIR;
  delete env.CREW_ANTIGRAVITY_MODE;
  delete env.CREW_SLOPTIMIZE_MODE;
  delete env.CREW_GRAPH_NAVIGATION_MODE;

  return { tmpRoot, homeDir, xdgConfig, crewDir, env };
}

test('Class 1: nested destination symlinks in Claude, Antigravity, and Cursor target trees are blocked without writing through', (t) => {
  const { tmpRoot, homeDir, env } = makeSandbox(t, 'userchamp-c1-sym-');
  const decoy = path.join(tmpRoot, 'decoy.txt');
  fs.writeFileSync(decoy, 'UNTOUCHED_DECOY', 'utf8');

  // 1. Claude nested symlink inside marketplace target tree
  const claudeNested = path.join(homeDir, '.claude', 'plugins', 'marketplaces', 'userchamp', 'skills', 'userchamp');
  fs.mkdirSync(claudeNested, { recursive: true });
  fs.symlinkSync(decoy, path.join(claudeNested, 'SKILL.md'));

  // 2. Antigravity nested symlink inside plugin target tree
  const agyNested = path.join(homeDir, '.gemini', 'config', 'plugins', 'userchamp', 'skills');
  fs.mkdirSync(agyNested, { recursive: true });
  fs.symlinkSync(decoy, path.join(agyNested, 'pwned.md'));

  // 3. Cursor nested symlink inside plugin target tree
  const cursorNested = path.join(homeDir, '.cursor', 'plugins', 'userchamp', 'hooks');
  fs.mkdirSync(cursorNested, { recursive: true });
  fs.symlinkSync(decoy, path.join(cursorNested, 'cursor-adapter.js'));

  const report = installer.syncAllHarnesses({
    env,
    dryRun: false,
    harnesses: ['claude', 'antigravity', 'cursor'],
  });

  for (const id of ['claude', 'antigravity', 'cursor']) {
    const row = report.results.find((r) => r.id === id);
    assert.ok(row, `missing result row for ${id}`);
    assert.equal(row.ok, false, `expected ${id} to fail closed on nested symlink`);
    assert.match(row.error, /Anti-hijack violation|symlink/i);
  }
  assert.equal(fs.readFileSync(decoy, 'utf8'), 'UNTOUCHED_DECOY');
});

test('Class 1: oversized and symlinked settings.json, config.toml, and registry.json are rejected via O_NOFOLLOW/bounded read', (t) => {
  const { tmpRoot, homeDir, env } = makeSandbox(t, 'userchamp-c1-bounded-');
  const decoyJson = path.join(tmpRoot, 'decoy.json');
  fs.writeFileSync(decoyJson, '{"safe":true}\n', 'utf8');

  // Direct unit checks on readRegularFileBounded
  const smallFile = path.join(tmpRoot, 'small.txt');
  fs.writeFileSync(smallFile, 'hello', 'utf8');
  assert.equal(fsSafe.readRegularFileBounded(smallFile, { maxBytes: 10, baseDir: tmpRoot }), 'hello');

  const bigFile = path.join(tmpRoot, 'big.txt');
  fs.writeFileSync(bigFile, 'x'.repeat(2048), 'utf8');
  assert.throws(
    () => fsSafe.readRegularFileBounded(bigFile, { maxBytes: 1024, baseDir: tmpRoot }),
    /Refused oversized/
  );

  const symFile = path.join(tmpRoot, 'sym.json');
  fs.symlinkSync(decoyJson, symFile);
  assert.throws(
    () => fsSafe.readRegularFileBounded(symFile, { baseDir: tmpRoot }),
    /Anti-hijack violation|symlink/i
  );

  // Symlinked Claude settings.json
  const claudeDir = path.join(homeDir, '.claude');
  fs.mkdirSync(claudeDir, { recursive: true });
  fs.symlinkSync(decoyJson, path.join(claudeDir, 'settings.json'));

  // Oversized Codex config.toml (> 2 MiB)
  const codexDir = path.join(homeDir, '.codex');
  fs.mkdirSync(codexDir, { recursive: true });
  fs.writeFileSync(path.join(codexDir, 'config.toml'), '# ' + 'A'.repeat(2 * 1024 * 1024 + 64) + '\n', 'utf8');

  // Symlinked Grok registry.json
  const grokInstalled = path.join(homeDir, '.grok', 'installed-plugins');
  fs.mkdirSync(grokInstalled, { recursive: true });
  fs.symlinkSync(decoyJson, path.join(grokInstalled, 'registry.json'));

  const report = installer.syncAllHarnesses({
    env,
    dryRun: false,
    harnesses: ['claude', 'codex', 'grok'],
  });

  const claudeRow = report.results.find((r) => r.id === 'claude');
  const codexRow = report.results.find((r) => r.id === 'codex');
  const grokRow = report.results.find((r) => r.id === 'grok');

  assert.equal(claudeRow.ok, false);
  assert.match(claudeRow.error, /symlink/i);
  assert.equal(codexRow.ok, false);
  assert.match(codexRow.error, /1 MiB|oversized/i);
  assert.equal(grokRow.ok, false);
  assert.match(grokRow.error, /symlink/i);
  assert.equal(fs.readFileSync(decoyJson, 'utf8'), '{"safe":true}\n');
});

test('Class 1: SYNC_ITEMS includes lib and INSTALL.md, and copyTreeFiltered excludes .crew/flashmob/', (t) => {
  assert.ok(installer.SYNC_ITEMS.includes('lib'), 'SYNC_ITEMS must include lib');
  assert.ok(installer.SYNC_ITEMS.includes('INSTALL.md'), 'SYNC_ITEMS must include INSTALL.md');

  const { tmpRoot } = makeSandbox(t, 'userchamp-c1-flashmob-');
  const fakeSrc = path.join(tmpRoot, 'src');
  const fakeDest = path.join(tmpRoot, 'dest');

  fs.mkdirSync(path.join(fakeSrc, '.crew', 'flashmob', 'work'), { recursive: true });
  fs.mkdirSync(path.join(fakeSrc, 'lib'), { recursive: true });
  fs.writeFileSync(path.join(fakeSrc, '.crew', 'sparks.example.yaml'), 'sparks: []\n', 'utf8');
  fs.writeFileSync(path.join(fakeSrc, '.crew', 'flashmob', 'brief.md'), 'SECRET_FLASHMOB\n', 'utf8');
  fs.writeFileSync(path.join(fakeSrc, '.crew', 'flashmob', 'work', 'state.json'), '{}', 'utf8');
  fs.writeFileSync(path.join(fakeSrc, 'lib', 'fs-safe.js'), '// safe\n', 'utf8');
  fs.writeFileSync(path.join(fakeSrc, 'INSTALL.md'), '# Install\n', 'utf8');

  installer.copyTreeFiltered(fakeSrc, fakeDest, { baseDir: tmpRoot });

  assert.equal(fs.existsSync(path.join(fakeDest, '.crew', 'sparks.example.yaml')), true);
  assert.equal(fs.existsSync(path.join(fakeDest, 'lib', 'fs-safe.js')), true);
  assert.equal(fs.existsSync(path.join(fakeDest, 'INSTALL.md')), true);
  assert.equal(fs.existsSync(path.join(fakeDest, '.crew', 'flashmob')), false, '.crew/flashmob must NEVER be copied');
});

test('Class 2: mergeGrokEnabledPluginsToml parses multiline arrays, ignores [plugins] in multiline strings, and fails closed on invalid/unclosed enabled', (t) => {
  // 1. Multiline array with comments and mixed quotes
  const multiline = [
    '[model]',
    'name = "grok-3"',
    '',
    '[plugins] # comment with [fake]',
    'enabled = [',
    '  # keep existing plugins',
    '  "alpha-one", # inline comment with ]',
    "  'beta-two',",
    ']',
    '',
    '[tail]',
    'keep = true',
    '',
  ].join('\n');
  const merged = installer.mergeGrokEnabledPluginsToml(multiline, 'userchamp');
  assert.match(merged, /enabled = \["alpha-one", "beta-two", "userchamp"\]/);
  assert.match(merged, /\[tail\]\nkeep = true/);

  // 2. Ignores [plugins] inside TOML multiline strings (""" and ''')
  const inTripleDouble = [
    '[notes]',
    'doc = """',
    '[plugins]',
    'enabled = "not-an-array-inside-string"',
    '"""',
    '',
  ].join('\n');
  const mergedDouble = installer.mergeGrokEnabledPluginsToml(inTripleDouble, 'userchamp');
  assert.ok(mergedDouble.includes('enabled = "not-an-array-inside-string"'), 'multiline string body must stay untouched');
  assert.match(mergedDouble, /\n\n\[plugins\]\nenabled = \["userchamp"\]\n$/);

  const inTripleSingle = [
    '[notes]',
    "doc = '''",
    '[plugins]',
    'enabled = [',
    "'''",
    '',
  ].join('\n');
  const mergedSingle = installer.mergeGrokEnabledPluginsToml(inTripleSingle, 'userchamp');
  assert.ok(mergedSingle.includes("'''"));
  assert.match(mergedSingle, /\n\n\[plugins\]\nenabled = \["userchamp"\]\n$/);

  // 2b. Whitespace-padded [ plugins ] merges cleanly without duplicating [plugins]
  const paddedHeader = '[ plugins ]\nenabled = ["alpha"]\n';
  const mergedPadded = installer.mergeGrokEnabledPluginsToml(paddedHeader, 'userchamp');
  assert.equal(mergedPadded, '[ plugins ]\nenabled = ["alpha", "userchamp"]\n');
  assert.equal((mergedPadded.match(/\[\s*plugins\s*\]/g) || []).length, 1);

  // 3. Fails closed on unclosed arrays, unclosed multiline strings, non-array enabled, quoted headers/keys, and unparseable values
  const invalidTomls = [
    '[plugins]\nenabled = [\n  "alpha",\n',
    '[plugins]\nenabled = [\n  "alpha",\n[other]\nflag = true\n',
    '[plugins]\nenabled = "foo"\n',
    '[plugins]\nenabled = true\n',
    '[plugins]\nenabled = 123\n',
    '[plugins]\n"enabled" = ["alpha"]\n',
    "[plugins]\n'enabled' = ['alpha']\n",
    '["plugins"]\nenabled = ["alpha"]\n',
    "['plugins']\nenabled = ['alpha']\n",
    '[ "plugins" ]\nenabled = ["alpha"]\n',
    "[ 'plugins' ]\nenabled = ['alpha']\n",
    '[notes]\ndoc = """\nunclosed multiline double\n',
    "[notes]\ndoc = '''\nunclosed multiline single\n",
    '[plugins]\nenabled = \n',
    '[plugins]\nenabled = ["alpha", 123]\n',
    '[plugins]\nenabled = ["unclosed\n]\n',
  ];
  for (const bad of invalidTomls) {
    assert.throws(
      () => installer.mergeGrokEnabledPluginsToml(bad, 'userchamp'),
      /Invalid Grok config\.toml/,
      `Expected mergeGrokEnabledPluginsToml to fail closed on:\n${bad}`
    );
  }
  assert.throws(
    () => installer.mergeGrokEnabledPluginsToml('[notes]\ndoc = """\nstill open\n', 'userchamp'),
    /unclosed multiline string/
  );
  assert.throws(
    () => installer.mergeGrokEnabledPluginsToml("[notes]\ndoc = '''\nstill open\n", 'userchamp'),
    /unclosed multiline string/
  );
  assert.throws(
    () => installer.mergeGrokEnabledPluginsToml('["plugins"]\nenabled = ["alpha"]\n', 'userchamp'),
    /quoted \[plugins\] table header is not supported/
  );
  assert.throws(
    () => installer.mergeGrokEnabledPluginsToml("['plugins']\nenabled = ['alpha']\n", 'userchamp'),
    /quoted \[plugins\] table header is not supported/
  );

  // 4. End-to-end: unclosed Grok config.toml is NEVER truncated or overwritten on disk
  const { homeDir, env } = makeSandbox(t, 'userchamp-c2-grok-');
  const grokDir = path.join(homeDir, '.grok');
  fs.mkdirSync(grokDir, { recursive: true });
  const unclosed = '[plugins]\nenabled = [\n  "alpha",\n\n[tail]\nkeep = true\n';
  const grokConfig = path.join(grokDir, 'config.toml');
  fs.writeFileSync(grokConfig, unclosed, 'utf8');

  const report = installer.syncAllHarnesses({ env, dryRun: false, harnesses: ['grok'] });
  const grokRow = report.results.find((r) => r.id === 'grok');
  assert.equal(grokRow.ok, false);
  assert.match(grokRow.error, /Invalid Grok config\.toml/);
  assert.equal(fs.readFileSync(grokConfig, 'utf8'), unclosed, 'Grok config.toml must remain untouched on error');
});

test('Class 4: buildSafeSpawnSpec rejects metacharacters/control chars, PATHEXT excludes .ps1, and Cursor rejects unsafe adapterPath', (t) => {
  // Control chars in binPath or args
  assert.equal(installer.buildSafeSpawnSpec('/usr/bin/node\n', ['--version']).ok, false);
  assert.equal(installer.buildSafeSpawnSpec('/usr/bin/node', ['ok\r\nwhoami']).ok, false);
  assert.equal(installer.buildSafeSpawnSpec('/usr/bin/node', ['ok\0bad']).ok, false);

  // Metacharacters / trailing dot on .cmd/.bat rejected
  assert.equal(installer.buildSafeSpawnSpec('C:\\bin\\tool.cmd.', ['--version']).ok, false);
  assert.equal(installer.buildSafeSpawnSpec('C:\\bin\\tool.cmd ', ['--version']).ok, false);
  assert.equal(installer.buildSafeSpawnSpec('C:\\bin\\tool&evil.cmd', ['--version']).ok, false);

  // PATHEXT never allows .ps1 on Windows; verify script source excludes .ps1
  const installSrc = fs.readFileSync(path.join(ROOT, 'scripts', 'install-all.js'), 'utf8');
  assert.match(installSrc, /SAFE_WIN_PATHEXT\s*=\s*new Set\(\['\.exe',\s*'\.cmd',\s*'\.bat'\]\)/);
  assert.equal(installSrc.includes("'.ps1'"), false);

  // Cursor adapterPath rejects unsafe shell characters including trailing backslash
  for (const bad of [
    '/tmp/dir"quote',
    '/tmp/dir$HOME',
    '/tmp/dir`id`',
    '/tmp/dir%COMSPEC%',
    '/tmp/dir\nnewline',
    '/tmp/dir\rcr',
    '/tmp/dir\0nul',
  ]) {
    assert.throws(() => mergeCursorHooksJson({}, 'userchamp', bad), /Unsafe Cursor adapter path rejected/);
  }
  // Trailing backslash check via synthetic pluginDir ending in \ where adapterPath fails or directly with \\$
  assert.throws(
    () => mergeCursorHooksJson({}, 'userchamp', '/tmp/ok"\\'),
    /Unsafe Cursor adapter path rejected/
  );

  // Codex config migration refuses symlinked config.toml
  const { tmpRoot } = makeSandbox(t, 'userchamp-c4-codex-');
  const codexHome = path.join(tmpRoot, 'codex-home');
  fs.mkdirSync(codexHome, { recursive: true });
  const targetToml = path.join(tmpRoot, 'real.toml');
  fs.writeFileSync(targetToml, '[features]\nmulti_agent = true\n', 'utf8');
  fs.symlinkSync(targetToml, path.join(codexHome, 'config.toml'));
  assert.throws(
    () => migrateCodexConfig({ env: { CODEX_HOME: codexHome } }),
    /Anti-hijack violation|symlink/i
  );
});

test('Class 5: fresh-install creates missing Claude, Codex, and Grok configs cleanly', (t) => {
  const { homeDir, env } = makeSandbox(t, 'userchamp-c5-fresh-');
  fs.mkdirSync(path.join(homeDir, '.claude'), { recursive: true });
  fs.mkdirSync(path.join(homeDir, '.codex'), { recursive: true });
  fs.mkdirSync(path.join(homeDir, '.grok'), { recursive: true });

  const report = installer.syncAllHarnesses({
    env,
    dryRun: false,
    harnesses: ['claude', 'codex', 'grok'],
  });

  for (const id of ['claude', 'codex', 'grok']) {
    const row = report.results.find((r) => r.id === id);
    assert.equal(row.detected, true, `${id} should be detected`);
    assert.equal(row.ok, true, `${id} fresh install should succeed: ${row.error}`);
  }

  // Claude created settings.json, installed_plugins.json, known_marketplaces.json
  const claudeSettings = JSON.parse(fs.readFileSync(path.join(homeDir, '.claude', 'settings.json'), 'utf8'));
  assert.equal(claudeSettings.enabledPlugins['userchamp@userchamp'], true);
  assert.equal(claudeSettings.extraKnownMarketplaces.userchamp.source.repo, 'openasocket/UserChamp');

  const claudeInstalled = JSON.parse(
    fs.readFileSync(path.join(homeDir, '.claude', 'plugins', 'installed_plugins.json'), 'utf8')
  );
  assert.ok(Array.isArray(claudeInstalled.plugins['userchamp@userchamp']));
  assert.equal(claudeInstalled.plugins['userchamp@userchamp'][0].version, report.version);

  const claudeKnown = JSON.parse(
    fs.readFileSync(path.join(homeDir, '.claude', 'plugins', 'known_marketplaces.json'), 'utf8')
  );
  assert.equal(claudeKnown.userchamp.source.repo, 'openasocket/UserChamp');

  // Codex created config.toml
  const codexToml = fs.readFileSync(path.join(homeDir, '.codex', 'config.toml'), 'utf8');
  assert.match(codexToml, /\[marketplaces\.userchamp\]/);
  assert.match(codexToml, /\[plugins\."userchamp@userchamp"\]\nenabled = true/);

  // Grok created config.toml and installed-plugins/registry.json
  const grokToml = fs.readFileSync(path.join(homeDir, '.grok', 'config.toml'), 'utf8');
  assert.match(grokToml, /\[plugins\]\nenabled = \["userchamp"\]/);
  const grokReg = JSON.parse(
    fs.readFileSync(path.join(homeDir, '.grok', 'installed-plugins', 'registry.json'), 'utf8')
  );
  assert.ok(grokReg.repos['userchamp-local']);
});

test('Class 5: corrupt non-object JSON in one harness is isolated while other harnesses and Crew registry still sync', (t) => {
  const { homeDir, xdgConfig, crewDir, env } = makeSandbox(t, 'userchamp-c5-iso-');

  // Corrupt Claude settings.json (JSON array instead of plain object)
  fs.mkdirSync(path.join(homeDir, '.claude'), { recursive: true });
  fs.writeFileSync(path.join(homeDir, '.claude', 'settings.json'), '[]\n', 'utf8');

  // Corrupt Grok registry.json (JSON null)
  fs.mkdirSync(path.join(homeDir, '.grok', 'installed-plugins'), { recursive: true });
  fs.writeFileSync(path.join(homeDir, '.grok', 'installed-plugins', 'registry.json'), 'null\n', 'utf8');

  // Corrupt Cursor hooks.json (invalid JSON)
  fs.mkdirSync(path.join(homeDir, '.cursor'), { recursive: true });
  fs.writeFileSync(path.join(homeDir, '.cursor', 'hooks.json'), '{broken', 'utf8');

  // Healthy Codex & OpenCode harnesses
  fs.mkdirSync(path.join(homeDir, '.codex'), { recursive: true });
  fs.mkdirSync(path.join(xdgConfig, 'opencode'), { recursive: true });

  const report = installer.syncAllHarnesses({ env, dryRun: false });

  // Corrupt harnesses fail closed and record ok: false
  for (const id of ['claude', 'grok', 'cursor']) {
    const row = report.results.find((r) => r.id === id);
    assert.equal(row.ok, false, `expected ${id} to fail closed`);
    assert.match(row.action, /^error:/);
  }
  // Corrupt files were NOT overwritten
  assert.equal(fs.readFileSync(path.join(homeDir, '.claude', 'settings.json'), 'utf8'), '[]\n');
  assert.equal(fs.readFileSync(path.join(homeDir, '.cursor', 'hooks.json'), 'utf8'), '{broken');

  // Healthy sibling harnesses STILL synced cleanly
  const codexRow = report.results.find((r) => r.id === 'codex');
  const ocRow = report.results.find((r) => r.id === 'opencode');
  assert.equal(codexRow.ok, true);
  assert.equal(ocRow.ok, true);
  assert.equal(fs.existsSync(path.join(homeDir, '.codex', 'config.toml')), true);
  assert.equal(fs.existsSync(path.join(xdgConfig, 'opencode', 'plugins', 'userchamp.mjs')), true);

  // Crew registry STILL synced cleanly
  assert.equal(report.registry.registered, true);
  assert.equal(fs.existsSync(path.join(crewDir, 'registry', 'personas', 'userchamp.json')), true);
});

test('Class 6: writeFileAtomicSafe uses unpredictable temp names, enforces O_EXCL/O_NOFOLLOW, and never leaks .tmp on failure', (t) => {
  const { tmpRoot } = makeSandbox(t, 'userchamp-c6-atomic-');
  const target = path.join(tmpRoot, 'config.json');

  // Normal write succeeds and leaves zero .tmp files
  fsSafe.writeFileAtomicSafe(target, '{"ok":true}\n', { baseDir: tmpRoot, mode: 0o600 });
  assert.equal(fs.readFileSync(target, 'utf8'), '{"ok":true}\n');
  assert.deepEqual(
    fs.readdirSync(tmpRoot).filter((f) => f.endsWith('.tmp')),
    []
  );

  // Failing write (target is a symlink) throws and leaves zero .tmp files
  const decoy = path.join(tmpRoot, 'decoy.json');
  fs.writeFileSync(decoy, 'orig', 'utf8');
  const symTarget = path.join(tmpRoot, 'sym.json');
  fs.symlinkSync(decoy, symTarget);
  assert.throws(
    () => fsSafe.writeFileAtomicSafe(symTarget, 'pwned', { baseDir: tmpRoot }),
    /Anti-hijack violation|symlink/i
  );
  assert.equal(fs.readFileSync(decoy, 'utf8'), 'orig');
  assert.deepEqual(
    fs.readdirSync(tmpRoot).filter((f) => f.endsWith('.tmp')),
    []
  );

  // Failing rename (simulate by monkey-patching fs.renameSync once) cleans up unpredictable .tmp file
  const origRename = fs.renameSync;
  let capturedTmpName = null;
  fs.renameSync = (src, dst) => {
    capturedTmpName = path.basename(src);
    const err = new Error('Simulated rename failure');
    err.code = 'EXDEV';
    throw err;
  };
  try {
    assert.throws(
      () => fsSafe.writeFileAtomicSafe(target, '{"v":2}\n', { baseDir: tmpRoot }),
      /Simulated rename failure/
    );
  } finally {
    fs.renameSync = origRename;
  }

  assert.ok(capturedTmpName, 'expected temp file name to be generated');
  assert.match(capturedTmpName, /^config\.json\.\d+\.[0-9a-f]{12}\.tmp$/);
  assert.deepEqual(
    fs.readdirSync(tmpRoot).filter((f) => f.endsWith('.tmp')),
    [],
    'zero .tmp files may remain after rename failure'
  );
  assert.equal(fs.readFileSync(target, 'utf8'), '{"ok":true}\n', 'original file must remain intact');
});

test('Class 7: findBinaryOnPath and findCursorBinary reject non-executable files on POSIX', { skip: process.platform === 'win32' }, (t) => {
  const { tmpRoot, homeDir } = makeSandbox(t, 'userchamp-c7-exec-');
  const binDir = path.join(tmpRoot, 'bin');
  fs.mkdirSync(binDir, { recursive: true });

  const nonExecClaude = path.join(binDir, 'claude');
  fs.writeFileSync(nonExecClaude, '#!/bin/sh\necho hi\n', { mode: 0o644 });
  fs.chmodSync(nonExecClaude, 0o644);

  const nonExecCursor = path.join(binDir, 'cursor');
  fs.writeFileSync(nonExecCursor, '#!/bin/sh\necho hi\n', { mode: 0o644 });
  fs.chmodSync(nonExecCursor, 0o644);

  // Use a PATH containing only binDir; also verify non-executable files are skipped
  const env = { HOME: homeDir, PATH: binDir };
  const foundNonExecClaude = installer.findBinaryOnPath('claude', env);
  assert.notEqual(foundNonExecClaude, nonExecClaude, 'non-executable claude file (0o644) must be skipped');

  const foundNonExecCursor = findCursorBinary(env);
  assert.notEqual(foundNonExecCursor, nonExecCursor, 'non-executable cursor file (0o644) must be skipped');

  // After chmod 0o755, both are found immediately
  fs.chmodSync(nonExecClaude, 0o755);
  fs.chmodSync(nonExecCursor, 0o755);
  assert.equal(installer.findBinaryOnPath('claude', env), nonExecClaude);
  assert.equal(findCursorBinary(env), nonExecCursor);
});

test('Class 5 truthful reporting: failing binary on PATH without config dir reports ok: false instead of synced', { skip: process.platform === 'win32' }, (t) => {
  const { tmpRoot, homeDir, env } = makeSandbox(t, 'userchamp-c5-truthful-');
  const binDir = path.join(tmpRoot, 'bin');
  fs.mkdirSync(binDir, { recursive: true });

  const failingClaude = path.join(binDir, 'claude');
  fs.writeFileSync(failingClaude, '#!/bin/sh\necho "cli broke" >&2\nexit 1\n', { mode: 0o755 });
  fs.chmodSync(failingClaude, 0o755);

  const report = installer.syncAllHarnesses({
    env: { ...env, PATH: binDir },
    dryRun: false,
    harnesses: ['claude'],
  });
  const claudeRow = report.results.find((r) => r.id === 'claude');
  assert.equal(claudeRow.detected, true);
  assert.equal(claudeRow.ok, false, 'failing CLI with no config dir must report ok: false');
  assert.match(claudeRow.action, /^error:/);
});

test('lib/fs-safe.js: filterWindowsPathext, getHomeDir, assertPathWithinRoot, and .local/ gitignore', (t) => {
  const { tmpRoot } = makeSandbox(t, 'userchamp-fs-safe-ext-');

  // filterWindowsPathext: safe allowlist (.exe, .cmd, .bat), deduplication, and fallback
  assert.deepEqual(
    fsSafe.filterWindowsPathext('.COM;.EXE;.BAT;.CMD;.VBS;.JS;.PS1;.WSF;.exe'),
    ['.exe', '.bat', '.cmd']
  );
  assert.deepEqual(fsSafe.filterWindowsPathext(' .CMD ; .exe ; .cmd '), ['.cmd', '.exe']);
  assert.deepEqual(fsSafe.filterWindowsPathext('.vbs;.ps1;.js'), ['.exe', '.cmd', '.bat']);
  assert.deepEqual(fsSafe.filterWindowsPathext(''), ['.exe', '.cmd', '.bat']);
  assert.deepEqual(fsSafe.filterWindowsPathext(undefined), ['.exe', '.cmd', '.bat']);

  // getHomeDir: HOME > USERPROFILE > os.homedir(), rejects NUL bytes
  assert.equal(fsSafe.getHomeDir({ HOME: '/tmp/home-a', USERPROFILE: 'C:\\Users\\b' }), '/tmp/home-a');
  assert.equal(fsSafe.getHomeDir({ HOME: '   ', USERPROFILE: 'C:\\Users\\b' }), 'C:\\Users\\b');
  assert.equal(fsSafe.getHomeDir({}), os.homedir());
  assert.throws(() => fsSafe.getHomeDir({ HOME: '/tmp/evil\0home' }), /Invalid home directory/);

  // assertPathWithinRoot: valid containment
  const rootDir = path.join(tmpRoot, 'datasets');
  const nestedDir = path.join(rootDir, 'taxonomy', '1.0.0');
  fs.mkdirSync(nestedDir, { recursive: true });
  const okFile = path.join(nestedDir, 'data.json');
  fs.writeFileSync(okFile, '{}', 'utf8');

  assert.equal(
    fsSafe.assertPathWithinRoot(rootDir, 'taxonomy/1.0.0/data.json', 'dataset bundle'),
    path.resolve(okFile)
  );
  assert.equal(
    fsSafe.assertPathWithinRoot(rootDir, okFile, 'dataset bundle'),
    path.resolve(okFile)
  );
  assert.equal(
    fsSafe.assertPathWithinRoot(rootDir, rootDir, 'dataset root'),
    path.resolve(rootDir)
  );
  // Non-existent file under clean ancestors is allowed (for pre-write validation)
  assert.equal(
    fsSafe.assertPathWithinRoot(rootDir, 'taxonomy/2.0.0/new.json', 'new bundle'),
    path.resolve(rootDir, 'taxonomy/2.0.0/new.json')
  );

  // assertPathWithinRoot: rejects .. escape, sibling prefix trap, absolute escape, NUL bytes
  assert.throws(
    () => fsSafe.assertPathWithinRoot(rootDir, '../outside.json', 'dataset bundle'),
    /Anti-hijack violation|escapes root/i
  );
  assert.throws(
    () => fsSafe.assertPathWithinRoot(rootDir, path.join(tmpRoot, 'datasets-evil', 'x.json'), 'dataset bundle'),
    /Anti-hijack violation|escapes root/i
  );
  assert.throws(
    () => fsSafe.assertPathWithinRoot(rootDir, path.join(tmpRoot, 'other.json'), 'dataset bundle'),
    /Anti-hijack violation|escapes root/i
  );
  assert.throws(
    () => fsSafe.assertPathWithinRoot(rootDir, 'taxonomy/\0bad.json', 'dataset bundle'),
    /Invalid dataset bundle/
  );
  assert.throws(
    () => fsSafe.assertPathWithinRoot('', 'taxonomy/data.json', 'dataset bundle'),
    /Invalid root directory/
  );

  // assertPathWithinRoot: rejects symlinked leaf, symlinked ancestor dir, and symlinked rootDir
  const outsideDir = path.join(tmpRoot, 'outside');
  fs.mkdirSync(outsideDir, { recursive: true });
  const outsideFile = path.join(outsideDir, 'secret.json');
  fs.writeFileSync(outsideFile, '{"secret":true}', 'utf8');

  const symLeaf = path.join(nestedDir, 'sym-leaf.json');
  fs.symlinkSync(outsideFile, symLeaf);
  assert.throws(
    () => fsSafe.assertPathWithinRoot(rootDir, symLeaf, 'dataset bundle'),
    /Anti-hijack violation|symlink/i
  );

  const symAncestor = path.join(rootDir, 'sym-dir');
  fs.symlinkSync(outsideDir, symAncestor);
  assert.throws(
    () => fsSafe.assertPathWithinRoot(rootDir, path.join(symAncestor, 'secret.json'), 'dataset bundle'),
    /Anti-hijack violation|symlink/i
  );

  const symRoot = path.join(tmpRoot, 'sym-root');
  fs.symlinkSync(outsideDir, symRoot);
  assert.throws(
    () => fsSafe.assertPathWithinRoot(symRoot, 'secret.json', 'dataset bundle'),
    /Anti-hijack violation|symlink/i
  );

  // .gitignore includes .local/
  const gitignoreLines = fs
    .readFileSync(path.join(ROOT, '.gitignore'), 'utf8')
    .split(/\r?\n/)
    .map((line) => line.trim());
  assert.ok(gitignoreLines.includes('.local/'), '.gitignore must include .local/');
});
