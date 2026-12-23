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
const ensemble = require('../hooks/ensemble');
const hookLib = require('../hooks/lib');

function makeSandbox(t, prefix = 'userchamp-claude-compat-') {
  const tmpRoot = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
  t.after(() => fs.rmSync(tmpRoot, { recursive: true, force: true }));

  const homeDir = path.join(tmpRoot, 'home');
  const xdgConfig = path.join(tmpRoot, 'xdg-config');
  const crewDir = path.join(xdgConfig, 'crew');
  const repoDir = path.join(tmpRoot, 'repo');
  fs.mkdirSync(homeDir, { recursive: true });
  fs.mkdirSync(xdgConfig, { recursive: true });
  fs.mkdirSync(repoDir, { recursive: true });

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
  delete env.CREW_CLAUDE_NO_IMPORT;
  delete env.CREW_MANAGED_INSTALL;
  delete env.CREW_HARNESS;
  delete env.CLAUDE_PLUGIN_ROOT;
  delete env.CLAUDECODE;
  delete env.CLAUDE_CODE_ENTRYPOINT;

  return { tmpRoot, homeDir, xdgConfig, crewDir, repoDir, env };
}

test('1. Multi-profile ~/.claude-* discovery and sync skips symlinked siblings and non-profile directories', (t) => {
  const { tmpRoot, homeDir, env } = makeSandbox(t, 'userchamp-multi-claude-');
  const pkgVersion = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version;

  const defaultRoot = path.join(homeDir, '.claude');
  const fycRoot = path.join(homeDir, '.claude-fyc');
  const iquintRoot = path.join(homeDir, '.claude-iquint');
  const emptySibling = path.join(homeDir, '.claude-empty');
  const decoyTarget = path.join(tmpRoot, 'decoy-profile');
  const symlinkSibling = path.join(homeDir, '.claude-symlink');

  for (const dir of [defaultRoot, fycRoot, iquintRoot]) {
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, 'settings.json'), '{}\n', 'utf8');
  }
  // Pre-seed stale cache version in secondary profile to verify pruning across profiles
  fs.mkdirSync(path.join(fycRoot, 'plugins', 'cache', 'userchamp', 'userchamp', '0.0.1'), { recursive: true });
  fs.writeFileSync(path.join(fycRoot, 'plugins', 'cache', 'userchamp', 'userchamp', '0.0.1', 'old.txt'), 'stale', 'utf8');

  // Non-profile dir (no settings.json / .claude.json / plugins / projects markers)
  fs.mkdirSync(emptySibling, { recursive: true });
  // Symlinked sibling profile pointing to decoy target (must be skipped, never written through)
  fs.mkdirSync(decoyTarget, { recursive: true });
  fs.writeFileSync(path.join(decoyTarget, 'settings.json'), '{"decoy":true}\n', 'utf8');
  fs.symlinkSync(decoyTarget, symlinkSibling);

  const discovered = installer.discoverClaudeConfigRoots(homeDir, env, null);
  assert.deepEqual(discovered, [defaultRoot, fycRoot, iquintRoot]);

  const report = installer.syncAllHarnesses({
    env,
    dryRun: false,
    harnesses: ['claude'],
  });
  const claudeRow = report.results.find((r) => r.id === 'claude');
  assert.ok(claudeRow && claudeRow.detected && claudeRow.ok);
  assert.deepEqual(claudeRow.profiles, ['.claude', '.claude-fyc', '.claude-iquint']);
  assert.match(claudeRow.action, /across 3 profiles/);

  for (const root of [defaultRoot, fycRoot, iquintRoot]) {
    const cacheDir = path.join(root, 'plugins', 'cache', 'userchamp', 'userchamp');
    assert.deepEqual(fs.readdirSync(cacheDir), [pkgVersion]);
    assert.equal(fs.existsSync(path.join(cacheDir, pkgVersion, 'AGENTS.md')), true);
    assert.equal(fs.existsSync(path.join(root, 'plugins', 'marketplaces', 'userchamp', 'AGENTS.md')), true);
    const settings = JSON.parse(fs.readFileSync(path.join(root, 'settings.json'), 'utf8'));
    assert.equal(settings.enabledPlugins['userchamp@userchamp'], true);
    const installed = JSON.parse(fs.readFileSync(path.join(root, 'plugins', 'installed_plugins.json'), 'utf8'));
    assert.equal(installed.plugins['userchamp@userchamp'][0].installPath, path.join(cacheDir, pkgVersion));
  }

  // Non-profile dir and symlinked decoy remain completely untouched
  assert.equal(fs.existsSync(path.join(emptySibling, 'plugins')), false);
  assert.equal(fs.existsSync(path.join(decoyTarget, 'plugins')), false);
  assert.equal(fs.readFileSync(path.join(decoyTarget, 'settings.json'), 'utf8'), '{"decoy":true}\n');
});

test('2. Explicit CLAUDE_CONFIG_DIR targets ONLY that profile and fails closed if CLAUDE_CONFIG_DIR is a symlink', (t) => {
  const { tmpRoot, homeDir, env } = makeSandbox(t, 'userchamp-explicit-claude-');
  const pkgVersion = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version;

  const defaultRoot = path.join(homeDir, '.claude');
  const fycRoot = path.join(homeDir, '.claude-fyc');
  const iquintRoot = path.join(homeDir, '.claude-iquint');
  for (const dir of [defaultRoot, fycRoot, iquintRoot]) {
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, 'settings.json'), '{"sentinel":true}\n', 'utf8');
  }

  const targetedEnv = { ...env, CLAUDE_CONFIG_DIR: fycRoot };
  assert.deepEqual(installer.discoverClaudeConfigRoots(homeDir, targetedEnv, null), [fycRoot]);

  const report = installer.syncAllHarnesses({
    env: targetedEnv,
    dryRun: false,
    harnesses: ['claude'],
  });
  const claudeRow = report.results.find((r) => r.id === 'claude');
  assert.ok(claudeRow && claudeRow.detected && claudeRow.ok);
  assert.deepEqual(claudeRow.profiles, ['.claude-fyc']);

  // Only fycRoot was synced
  assert.equal(
    fs.existsSync(path.join(fycRoot, 'plugins', 'cache', 'userchamp', 'userchamp', pkgVersion, 'AGENTS.md')),
    true
  );
  assert.equal(fs.existsSync(path.join(defaultRoot, 'plugins')), false);
  assert.equal(fs.readFileSync(path.join(defaultRoot, 'settings.json'), 'utf8'), '{"sentinel":true}\n');
  assert.equal(fs.existsSync(path.join(iquintRoot, 'plugins')), false);
  assert.equal(fs.readFileSync(path.join(iquintRoot, 'settings.json'), 'utf8'), '{"sentinel":true}\n');

  // Symlinked explicit CLAUDE_CONFIG_DIR must fail closed without writing through
  const decoyRoot = path.join(tmpRoot, 'decoy-explicit');
  const symlinkRoot = path.join(homeDir, '.claude-evil');
  fs.mkdirSync(decoyRoot, { recursive: true });
  fs.writeFileSync(path.join(decoyRoot, 'settings.json'), '{"untouched":true}\n', 'utf8');
  fs.symlinkSync(decoyRoot, symlinkRoot);

  const evilReport = installer.syncAllHarnesses({
    env: { ...env, CLAUDE_CONFIG_DIR: symlinkRoot },
    dryRun: false,
    harnesses: ['claude'],
  });
  const evilRow = evilReport.results.find((r) => r.id === 'claude');
  assert.equal(evilRow.ok, false);
  assert.match(evilRow.error, /Anti-hijack violation|symlink/i);
  assert.equal(fs.existsSync(path.join(decoyRoot, 'plugins')), false);
  assert.equal(fs.readFileSync(path.join(decoyRoot, 'settings.json'), 'utf8'), '{"untouched":true}\n');
});

test('3. Zero-bloat CLAUDE.md import & deduplication hygiene links @~/.claude/CLAUDE.md, strips duplicates, respects CREW_CLAUDE_NO_IMPORT=1, and blocks symlinks', (t) => {
  const { tmpRoot, homeDir, env } = makeSandbox(t, 'userchamp-claude-md-');
  const defaultRoot = path.join(homeDir, '.claude');
  const fycRoot = path.join(homeDir, '.claude-fyc');
  const isoRoot = path.join(homeDir, '.claude-iso');

  for (const dir of [defaultRoot, fycRoot, isoRoot]) {
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, 'settings.json'), '{}\n', 'utf8');
  }

  const primaryClaudeMd = [
    '## Global User Rule',
    'Keep diffs tight.',
    '',
    installer.CLAUDE_BRIDGE_START,
    '# Crew Standby Personas',
    installer.CLAUDE_BRIDGE_END,
    '',
  ].join('\n');
  fs.writeFileSync(path.join(defaultRoot, 'CLAUDE.md'), primaryClaudeMd, 'utf8');

  // Secondary profile has profile-specific note + stale duplicate Crew bridge
  fs.writeFileSync(
    path.join(fycRoot, 'CLAUDE.md'),
    `Profile note.\n\n${installer.CLAUDE_BRIDGE_START}\nstale duplicate bridge\n${installer.CLAUDE_BRIDGE_END}\n`,
    'utf8'
  );

  // Sync primary + fyc via multi-profile sync (excluding isoRoot first by setting CLAUDE_CONFIG_DIR or testing directly)
  const fycSync = installer.syncClaudeMdImportHygiene(fycRoot, homeDir, {
    defaultClaudeRoot: defaultRoot,
    env,
  });
  assert.equal(fycSync.changed, true);
  assert.equal(fycSync.inheritedDefaultClaudeMd, true);
  assert.equal(fycSync.deduplicatedBridge, true);

  const fycText = fs.readFileSync(path.join(fycRoot, 'CLAUDE.md'), 'utf8');
  assert.ok(fycText.startsWith(`${installer.CLAUDE_DEFAULT_IMPORT_LINE}\n`));
  assert.ok(fycText.includes('Profile note.'));
  assert.equal(
    fycText.includes(installer.CLAUDE_BRIDGE_START),
    false,
    'duplicate Crew bridge must be stripped to prevent double token burn'
  );

  // Primary ~/.claude/CLAUDE.md is completely untouched (zero bloat added by UserChamp)
  const primarySync = installer.syncClaudeMdImportHygiene(defaultRoot, homeDir, {
    defaultClaudeRoot: defaultRoot,
    env,
  });
  assert.equal(primarySync.changed, false);
  assert.equal(fs.readFileSync(path.join(defaultRoot, 'CLAUDE.md'), 'utf8'), primaryClaudeMd);

  // Second run on fycRoot is strictly idempotent
  const fycSync2 = installer.syncClaudeMdImportHygiene(fycRoot, homeDir, {
    defaultClaudeRoot: defaultRoot,
    env,
  });
  assert.equal(fycSync2.changed, false);

  // CREW_CLAUDE_NO_IMPORT=1 opt-out keeps secondary CLAUDE.md self-contained without @import
  const standaloneBody = `Standalone only.\n\n${installer.CLAUDE_BRIDGE_START}\nkeep me\n${installer.CLAUDE_BRIDGE_END}\n`;
  fs.writeFileSync(path.join(isoRoot, 'CLAUDE.md'), standaloneBody, 'utf8');
  const isoSync = installer.syncClaudeMdImportHygiene(isoRoot, homeDir, {
    defaultClaudeRoot: defaultRoot,
    env: { ...env, CREW_CLAUDE_NO_IMPORT: '1' },
  });
  assert.equal(isoSync.changed, false);
  assert.equal(isoSync.inheritedDefaultClaudeMd, false);
  assert.equal(fs.readFileSync(path.join(isoRoot, 'CLAUDE.md'), 'utf8'), standaloneBody);

  // Symlinked secondary CLAUDE.md fails closed before mutating plugin cache
  const symProfile = path.join(homeDir, '.claude-symmd');
  const decoyMd = path.join(tmpRoot, 'decoy.md');
  fs.mkdirSync(symProfile, { recursive: true });
  fs.writeFileSync(path.join(symProfile, 'settings.json'), '{}\n', 'utf8');
  fs.writeFileSync(decoyMd, 'DECOY_CLAUDE_MD\n', 'utf8');
  fs.symlinkSync(decoyMd, path.join(symProfile, 'CLAUDE.md'));

  const symReport = installer.syncAllHarnesses({
    env: { ...env, CLAUDE_CONFIG_DIR: symProfile },
    dryRun: false,
    harnesses: ['claude'],
  });
  const symRow = symReport.results.find((r) => r.id === 'claude');
  assert.equal(symRow.ok, false);
  assert.match(symRow.error, /Anti-hijack violation|symlink/i);
  assert.equal(fs.readFileSync(decoyMd, 'utf8'), 'DECOY_CLAUDE_MD\n');
  assert.equal(fs.existsSync(path.join(symProfile, 'plugins')), false, 'pre-flight symlink check must prevent partial writes');
});

test('4. Hooks resolve CLAUDE_CONFIG_DIR first with safe read-only fallback to ~/.claude and symlink fail-closed checks', (t) => {
  const { tmpRoot, homeDir, repoDir, env } = makeSandbox(t, 'userchamp-hook-fallback-');
  const defaultRoot = path.join(homeDir, '.claude');
  const secondaryRoot = path.join(homeDir, '.claude-iquint');

  fs.mkdirSync(path.join(defaultRoot, 'plugins', 'cache', 'neckbeard'), { recursive: true });
  fs.mkdirSync(path.join(defaultRoot, 'plugins', 'cache', 'rainmaker'), { recursive: true });
  fs.mkdirSync(path.join(secondaryRoot, 'plugins', 'cache', 'edgelord'), { recursive: true });
  // Explicitly disable rainmaker in active secondary profile
  fs.writeFileSync(
    path.join(secondaryRoot, 'settings.json'),
    JSON.stringify({ enabledPlugins: { 'rainmaker@rainmaker': false } }),
    'utf8'
  );

  // Symlinked fake plugin dir in secondary profile must be ignored (fail-closed)
  const decoyDir = path.join(tmpRoot, 'decoy-persona');
  fs.mkdirSync(decoyDir, { recursive: true });
  fs.symlinkSync(decoyDir, path.join(secondaryRoot, 'plugins', 'cache', 'hipster'));

  const secEnv = { ...env, CLAUDE_CONFIG_DIR: secondaryRoot, CREW_HARNESS: 'claude' };
  assert.deepEqual(hookLib.claudeConfigRoots(secEnv), [secondaryRoot, defaultRoot]);
  assert.deepEqual(ensemble.resolveClaudeConfigRoots(secEnv), [secondaryRoot, defaultRoot]);
  assert.deepEqual(hookLib.claudeConfigRoots(env), [defaultRoot]);

  const info = ensemble.detectCrewEnsemble('userchamp', repoDir, secEnv);
  assert.equal(info.installedPeers.includes('edgelord'), true, 'active CLAUDE_CONFIG_DIR persona detected');
  assert.equal(info.installedPeers.includes('neckbeard'), true, 'fallback ~/.claude persona detected read-only');
  assert.equal(info.installedPeers.includes('rainmaker'), false, 'explicit disable in CLAUDE_CONFIG_DIR overrides fallback');
  assert.equal(info.installedPeers.includes('hipster'), false, 'symlinked plugin dir must be rejected');
});

test('5. --no-hooks and CREW_MANAGED_INSTALL=1 preserve lazy-loading invariants, and CI targets Node 24 LTS', (t) => {
  const { homeDir, xdgConfig, env } = makeSandbox(t, 'userchamp-managed-hooks-');
  const pkgVersion = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version;

  const defaultRoot = path.join(homeDir, '.claude');
  const fycRoot = path.join(homeDir, '.claude-fyc');
  const cursorRoot = path.join(homeDir, '.cursor');
  const openCodeRoot = path.join(xdgConfig, 'opencode');
  for (const dir of [defaultRoot, fycRoot, cursorRoot, openCodeRoot]) {
    fs.mkdirSync(dir, { recursive: true });
  }
  fs.writeFileSync(path.join(defaultRoot, 'settings.json'), '{}\n', 'utf8');
  fs.writeFileSync(path.join(fycRoot, 'settings.json'), '{}\n', 'utf8');

  assert.equal(installer.parseCliArgs(['--no-hooks']).noHooks, true);
  assert.match(installer.formatHelpText(), /--no-hooks/);

  // Run via CLI with CREW_MANAGED_INSTALL=1 (no --no-hooks flag needed) across claude, cursor, opencode
  const run = spawnSync(
    process.execPath,
    [INSTALL_SCRIPT, '--harness', 'claude,cursor,opencode', '--no-pull', '--json'],
    { cwd: ROOT, env: { ...env, CREW_MANAGED_INSTALL: '1' }, encoding: 'utf8', timeout: 15000 }
  );
  assert.equal(run.status, 0, `Expected exit 0, got ${run.status}: ${run.stderr}`);
  const report = JSON.parse(run.stdout);
  assert.equal(report.noHooks, true);

  // Both Claude profiles cached userchamp, with enabledPlugins=false (managed JIT mode)
  for (const root of [defaultRoot, fycRoot]) {
    assert.equal(
      fs.existsSync(path.join(root, 'plugins', 'cache', 'userchamp', 'userchamp', pkgVersion, 'AGENTS.md')),
      true
    );
    const settings = JSON.parse(fs.readFileSync(path.join(root, 'settings.json'), 'utf8'));
    assert.equal(settings.enabledPlugins['userchamp@userchamp'], false);
  }

  // Cursor synced plugin/skills without writing standalone hooks.json; OpenCode skipped standalone hook plugin
  assert.equal(fs.existsSync(path.join(cursorRoot, 'plugins', 'userchamp', 'AGENTS.md')), true);
  assert.equal(fs.existsSync(path.join(cursorRoot, 'hooks.json')), false);
  assert.equal(fs.existsSync(path.join(openCodeRoot, 'plugins', 'userchamp.mjs')), false);

  // CI workflow migrated off Node 22 primary jobs onto Node 24 LTS with 20/22/24 coverage
  const ciYml = fs.readFileSync(path.join(ROOT, '.github', 'workflows', 'ci.yml'), 'utf8');
  assert.match(ciYml, /os:\s*ubuntu-latest\s*\n\s*node:\s*'24'/);
  assert.match(ciYml, /os:\s*macos-latest\s*\n\s*node:\s*'24'/);
  assert.match(ciYml, /os:\s*windows-latest\s*\n\s*node:\s*'24'/);
  assert.match(ciYml, /node:\s*'20'/);
  assert.match(ciYml, /node:\s*'22'/);
});
