'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');

const ROOT = path.join(__dirname, '..');
const { runCursorEvent, mapCursorToolName } = require('../hooks/cursor-adapter');
const { syncCursorHarness, mergeCursorHooksJson } = require('../scripts/cursor-sync');
const { detectCrewEnsemble } = require('../hooks/ensemble');

function makeTmpDir(prefix = 'cursor-test-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('Cursor plugin manifests, .mdc rule, and cursor-hooks.json match package.json and keep hooks/hooks.json absent', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const claudePlugin = JSON.parse(fs.readFileSync(path.join(ROOT, '.claude-plugin', 'plugin.json'), 'utf8'));
  const cursorPlugin = JSON.parse(fs.readFileSync(path.join(ROOT, '.cursor-plugin', 'plugin.json'), 'utf8'));
  const cursorMp = JSON.parse(fs.readFileSync(path.join(ROOT, '.cursor-plugin', 'marketplace.json'), 'utf8'));
  const cursorHooks = JSON.parse(fs.readFileSync(path.join(ROOT, 'hooks', 'cursor-hooks.json'), 'utf8'));
  const mdcRule = fs.readFileSync(path.join(ROOT, 'rules', 'userchamp.mdc'), 'utf8');

  assert.strictEqual(fs.existsSync(path.join(ROOT, 'hooks', 'hooks.json')), false, 'hooks/hooks.json must remain absent');
  assert.strictEqual(cursorPlugin.name, 'userchamp');
  assert.strictEqual(cursorPlugin.version, pkg.version);
  assert.strictEqual(cursorPlugin.description, claudePlugin.description);
  assert.strictEqual(cursorPlugin.hooks, './hooks/cursor-hooks.json');
  assert.strictEqual(cursorPlugin.rules, './rules');
  assert.strictEqual(cursorPlugin.skills, './skills');
  assert.strictEqual(cursorPlugin.agents, './agents');

  assert.strictEqual(cursorMp.name, 'userchamp');
  assert.strictEqual(cursorMp.metadata.version, pkg.version);
  assert.strictEqual(cursorMp.plugins[0].name, 'userchamp');
  assert.strictEqual(cursorMp.plugins[0].source, './');

  assert.strictEqual(cursorHooks.version, 1);
  for (const ev of ['sessionStart', 'subagentStart', 'beforeSubmitPrompt', 'preToolUse']) {
    assert.ok(Array.isArray(cursorHooks.hooks[ev]) && cursorHooks.hooks[ev].length >= 1, `missing cursor hook ${ev}`);
    assert.ok(cursorHooks.hooks[ev][0].command.includes('cursor-adapter.js'));
  }

  assert.ok(/^---\r?\n/.test(mdcRule), '.mdc rule must have YAML frontmatter');
  assert.ok(mdcRule.includes('alwaysApply: false'), '.mdc rule must default to lazy alwaysApply: false');
});

test('hooks/cursor-adapter.js translates Cursor lifecycle events and fails closed with exit 2 on secret write', () => {
  assert.strictEqual(mapCursorToolName('Shell'), 'Bash');
  assert.strictEqual(mapCursorToolName('StrReplace'), 'Edit');

  const tmpHome = makeTmpDir('cursor-home-');
  const tmpCwd = makeTmpDir('cursor-cwd-');
  const env = {
    ...process.env,
    HOME: tmpHome,
    USERPROFILE: tmpHome,
    XDG_CONFIG_HOME: path.join(tmpHome, '.config'),
    CREW_SOLO_PERSONA: 'userchamp',
  };
  delete env.CLAUDE_CONFIG_DIR;
  delete env.CODEX_HOME;

  // 1. sessionStart returns additional_context
  const startRes = runCursorEvent('sessionStart', { conversation_id: 'cur-1', workspace_roots: [tmpCwd] }, env);
  assert.strictEqual(startRes.exitCode, 0);
  assert.ok(typeof startRes.output.additional_context === 'string' && startRes.output.additional_context.length > 50);

  // 2. beforeSubmitPrompt returns continue: true
  const promptRes = runCursorEvent('beforeSubmitPrompt', { conversation_id: 'cur-1', workspace_roots: [tmpCwd], prompt: 'hello world' }, env);
  assert.strictEqual(promptRes.exitCode, 0);
  assert.strictEqual(promptRes.output.continue, true);

  // 3. subagentStart returns permission: allow
  const subRes = runCursorEvent('subagentStart', { conversation_id: 'cur-1', workspace_roots: [tmpCwd], subagent_type: 'userchamp' }, env);
  assert.strictEqual(subRes.exitCode, 0);
  assert.strictEqual(subRes.output.permission, 'allow');

  // 4. preToolUse blocks hardcoded AWS secret with exitCode 2 and permission: deny
  const secretPayload = 'AKIA' + '1234567890ABCDEF';
  const denyRes = runCursorEvent(
    'preToolUse',
    {
      conversation_id: 'cur-1',
      workspace_roots: [tmpCwd],
      tool_name: 'Write',
      tool_input: { file_path: 'src/config.js', content: `const key = "${secretPayload}";` },
    },
    env
  );
  assert.strictEqual(denyRes.exitCode, 2);
  assert.strictEqual(denyRes.output.permission, 'deny');
  assert.ok(typeof denyRes.output.agentMessage === 'string' && denyRes.output.agentMessage.length > 0);

  // 5. preToolUse allows clean edits
  const allowRes = runCursorEvent(
    'preToolUse',
    {
      conversation_id: 'cur-1',
      workspace_roots: [tmpCwd],
      tool_name: 'Write',
      tool_input: { file_path: 'src/ok.js', content: 'export const ok = true;\n' },
    },
    env
  );
  assert.strictEqual(allowRes.exitCode, 0);
  assert.strictEqual(allowRes.output.permission, 'allow');

  fs.rmSync(tmpHome, { recursive: true, force: true });
  fs.rmSync(tmpCwd, { recursive: true, force: true });
});

test('Cursor sync installs plugin/skills/agents/rules, preserves sibling hooks in hooks.json, and detectCrewEnsemble detects Cursor peers', () => {
  const tmpHome = makeTmpDir('cursor-sync-home-');
  const tmpCwd = makeTmpDir('cursor-sync-cwd-');
  const cursorDir = path.join(tmpHome, '.cursor');
  fs.mkdirSync(cursorDir, { recursive: true });
  fs.writeFileSync(
    path.join(cursorDir, 'hooks.json'),
    JSON.stringify({
      version: 1,
      hooks: {
        sessionStart: [{ command: 'node "/other/custom-hook.js"' }],
      },
    })
  );

  const env = {
    ...process.env,
    HOME: tmpHome,
    USERPROFILE: tmpHome,
    XDG_CONFIG_HOME: path.join(tmpHome, '.config'),
    PATH: '',
  };
  delete env.CURSOR_CONFIG_DIR;
  delete env.CLAUDE_CONFIG_DIR;
  delete env.CODEX_HOME;
  delete env.CREW_SOLO_PERSONA;

  const pkgVersion = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version;

  // Dry run leaves disk untouched
  const dry = syncCursorHarness({ rootDir: ROOT, pluginId: 'userchamp', version: pkgVersion, env, home: tmpHome, dryRun: true });
  assert.strictEqual(dry.detected, true);
  assert.strictEqual(dry.status, 'would-sync');
  assert.strictEqual(fs.existsSync(path.join(cursorDir, 'plugins', 'userchamp')), false);

  // Live sync writes plugin, rule, skills, agents, and merges hooks.json without clobbering user hooks
  const live = syncCursorHarness({ rootDir: ROOT, pluginId: 'userchamp', version: pkgVersion, env, home: tmpHome, dryRun: false });
  assert.strictEqual(live.detected, true);
  assert.strictEqual(live.status, 'synced');
  assert.strictEqual(fs.existsSync(path.join(cursorDir, 'plugins', 'userchamp', '.cursor-plugin', 'plugin.json')), true);
  assert.strictEqual(fs.existsSync(path.join(cursorDir, 'rules', 'userchamp.mdc')), true);
  assert.strictEqual(fs.existsSync(path.join(cursorDir, 'skills', 'userchamp', 'SKILL.md')), true);
  assert.strictEqual(fs.existsSync(path.join(cursorDir, 'agents', 'userchamp.md')), true);

  const hooksAfter = JSON.parse(fs.readFileSync(path.join(cursorDir, 'hooks.json'), 'utf8'));
  assert.strictEqual(hooksAfter.hooks.sessionStart.length, 2);
  assert.ok(hooksAfter.hooks.sessionStart.some((h) => h.command.includes('custom-hook.js')));
  assert.ok(
    hooksAfter.hooks.sessionStart.some((h) =>
      h.command.replace(/\\/g, '/').includes('userchamp/hooks/cursor-adapter.js')
    )
  );

  // Second merge is idempotent (no duplicate entries)
  const mergedAgain = mergeCursorHooksJson(hooksAfter, 'userchamp', path.join(cursorDir, 'plugins', 'userchamp'));
  assert.strictEqual(mergedAgain.hooks.sessionStart.length, 2);

  // detectCrewEnsemble detects sibling Cursor plugins in ~/.cursor/plugins/<peer>
  const siblingPeer = 'userchamp' === 'neckbeard' ? 'hipster' : 'neckbeard';
  fs.mkdirSync(path.join(cursorDir, 'plugins', siblingPeer), { recursive: true });
  const ens = detectCrewEnsemble('userchamp', tmpCwd, env);
  assert.strictEqual(ens.isEnsemble, true);
  assert.ok(ens.installedPeers.includes(siblingPeer), `expected detectCrewEnsemble to detect Cursor peer ${siblingPeer}`);

  fs.rmSync(tmpHome, { recursive: true, force: true });
  fs.rmSync(tmpCwd, { recursive: true, force: true });
});

test('Cursor sync fails closed on corrupt hooks.json, rejects unsafe adapterPath chars, and blocks nested destination symlinks', () => {
  const pkgVersion = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version;

  // 1. Corrupt hooks.json fails closed without overwriting user file
  const corruptHome = makeTmpDir('cursor-corrupt-');
  try {
    const cursorDir = path.join(corruptHome, '.cursor');
    fs.mkdirSync(cursorDir, { recursive: true });
    const hooksPath = path.join(cursorDir, 'hooks.json');
    const corruptContent = '{not-valid-json';
    fs.writeFileSync(hooksPath, corruptContent, 'utf8');

    const env = { ...process.env, HOME: corruptHome, USERPROFILE: corruptHome, PATH: '' };
    delete env.CURSOR_CONFIG_DIR;

    assert.throws(
      () => syncCursorHarness({ rootDir: ROOT, pluginId: 'userchamp', version: pkgVersion, env, home: corruptHome, dryRun: false }),
      /Invalid cursor hooks\.json/i
    );
    assert.strictEqual(fs.readFileSync(hooksPath, 'utf8'), corruptContent, 'corrupt hooks.json must not be overwritten');

    // Non-object JSON (array) also fails closed without overwriting
    fs.writeFileSync(hooksPath, '[]\n', 'utf8');
    assert.throws(
      () => syncCursorHarness({ rootDir: ROOT, pluginId: 'userchamp', version: pkgVersion, env, home: corruptHome, dryRun: false }),
      /Invalid cursor hooks\.json/i
    );
    assert.strictEqual(fs.readFileSync(hooksPath, 'utf8'), '[]\n');
  } finally {
    fs.rmSync(corruptHome, { recursive: true, force: true });
  }

  // 2. Unsafe adapterPath characters rejected in mergeCursorHooksJson
  const unsafeDirs = [
    '/tmp/evil"quote',
    '/tmp/evil$var',
    '/tmp/evil`cmd`',
    '/tmp/evil%PATH%',
    '/tmp/evil\nline',
    '/tmp/evil\rline',
    '/tmp/evil\0nul',
  ];
  for (const badDir of unsafeDirs) {
    assert.throws(
      () => mergeCursorHooksJson({}, 'userchamp', badDir),
      /Unsafe Cursor adapter path rejected/
    );
  }

  // 3. Nested destination symlink inside ~/.cursor/skills/userchamp is blocked
  const symHome = makeTmpDir('cursor-sym-');
  try {
    const decoyFile = path.join(symHome, 'decoy.md');
    fs.writeFileSync(decoyFile, 'DO_NOT_OVERWRITE', 'utf8');
    const cursorDir = path.join(symHome, '.cursor');
    const nestedSkillDir = path.join(cursorDir, 'skills', 'userchamp');
    fs.mkdirSync(nestedSkillDir, { recursive: true });
    fs.symlinkSync(decoyFile, path.join(nestedSkillDir, 'SKILL.md'));

    const env = { ...process.env, HOME: symHome, USERPROFILE: symHome, PATH: '' };
    delete env.CURSOR_CONFIG_DIR;

    assert.throws(
      () => syncCursorHarness({ rootDir: ROOT, pluginId: 'userchamp', version: pkgVersion, env, home: symHome, dryRun: false }),
      /Anti-hijack violation:.*symlink/i
    );
    assert.strictEqual(fs.readFileSync(decoyFile, 'utf8'), 'DO_NOT_OVERWRITE');
  } finally {
    fs.rmSync(symHome, { recursive: true, force: true });
  }
});
