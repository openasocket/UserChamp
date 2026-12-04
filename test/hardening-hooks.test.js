'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const lib = require('../hooks/lib');
const activation = require('../hooks/activation');
const tooling = require('../hooks/tooling');
const ensemble = require('../hooks/ensemble');

function makeTempDir(t, prefix = 'userchamp-hardening-hooks-') {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
  t.after(() => {
    fs.rmSync(dir, { recursive: true, force: true });
  });
  return dir;
}

function listTmpFiles(dir) {
  return fs.readdirSync(dir).filter((name) => name.endsWith('.tmp'));
}

test('hooks/lib.js and hooks/activation.js use crypto.randomBytes + O_EXCL and contain zero Math.random()', () => {
  const libSrc = fs.readFileSync(path.join(ROOT, 'hooks', 'lib.js'), 'utf8');
  const actSrc = fs.readFileSync(path.join(ROOT, 'hooks', 'activation.js'), 'utf8');

  assert.equal(libSrc.includes('Math.random('), false, 'hooks/lib.js must not use Math.random()');
  assert.equal(actSrc.includes('Math.random('), false, 'hooks/activation.js must not use Math.random()');
  assert.match(libSrc, /randomBytes\(6\)/, 'hooks/lib.js must use crypto.randomBytes');
  assert.match(actSrc, /randomBytes\(6\)/, 'hooks/activation.js must use crypto.randomBytes');
  assert.match(libSrc, /O_EXCL/, 'hooks/lib.js writeAtomic must use O_EXCL');
  assert.match(actSrc, /O_EXCL/, 'hooks/activation.js atomicWriteJson must use O_EXCL');
  assert.match(libSrc, /O_NOFOLLOW/, 'hooks/lib.js must use O_NOFOLLOW');
  assert.match(actSrc, /O_NOFOLLOW/, 'hooks/activation.js must use O_NOFOLLOW');
});

test('hooks/lib.js writeAtomic refuses symlink targets and leaves zero .tmp files on error', (t) => {
  const dir = makeTempDir(t);

  // 1. Existing symlink target (pointing to real victim file) is refused without modifying victim
  const victim = path.join(dir, 'victim.txt');
  fs.writeFileSync(victim, 'UNTOUCHED', 'utf8');
  const linkTarget = path.join(dir, 'state.txt');
  fs.symlinkSync(victim, linkTarget);

  assert.throws(
    () => lib.writeAtomic(linkTarget, 'OVERWRITTEN'),
    (err) => err && err.code === 'ELOOP'
  );
  assert.equal(fs.readFileSync(victim, 'utf8'), 'UNTOUCHED');
  assert.deepEqual(listTmpFiles(dir), []);

  // 2. Dangling symlink target is also refused
  const dangling = path.join(dir, 'dangling.txt');
  fs.symlinkSync(path.join(dir, 'nonexistent-target.txt'), dangling);
  assert.throws(
    () => lib.writeAtomic(dangling, 'DATA'),
    (err) => err && err.code === 'ELOOP'
  );
  assert.equal(fs.existsSync(path.join(dir, 'nonexistent-target.txt')), false);
  assert.deepEqual(listTmpFiles(dir), []);

  // 3. Failure during renameSync (target is an existing directory) cleans up .tmp file completely
  const dirTarget = path.join(dir, 'occupied-dir');
  fs.mkdirSync(dirTarget);
  assert.throws(() => lib.writeAtomic(dirTarget, 'SHOULD_FAIL'));
  assert.deepEqual(listTmpFiles(dir), [], 'writeAtomic must unlink .tmp on rename failure');

  // 4. Normal atomic write succeeds and leaves zero .tmp files
  const normalFile = path.join(dir, 'nested', 'ok.txt');
  lib.writeAtomic(normalFile, 'hello-atomic');
  assert.equal(fs.readFileSync(normalFile, 'utf8'), 'hello-atomic');
  assert.deepEqual(listTmpFiles(path.dirname(normalFile)), []);
});

test('hooks/lib.js readRegularFileBounded and readUserchampConfig handle null, [], invalid JSON, oversized, and symlinked files safely', (t) => {
  const dir = makeTempDir(t);

  // readRegularFileBounded direct invariants
  const regular = path.join(dir, 'small.json');
  fs.writeFileSync(regular, '{"ok":true}', 'utf8');
  assert.equal(lib.readRegularFileBounded(regular, 1024), '{"ok":true}');

  const sym = path.join(dir, 'small-link.json');
  fs.symlinkSync(regular, sym);
  assert.throws(() => lib.readRegularFileBounded(sym, 1024), (err) => err && err.code === 'ELOOP');

  assert.throws(() => lib.readRegularFileBounded(dir, 1024), (err) => err && err.code === 'EINVAL');

  const big = path.join(dir, 'big.txt');
  fs.writeFileSync(big, 'x'.repeat(2048), 'utf8');
  assert.throws(() => lib.readRegularFileBounded(big, 512), (err) => err && err.code === 'EFBIG');

  // readUserchampConfig + defaultLevel / defaultPersona edge cases
  const xdg = path.join(dir, 'xdg');
  const ucDir = path.join(xdg, 'userchamp');
  const cfgPath = path.join(ucDir, 'config.json');
  fs.mkdirSync(ucDir, { recursive: true });
  const env = { XDG_CONFIG_HOME: xdg };

  for (const badPayload of ['null', '[]', '"string"', '123', '{broken json']) {
    fs.writeFileSync(cfgPath, badPayload, 'utf8');
    assert.deepEqual(lib.readUserchampConfig(env), {});
    assert.equal(lib.defaultLevel(env), 'full');
    assert.equal(lib.defaultPersona(env), 'ray');
  }

  // Oversized config (> 2 MiB) returns {} safely
  fs.writeFileSync(cfgPath, '{"defaultLevel":"paranoid","pad":"' + 'a'.repeat(2 * 1024 * 1024 + 64) + '"}', 'utf8');
  assert.deepEqual(lib.readUserchampConfig(env), {});
  assert.equal(lib.defaultLevel(env), 'full');

  // Symlinked config.json is refused and returns {}
  const outsideCfg = path.join(dir, 'outside-config.json');
  fs.writeFileSync(outsideCfg, JSON.stringify({ defaultLevel: 'paranoid', persona: 'rae' }), 'utf8');
  fs.unlinkSync(cfgPath);
  fs.symlinkSync(outsideCfg, cfgPath);
  assert.deepEqual(lib.readUserchampConfig(env), {});
  assert.equal(lib.defaultLevel(env), 'full');
  assert.equal(lib.defaultPersona(env), 'ray');

  // Valid regular config.json is honored
  fs.unlinkSync(cfgPath);
  fs.writeFileSync(cfgPath, JSON.stringify({ defaultLevel: 'paranoid', persona: 'rae' }), 'utf8');
  assert.deepEqual(lib.readUserchampConfig(env), { defaultLevel: 'paranoid', persona: 'rae' });
  assert.equal(lib.defaultLevel(env), 'paranoid');
  assert.equal(lib.defaultPersona(env), 'rae');
});

test('hooks/activation.js atomicWriteJson, markHydrated, and state reader refuse symlinks, clean up .tmp, and reject non-object JSON', (t) => {
  const dir = makeTempDir(t);

  // 1. atomicWriteJson refuses symlink target and leaves victim untouched + zero .tmp
  const victim = path.join(dir, 'victim-state.json');
  fs.writeFileSync(victim, '{"keep":true}', 'utf8');
  const linkTarget = path.join(dir, 'session.crew.json');
  fs.symlinkSync(victim, linkTarget);

  const symWriteOk = activation.atomicWriteJson(linkTarget, { enabled: true });
  assert.equal(symWriteOk, false);
  assert.equal(fs.readFileSync(victim, 'utf8'), '{"keep":true}');
  assert.deepEqual(listTmpFiles(dir), []);

  // 2. atomicWriteJson refuses symlinked state directory
  const realDir = path.join(dir, 'real-state-dir');
  fs.mkdirSync(realDir);
  const symDir = path.join(dir, 'sym-state-dir');
  fs.symlinkSync(realDir, symDir);
  const symDirWriteOk = activation.atomicWriteJson(path.join(symDir, 'state.json'), { enabled: true });
  assert.equal(symDirWriteOk, false);
  assert.deepEqual(fs.readdirSync(realDir), []);

  // 3. atomicWriteJson cleans up .tmp on rename failure (target is existing directory)
  const dirTarget = path.join(dir, 'state-is-dir');
  fs.mkdirSync(dirTarget);
  const failWriteOk = activation.atomicWriteJson(dirTarget, { enabled: true });
  assert.equal(failWriteOk, false);
  assert.deepEqual(listTmpFiles(dir), [], 'atomicWriteJson must unlink .tmp on failure');

  // 4. markHydrated refuses symlinked stateDirPath and symlinked marker file
  const hydVictim = path.join(dir, 'hyd-victim.txt');
  fs.writeFileSync(hydVictim, 'SAFE', 'utf8');
  const hydStateDir = path.join(dir, 'hyd-state');
  fs.mkdirSync(hydStateDir);

  assert.equal(activation.markHydrated('userchamp', 'sess-hyd-symdir', symDir), false);
  assert.equal(activation.isHydrated('userchamp', 'sess-hyd-symdir', symDir), false);

  // Create valid hydration once to discover marker path, then replace with symlink
  assert.equal(activation.markHydrated('userchamp', 'sess-hyd-1', hydStateDir), true);
  assert.equal(activation.isHydrated('userchamp', 'sess-hyd-1', hydStateDir), true);
  const [markerName] = fs.readdirSync(hydStateDir).filter((n) => n.endsWith('.hydrated'));
  assert.ok(markerName);
  const markerPath = path.join(hydStateDir, markerName);
  fs.unlinkSync(markerPath);
  fs.symlinkSync(hydVictim, markerPath);

  assert.equal(activation.isHydrated('userchamp', 'sess-hyd-1', hydStateDir), false);
  assert.equal(activation.markHydrated('userchamp', 'sess-hyd-1', hydStateDir), false);
  assert.equal(fs.readFileSync(hydVictim, 'utf8'), 'SAFE');
  assert.deepEqual(listTmpFiles(hydStateDir), []);

  // 5. readJsonSafe and resolveActivation cleanly reject [], null, malformed JSON, and symlinked state
  const stateDir = path.join(dir, 'session-state');
  fs.mkdirSync(stateDir);
  const env = { CREW_SESSION_STATE_DIR: stateDir };
  activation.writeCrewSessionState('sess-bad-json', { enabled: true, level: 'full' }, env);
  const [crewFileName] = fs.readdirSync(stateDir).filter((n) => n.endsWith('.crew.json'));
  const crewFilePath = path.join(stateDir, crewFileName);

  for (const badState of ['[]', 'null', '"enabled"', '42', '{bad']) {
    fs.writeFileSync(crewFilePath, badState, 'utf8');
    assert.equal(activation.readJsonSafe(crewFilePath), null);
    assert.equal(activation.readCrewSessionState('sess-bad-json', env), null);
    const resolved = activation.resolveActivation('userchamp', 'sess-bad-json', env);
    assert.equal(resolved.active, false);
    assert.equal(resolved.mode, 'standby');
  }

  // Symlinked crew state file is also rejected by reader
  const realState = path.join(dir, 'real-crew.json');
  fs.writeFileSync(realState, JSON.stringify({ enabled: true, level: 'paranoid' }), 'utf8');
  fs.unlinkSync(crewFilePath);
  fs.symlinkSync(realState, crewFilePath);
  assert.equal(activation.readCrewSessionState('sess-bad-json', env), null);
  assert.equal(activation.resolveActivation('userchamp', 'sess-bad-json', env).active, false);
});

test('hooks/tooling.js findExecutableOnPath enforces POSIX X_OK and bounded O_NOFOLLOW JSON reads', (t) => {
  const dir = makeTempDir(t);

  if (process.platform !== 'win32') {
    const binNonExec = path.join(dir, 'bin-nonexec');
    const binOtherOnly = path.join(dir, 'bin-other-only');
    const binExec = path.join(dir, 'bin-exec');
    fs.mkdirSync(binNonExec);
    fs.mkdirSync(binOtherOnly);
    fs.mkdirSync(binExec);

    const nonExecSt = path.join(binNonExec, 'st');
    fs.writeFileSync(nonExecSt, '#!/bin/sh\necho no\n', { mode: 0o644 });
    fs.chmodSync(nonExecSt, 0o644);

    // Only non-exec on PATH -> null
    assert.equal(tooling.findExecutableOnPath('st', { PATH: binNonExec }), null);

    // Owner cannot execute when mode is 0o601 (other-only execute bit) for non-root UID
    const otherOnlySt = path.join(binOtherOnly, 'st');
    fs.writeFileSync(otherOnlySt, '#!/bin/sh\necho other\n', { mode: 0o601 });
    fs.chmodSync(otherOnlySt, 0o601);
    if (typeof process.getuid === 'function' && process.getuid() !== 0) {
      assert.equal(tooling.findExecutableOnPath('st', { PATH: binOtherOnly }), null);
    }

    // Valid 0o755 executable is found even when preceded by 0o644 file on PATH
    const execSt = path.join(binExec, 'st');
    fs.writeFileSync(execSt, '#!/bin/sh\necho ok\n', { mode: 0o755 });
    fs.chmodSync(execSt, 0o755);
    assert.equal(
      tooling.findExecutableOnPath('st', { PATH: `${binNonExec}:${binOtherOnly}:${binExec}` }),
      execSt
    );
  }

  // Symlinked and non-object config.json / registry.json are ignored safely
  const xdg = path.join(dir, 'xdg');
  const crewDir = path.join(dir, 'crew');
  fs.mkdirSync(path.join(xdg, 'userchamp'), { recursive: true });
  fs.mkdirSync(crewDir, { recursive: true });

  const externalCfg = path.join(dir, 'ext-cfg.json');
  fs.writeFileSync(externalCfg, JSON.stringify({ toolingIntegration: { sloptimize: 'disabled' } }), 'utf8');
  fs.symlinkSync(externalCfg, path.join(xdg, 'userchamp', 'config.json'));
  assert.deepEqual(tooling.readPersistedToolingConfig({ XDG_CONFIG_HOME: xdg }), {});

  fs.writeFileSync(path.join(crewDir, 'registry.json'), '[]', 'utf8');
  assert.deepEqual(tooling.readCrewRegistryTooling({ CREW_CONFIG_DIR: crewDir }), {});
});

test('hooks/ensemble.js handles null, [], non-object enabledPlugins, and symlinked ~/.claude/settings.json safely', (t) => {
  const dir = makeTempDir(t);
  const homeDir = path.join(dir, 'home');
  const claudeDir = path.join(homeDir, '.claude');
  const repoDir = path.join(dir, 'repo');
  fs.mkdirSync(claudeDir, { recursive: true });
  fs.mkdirSync(repoDir, { recursive: true });

  const settingsPath = path.join(claudeDir, 'settings.json');
  const env = {
    HOME: homeDir,
    USERPROFILE: homeDir,
    XDG_CONFIG_HOME: path.join(homeDir, '.config'),
    CREW_CONFIG_DIR: path.join(dir, 'crew-empty'),
    CLAUDE_CONFIG_DIR: claudeDir,
    CREW_HARNESS: 'claude',
  };

  // 1. null, [], malformed JSON, and non-object enabledPlugins never throw and stay solo
  for (const payload of [
    'null',
    '[]',
    '"bad"',
    '{invalid',
    JSON.stringify({ enabledPlugins: null }),
    JSON.stringify({ enabledPlugins: [] }),
    JSON.stringify({ enabledPlugins: 'rainmaker@rainmaker' }),
  ]) {
    fs.writeFileSync(settingsPath, payload, 'utf8');
    const info = ensemble.detectCrewEnsemble('userchamp', repoDir, env);
    assert.equal(info.isEnsemble, false);
    assert.deepEqual(info.installedPeers, ['userchamp']);
  }

  // 2. Symlinked settings.json is refused via O_NOFOLLOW and does not inject peers
  const externalSettings = path.join(dir, 'external-settings.json');
  fs.writeFileSync(
    externalSettings,
    JSON.stringify({ enabledPlugins: { 'rainmaker@rainmaker': true } }),
    'utf8'
  );
  fs.unlinkSync(settingsPath);
  fs.symlinkSync(externalSettings, settingsPath);

  const symInfo = ensemble.detectCrewEnsemble('userchamp', repoDir, env);
  assert.equal(symInfo.isEnsemble, false);
  assert.deepEqual(symInfo.installedPeers, ['userchamp']);

  // 3. Valid regular settings.json still detects peers cleanly
  fs.unlinkSync(settingsPath);
  fs.writeFileSync(
    settingsPath,
    JSON.stringify({ enabledPlugins: { 'rainmaker@rainmaker': true } }),
    'utf8'
  );
  const validInfo = ensemble.detectCrewEnsemble('userchamp', repoDir, env);
  assert.equal(validInfo.isEnsemble, true);
  assert.deepEqual(validInfo.installedPeers, ['rainmaker', 'userchamp']);
  assert.equal(validInfo.leaderId, 'rainmaker');
});

test('hooks/lib.js writeAtomic rejects symlinked and non-directory parent directories with ELOOP', (t) => {
  const dir = makeTempDir(t);

  // 1. Symlinked parent directory (sym-state -> victim) is rejected with ELOOP and nothing is written inside victim
  const victim = path.join(dir, 'victim');
  fs.mkdirSync(victim);
  const symState = path.join(dir, 'sym-state');
  fs.symlinkSync(victim, symState);

  assert.throws(
    () => lib.writeAtomic(path.join(symState, 'session.txt'), 'INJECTED'),
    (err) => err && err.code === 'ELOOP'
  );
  assert.deepEqual(fs.readdirSync(victim), []);
  assert.deepEqual(listTmpFiles(dir), []);

  // 2. Non-directory parent (regular file) is also rejected with ELOOP
  const fileParent = path.join(dir, 'not-a-dir');
  fs.writeFileSync(fileParent, 'KEEP', 'utf8');
  assert.throws(
    () => lib.writeAtomic(path.join(fileParent, 'child.txt'), 'DATA'),
    (err) => err && err.code === 'ELOOP'
  );
  assert.equal(fs.readFileSync(fileParent, 'utf8'), 'KEEP');
});

test('hooks/lib.js readInput normalizes non-object JSON payloads to {} and preserves plain objects', () => {
  const libPath = JSON.stringify(path.join(ROOT, 'hooks', 'lib.js'));
  const runner = `const { readInput } = require(${libPath}); readInput(500).then((v) => process.stdout.write(JSON.stringify(v)));`;

  for (const payload of ['null', '[]', '"str"', '123', 'true', '{corrupt']) {
    const res = spawnSync(process.execPath, ['-e', runner], {
      input: payload,
      encoding: 'utf8',
      timeout: 5000,
    });
    assert.equal(res.status, 0, res.stderr);
    assert.deepEqual(JSON.parse(res.stdout), {}, `readInput must normalize ${payload} to {}`);
  }

  const validRes = spawnSync(process.execPath, ['-e', runner], {
    input: JSON.stringify({ session_id: 's1', prompt: 'hello' }),
    encoding: 'utf8',
    timeout: 5000,
  });
  assert.equal(validRes.status, 0, validRes.stderr);
  assert.deepEqual(JSON.parse(validRes.stdout), { session_id: 's1', prompt: 'hello' });
});

test('hooks/tooling.js persistToolingConfig refuses to clobber corrupt, non-object, non-file, or oversized existing config.json', (t) => {
  const dir = makeTempDir(t);
  const xdg = path.join(dir, 'xdg');
  const cfgDir = path.join(xdg, 'userchamp');
  const cfgPath = path.join(cfgDir, 'config.json');
  fs.mkdirSync(cfgDir, { recursive: true });
  const env = { XDG_CONFIG_HOME: xdg };

  // 1. Corrupt JSON and non-object JSON throw and preserve original bytes untouched on disk
  for (const rawBytes of ['{corrupt', '[]\n', 'null\n', '"str"\n', '123\n']) {
    fs.writeFileSync(cfgPath, rawBytes, 'utf8');
    assert.throws(
      () => tooling.persistToolingConfig({ sloptimize: 'enabled', graphNavigation: 'auto' }, { env }),
      /Invalid userchamp config\.json/
    );
    assert.equal(
      fs.readFileSync(cfgPath, 'utf8'),
      rawBytes,
      `persistToolingConfig must preserve original bytes for payload: ${JSON.stringify(rawBytes)}`
    );
    assert.deepEqual(listTmpFiles(cfgDir), []);
  }

  // 2. Oversized config.json (> 256 KiB) throws and preserves original bytes untouched on disk
  const oversized = '{"pad":"' + 'x'.repeat(256 * 1024 + 64) + '"}\n';
  fs.writeFileSync(cfgPath, oversized, 'utf8');
  assert.throws(
    () => tooling.persistToolingConfig({ sloptimize: 'disabled', graphNavigation: 'disabled' }, { env }),
    (err) => err && /Invalid userchamp config\.json/.test(err.message) && err.code === 'EFBIG'
  );
  assert.equal(fs.readFileSync(cfgPath, 'utf8'), oversized);
  assert.deepEqual(listTmpFiles(cfgDir), []);

  // 3. Non-regular file (directory) at config.json throws cleanly
  fs.unlinkSync(cfgPath);
  fs.mkdirSync(cfgPath);
  assert.throws(
    () => tooling.persistToolingConfig({ sloptimize: 'auto', graphNavigation: 'auto' }, { env }),
    /Invalid userchamp config\.json/
  );
  assert.equal(fs.lstatSync(cfgPath).isDirectory(), true);
  fs.rmdirSync(cfgPath);

  // 4. Valid existing JSON object is merged and persisted cleanly
  fs.writeFileSync(cfgPath, JSON.stringify({ defaultLevel: 'paranoid', persona: 'rae' }) + '\n', 'utf8');
  const saved = tooling.persistToolingConfig({ sloptimize: 'disabled', graphNavigation: 'enabled' }, { env });
  assert.equal(saved.persisted, true);
  const parsed = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
  assert.equal(parsed.defaultLevel, 'paranoid');
  assert.equal(parsed.persona, 'rae');
  assert.equal(parsed.toolingIntegration.sloptimize, 'disabled');
  assert.equal(parsed.toolingIntegration.graphNavigation, 'enabled');
});
