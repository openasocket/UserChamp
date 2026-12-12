'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync, spawnSync } = require('node:child_process');

const {
  PLUGIN_ID,
  REPO_SLUG,
  GITHUB_LATEST_RELEASE_URL,
  DEFAULT_INTERVAL_HOURS,
  MAX_GITHUB_RESPONSE_BYTES,
  MAX_AUTO_UPDATE_CLI_BYTES,
  LOCK_STALE_MS,
  HARDENED_GIT_FLAGS,
  normalizeSemver,
  compareSemver,
  parseIntervalHours,
  isRunningInCliHarness,
  resolveAutoUpdatePaths,
  shouldDeferToFlashMob,
  readAutoUpdateState,
  writeAutoUpdateState,
  updateAutoUpdateConfig,
  isUpdateCheckDue,
  tryAcquireUpdateLock,
  fetchJsonHttps,
  verifyClonedReleaseManifests,
  applyUserChampUpdate,
  checkAndMaybeAutoUpdate,
  maybeSpawnBackgroundUpdateCheck,
  getAutoUpdateStatusSummary,
  runAutoUpdateCli,
} = require('../lib/auto-update');

const REPO_ROOT = path.resolve(__dirname, '..');
const AUTO_UPDATE_CLI = path.join(REPO_ROOT, 'lib', 'auto-update.js');
const SESSION_START_HOOK = path.join(REPO_ROOT, 'hooks', 'session-start.js');

function makeTempDir(t, prefix = 'userchamp-auto-upd-') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function createCleanEnv(cfgDir, extra = {}) {
  const base = { ...process.env };
  for (const key of [
    'CREW_HARNESS',
    'CREW_APP',
    'CREW_RUN_ID',
    'CREW_ACTIVE_PERSONA',
    'CREW_SOLO_PERSONA',
    'CREW_ENABLED',
    'CREW_EAGER_LOAD',
    'CREW_ENCLAVE',
    'CREW_NO_NETWORK',
    'CREW_AUTO_UPDATE',
    'CREW_AUTO_UPDATE_PERSONAS',
    'CREW_AUTO_UPDATE_ALLOW_IN_TEST',
    'USERCHAMP_AUTO_UPDATE',
    'USERCHAMP_LEVEL',
    'USERCHAMP_AUTO_ACTIVATE',
    'CLAUDE_PLUGIN_ROOT',
    'CLAUDECODE',
    'CLAUDE_CODE_ENTRYPOINT',
    'CODEX_THREAD_ID',
    'CODEX_SANDBOX',
    'CODEX_CI',
    'ANTIGRAVITY_CLI',
    'AGY_SESSION_ID',
    'ANTIGRAVITY_SESSION_ID',
    'ANTIGRAVITY_CONVERSATION_ID',
    'ANTIGRAVITY_AGENT',
    'AGY_CONFIG_DIR',
    'GROK_SESSION_ID',
    'GROK_HOOK_EVENT',
    'GROK_WORKSPACE_ROOT',
    'GROK_LEADER_SOCKET',
    'CURSOR_PLUGIN_ROOT',
    'CURSOR_AGENT',
    'CURSOR_TRACE_ID',
    'GEMINI_CLI',
    'GEMINI_EXTENSION_DIR',
    'GEMINI_EXTENSION_ROOT',
    'COPILOT_CLI',
    'GITHUB_COPILOT_CLI',
    'OPENCODE',
    'OPENCODE_SESSION_ID',
    'KILO_SESSION_ID',
    'PI_CODING_AGENT',
    'PI_CODING_AGENT_DIR',
    'OMP_SESSION_ID',
  ]) {
    delete base[key];
  }
  return { ...base, CREW_CONFIG_DIR: cfgDir, ...extra };
}

function writeFakePkg(dir, version) {
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(
    path.join(dir, 'package.json'),
    `${JSON.stringify({ name: 'userchamp', version }, null, 2)}\n`,
    'utf8'
  );
  fs.writeFileSync(
    path.join(dir, 'crew-persona.json'),
    `${JSON.stringify({ id: 'userchamp', version }, null, 2)}\n`,
    'utf8'
  );
}

test('1. Semver validation, 24-hour default cadence, interval bounds (1..168), and due-time math', () => {
  assert.equal(PLUGIN_ID, 'userchamp');
  assert.equal(REPO_SLUG, 'openasocket/UserChamp');
  assert.equal(GITHUB_LATEST_RELEASE_URL, 'https://api.github.com/repos/openasocket/UserChamp/releases/latest');
  assert.equal(DEFAULT_INTERVAL_HOURS, 24);

  assert.equal(normalizeSemver('v0.2.4'), '0.2.4');
  assert.equal(normalizeSemver('0.2.3'), '0.2.3');
  assert.equal(normalizeSemver('v1.2.3-rc.1'), '1.2.3-rc.1');
  assert.equal(normalizeSemver('not-a-version'), null);
  assert.equal(normalizeSemver('0.2.4; rm -rf /'), null);
  assert.equal(normalizeSemver('../0.2.4'), null);

  assert.equal(compareSemver('0.2.4', '0.2.3'), 1);
  assert.equal(compareSemver('0.2.3', '0.2.3'), 0);
  assert.equal(compareSemver('0.2.2', '0.2.3'), -1);
  assert.equal(compareSemver('1.0.0', '0.99.99'), 1);
  assert.equal(compareSemver('0.2.4', '0.2.4-rc.1'), 1);

  assert.equal(parseIntervalHours(undefined), 24);
  assert.equal(parseIntervalHours(1), 1);
  assert.equal(parseIntervalHours(24), 24);
  assert.equal(parseIntervalHours(168), 168);
  assert.throws(() => parseIntervalHours(0), /Invalid auto-update interval/i);
  assert.throws(() => parseIntervalHours(169), /Invalid auto-update interval/i);
  assert.throws(() => parseIntervalHours(12.5), /Invalid auto-update interval/i);
  assert.throws(() => parseIntervalHours('daily'), /Invalid auto-update interval/i);

  const baseMs = Date.parse('2026-12-12T00:00:00.000Z');
  const dayMs = 24 * 60 * 60 * 1000;

  // Never checked -> due immediately
  assert.equal(
    isUpdateCheckDue({ enabled: true, intervalHours: 24, lastCheckedAt: null }, baseMs).due,
    true
  );

  // Checked 23h 59m ago -> NOT due
  assert.equal(
    isUpdateCheckDue(
      { enabled: true, intervalHours: 24, lastCheckedAt: new Date(baseMs).toISOString() },
      baseMs + dayMs - 60_000
    ).due,
    false
  );

  // Checked 24h 00m ago -> DUE
  assert.equal(
    isUpdateCheckDue(
      { enabled: true, intervalHours: 24, lastCheckedAt: new Date(baseMs).toISOString() },
      baseMs + dayMs
    ).due,
    true
  );

  // Disabled -> NEVER due
  assert.equal(
    isUpdateCheckDue({ enabled: false, intervalHours: 24, lastCheckedAt: null }, baseMs).due,
    false
  );
});

test('2. CrewFlashMob deferral: skips solo self-update when flashmob.json exists and persona updates are enabled', async (t) => {
  const tmp = makeTempDir(t, 'userchamp-fm-defer-');
  const cfgDir = path.join(tmp, 'crew-cfg');
  const fakeRoot = path.join(tmp, 'fake-pkg');
  writeFakePkg(fakeRoot, '0.2.3');
  const env = createCleanEnv(cfgDir, { CLAUDECODE: '1' });

  // (a) No flashmob.json -> solo UserChamp owns updates
  assert.equal(shouldDeferToFlashMob(env).deferred, false);

  // (b) flashmob.json exists, no $CREW_CONFIG_DIR/auto-update.json -> FlashMob defaults apply -> DEFER
  const fmRegPath = path.join(cfgDir, 'registry', 'personas', 'flashmob.json');
  fs.mkdirSync(path.dirname(fmRegPath), { recursive: true });
  fs.writeFileSync(fmRegPath, JSON.stringify({ id: 'flashmob', version: '0.8.9' }), 'utf8');

  const deferDefault = shouldDeferToFlashMob(env);
  assert.equal(deferDefault.deferred, true);
  assert.equal(deferDefault.reason, 'flashmob_owns_persona_updates');

  const deferredCheck = await checkAndMaybeAutoUpdate({
    env,
    rootDir: fakeRoot,
    force: true,
    fetchLatest: async () => {
      throw new Error('fetchLatest MUST NOT run when deferred to CrewFlashMob');
    },
  });
  assert.equal(deferredCheck.ok, true);
  assert.equal(deferredCheck.checked, false);
  assert.equal(deferredCheck.updated, false);
  assert.equal(deferredCheck.deferred, true);
  assert.equal(deferredCheck.status, 'deferred_to_flashmob');

  const deferredSpawn = maybeSpawnBackgroundUpdateCheck({
    env,
    rootDir: fakeRoot,
    allowInTest: true,
    spawn: () => {
      throw new Error('spawn MUST NOT run when deferred to CrewFlashMob');
    },
  });
  assert.equal(deferredSpawn.spawned, false);
  assert.equal(deferredSpawn.reason, 'deferred_to_flashmob');

  // (c) $CREW_CONFIG_DIR/auto-update.json enables persona updates -> still DEFER
  const fmAutoUpdatePath = path.join(cfgDir, 'auto-update.json');
  fs.writeFileSync(
    fmAutoUpdatePath,
    JSON.stringify({ enabled: true, updatePersonas: true, intervalHours: 8 }),
    'utf8'
  );
  assert.equal(shouldDeferToFlashMob(env).deferred, true);

  // (d) $CREW_CONFIG_DIR/auto-update.json sets updatePersonas: false -> do NOT defer
  fs.writeFileSync(
    fmAutoUpdatePath,
    JSON.stringify({ enabled: true, updatePersonas: false, intervalHours: 8 }),
    'utf8'
  );
  assert.equal(shouldDeferToFlashMob(env).deferred, false);
  assert.equal(shouldDeferToFlashMob(env).reason, 'flashmob_persona_updates_disabled');

  // (e) $CREW_CONFIG_DIR/auto-update.json sets enabled: false -> do NOT defer
  fs.writeFileSync(
    fmAutoUpdatePath,
    JSON.stringify({ enabled: false, updatePersonas: true, intervalHours: 8 }),
    'utf8'
  );
  assert.equal(shouldDeferToFlashMob(env).deferred, false);
  assert.equal(shouldDeferToFlashMob(env).reason, 'flashmob_auto_update_disabled');

  // (f) CREW_AUTO_UPDATE_PERSONAS=0 env -> do NOT defer even if auto-update.json enables it
  fs.writeFileSync(
    fmAutoUpdatePath,
    JSON.stringify({ enabled: true, updatePersonas: true }),
    'utf8'
  );
  const envNoFmPersonas = createCleanEnv(cfgDir, { CLAUDECODE: '1', CREW_AUTO_UPDATE_PERSONAS: '0' });
  assert.equal(shouldDeferToFlashMob(envNoFmPersonas).deferred, false);

  // (g) Symlinked flashmob.json fails closed (does not trust symlink)
  const decoy = path.join(tmp, 'decoy.json');
  fs.writeFileSync(decoy, JSON.stringify({ id: 'flashmob' }), 'utf8');
  fs.unlinkSync(fmRegPath);
  fs.symlinkSync(decoy, fmRegPath);
  assert.equal(shouldDeferToFlashMob(env).deferred, false);
  assert.equal(shouldDeferToFlashMob(env).reason, 'flashmob_registry_untrusted');
});

test('3. Atomic state persistence (0o600), symlink fail-closed, 24h throttle, Crew Desktop, and enclave guards', async (t) => {
  const tmp = makeTempDir(t, 'userchamp-guards-');
  const cfgDir = path.join(tmp, 'crew-cfg');
  const fakeRoot = path.join(tmp, 'fake-pkg');
  writeFakePkg(fakeRoot, '0.2.3');

  const t0 = Date.parse('2026-12-12T10:00:00.000Z');
  const dayMs = 24 * 60 * 60 * 1000;

  // (a) Crew Desktop (`CREW_APP=1`) ALWAYS blocks CLI harness auto-apply (even with CLAUDECODE or explicit cursor harness)
  let applyCalls = 0;
  const desktopEnv = createCleanEnv(cfgDir, { CREW_APP: '1', CLAUDECODE: '1' });
  assert.equal(isRunningInCliHarness(desktopEnv).isCliHarness, false);
  assert.equal(isRunningInCliHarness(desktopEnv, 'cursor').isCliHarness, false);
  assert.equal(isRunningInCliHarness(desktopEnv).harness, 'crew');

  const desktopRes = await checkAndMaybeAutoUpdate({
    env: desktopEnv,
    rootDir: fakeRoot,
    nowMs: t0,
    fetchLatest: async () => ({ ok: true, version: '0.2.4', source: 'mock' }),
    applyUpdate: async () => {
      applyCalls += 1;
      return { ok: true, installedVersion: '0.2.4' };
    },
  });
  assert.equal(desktopRes.ok, true);
  assert.equal(desktopRes.checked, true);
  assert.equal(desktopRes.updated, false);
  assert.equal(desktopRes.updateAvailable, true);
  assert.equal(desktopRes.status, 'skipped_non_cli');
  assert.equal(applyCalls, 0);

  // Verify atomic state path & 0o600 permissions
  const { statePath } = resolveAutoUpdatePaths(desktopEnv);
  assert.equal(statePath, path.join(cfgDir, 'auto-update', 'userchamp.json'));
  assert.equal(fs.existsSync(statePath), true);
  if (process.platform !== 'win32') {
    const mode = fs.lstatSync(statePath).mode & 0o777;
    assert.equal(mode, 0o600, `Expected 0o600 permissions on state file, got 0o${mode.toString(8)}`);
  }

  // (b) 12 hours later in Claude Code CLI -> throttled (< 24h)
  let fetchCalls = 0;
  const claudeEnv = createCleanEnv(cfgDir, { CLAUDECODE: '1' });
  assert.equal(isRunningInCliHarness(claudeEnv).isCliHarness, true);
  const throttledRes = await checkAndMaybeAutoUpdate({
    env: claudeEnv,
    rootDir: fakeRoot,
    nowMs: t0 + 12 * 60 * 60 * 1000,
    fetchLatest: async () => {
      fetchCalls += 1;
      return { ok: true, version: '0.2.4', source: 'mock' };
    },
    applyUpdate: async () => {
      applyCalls += 1;
      return { ok: true, installedVersion: '0.2.4' };
    },
  });
  assert.equal(throttledRes.checked, false);
  assert.equal(throttledRes.reason, 'not_due');
  assert.equal(fetchCalls, 0);
  assert.equal(applyCalls, 0);

  // (c) 24 hours later in Claude Code CLI -> due -> applies update automatically
  const updatedRes = await checkAndMaybeAutoUpdate({
    env: claudeEnv,
    rootDir: fakeRoot,
    nowMs: t0 + dayMs,
    fetchLatest: async () => {
      fetchCalls += 1;
      return { ok: true, version: '0.2.4', source: 'mock' };
    },
    applyUpdate: async ({ latestVersion, harness }) => {
      applyCalls += 1;
      assert.equal(latestVersion, '0.2.4');
      assert.equal(harness, 'claude');
      return { ok: true, method: 'mock-install', installedVersion: '0.2.4' };
    },
  });
  assert.equal(updatedRes.ok, true);
  assert.equal(updatedRes.checked, true);
  assert.equal(updatedRes.updated, true);
  assert.equal(updatedRes.status, 'updated');
  assert.equal(updatedRes.previousVersion, '0.2.3');
  assert.equal(updatedRes.installedVersion, '0.2.4');
  assert.equal(fetchCalls, 1);
  assert.equal(applyCalls, 1);

  const persisted = readAutoUpdateState({ env: claudeEnv, rootDir: fakeRoot });
  assert.equal(persisted.lastCheckStatus, 'updated');
  assert.equal(persisted.latestVersion, '0.2.4');
  assert.equal(persisted.lastUpdatedFrom, '0.2.3');

  // (d) Enclave & no-network modes hard-block even with force: true
  for (const flagEnv of [{ CREW_ENCLAVE: '1' }, { CREW_NO_NETWORK: '1' }]) {
    const blockedEnv = createCleanEnv(cfgDir, { CLAUDECODE: '1', ...flagEnv });
    const blockedRes = await checkAndMaybeAutoUpdate({
      env: blockedEnv,
      rootDir: fakeRoot,
      nowMs: t0 + 2 * dayMs,
      force: true,
      fetchLatest: async () => {
        throw new Error('fetchLatest MUST NOT be called in enclave/no-network mode');
      },
    });
    assert.equal(blockedRes.checked, false);
    assert.equal(blockedRes.status, 'skipped_enclave');
  }

  // (e) Env kill-switch CREW_AUTO_UPDATE=0 disables check
  const killedEnv = createCleanEnv(cfgDir, { CLAUDECODE: '1', CREW_AUTO_UPDATE: '0' });
  const killedRes = await checkAndMaybeAutoUpdate({
    env: killedEnv,
    rootDir: fakeRoot,
    nowMs: t0 + 3 * dayMs,
    fetchLatest: async () => {
      throw new Error('fetchLatest MUST NOT be called when CREW_AUTO_UPDATE=0');
    },
  });
  assert.equal(killedRes.checked, false);
  assert.equal(killedRes.status, 'skipped_disabled');

  // (f) Persisted config enabled: false disables check
  updateAutoUpdateConfig({ enabled: false }, { env: claudeEnv, rootDir: fakeRoot });
  const disabledRes = await checkAndMaybeAutoUpdate({
    env: claudeEnv,
    rootDir: fakeRoot,
    nowMs: t0 + 3 * dayMs,
    fetchLatest: async () => {
      throw new Error('fetchLatest MUST NOT be called when disabled in config');
    },
  });
  assert.equal(disabledRes.checked, false);
  assert.equal(disabledRes.status, 'skipped_disabled');

  // (g) Symlink fail-closed on state file write
  const victim = path.join(tmp, 'victim.json');
  fs.writeFileSync(victim, '{"untouched":true}\n', 'utf8');
  fs.unlinkSync(statePath);
  fs.symlinkSync(victim, statePath);
  assert.throws(
    () => writeAutoUpdateState({ enabled: true }, { env: claudeEnv, rootDir: fakeRoot }),
    /Anti-hijack violation|symlink/i
  );
  assert.equal(fs.readFileSync(victim, 'utf8'), '{"untouched":true}\n');
});

test('4. Dirty git worktree refuses overwrite (reports update_available), lockfile prevents races & reclaims stale locks', async (t) => {
  const tmp = makeTempDir(t, 'userchamp-dirty-lock-');
  const cfgDir = path.join(tmp, 'crew-cfg');
  const repo = path.join(tmp, 'repo');
  const env = createCleanEnv(cfgDir, { CODEX_THREAD_ID: 'thr-1' });

  fs.mkdirSync(repo, { recursive: true });
  execFileSync('git', ['init', '-b', 'main'], { cwd: repo, stdio: 'ignore' });
  execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: repo, stdio: 'ignore' });
  execFileSync('git', ['config', 'user.name', 'Test'], { cwd: repo, stdio: 'ignore' });
  execFileSync('git', ['remote', 'add', 'origin', 'https://github.com/openasocket/UserChamp.git'], {
    cwd: repo,
    stdio: 'ignore',
  });
  writeFakePkg(repo, '0.2.3');
  execFileSync('git', ['add', 'package.json', 'crew-persona.json'], { cwd: repo, stdio: 'ignore' });
  execFileSync('git', ['commit', '-m', 'init'], { cwd: repo, stdio: 'ignore' });

  // Dirty file -> applyUserChampUpdate refuses overwrite
  fs.writeFileSync(path.join(repo, 'dirty.txt'), 'uncommitted\n', 'utf8');
  const dirtyApply = applyUserChampUpdate({ latestVersion: '0.2.4', rootDir: repo, env });
  assert.equal(dirtyApply.ok, false);
  assert.equal(dirtyApply.skippedDirtyWorktree, true);
  assert.match(dirtyApply.error, /uncommitted changes/i);

  // Full checkAndMaybeAutoUpdate against dirty repo reports update_available cleanly (ok: true)
  const dirtyCheck = await checkAndMaybeAutoUpdate({
    env,
    rootDir: repo,
    force: true,
    fetchLatest: async () => ({ ok: true, version: '0.2.4', source: 'mock' }),
  });
  assert.equal(dirtyCheck.ok, true);
  assert.equal(dirtyCheck.updated, false);
  assert.equal(dirtyCheck.updateAvailable, true);
  assert.equal(dirtyCheck.status, 'update_available');

  // Fresh lockfile prevents concurrent update races
  const { autoUpdateDir, lockPath } = resolveAutoUpdatePaths(env);
  fs.mkdirSync(autoUpdateDir, { recursive: true });
  fs.writeFileSync(lockPath, JSON.stringify({ pid: 999999 }), 'utf8');
  const lockedRes = await checkAndMaybeAutoUpdate({
    env,
    rootDir: repo,
    force: true,
    fetchLatest: async () => {
      throw new Error('fetchLatest MUST NOT run while locked');
    },
  });
  assert.equal(lockedRes.checked, false);
  assert.equal(lockedRes.status, 'locked');

  // Reset lastCheckedAt to 25h ago so check is due and reaches the lockfile guard
  const dueNowMs = Date.now();
  writeAutoUpdateState(
    {
      enabled: true,
      intervalHours: 24,
      lastCheckedAt: new Date(dueNowMs - 25 * 60 * 60 * 1000).toISOString(),
    },
    { env, rootDir: repo }
  );
  const spawnLocked = maybeSpawnBackgroundUpdateCheck({
    env,
    rootDir: repo,
    nowMs: dueNowMs,
    allowInTest: true,
    spawn: () => {
      throw new Error('spawn MUST NOT run while locked');
    },
  });
  assert.equal(spawnLocked.spawned, false);
  assert.equal(spawnLocked.reason, 'locked');

  // Stale lockfile (> 5m) is safely reclaimed
  const staleTime = new Date(Date.now() - LOCK_STALE_MS - 60_000);
  fs.utimesSync(lockPath, staleTime, staleTime);
  const release = tryAcquireUpdateLock(lockPath, autoUpdateDir, cfgDir, Date.now());
  assert.equal(typeof release, 'function');
  assert.equal(fs.existsSync(lockPath), true);
  release();
  assert.equal(fs.existsSync(lockPath), false);
});

test('5. HTTPS-only enforcement, 256 KiB body cap, and hardened standalone shallow-clone + manifest verification', async (t) => {
  // (a) Non-HTTPS URL rejected before any network call
  await assert.rejects(
    () => fetchJsonHttps('http://api.github.com/repos/openasocket/UserChamp/releases/latest'),
    /Refusing non-HTTPS/i
  );

  // (b) Mock HTTPS module: non-HTTPS redirect rejected
  const fakeHttpsRedirect = {
    get(_url, _opts, cb) {
      const req = new EventEmitter();
      req.destroy = () => {};
      const res = new EventEmitter();
      res.statusCode = 302;
      res.headers = { location: 'http://insecure.example.com/release.json' };
      res.resume = () => {};
      process.nextTick(() => cb(res));
      return req;
    },
  };
  await assert.rejects(
    () =>
      fetchJsonHttps('https://api.github.com/repos/openasocket/UserChamp/releases/latest', {
        httpsModule: fakeHttpsRedirect,
      }),
    /Refusing non-HTTPS redirect/i
  );

  // (c) Mock HTTPS module: body > 256 KiB rejected
  const fakeHttpsOversized = {
    get(_url, _opts, cb) {
      const req = new EventEmitter();
      req.destroy = () => {};
      const res = new EventEmitter();
      res.statusCode = 200;
      res.headers = {};
      res.resume = () => {};
      process.nextTick(() => {
        cb(res);
        res.emit('data', Buffer.alloc(MAX_GITHUB_RESPONSE_BYTES + 1, 0x61));
      });
      return req;
    },
  };
  await assert.rejects(
    () =>
      fetchJsonHttps('https://api.github.com/repos/openasocket/UserChamp/releases/latest', {
        httpsModule: fakeHttpsOversized,
      }),
    /exceeded 256 KiB cap/i
  );

  // (d) Standalone install shallow-clone: verifies hardened git flags, shell: false, version parity, and install-all sync
  const tmp = makeTempDir(t, 'userchamp-standalone-clone-');
  const standaloneRoot = path.join(tmp, 'installed-plugin');
  writeFakePkg(standaloneRoot, '0.2.3');
  const cfgDir = path.join(tmp, 'crew-cfg');
  const env = createCleanEnv(cfgDir, { CLAUDECODE: '1' });

  const recordedCalls = [];
  const stubSpawnSync = (cmd, args, opts) => {
    recordedCalls.push({ cmd, args: [...args], shell: opts.shell });
    if (cmd === 'git' && args.includes('clone')) {
      const cloneDest = args[args.length - 1];
      writeFakePkg(cloneDest, '0.2.4');
      fs.mkdirSync(path.join(cloneDest, 'scripts'), { recursive: true });
      fs.writeFileSync(path.join(cloneDest, 'scripts', 'install-all.js'), '// stub\n', 'utf8');
      return { status: 0, stdout: '', stderr: '' };
    }
    if (cmd === process.execPath && args.includes('--no-pull')) {
      return { status: 0, stdout: 'synced', stderr: '' };
    }
    return { status: 1, stdout: '', stderr: 'unexpected command' };
  };

  const okRes = applyUserChampUpdate({
    latestVersion: '0.2.4',
    rootDir: standaloneRoot,
    env,
    spawnSyncFn: stubSpawnSync,
  });
  assert.equal(okRes.ok, true);
  assert.equal(okRes.method, 'release-clone-install');
  assert.equal(okRes.installedVersion, '0.2.4');
  assert.equal(recordedCalls.length, 2);

  // Assert hardened git flags & shell: false
  const gitCall = recordedCalls[0];
  assert.equal(gitCall.cmd, 'git');
  assert.equal(gitCall.shell, false);
  for (const flag of HARDENED_GIT_FLAGS) {
    assert.equal(gitCall.args.includes(flag), true, `Missing hardened git flag: ${flag}`);
  }
  assert.equal(gitCall.args.includes('--depth'), true);
  assert.equal(gitCall.args.includes('v0.2.4'), true);

  // Assert install-all.js invoked with --no-pull and shell: false
  const installCall = recordedCalls[1];
  assert.equal(installCall.cmd, process.execPath);
  assert.equal(installCall.shell, false);
  assert.equal(installCall.args.includes('--no-pull'), true);

  // (e) Cloned manifest version mismatch fails closed before running install-all.js
  let installRanOnMismatch = false;
  const mismatchSpawnSync = (cmd, args) => {
    if (cmd === 'git' && args.includes('clone')) {
      const cloneDest = args[args.length - 1];
      writeFakePkg(cloneDest, '9.9.9');
      fs.mkdirSync(path.join(cloneDest, 'scripts'), { recursive: true });
      fs.writeFileSync(path.join(cloneDest, 'scripts', 'install-all.js'), '// stub\n', 'utf8');
      return { status: 0, stdout: '', stderr: '' };
    }
    installRanOnMismatch = true;
    return { status: 0, stdout: '', stderr: '' };
  };
  const mismatchRes = applyUserChampUpdate({
    latestVersion: '0.2.4',
    rootDir: standaloneRoot,
    env,
    spawnSyncFn: mismatchSpawnSync,
  });
  assert.equal(mismatchRes.ok, false);
  assert.match(mismatchRes.error, /version mismatch/i);
  assert.equal(installRanOnMismatch, false);

  // Direct verifyClonedReleaseManifests check for crew-persona.json mismatch
  const badManifestDir = path.join(tmp, 'bad-manifest');
  writeFakePkg(badManifestDir, '0.2.4');
  fs.writeFileSync(
    path.join(badManifestDir, 'crew-persona.json'),
    JSON.stringify({ id: 'userchamp', version: '0.2.3' }),
    'utf8'
  );
  const badVerify = verifyClonedReleaseManifests(badManifestDir, '0.2.4');
  assert.equal(badVerify.ok, false);
  assert.match(badVerify.error, /crew-persona\.json version mismatch/i);
});

test('6. Fast-path maybeSpawnBackgroundUpdateCheck, CLI commands (<=8 KiB), and hooks/session-start.js zero-stdout wiring', async (t) => {
  const tmp = makeTempDir(t, 'userchamp-hook-cli-');
  const cfgDir = path.join(tmp, 'crew-cfg');
  const fakeRoot = path.join(tmp, 'fake-pkg');
  writeFakePkg(fakeRoot, '0.2.3');

  const t0 = Date.parse('2026-12-12T12:00:00.000Z');
  const claudeEnv = createCleanEnv(cfgDir, { CLAUDECODE: '1' });

  // (a) Blocked in test context by default (NODE_TEST_CONTEXT is set under node --test)
  const testCtxRes = maybeSpawnBackgroundUpdateCheck({
    env: { ...claudeEnv, NODE_TEST_CONTEXT: 'child-v8' },
    rootDir: fakeRoot,
    nowMs: t0,
    spawn: () => {
      throw new Error('spawn MUST NOT run under NODE_TEST_CONTEXT');
    },
  });
  assert.equal(testCtxRes.spawned, false);
  assert.equal(testCtxRes.reason, 'test_context');

  // (b) Spawns detached unref'd background updater when due, solo, CLI harness, not enclave
  let spawnedArgs = null;
  let spawnedOpts = null;
  let unrefCalled = false;
  const dueSpawn = maybeSpawnBackgroundUpdateCheck({
    env: claudeEnv,
    rootDir: fakeRoot,
    nowMs: t0,
    allowInTest: true,
    spawn: (_exec, args, opts) => {
      spawnedArgs = args;
      spawnedOpts = opts;
      return {
        unref() {
          unrefCalled = true;
        },
      };
    },
  });
  assert.equal(dueSpawn.spawned, true);
  assert.equal(dueSpawn.harness, 'claude');
  assert.equal(unrefCalled, true);
  assert.equal(spawnedOpts.detached, true);
  assert.equal(spawnedOpts.stdio, 'ignore');
  assert.equal(spawnedOpts.shell, false);
  assert.equal(spawnedArgs.includes('check'), true);
  assert.equal(spawnedArgs.includes('--background'), true);
  assert.equal(spawnedArgs.includes('--harness'), true);
  assert.equal(spawnedArgs.includes('claude'), true);

  // (c) Fast-path skips spawn when checked < 24h ago
  writeAutoUpdateState(
    {
      enabled: true,
      intervalHours: 24,
      lastCheckedAt: new Date(t0).toISOString(),
      lastCheckStatus: 'up_to_date',
    },
    { env: claudeEnv, rootDir: fakeRoot }
  );
  const notDueSpawn = maybeSpawnBackgroundUpdateCheck({
    env: claudeEnv,
    rootDir: fakeRoot,
    nowMs: t0 + 23 * 60 * 60 * 1000,
    allowInTest: true,
    spawn: () => {
      throw new Error('spawn MUST NOT run before 24h elapsed');
    },
  });
  assert.equal(notDueSpawn.spawned, false);
  assert.equal(notDueSpawn.reason, 'not_due');

  // (d) CLI subcommands (`status`, `interval`, `disable`, `enable`, `check --background`)
  const statusCli = await runAutoUpdateCli(['status', '--json'], { env: claudeEnv, rootDir: fakeRoot });
  assert.equal(statusCli.exitCode, 0);
  assert.ok(Buffer.byteLength(statusCli.stdout, 'utf8') <= MAX_AUTO_UPDATE_CLI_BYTES);
  const statusJson = JSON.parse(statusCli.stdout);
  assert.equal(statusJson.pluginId, 'userchamp');
  assert.equal(statusJson.intervalHours, 24);
  assert.equal(statusJson.deferredToFlashMob, false);

  const intCli = await runAutoUpdateCli(['interval', '12', '--json'], { env: claudeEnv, rootDir: fakeRoot });
  assert.equal(intCli.exitCode, 0);
  assert.equal(JSON.parse(intCli.stdout).intervalHours, 12);

  const disCli = await runAutoUpdateCli(['disable', '--json'], { env: claudeEnv, rootDir: fakeRoot });
  assert.equal(disCli.exitCode, 0);
  assert.equal(JSON.parse(disCli.stdout).enabled, false);

  const enCli = await runAutoUpdateCli(['enable', '--json'], { env: claudeEnv, rootDir: fakeRoot });
  assert.equal(enCli.exitCode, 0);
  assert.equal(JSON.parse(enCli.stdout).enabled, true);

  const bgCli = await runAutoUpdateCli(['check', '--background', '--force'], {
    env: claudeEnv,
    rootDir: fakeRoot,
    nowMs: t0,
    fetchLatest: async () => ({ ok: true, version: '0.2.3', source: 'mock' }),
  });
  assert.equal(bgCli.exitCode, 0);
  assert.equal(bgCli.stdout, '', '--background mode must emit 0 stdout bytes');
  assert.equal(bgCli.stderr, '', '--background mode must emit 0 stderr bytes');

  // Direct CLI process invocation (hermetic status --json)
  const procRes = spawnSync(process.execPath, [AUTO_UPDATE_CLI, 'status', '--json'], {
    env: claudeEnv,
    encoding: 'utf8',
    timeout: 5000,
    shell: false,
  });
  assert.equal(procRes.status, 0, procRes.stderr);
  assert.ok(Buffer.byteLength(procRes.stdout, 'utf8') <= MAX_AUTO_UPDATE_CLI_BYTES);
  assert.equal(JSON.parse(procRes.stdout).pluginId, 'userchamp');

  // (e) hooks/session-start.js emits 0 bytes in standby (even with CLAUDECODE=1) and cleanly wires auto-update
  const hookSrc = fs.readFileSync(SESSION_START_HOOK, 'utf8');
  assert.match(hookSrc, /require\(['"]\.\.\/lib\/auto-update['"]\)/);
  assert.match(hookSrc, /maybeSpawnBackgroundUpdateCheck/);

  const hookEnv = createCleanEnv(cfgDir, {
    HOME: tmp,
    USERPROFILE: tmp,
    USERCHAMP_STATE_DIR: path.join(tmp, 'state'),
    CLAUDECODE: '1',
  });
  const hookRes = spawnSync(process.execPath, [SESSION_START_HOOK], {
    input: JSON.stringify({ session_id: 'auto-upd-standby', cwd: tmp, source: 'startup' }),
    env: hookEnv,
    encoding: 'utf8',
    timeout: 5000,
    shell: false,
  });
  assert.equal(hookRes.status, 0, hookRes.stderr);
  assert.equal(hookRes.stdout, '', 'SessionStart in standby must emit 0 extra stdout bytes');

  // Summary reflects CrewFlashMob deferral accurately
  const fmRegPath = path.join(cfgDir, 'registry', 'personas', 'flashmob.json');
  fs.mkdirSync(path.dirname(fmRegPath), { recursive: true });
  fs.writeFileSync(fmRegPath, JSON.stringify({ id: 'flashmob', version: '0.8.9' }), 'utf8');
  const summary = getAutoUpdateStatusSummary({ env: claudeEnv, rootDir: fakeRoot, nowMs: t0 });
  assert.equal(summary.deferredToFlashMob, true);
  assert.equal(summary.status, 'deferred_to_flashmob');
});
