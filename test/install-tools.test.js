'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const INSTALL_TOOLS_PATH = path.join(ROOT, 'scripts', 'install-tools.js');
const PACKAGE_JSON_PATH = path.join(ROOT, 'package.json');

const installer = require('../scripts/install-tools');

function makeSandbox(t, prefix = 'userchamp-install-tools-') {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => fs.rmSync(tmpRoot, { recursive: true, force: true }));

  const homeDir = path.join(tmpRoot, 'home');
  const crewDir = path.join(tmpRoot, 'crew-config');
  const tempDir = path.join(tmpRoot, 'tmp');
  const binDir = path.join(tmpRoot, 'fake-bin');
  fs.mkdirSync(homeDir, { recursive: true });
  fs.mkdirSync(crewDir, { recursive: true });
  fs.mkdirSync(tempDir, { recursive: true });
  fs.mkdirSync(binDir, { recursive: true });

  const env = {
    PATH: binDir,
    HOME: homeDir,
    USERPROFILE: homeDir,
    CREW_CONFIG_DIR: crewDir,
    TMPDIR: tempDir,
    TEMP: tempDir,
    TMP: tempDir,
    PATHEXT: '.EXE;.CMD;.BAT',
  };

  return { tmpRoot, homeDir, crewDir, tempDir, binDir, env };
}

function writeCanaryBinary(binDir, name, markerFile) {
  const fullPath = path.join(binDir, name);
  const body = `#!/bin/sh\necho invoked >> "${markerFile}"\nexit 99\n`;
  fs.writeFileSync(fullPath, body, { mode: 0o755 });
  fs.chmodSync(fullPath, 0o755);
  return fullPath;
}

function runCli(args, env) {
  return spawnSync(process.execPath, [INSTALL_TOOLS_PATH, ...args], {
    env,
    encoding: 'utf8',
    timeout: 15000,
    shell: false,
  });
}

test('1. --check --json and --dry-run --json across darwin, linux (--no-sudo and default), and win32 never invoke mutating installers and stay <= 8 KiB', (t) => {
  const { tmpRoot, binDir, env } = makeSandbox(t, 'userchamp-tools-dryrun-');
  const markerFile = path.join(tmpRoot, 'canary-invoked.log');

  // Place canary package-manager binaries on PATH so any accidental execution is detected immediately.
  if (process.platform !== 'win32') {
    for (const mgr of ['brew', 'apt-get', 'dnf', 'pacman', 'sudo', 'cargo']) {
      writeCanaryBinary(binDir, mgr, markerFile);
    }
  } else {
    for (const mgr of ['winget.exe', 'scoop.cmd', 'choco.exe', 'cargo.exe']) {
      fs.writeFileSync(path.join(binDir, mgr), '@echo invoked\r\nexit /b 99\r\n', 'utf8');
    }
  }

  const cliMatrix = [
    ['--check', '--json', '--platform', 'darwin'],
    ['--dry-run', '--json', '--platform', 'darwin'],
    ['--check', '--json', '--platform', 'linux'],
    ['--dry-run', '--json', '--platform', 'linux'],
    ['--dry-run', '--json', '--platform', 'linux', '--no-sudo'],
    ['--check', '--json', '--platform', 'win32'],
    ['--dry-run', '--json', '--platform', 'win32'],
  ];

  for (const args of cliMatrix) {
    const res = runCli(args, env);
    assert.equal(res.status, 0, `CLI exited ${res.status} for ${args.join(' ')}: ${res.stderr}`);
    const out = res.stdout.trim();
    const byteLen = Buffer.byteLength(out, 'utf8');
    assert.ok(byteLen > 0, `Expected non-empty JSON output for ${args.join(' ')}`);
    assert.ok(
      byteLen <= installer.MAX_JSON_OUTPUT_BYTES,
      `Output exceeded 8 KiB (${byteLen}B) for ${args.join(' ')}`
    );

    const parsed = JSON.parse(out);
    assert.equal(parsed.dryRun, true, `Expected dryRun: true for ${args.join(' ')}`);
    assert.equal(parsed.summary.total, 5);
    assert.equal(parsed.summary.installed, 0, 'Dry-run/check must never install anything');
    assert.equal(parsed.summary.failed, 0);
    assert.equal(Array.isArray(parsed.results), true);
    assert.equal(parsed.results.length, 5);
  }

  assert.equal(fs.existsSync(markerFile), false, 'Canary package manager binary must NEVER be executed in --check/--dry-run');

  // Programmatic verification across all target platforms with a throwing spawnFn sentinel.
  const forbidSpawn = () => {
    throw new Error('spawnFn MUST NOT be called during --check or --dry-run');
  };

  const platformCases = [
    {
      name: 'darwin brew + release',
      platform: 'darwin',
      noSudo: false,
      managers: { brew: '/opt/homebrew/bin/brew', release: process.execPath },
      expectWouldInstall: 5,
      expectManual: 0,
    },
    {
      name: 'linux default (apt + sudo + cargo)',
      platform: 'linux',
      noSudo: false,
      isRoot: false,
      managers: { apt: '/usr/bin/apt-get', sudo: '/usr/bin/sudo', cargo: '/usr/local/bin/cargo' },
      expectWouldInstall: 5,
      expectManual: 0,
    },
    {
      name: 'linux --no-sudo (skips apt, keeps cargo for crew-graph/rg/lychee)',
      platform: 'linux',
      noSudo: true,
      isRoot: false,
      managers: { apt: '/usr/bin/apt-get', sudo: '/usr/bin/sudo', cargo: '/usr/local/bin/cargo' },
      expectWouldInstall: 3,
      expectManual: 2,
    },
    {
      name: 'win32 winget + release',
      platform: 'win32',
      noSudo: false,
      managers: { winget: 'C:\\Windows\\System32\\winget.exe', release: process.execPath },
      expectWouldInstall: 5,
      expectManual: 0,
    },
  ];

  for (const tc of platformCases) {
    const plan = installer.buildInstallPlan({
      platform: tc.platform,
      managers: tc.managers,
      noSudo: tc.noSudo,
      isRoot: tc.isRoot,
      skipDetectInstalled: true,
      includeDefaultDirs: false,
      env,
    });

    for (const mode of [{ dryRun: true, checkOnly: false }, { dryRun: true, checkOnly: true }]) {
      const report = installer.executeInstallPlan(plan, {
        ...mode,
        env,
        spawnFn: forbidSpawn,
      });
      assert.equal(report.dryRun, true, tc.name);
      assert.equal(report.summary.installed, 0, tc.name);
      assert.equal(report.summary.wouldInstall, tc.expectWouldInstall, tc.name);
      assert.equal(report.summary.manualRequired, tc.expectManual, tc.name);

      const compact = installer.formatCompactJson(report, installer.MAX_JSON_OUTPUT_BYTES);
      assert.ok(
        Buffer.byteLength(compact, 'utf8') <= installer.MAX_JSON_OUTPUT_BYTES,
        `Compact JSON exceeded 8 KiB for ${tc.name}`
      );
    }
  }

  // Verify formatCompactJson strictly caps even an artificially huge report <= 8192 bytes.
  const bloatedReport = {
    platform: 'linux',
    dryRun: true,
    checkOnly: false,
    noSudo: false,
    managers: ['apt', 'cargo'],
    summary: { total: 4, alreadyInstalled: 0, installed: 0, wouldInstall: 4, failed: 0, manualRequired: 0 },
    results: Object.keys(installer.TOOL_CATALOG).map((id) => ({
      id,
      category: installer.TOOL_CATALOG[id].category,
      installed: false,
      action: 'install',
      status: 'would-install',
      ok: true,
      manager: 'cargo',
      command: `cargo install ${id}`,
      note: 'X'.repeat(4000),
      error: 'Y'.repeat(4000),
    })),
  };
  const capped = installer.formatCompactJson(bloatedReport, installer.MAX_JSON_OUTPUT_BYTES);
  assert.ok(Buffer.byteLength(capped, 'utf8') <= installer.MAX_JSON_OUTPUT_BYTES);
  const cappedParsed = JSON.parse(capped);
  assert.equal(cappedParsed.truncated, true);
});

test('2. scrubChildEnv strips all dangerous injection/loader/git env vars including arbitrary DYLD_*', () => {
  const poisoned = {
    PATH: '/usr/bin:/bin',
    HOME: '/tmp/userchamp-home',
    LANG: 'en_US.UTF-8',
    USERCHAMP_SAFE: 'keep-me',
    NODE_OPTIONS: '--require=/tmp/evil.js',
    LD_PRELOAD: '/tmp/evil.so',
    LD_LIBRARY_PATH: '/tmp/evil-libs',
    DYLD_INSERT_LIBRARIES: '/tmp/evil.dylib',
    DYLD_LIBRARY_PATH: '/tmp/evil-dylibs',
    DYLD_FRAMEWORK_PATH: '/tmp/evil-frameworks',
    DYLD_FALLBACK_LIBRARY_PATH: '/tmp/evil-fallback',
    dyld_custom_override: '/tmp/evil-lower',
    BASH_ENV: '/tmp/evil-bash-env',
    ENV: '/tmp/evil-sh-env',
    PROMPT_COMMAND: 'id > /tmp/pwned',
    GIT_SSH_COMMAND: 'ssh -o ProxyCommand=evil',
    GIT_EXEC_PATH: '/tmp/evil-git',
    node_options: '--inspect=0.0.0.0:9229',
  };

  const snapshotBefore = { ...poisoned };
  const cleaned = installer.scrubChildEnv(poisoned);

  // Must not mutate caller's env object.
  assert.deepEqual(poisoned, snapshotBefore);

  const forbiddenKeys = [
    'NODE_OPTIONS',
    'node_options',
    'LD_PRELOAD',
    'LD_LIBRARY_PATH',
    'DYLD_INSERT_LIBRARIES',
    'DYLD_LIBRARY_PATH',
    'DYLD_FRAMEWORK_PATH',
    'DYLD_FALLBACK_LIBRARY_PATH',
    'dyld_custom_override',
    'BASH_ENV',
    'ENV',
    'PROMPT_COMMAND',
    'GIT_SSH_COMMAND',
    'GIT_EXEC_PATH',
  ];
  for (const key of forbiddenKeys) {
    assert.equal(Object.prototype.hasOwnProperty.call(cleaned, key), false, `scrubChildEnv must strip ${key}`);
  }
  for (const key of Object.keys(cleaned)) {
    assert.equal(key.toUpperCase().startsWith('DYLD_'), false, `scrubChildEnv must strip DYLD_* key ${key}`);
  }

  // Safe vars remain intact.
  assert.equal(cleaned.PATH, '/usr/bin:/bin');
  assert.equal(cleaned.HOME, '/tmp/userchamp-home');
  assert.equal(cleaned.LANG, 'en_US.UTF-8');
  assert.equal(cleaned.USERCHAMP_SAFE, 'keep-me');
});

test('3. Static inspection asserts scripts/install-tools.js enforces shell: false everywhere and has zero curl|sh or wget|sh patterns', () => {
  const src = fs.readFileSync(INSTALL_TOOLS_PATH, 'utf8');

  // Every spawn call must set shell: false and never shell: true.
  assert.equal(/\bshell\s*:\s*true\b/.test(src), false, 'scripts/install-tools.js must NEVER set shell: true');
  assert.match(src, /\bshell\s*:\s*false\b/, 'scripts/install-tools.js must explicitly pass shell: false');

  // Strip single-line comments when checking for forbidden shell binaries so explanatory comments don't false-positive.
  const codeWithoutComments = src
    .split(/\r?\n/)
    .map((line) => line.replace(/^\s*\/\/.*$/, ''))
    .join('\n');

  // No shell-based child_process helpers (exec / execSync / spawn with shell).
  assert.equal(/\bexecSync\s*\(/.test(codeWithoutComments), false, 'scripts/install-tools.js must not call execSync');
  assert.equal(/\bexec\s*\(/.test(codeWithoutComments), false, 'scripts/install-tools.js must not call exec');
  assert.equal(/\bcmd\.exe\b/i.test(codeWithoutComments), false, 'scripts/install-tools.js must not execute cmd.exe');
  assert.equal(/\/bin\/(?:ba|z|da)?sh\b/.test(codeWithoutComments), false, 'scripts/install-tools.js must not invoke a shell binary');

  // Zero remote pipe-to-shell install scripts (curl | sh, wget | sh, iwr | iex).
  assert.equal(/\bcurl\b[^\n]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b/i.test(src), false, 'Must not contain curl | sh');
  assert.equal(/\bwget\b[^\n]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b/i.test(src), false, 'Must not contain wget | sh');
  assert.equal(/\bcurl\s*\|/i.test(src), false, 'Must not contain curl pipe pattern');
  assert.equal(/\bwget\s*\|/i.test(src), false, 'Must not contain wget pipe pattern');
  assert.equal(/\bInvoke-Expression\b|\biex\b/i.test(src), false, 'Must not contain PowerShell iex/Invoke-Expression');

  // Ensure every spawnFn(...) / spawnSync(...) invocation site passes shell: false.
  const spawnSites = [...src.matchAll(/\b(?:spawnFn|spawnSync)\s*\(/g)];
  assert.ok(spawnSites.length >= 1, 'Expected at least one spawn invocation site in scripts/install-tools.js');
  for (const match of spawnSites) {
    const snippet = src.slice(match.index, match.index + 280);
    assert.match(snippet, /\bshell\s*:\s*false\b/, `Spawn site missing shell: false:\n${snippet}`);
  }

  // Ensure package.json exposes check:tools and install:tools scripts cleanly.
  const pkg = JSON.parse(fs.readFileSync(PACKAGE_JSON_PATH, 'utf8'));
  assert.equal(pkg.scripts['check:tools'], 'node scripts/install-tools.js --check');
  assert.equal(pkg.scripts['install:tools'], 'node scripts/install-tools.js');
});

test('4. Unknown --category, --tools, --platform, or CLI flags fail closed with exit code 2', (t) => {
  const { env } = makeSandbox(t, 'userchamp-tools-failclosed-');

  const invalidInvocations = [
    ['--category', 'nonexistent', '--json'],
    ['--category=bogus-cat'],
    ['--tools', 'not-a-tool', '--json'],
    ['--tools', 'sqlite3,evil-tool'],
    ['--tools=unknown'],
    ['--platform', 'solaris', '--json'],
    ['--bogus-flag'],
    ['--category'],
    ['--tools'],
    ['--platform'],
  ];

  for (const args of invalidInvocations) {
    const res = runCli(args, env);
    assert.equal(
      res.status,
      2,
      `Expected exit code 2 for invalid args [${args.join(' ')}], got ${res.status} (stderr: ${res.stderr})`
    );
    assert.match(res.stderr, /\[userchamp-install-tools\]/);
  }

  // Unit checks for selectTargetTools and valid filtering.
  assert.deepEqual(installer.selectTargetTools({ categories: ['graph'] }), ['crew-graph']);
  assert.deepEqual(installer.selectTargetTools({ categories: ['indexing'] }), ['sqlite3']);
  assert.deepEqual(installer.selectTargetTools({ categories: ['data'] }), ['jq']);
  assert.deepEqual(installer.selectTargetTools({ categories: ['search'] }), ['rg']);
  assert.deepEqual(installer.selectTargetTools({ categories: ['kb-links'] }), ['lychee']);
  assert.deepEqual(installer.selectTargetTools({ categories: ['all'] }), ['crew-graph', 'sqlite3', 'jq', 'rg', 'lychee']);
  assert.deepEqual(installer.selectTargetTools({ tools: ['rg', 'jq', 'rg'] }), ['rg', 'jq']);
  assert.throws(() => installer.selectTargetTools({ categories: ['invalid'] }), /Unknown category/);
  assert.throws(() => installer.selectTargetTools({ tools: ['curl'] }), /Unknown tool ID/);
  assert.throws(() => installer.normalizePlatform('freebsd'), /Unsupported platform/);
});

test('5. Mocked spawnFn verifies exact argv arrays, scrubbed env, shell: false, --no-sudo, Windows .ps1 safe invocation, and --fail-fast', (t) => {
  const { tmpRoot, env } = makeSandbox(t, 'userchamp-tools-mockspawn-');

  const poisonedEnv = {
    ...env,
    NODE_OPTIONS: '--require=/tmp/bad.js',
    LD_PRELOAD: '/tmp/bad.so',
    DYLD_INSERT_LIBRARIES: '/tmp/bad.dylib',
    DYLD_FRAMEWORK_PATH: '/tmp/bad-fw',
    GIT_SSH_COMMAND: 'evil',
  };

  // 5a. macOS (darwin) with brew + cargo (cargo fallback for crew-graph)
  {
    const calls = [];
    const plan = installer.buildInstallPlan({
      platform: 'darwin',
      managers: { brew: '/opt/homebrew/bin/brew', cargo: '/usr/local/bin/cargo' },
      skipDetectInstalled: true,
      includeDefaultDirs: false,
      env: poisonedEnv,
    });
    const report = installer.executeInstallPlan(plan, {
      dryRun: false,
      env: poisonedEnv,
      spawnFn: (binary, args, opts) => {
        calls.push({ binary, args, opts });
        return { status: 0, stdout: 'ok', stderr: '' };
      },
    });

    assert.equal(report.summary.installed, 5);
    assert.equal(report.summary.failed, 0);
    assert.equal(calls.length, 5);
    assert.deepEqual(
      calls.map((c) => [c.binary, c.args]),
      [
        ['/usr/local/bin/cargo', ['install', '--git', 'https://github.com/openasocket/crew-graph.git', '--locked', 'crew-graph']],
        ['/opt/homebrew/bin/brew', ['install', 'sqlite']],
        ['/opt/homebrew/bin/brew', ['install', 'jq']],
        ['/opt/homebrew/bin/brew', ['install', 'ripgrep']],
        ['/opt/homebrew/bin/brew', ['install', 'lychee']],
      ]
    );
    for (const c of calls) {
      assert.equal(c.opts.shell, false);
      assert.equal('NODE_OPTIONS' in c.opts.env, false);
      assert.equal('LD_PRELOAD' in c.opts.env, false);
      assert.equal('DYLD_INSERT_LIBRARIES' in c.opts.env, false);
      assert.equal('DYLD_FRAMEWORK_PATH' in c.opts.env, false);
      assert.equal('GIT_SSH_COMMAND' in c.opts.env, false);
    }
  }

  // 5b. Linux default (non-root with sudo + apt + cargo)
  {
    const calls = [];
    const plan = installer.buildInstallPlan({
      platform: 'linux',
      managers: { apt: '/usr/bin/apt-get', sudo: '/usr/bin/sudo', cargo: '/usr/local/bin/cargo' },
      noSudo: false,
      isRoot: false,
      skipDetectInstalled: true,
      includeDefaultDirs: false,
      env: poisonedEnv,
    });
    const report = installer.executeInstallPlan(plan, {
      dryRun: false,
      env: poisonedEnv,
      spawnFn: (binary, args, opts) => {
        calls.push({ binary, args, opts });
        return { status: 0, stdout: 'ok', stderr: '' };
      },
    });

    assert.equal(report.summary.installed, 5);
    assert.deepEqual(
      calls.map((c) => [c.binary, c.args]),
      [
        ['/usr/local/bin/cargo', ['install', '--git', 'https://github.com/openasocket/crew-graph.git', '--locked', 'crew-graph']],
        ['/usr/bin/sudo', ['/usr/bin/apt-get', 'install', '-y', 'sqlite3']],
        ['/usr/bin/sudo', ['/usr/bin/apt-get', 'install', '-y', 'jq']],
        ['/usr/bin/sudo', ['/usr/bin/apt-get', 'install', '-y', 'ripgrep']],
        ['/usr/local/bin/cargo', ['install', 'lychee']],
      ]
    );
    for (const c of calls) {
      assert.equal(c.opts.shell, false);
    }
  }

  // 5c. Linux with --no-sudo skips root managers cleanly
  {
    const calls = [];
    const plan = installer.buildInstallPlan({
      platform: 'linux',
      managers: { apt: '/usr/bin/apt-get', sudo: '/usr/bin/sudo', cargo: '/usr/local/bin/cargo' },
      noSudo: true,
      isRoot: false,
      skipDetectInstalled: true,
      includeDefaultDirs: false,
      env: poisonedEnv,
    });
    const report = installer.executeInstallPlan(plan, {
      dryRun: false,
      env: poisonedEnv,
      spawnFn: (binary, args, opts) => {
        calls.push({ binary, args, opts });
        return { status: 0, stdout: 'ok', stderr: '' };
      },
    });

    assert.equal(report.summary.installed, 3);
    assert.equal(report.summary.manualRequired, 2);
    assert.deepEqual(
      calls.map((c) => [c.binary, c.args]),
      [
        ['/usr/local/bin/cargo', ['install', '--git', 'https://github.com/openasocket/crew-graph.git', '--locked', 'crew-graph']],
        ['/usr/local/bin/cargo', ['install', 'ripgrep']],
        ['/usr/local/bin/cargo', ['install', 'lychee']],
      ]
    );
    for (const c of calls) {
      assert.equal(c.opts.shell, false);
    }
  }

  // 5d. Windows scoop .cmd with sibling .ps1 uses PowerShell -File directly with shell: false
  {
    const shimsDir = path.join(tmpRoot, 'win-shims');
    fs.mkdirSync(shimsDir, { recursive: true });
    const scoopCmd = path.join(shimsDir, 'scoop.cmd');
    const scoopPs1 = path.join(shimsDir, 'scoop.ps1');
    fs.writeFileSync(scoopCmd, '@echo off\r\n', 'utf8');
    fs.writeFileSync(scoopPs1, '# scoop shim\n', 'utf8');

    const calls = [];
    const plan = installer.buildInstallPlan({
      platform: 'win32',
      tools: ['jq'],
      managers: { scoop: scoopCmd },
      skipDetectInstalled: true,
      includeDefaultDirs: false,
      env: poisonedEnv,
    });
    const report = installer.executeInstallPlan(plan, {
      dryRun: false,
      env: poisonedEnv,
      spawnFn: (binary, args, opts) => {
        calls.push({ binary, args, opts });
        return { status: 0, stdout: 'ok', stderr: '' };
      },
    });

    assert.equal(report.summary.installed, 1);
    assert.equal(calls.length, 1);
    assert.match(path.basename(calls[0].binary).toLowerCase(), /^(?:pwsh|powershell)(?:\.exe)?$/);
    assert.deepEqual(calls[0].args, [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      scoopPs1,
      'install',
      'jq',
    ]);
    assert.equal(calls[0].opts.shell, false);
  }

  // 5e. --fail-fast stops after first failure without invoking subsequent installers
  {
    const calls = [];
    const plan = installer.buildInstallPlan({
      platform: 'darwin',
      managers: { brew: '/opt/homebrew/bin/brew', cargo: '/usr/local/bin/cargo' },
      skipDetectInstalled: true,
      includeDefaultDirs: false,
      env: poisonedEnv,
    });
    const report = installer.executeInstallPlan(plan, {
      dryRun: false,
      failFast: true,
      env: poisonedEnv,
      spawnFn: (binary, args, opts) => {
        calls.push({ binary, args, opts });
        return { status: 1, stdout: '', stderr: 'simulated failure' };
      },
    });

    assert.equal(calls.length, 1, 'failFast must halt after first failing tool');
    assert.equal(report.summary.failed, 1);
    assert.equal(report.results.length, 1);
    assert.equal(report.results[0].status, 'failed');
    assert.equal(report.results[0].exitCode, 1);
    assert.equal(calls[0].opts.shell, false);
  }
});

test('6. Option A crew-graph: prefers SHA-256 prebuilt release binary, falls back to cargo, defers when crew-flashmob owns graph-owner.json, and fails closed on symlinks', async (t) => {
  const { tmpRoot, crewDir, env } = makeSandbox(t, 'userchamp-crew-graph-optA-');

  // 6a. Prebuilt release binary is preferred over cargo when release manager is present
  const releasePlan = installer.resolveInstallCommand('crew-graph', {
    platform: 'darwin',
    arch: 'arm64',
    managers: { release: process.execPath, cargo: '/usr/local/bin/cargo' },
  });
  assert.equal(releasePlan.manager, 'release');
  assert.equal(releasePlan.releaseAsset.asset, 'crew-graph-aarch64-apple-darwin.tar.gz');
  assert.equal(
    releasePlan.releaseAsset.url,
    'https://github.com/openasocket/crew-graph/releases/latest/download/crew-graph-aarch64-apple-darwin.tar.gz'
  );
  assert.equal(
    releasePlan.releaseAsset.checksumsUrl,
    'https://github.com/openasocket/crew-graph/releases/latest/download/SHA256SUMS.txt'
  );

  // 6b. Unsupported arch falls back cleanly to public openasocket/crew-graph cargo install
  const cargoFallback = installer.resolveInstallCommand('crew-graph', {
    platform: 'win32',
    arch: 'arm64',
    managers: { release: process.execPath, cargo: 'C:\\cargo\\bin\\cargo.exe' },
  });
  assert.equal(cargoFallback.manager, 'cargo');
  assert.deepEqual(cargoFallback.args, [
    'install',
    '--git',
    'https://github.com/openasocket/crew-graph.git',
    '--locked',
    'crew-graph',
  ]);

  // 6c. SHA-256 checksum parser and verifier accept exact match and reject tampered bytes
  const payload = Buffer.from('synthetic-crew-graph-archive-bytes');
  const crypto = require('node:crypto');
  const validSha = crypto.createHash('sha256').update(payload).digest('hex');
  const sums = installer.parseSha256Sums(`${validSha}  crew-graph-aarch64-apple-darwin.tar.gz\n`);
  assert.equal(sums.get('crew-graph-aarch64-apple-darwin.tar.gz'), validSha);
  assert.equal(installer.verifySha256Checksum(payload, validSha), true);
  assert.equal(installer.verifySha256Checksum(Buffer.from('tampered'), validSha), false);

  // 6d. installCrewGraphRelease fails closed on tampered SHA-256 before extraction
  await assert.rejects(
    () =>
      installer.installCrewGraphRelease({
        platform: 'darwin',
        arch: 'arm64',
        env,
        downloadFn: async (url) => {
          if (url.endsWith('SHA256SUMS.txt')) {
            return Buffer.from(`${'0'.repeat(64)}  crew-graph-aarch64-apple-darwin.tar.gz\n`);
          }
          return payload;
        },
      }),
    /SHA-256 verification failed/
  );

  // 6e. CrewFlashMob ownership handoff: when $CREW_CONFIG_DIR/graph-owner.json has owner === "crew-flashmob",
  // default plan defers crew-graph cleanly (zero installs/fights), while explicit --tools crew-graph works solo.
  fs.writeFileSync(
    path.join(crewDir, 'graph-owner.json'),
    JSON.stringify({ schemaVersion: 1, owner: 'crew-flashmob', binary: 'crew-graph', storePath: '.crew/graph.json' }) + '\n',
    'utf8'
  );

  const calls = [];
  const deferredPlan = installer.buildInstallPlan({
    platform: 'darwin',
    arch: 'arm64',
    managers: { release: process.execPath, brew: '/opt/homebrew/bin/brew' },
    skipDetectInstalled: true,
    includeDefaultDirs: false,
    env,
  });
  assert.equal(deferredPlan.graphOwner.ownedByFlashmob, true);
  assert.equal(deferredPlan.delegatedToOwner, 1);
  const cgItem = deferredPlan.items.find((i) => i.id === 'crew-graph');
  assert.equal(cgItem.action, 'managed-by-owner');
  assert.equal(cgItem.managedBy, 'crew-flashmob');

  const deferredReport = installer.executeInstallPlan(deferredPlan, {
    dryRun: false,
    env,
    spawnFn: (binary, args, opts) => {
      calls.push({ binary, args, opts });
      return { status: 0, stdout: 'ok', stderr: '' };
    },
  });
  assert.equal(deferredReport.summary.delegatedToOwner, 1);
  assert.equal(deferredReport.summary.failed, 0);
  assert.equal(calls.length, 4, 'Must not spawn crew-graph install when owned by crew-flashmob');
  assert.equal(
    deferredReport.results.find((r) => r.id === 'crew-graph').status,
    'delegated-to-owner'
  );

  // Explicit --tools crew-graph still plans solo install when requested directly
  const explicitSolo = installer.buildInstallPlan({
    platform: 'darwin',
    arch: 'arm64',
    tools: ['crew-graph'],
    managers: { release: process.execPath },
    skipDetectInstalled: true,
    includeDefaultDirs: false,
    env,
  });
  assert.equal(explicitSolo.items[0].action, 'install');
  assert.equal(explicitSolo.items[0].manager, 'release');

  // 6f. Symlinked graph-owner.json fails closed
  if (process.platform !== 'win32') {
    const outside = path.join(tmpRoot, 'outside-owner.json');
    fs.writeFileSync(outside, '{"owner":"crew-flashmob"}\n', 'utf8');
    fs.rmSync(path.join(crewDir, 'graph-owner.json'));
    fs.symlinkSync(outside, path.join(crewDir, 'graph-owner.json'));
    assert.throws(
      () =>
        installer.buildInstallPlan({
          platform: 'darwin',
          managers: { release: process.execPath },
          skipDetectInstalled: true,
          includeDefaultDirs: false,
          env,
        }),
      /symlink/i
    );
  }
});
