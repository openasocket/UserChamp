'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const installer = require('../scripts/install-all');
const tooling = require('../hooks/tooling');
const graphOwner = require('../lib/graph-owner');
const sessionStart = require('../hooks/session-start');
const subagentStart = require('../hooks/subagent-start');

function readText(relPath) {
  return fs.readFileSync(path.join(ROOT, relPath), 'utf8');
}

function makeToolingSandbox(t, prefix = 'userchamp-tooling-test-') {
  const tmpRoot = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
  t.after(() => {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  });
  const homeDir = path.join(tmpRoot, 'home');
  const xdgConfig = path.join(homeDir, '.config');
  const crewDir = path.join(tmpRoot, 'crew-config');
  const stateDir = path.join(tmpRoot, 'state');
  const repoDir = path.join(tmpRoot, 'repo');
  const binDir = path.join(tmpRoot, 'bin');
  const promptsDir = path.join(tmpRoot, 'prompts');

  fs.mkdirSync(homeDir, { recursive: true });
  fs.mkdirSync(xdgConfig, { recursive: true });
  fs.mkdirSync(crewDir, { recursive: true });
  fs.mkdirSync(stateDir, { recursive: true });
  fs.mkdirSync(repoDir, { recursive: true });
  fs.mkdirSync(binDir, { recursive: true });
  fs.mkdirSync(promptsDir, { recursive: true });

  const sloptimizePrompt = path.join(promptsDir, 'sloptimize.md');
  const graphPrompt = path.join(promptsDir, 'graph-navigation.md');
  fs.writeFileSync(
    sloptimizePrompt,
    '# SlopTimize (`st`) — On-Demand Tool Guide\nValidate environment before running st.\n',
    'utf8'
  );
  fs.writeFileSync(
    graphPrompt,
    '# Crew Graph Navigation (On-Demand Tool Guide)\nValidate environment before querying graph.\n',
    'utf8'
  );

  const env = {
    HOME: homeDir,
    USERPROFILE: homeDir,
    XDG_CONFIG_HOME: xdgConfig,
    CREW_CONFIG_DIR: crewDir,
    USERCHAMP_STATE_DIR: stateDir,
    CREW_ACTIVE_PERSONA: 'userchamp',
    PATH: '',
  };

  return {
    tmpRoot,
    homeDir,
    xdgConfig,
    crewDir,
    stateDir,
    repoDir,
    binDir,
    promptsDir,
    sloptimizePrompt,
    graphPrompt,
    env,
  };
}

function createFakeExecutable(dir, name) {
  const isWin = process.platform === 'win32';
  const filePath = path.join(dir, isWin ? `${name}.cmd` : name);
  const content = isWin ? '@echo off\r\necho ok\r\n' : '#!/bin/sh\necho ok\n';
  fs.writeFileSync(filePath, content, { encoding: 'utf8', mode: 0o755 });
  if (!isWin) fs.chmodSync(filePath, 0o755);
  return filePath;
}

function listTrackedFiles() {
  const res = spawnSync('git', ['ls-files'], { cwd: ROOT, encoding: 'utf8', timeout: 5000 });
  if (res.status === 0 && res.stdout.trim()) {
    return res.stdout.trim().split(/\r?\n/);
  }
  const out = [];
  const walk = (dir, prefix = '') => {
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      if (ent.name === '.git' || ent.name === 'node_modules') continue;
      const rel = prefix ? `${prefix}/${ent.name}` : ent.name;
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) walk(full, rel);
      else out.push(rel);
    }
  };
  walk(ROOT);
  return out;
}

test('Standalone instructions enforce validate-environment-first lazy-load contract for SlopTimize and Graph Navigation', () => {
  const agents = readText('AGENTS.md');
  const skillRaw = readText('skills/userchamp/SKILL.md');
  const skillBody = skillRaw.replace(/^---\r?\n[\s\S]*?\r?\n---(?:\r?\n)+/, '');
  assert.equal(skillBody, agents, 'skills/userchamp/SKILL.md body must match AGENTS.md byte-for-byte');

  // Extract "## Tooling: SlopTimize & Graph Navigation (On-Demand)" section and confirm <= 5 lines
  const match = agents.match(
    /## Tooling: SlopTimize & Graph Navigation \(On-Demand\)\n[\s\S]*?(?=\n## |\s*$)/
  );
  assert.ok(
    match,
    'AGENTS.md must include a compact "## Tooling: SlopTimize & Graph Navigation (On-Demand)" section'
  );
  const section = match[0].trimEnd();
  const sectionLines = section.split('\n');
  assert.ok(
    sectionLines.length <= 5,
    `Tooling section must be <= 5 lines (found ${sectionLines.length})`
  );

  // SlopTimize + Graph Navigation validate-first, opt-out & lazy-load resolution tokens
  for (const required of [
    'auto|enabled|disabled',
    'CREW_SLOPTIMIZE_MODE=disabled',
    'ST_DISABLED=1',
    'command -v st',
    'sloptimize.md',
    '$CREW_SLOPTIMIZE_PROMPT',
    'executiveModel.sloptimizePromptPath',
    'CREW_GRAPH_NAVIGATION_MODE=disabled',
    'command -v crew-graph',
    '.crew/graph.json',
    'crew-flashmob graph build',
    'crew-graph build --json --owner userchamp --respect-owner',
    'graph-navigation.md',
    '$CREW_GRAPH_NAVIGATION_PROMPT',
    'executiveModel.graphNavigationPromptPath',
    '$CREW_CONFIG_DIR/registry.json',
    'GRAPH-ABSENT: reason=<...>',
  ]) {
    assert.equal(
      section.includes(required),
      true,
      `AGENTS.md Tooling section missing required contract token: ${required}`
    );
  }

  // Explicit skip-on-non-code / bootstrap-before-skip / GRAPH-ABSENT & UserChamp trust-boundary rules
  assert.match(section, /Skip on non-code/i, 'Must explicitly skip non-code support/KB tasks');
  assert.match(section, /ONLY if active/i, 'Must gate lazy-load strictly on verified active environment');
  assert.equal(
    section.includes('test -f .crew/graph.json'),
    false,
    'AGENTS.md must NOT gate crew-graph behind self-defeating `test -f .crew/graph.json` skip-before-build'
  );
  assert.match(section, /GRAPH-ABSENT:\s*reason=/, 'Must emit loud GRAPH-ABSENT signal instead of silent fallback');
  assert.match(section, /zero `st`/i, 'Must explicitly prohibit st prefixing when disabled/absent');
  assert.match(section, /sanitized symbols/i, 'Must preserve UserChamp external-human trust boundary on query symbols');

  // Standalone Micro-Spark hook: <= 480 B zero-bloat bullet covering gate, skip, WHEN, and HOW
  const microSparkLine = sectionLines.find((line) => line.startsWith('- **Micro-Spark:**'));
  assert.ok(microSparkLine, 'Tooling section must include a compact "- **Micro-Spark:**" bullet');
  const microSparkBytes = Buffer.byteLength(`${microSparkLine}\n`, 'utf8');
  assert.ok(
    microSparkBytes <= 480,
    `Micro-Spark standalone hook exceeded 480B budget (${microSparkBytes} bytes)`
  );
  for (const required of [
    'CREW_MICROSPARK!=off/0/false',
    'CREW_MICROSPARK_STANDALONE!=0/false',
    '$CREW_CONFIG_DIR/microspark.json',
    'personas.userchamp',
    'crew-flashmob microspark persona-contract|toggle --persona userchamp',
    '0-tok skip',
    'Wave 1/2',
    'support/workflow',
    'error recovery',
    'ideation',
    'zero-tool',
    'SPARK_HYPOTHESIS | id=SPK-## | breaks=A#|none | target= | hypothesis= | check=',
  ]) {
    assert.equal(
      microSparkLine.includes(required),
      true,
      `Micro-Spark bullet missing required contract token: ${required}`
    );
  }

  // Primary SKILL.md frontmatter keeps disable-model-invocation: true and description <= 140 B
  const fmMatch = skillRaw.match(/^---\r?\n([\s\S]*?)\r?\n---/);
  assert.ok(fmMatch, 'skills/userchamp/SKILL.md must have YAML frontmatter');
  assert.match(fmMatch[1], /^disable-model-invocation:\s*true$/m);
  const descMatch = fmMatch[1].match(/^description:\s*"?([^\r\n"]+?)"?\s*$/m);
  assert.ok(descMatch, 'skills/userchamp/SKILL.md must declare a description');
  assert.ok(
    Buffer.byteLength(descMatch[1], 'utf8') <= 140,
    `skills/userchamp/SKILL.md description exceeded 140B (${Buffer.byteLength(descMatch[1], 'utf8')}B)`
  );

  // Triage skill (where repro verification touches codebases) carries both contracts
  const triage = readText('skills/userchamp-triage/SKILL.md');
  for (const required of [
    'CREW_SLOPTIMIZE_MODE=disabled',
    'ST_DISABLED=1',
    '$CREW_SLOPTIMIZE_PROMPT',
    'executiveModel.sloptimizePromptPath',
    'CREW_GRAPH_NAVIGATION_MODE=disabled',
    'command -v crew-graph',
    '.crew/graph.json',
    'crew-flashmob graph build',
    '$CREW_CONFIG_DIR/graph-owner.json',
    'crew-graph build --json --owner userchamp --respect-owner',
    '$CREW_GRAPH_NAVIGATION_PROMPT',
    'executiveModel.graphNavigationPromptPath',
    '$CREW_CONFIG_DIR/registry.json',
    '--no-server',
    'GRAPH-ABSENT: reason=<...>',
  ]) {
    assert.equal(
      triage.includes(required),
      true,
      `skills/userchamp-triage/SKILL.md missing required tooling contract token: ${required}`
    );
  }
  assert.equal(
    triage.includes('test -f .crew/graph.json'),
    false,
    'skills/userchamp-triage/SKILL.md must NOT gate crew-graph behind self-defeating `test -f .crew/graph.json`'
  );
});

test('Installer CLI flag parsing supports tri-state SlopTimize & Graph Navigation flags and rejects invalid values', () => {
  // Default / Crew parity flags
  const defaults = installer.parseCliArgs(['--dry-run', '--json', '--no-pull']);
  assert.equal(defaults.dryRun, true);
  assert.equal(defaults.json, true);
  assert.equal(defaults.pullRemote, false);
  assert.equal(defaults.sloptimizeMode, undefined);
  assert.equal(defaults.graphNavigationMode, undefined);

  // Explicit enable / disable shorthands & =mode forms
  const enabled = installer.parseCliArgs(['--sloptimize', '--graph-nav=enabled']);
  assert.equal(enabled.sloptimizeMode, 'enabled');
  assert.equal(enabled.graphNavigationMode, 'enabled');

  const disabled = installer.parseCliArgs(['--no-sloptimize', '--no-graph-nav']);
  assert.equal(disabled.sloptimizeMode, 'disabled');
  assert.equal(disabled.graphNavigationMode, 'disabled');

  const autoExplicit = installer.parseCliArgs(['--sloptimize=auto', '--graph-nav=auto']);
  assert.equal(autoExplicit.sloptimizeMode, 'auto');
  assert.equal(autoExplicit.graphNavigationMode, 'auto');

  const mixed = installer.parseCliArgs(['--sloptimize=disabled', '--graph-nav']);
  assert.equal(mixed.sloptimizeMode, 'disabled');
  assert.equal(mixed.graphNavigationMode, 'enabled');

  // Invalid values and unknown options fail closed
  for (const badArgs of [
    ['--sloptimize=invalid'],
    ['--sloptimize='],
    ['--graph-nav=bogus'],
    ['--graph-nav='],
    ['--unknown-flag'],
  ]) {
    assert.throws(
      () => installer.parseCliArgs(badArgs),
      /Invalid --(?:sloptimize|graph-nav)|Unknown installer option/,
      `Expected parseCliArgs(${JSON.stringify(badArgs)}) to fail closed`
    );
  }

  // CLI subprocess rejects invalid value with non-zero exit code
  const badCli = spawnSync(
    process.execPath,
    [path.join(ROOT, 'scripts', 'install-all.js'), '--dry-run', '--sloptimize=nope'],
    { encoding: 'utf8', timeout: 10000 }
  );
  assert.notEqual(badCli.status, 0);
  assert.match(badCli.stderr, /Invalid --sloptimize/);

  const badGraphCli = spawnSync(
    process.execPath,
    [path.join(ROOT, 'scripts', 'install-all.js'), '--dry-run', '--graph-nav=wat'],
    { encoding: 'utf8', timeout: 10000 }
  );
  assert.notEqual(badGraphCli.status, 0);
  assert.match(badGraphCli.stderr, /Invalid --graph-nav/);

  // --help exits cleanly with documented flags
  const helpCli = spawnSync(
    process.execPath,
    [path.join(ROOT, 'scripts', 'install-all.js'), '--help'],
    { encoding: 'utf8', timeout: 10000 }
  );
  assert.equal(helpCli.status, 0, helpCli.stderr);
  assert.match(helpCli.stdout, /--sloptimize\[=auto\|enabled\|disabled\]/);
  assert.match(helpCli.stdout, /--no-sloptimize/);
  assert.match(helpCli.stdout, /--graph-nav\[=auto\|enabled\|disabled\]/);
  assert.match(helpCli.stdout, /--no-graph-nav/);
});

test('Installer inherits CREW_SLOPTIMIZE_MODE / CREW_GRAPH_NAVIGATION_MODE from Crew, persists standalone policy, and honors CLI overrides', (t) => {
  const { xdgConfig, crewDir, sloptimizePrompt, graphPrompt, env } = makeToolingSandbox(t);
  const configPath = tooling.getUserchampConfigPath(env);

  // Pre-seed userchamp/config.json with existing persona preferences to confirm preservation
  fs.mkdirSync(path.dirname(configPath), { recursive: true });
  fs.writeFileSync(
    configPath,
    JSON.stringify({ defaultLevel: 'paranoid', persona: 'rae' }, null, 2) + '\n',
    'utf8'
  );

  // 1. Dry-run inherits Crew env vars without mutating config.json
  const crewEnvDisabled = {
    ...env,
    CREW_SLOPTIMIZE_MODE: 'disabled',
    CREW_GRAPH_NAVIGATION_MODE: 'enabled',
    CREW_SLOPTIMIZE_PROMPT: sloptimizePrompt,
    CREW_GRAPH_NAVIGATION_PROMPT: graphPrompt,
    ST_DISABLED: '1',
  };
  const dryRunCli = spawnSync(
    process.execPath,
    [path.join(ROOT, 'scripts', 'install-all.js'), '--dry-run', '--json', '--no-pull'],
    { env: crewEnvDisabled, encoding: 'utf8', timeout: 10000 }
  );
  assert.equal(dryRunCli.status, 0, dryRunCli.stderr);
  const dryReport = JSON.parse(dryRunCli.stdout);
  assert.equal(dryReport.tooling.persisted, false);
  assert.equal(dryReport.tooling.dryRun, true);
  assert.equal(dryReport.tooling.sloptimize, 'disabled');
  assert.equal(dryReport.tooling.graphNavigation, 'enabled');
  assert.equal(dryReport.tooling.sloptimizePromptPath, sloptimizePrompt);
  assert.equal(dryReport.tooling.graphNavigationPromptPath, graphPrompt);

  const unchangedConfig = JSON.parse(fs.readFileSync(configPath, 'utf8'));
  assert.equal(unchangedConfig.toolingIntegration, undefined, '--dry-run must not write config.json');

  // 2. Real install persists Crew-propagated policy and preserves existing config keys
  const realCli = spawnSync(
    process.execPath,
    [path.join(ROOT, 'scripts', 'install-all.js'), '--json', '--no-pull'],
    { env: crewEnvDisabled, encoding: 'utf8', timeout: 10000 }
  );
  assert.equal(realCli.status, 0, realCli.stderr);
  const realReport = JSON.parse(realCli.stdout);
  assert.equal(realReport.tooling.persisted, true);
  assert.equal(realReport.tooling.sloptimize, 'disabled');
  assert.equal(realReport.tooling.graphNavigation, 'enabled');

  const savedConfig = JSON.parse(fs.readFileSync(configPath, 'utf8'));
  assert.equal(savedConfig.defaultLevel, 'paranoid');
  assert.equal(savedConfig.persona, 'rae');
  assert.equal(savedConfig.toolingIntegration.sloptimize, 'disabled');
  assert.equal(savedConfig.toolingIntegration.graphNavigation, 'enabled');
  assert.equal(savedConfig.toolingIntegration.sloptimizePromptPath, sloptimizePrompt);
  assert.equal(savedConfig.toolingIntegration.graphNavigationPromptPath, graphPrompt);

  // 3. Explicit CLI flags override Crew env vars
  const overrideCli = spawnSync(
    process.execPath,
    [
      path.join(ROOT, 'scripts', 'install-all.js'),
      '--json',
      '--sloptimize=enabled',
      '--no-graph-nav',
    ],
    { env: crewEnvDisabled, encoding: 'utf8', timeout: 10000 }
  );
  assert.equal(overrideCli.status, 0, overrideCli.stderr);
  const overrideReport = JSON.parse(overrideCli.stdout);
  assert.equal(overrideReport.tooling.sloptimize, 'enabled');
  assert.equal(overrideReport.tooling.graphNavigation, 'disabled');

  // 4. Fallback to $CREW_CONFIG_DIR/registry.json when neither env nor local config exists
  fs.rmSync(path.join(xdgConfig, 'userchamp'), { recursive: true, force: true });
  fs.writeFileSync(
    path.join(crewDir, 'registry.json'),
    JSON.stringify({
      executiveModel: {
        sloptimizePromptPath: sloptimizePrompt,
        graphNavigationPromptPath: graphPrompt,
        toolingIntegration: {
          sloptimize: 'enabled',
          graphNavigation: 'disabled',
        },
      },
    }),
    'utf8'
  );
  const fromRegistry = tooling.resolveToolingIntegrationOptions({ env });
  assert.equal(fromRegistry.sloptimize, 'enabled');
  assert.equal(fromRegistry.graphNavigation, 'disabled');
  assert.equal(fromRegistry.sloptimizePromptPath, sloptimizePrompt);
  assert.equal(fromRegistry.graphNavigationPromptPath, graphPrompt);
});

test('Environment-validated lazy-load for SlopTimize & Graph Navigation and clean opt-out (disabled / ST_DISABLED=1)', (t) => {
  const { repoDir, binDir, sloptimizePrompt, graphPrompt, env } = makeToolingSandbox(t);

  // 1. Auto mode with empty PATH (no st, no rustygraphify, no local graph): both inactive, 0 extra runtime hint bytes
  const baseEnv = {
    ...env,
    CREW_SLOPTIMIZE_PROMPT: sloptimizePrompt,
    CREW_GRAPH_NAVIGATION_PROMPT: graphPrompt,
  };
  const emptyState = tooling.evaluateToolingState({ cwd: repoDir, env: baseEnv });
  assert.equal(emptyState.sloptimize.mode, 'auto');
  assert.equal(emptyState.sloptimize.active, false);
  assert.equal(emptyState.sloptimize.usePrefix, false);
  assert.equal(emptyState.sloptimize.reason, 'st_binary_not_found');
  assert.equal(emptyState.graphNavigation.active, false);
  assert.equal(emptyState.graphNavigation.reason, 'graph_binary_not_found');
  assert.equal(tooling.formatToolingRuntimeHint(emptyState), '');

  const lazyMissingSt = tooling.lazyLoadToolingPrompt('sloptimize', { cwd: repoDir, env: baseEnv });
  assert.equal(lazyMissingSt.loaded, false);
  assert.equal(lazyMissingSt.reason, 'st_binary_not_found');
  assert.equal(lazyMissingSt.content, null);

  // Even when mode=enabled, absent st binary never enables st prefixing or lazy-loads sloptimize.md
  const enabledNoBin = tooling.evaluateToolingState({
    cwd: repoDir,
    env: { ...baseEnv, CREW_SLOPTIMIZE_MODE: 'enabled' },
  });
  assert.equal(enabledNoBin.sloptimize.active, false);
  assert.equal(enabledNoBin.sloptimize.usePrefix, false);
  assert.equal(enabledNoBin.sloptimize.reason, 'st_binary_not_found');

  // 2. Install fake st + crew-graph on PATH (without local repo graph yet)
  createFakeExecutable(binDir, 'st');
  createFakeExecutable(binDir, 'crew-graph');
  const withBinEnv = { ...baseEnv, PATH: binDir };

  const stReadyNoGraph = tooling.evaluateToolingState({ cwd: repoDir, env: withBinEnv });
  assert.equal(stReadyNoGraph.sloptimize.active, true);
  assert.equal(stReadyNoGraph.sloptimize.usePrefix, true);
  assert.equal(stReadyNoGraph.sloptimize.promptPath, sloptimizePrompt);
  assert.equal(stReadyNoGraph.graphNavigation.active, false);
  assert.equal(stReadyNoGraph.graphNavigation.reason, 'repo_graph_not_active');

  const lazySt = tooling.lazyLoadToolingPrompt('sloptimize', { cwd: repoDir, env: withBinEnv });
  assert.equal(lazySt.loaded, true);
  assert.equal(lazySt.path, sloptimizePrompt);
  assert.match(lazySt.content, /SlopTimize/);

  const lazyGraphNoArtifact = tooling.lazyLoadToolingPrompt('graph-navigation', {
    cwd: repoDir,
    env: withBinEnv,
  });
  assert.equal(lazyGraphNoArtifact.loaded, false);
  assert.equal(lazyGraphNoArtifact.reason, 'repo_graph_not_active');
  assert.equal(lazyGraphNoArtifact.content, null);

  // 3. Add local .crew/graph.json -> graph navigation becomes active & lazy-loads (solo mode)
  const crewGraphDir = path.join(repoDir, '.crew');
  fs.mkdirSync(crewGraphDir, { recursive: true });
  fs.writeFileSync(
    path.join(crewGraphDir, 'graph.json'),
    '{"schema":"crew.code-graph.v1","owner":"userchamp","nodes":[],"edges":[]}\n',
    'utf8'
  );

  const bothActive = tooling.evaluateToolingState({ cwd: repoDir, env: withBinEnv });
  assert.equal(bothActive.sloptimize.active, true);
  assert.equal(bothActive.graphNavigation.active, true);
  assert.equal(bothActive.graphNavigation.ownedByFlashmob, false);
  assert.equal(bothActive.graphNavigation.graphOwner, 'userchamp');
  assert.ok(bothActive.graphNavigation.crewGraphBinary);
  assert.equal(bothActive.graphNavigation.promptPath, graphPrompt);

  // 3b. Solo build invokes crew-graph with --owner userchamp --respect-owner
  const soloSpawnCalls = [];
  const soloBuild = graphOwner.runSoloGraphBuild({
    cwd: repoDir,
    env: withBinEnv,
    spawnFn: (bin, args, opts) => {
      soloSpawnCalls.push({ bin, args, opts });
      return { status: 0, stdout: JSON.stringify({ nodeCount: 3, edgeCount: 2 }), stderr: '' };
    },
  });
  assert.equal(soloBuild.ok, true);
  assert.equal(soloBuild.deferred, false);
  assert.equal(soloSpawnCalls.length, 1);
  assert.equal(soloSpawnCalls[0].opts.shell, false);
  assert.deepEqual(soloSpawnCalls[0].args.slice(0, 5), ['build', '--json', '--owner', 'userchamp', '--respect-owner']);

  // 3c. CrewFlashMob ownership takeover via $CREW_CONFIG_DIR/graph-owner.json defers writes cleanly
  fs.writeFileSync(
    path.join(env.CREW_CONFIG_DIR, 'graph-owner.json'),
    JSON.stringify({ schemaVersion: 1, owner: 'crew-flashmob', binary: 'crew-graph', storePath: '.crew/graph.json' }) + '\n',
    'utf8'
  );
  const flashmobState = tooling.evaluateToolingState({ cwd: repoDir, env: withBinEnv });
  assert.equal(flashmobState.graphNavigation.active, true);
  assert.equal(flashmobState.graphNavigation.ownedByFlashmob, true);
  assert.equal(flashmobState.graphNavigation.graphOwner, 'crew-flashmob');
  assert.equal(flashmobState.graphNavigation.recommendedRefreshCommand, 'crew-flashmob graph refresh');
  assert.match(tooling.formatToolingRuntimeHint(flashmobState), /crew-flashmob graph refresh/);

  let spawnCalledUnderFlashmob = false;
  const deferredBuild = graphOwner.runSoloGraphBuild({
    cwd: repoDir,
    env: withBinEnv,
    spawnFn: () => {
      spawnCalledUnderFlashmob = true;
      return { status: 0, stdout: '{}', stderr: '' };
    },
  });
  assert.equal(deferredBuild.ok, true);
  assert.equal(deferredBuild.deferred, true);
  assert.equal(deferredBuild.owner, 'crew-flashmob');
  assert.equal(deferredBuild.recommendedCommand, 'crew-flashmob graph refresh');
  assert.equal(spawnCalledUnderFlashmob, false, 'Must never invoke crew-graph build when crew-flashmob owns graph');
  fs.rmSync(path.join(env.CREW_CONFIG_DIR, 'graph-owner.json'));

  const lazyGraph = tooling.lazyLoadToolingPrompt('graph-navigation', {
    cwd: repoDir,
    env: withBinEnv,
  });
  assert.equal(lazyGraph.loaded, true);
  assert.equal(lazyGraph.path, graphPrompt);
  assert.match(lazyGraph.content, /Crew Graph Navigation/);

  // SessionStart & SubagentStart surface active tooling without leaking absolute host prompt paths
  const activeSessionCtx = sessionStart.buildSessionStartContext(
    { session_id: 'tooling-active-sess', cwd: repoDir },
    withBinEnv
  );
  assert.match(activeSessionCtx, /SlopTimize \(st\) active/);
  assert.match(activeSessionCtx, /Graph Navigation active/);
  assert.equal(activeSessionCtx.includes(sloptimizePrompt), false, 'Runtime context must not echo raw host path');
  assert.equal(activeSessionCtx.includes(graphPrompt), false, 'Runtime context must not echo raw host path');

  const activeSubCtx = subagentStart.buildSubagentStartContext(
    { session_id: 'tooling-active-sess', cwd: repoDir },
    withBinEnv
  );
  assert.match(activeSubCtx, /SlopTimize \(st\) active/);
  assert.match(activeSubCtx, /Graph Navigation active/);

  // 4. Clean opt-out via CREW_SLOPTIMIZE_MODE=disabled and CREW_GRAPH_NAVIGATION_MODE=disabled
  const policyDisabledEnv = {
    ...withBinEnv,
    CREW_SLOPTIMIZE_MODE: 'disabled',
    CREW_GRAPH_NAVIGATION_MODE: 'disabled',
  };
  const policyDisabled = tooling.evaluateToolingState({ cwd: repoDir, env: policyDisabledEnv });
  assert.equal(policyDisabled.sloptimize.active, false);
  assert.equal(policyDisabled.sloptimize.optOut, true);
  assert.equal(policyDisabled.sloptimize.usePrefix, false);
  assert.equal(policyDisabled.sloptimize.reason, 'disabled_by_policy');
  assert.equal(policyDisabled.graphNavigation.active, false);
  assert.equal(policyDisabled.graphNavigation.optOut, true);
  assert.equal(policyDisabled.graphNavigation.reason, 'disabled_by_policy');

  assert.equal(
    tooling.lazyLoadToolingPrompt('sloptimize', { cwd: repoDir, env: policyDisabledEnv }).loaded,
    false
  );
  assert.equal(
    tooling.lazyLoadToolingPrompt('graph-navigation', { cwd: repoDir, env: policyDisabledEnv }).loaded,
    false
  );

  // 5. Clean opt-out via ST_DISABLED=1 overrides even CREW_SLOPTIMIZE_MODE=enabled
  const stDisabledEnv = {
    ...withBinEnv,
    CREW_SLOPTIMIZE_MODE: 'enabled',
    ST_DISABLED: '1',
  };
  const stDisabledState = tooling.evaluateToolingState({ cwd: repoDir, env: stDisabledEnv });
  assert.equal(stDisabledState.sloptimize.active, false);
  assert.equal(stDisabledState.sloptimize.optOut, true);
  assert.equal(stDisabledState.sloptimize.usePrefix, false);
  assert.equal(stDisabledState.sloptimize.reason, 'disabled_by_st_disabled_env');
  assert.equal(stDisabledState.sloptimize.promptPath, null);

  const lazyOptOutSt = tooling.lazyLoadToolingPrompt('sloptimize', {
    cwd: repoDir,
    env: stDisabledEnv,
  });
  assert.equal(lazyOptOutSt.loaded, false);
  assert.equal(lazyOptOutSt.reason, 'disabled_by_st_disabled_env');
  assert.equal(lazyOptOutSt.content, null);

  const optOutSessionCtx = sessionStart.buildSessionStartContext(
    { session_id: 'tooling-optout-sess', cwd: repoDir },
    stDisabledEnv
  );
  assert.match(optOutSessionCtx, /SlopTimize \(st\) disabled.*zero `st` prefixing/);

  // 6. Symlinked prompt path is rejected (O_NOFOLLOW / anti-hijack parity)
  const symlinkPrompt = path.join(repoDir, 'sloptimize.md');
  fs.symlinkSync(sloptimizePrompt, symlinkPrompt);
  const symRes = tooling.lazyLoadToolingPrompt('sloptimize', {
    cwd: repoDir,
    env: { ...withBinEnv, CREW_SLOPTIMIZE_PROMPT: symlinkPrompt },
  });
  assert.equal(symRes.loaded, false);
  assert.equal(symRes.reason, 'prompt_path_not_configured');
});

test('Zero eager full-guide prompt bloat and zero hardcoded local filesystem paths in committed files', () => {
  const agents = readText('AGENTS.md');
  assert.ok(
    Buffer.byteLength(agents, 'utf8') <= 4150,
    `AGENTS.md grew past compact budget (${Buffer.byteLength(agents, 'utf8')} bytes)`
  );

  // Ensure full runtime guides were NOT eagerly inlined into persona instructions/skills/agents
  const eagerBloatMarkers = [
    '# Crew Graph Navigation (On-Demand Tool Guide)',
    '# SlopTimize (`st`) — On-Demand Token-Savings Tool Guide',
    '## 2. Tool Routing',
    '## 2. Everyday Usage (Token-Condensed Shell Output)',
    'st rustygraphify explain',
    'st rustygraphify scan --update',
    'st search --no-graph',
    'st tee --key',
    'st proxy <cmd>',
    '--budget 600',
  ];
  const promptFiles = [
    'AGENTS.md',
    'rules/userchamp.mdc',
    '.github/copilot-instructions.md',
    'agents/userchamp.md',
    'agents/userchamp-triage.md',
    'skills/userchamp/SKILL.md',
    'skills/userchamp-triage/SKILL.md',
    'skills/userchamp-kb/SKILL.md',
    'skills/userchamp-churn/SKILL.md',
    'skills/userchamp-ticket/SKILL.md',
    'skills/userchamp-memory/SKILL.md',
  ];
  for (const rel of promptFiles) {
    const text = readText(rel);
    for (const marker of eagerBloatMarkers) {
      assert.equal(
        text.includes(marker),
        false,
        `Eager full-guide bloat marker "${marker}" found in ${rel}`
      );
    }
  }

  // Zero hardcoded local filesystem paths and zero private rustygraphify repo URLs across committed files
  const localPathRe = new RegExp(
    '(?:\\/(?:Use' + 'rs|ho' + 'me)\\/|[A-Za-z]:\\\\Use' + 'rs\\\\)',
    'i'
  );
  const privateGraphUrlRe = new RegExp('opena' + 'socket/rusty' + 'graphify', 'i');
  const filesToScan = [
    ...new Set([
      ...listTrackedFiles(),
      'lib/graph-owner.js',
      'hooks/tooling.js',
      'scripts/codex-config.js',
      'test/graph-navigation.test.js',
    ]),
  ];
  for (const rel of filesToScan) {
    if (rel.startsWith('.maestro/playbooks/') || /\.(png|ico)$/i.test(rel)) continue;
    const full = path.join(ROOT, rel);
    if (!fs.existsSync(full) || !fs.statSync(full).isFile()) continue;
    const content = fs.readFileSync(full, 'utf8');
    const match = localPathRe.exec(content);
    assert.equal(match, null, `Hardcoded local path "${match && match[0]}" found in ${rel}`);
    const privMatch = privateGraphUrlRe.exec(content);
    assert.equal(privMatch, null, `Private rustygraphify repo URL found in ${rel}`);
  }
});

test('.gitignore protects /.crew/graph.json, /.propellerhead-graph/, /rustygraphify-out/, and .sloptimize/', () => {
  const gitignore = readText('.gitignore');
  const lines = gitignore.split(/\r?\n/).map((l) => l.trim());
  assert.equal(lines.includes('/.crew/graph.json'), true, '.gitignore must include /.crew/graph.json');
  assert.equal(lines.includes('/.propellerhead-graph/'), true, '.gitignore must include /.propellerhead-graph/');
  assert.equal(lines.includes('/rustygraphify-out/'), true, '.gitignore must include /rustygraphify-out/');
  assert.equal(lines.includes('.sloptimize/'), true, '.gitignore must include .sloptimize/');

  for (const samplePath of [
    '.crew/graph.json',
    '.propellerhead-graph/graph.json',
    'rustygraphify-out/graph.json',
    '.sloptimize/cache.db',
  ]) {
    const check = spawnSync('git', ['check-ignore', '--no-index', samplePath], {
      cwd: ROOT,
      encoding: 'utf8',
      timeout: 5000,
    });
    assert.equal(
      check.status,
      0,
      `git check-ignore failed to confirm ${samplePath} is ignored: ${check.stderr}`
    );
  }
});

test('crew-graph bootstrap regression (CrewFlashMob 1a63a3d parity): SKILL.md gates bootstrap missing .crew/graph.json with GRAPH-ABSENT signaling and offline MIN_CREW_GRAPH_VERSION=0.4.0 / --upgrade / --enclave enforcement', async (t) => {
  const installTools = require('../scripts/install-tools');

  // 1. All SKILL.md files with crew-graph instructions bootstrap missing .crew/graph.json and never use self-defeating test -f .crew/graph.json
  for (const rel of ['AGENTS.md', 'skills/userchamp/SKILL.md', 'skills/userchamp-triage/SKILL.md']) {
    const content = readText(rel);
    assert.equal(
      content.includes('test -f .crew/graph.json'),
      false,
      `${rel} must not contain self-defeating "test -f .crew/graph.json" skip-before-build gate`
    );
    assert.equal(
      content.includes('command -v crew-graph'),
      true,
      `${rel} must check "command -v crew-graph" first`
    );
    assert.equal(
      content.includes('crew-flashmob graph build'),
      true,
      `${rel} must bootstrap via "crew-flashmob graph build" when crew-flashmob owns graph-owner.json`
    );
    assert.equal(
      content.includes('crew-graph build --json --owner userchamp --respect-owner'),
      true,
      `${rel} must bootstrap solo via "crew-graph build --json --owner userchamp --respect-owner"`
    );
    assert.equal(
      content.includes('GRAPH-ABSENT: reason=<...>'),
      true,
      `${rel} must emit "GRAPH-ABSENT: reason=<...>" when skipped on a code repo`
    );
  }

  // 2. Ownership handoff recommends `crew-flashmob graph build` when `.crew/graph.json` is missing
  const { repoDir, binDir, env } = makeToolingSandbox(t, 'userchamp-graph-bootstrap-');
  createFakeExecutable(binDir, 'crew-graph');
  const withBinEnv = { ...env, PATH: binDir };
  fs.writeFileSync(
    path.join(env.CREW_CONFIG_DIR, 'graph-owner.json'),
    JSON.stringify({ schemaVersion: 1, owner: 'crew-flashmob', binary: 'crew-graph', storePath: '.crew/graph.json' }) + '\n',
    'utf8'
  );
  const missingBootstrap = graphOwner.runSoloGraphBuild({
    cwd: repoDir,
    env: withBinEnv,
    spawnFn: () => {
      throw new Error('Must yield to crew-flashmob when graph-owner.json sets owner: crew-flashmob');
    },
  });
  assert.equal(missingBootstrap.ok, true);
  assert.equal(missingBootstrap.deferred, true);
  assert.equal(missingBootstrap.recommendedCommand, 'crew-flashmob graph build');
  const effOwn = graphOwner.resolveEffectiveGraphOwnership({ cwd: repoDir, env: withBinEnv });
  assert.equal(effOwn.recommendedBootstrapCommand, 'crew-flashmob graph build');

  // 3. Offline MIN_CREW_GRAPH_VERSION = "0.4.0" probing, --upgrade hint, and --enclave hard-block
  assert.equal(graphOwner.MIN_CREW_GRAPH_VERSION, '0.4.0');
  assert.equal(installTools.TOOL_CATALOG['crew-graph'].minVersion, '0.4.0');
  assert.equal(graphOwner.parseCrewGraphVersion('crew-graph 0.4.0\n'), '0.4.0');
  assert.equal(graphOwner.parseCrewGraphVersion('crew-graph v0.3.2 (abc123)'), '0.3.2');
  assert.equal(graphOwner.compareSemver('0.3.2', '0.4.0'), -1);
  assert.equal(graphOwner.compareSemver('0.4.0', '0.4.0'), 0);
  assert.equal(graphOwner.compareSemver('0.5.1', '0.4.0'), 1);

  const outdatedInfo = graphOwner.inspectCrewGraphVersion({
    env: withBinEnv,
    includeDefaultDirs: false,
    spawnFn: () => ({ status: 0, stdout: 'crew-graph 0.3.2\n', stderr: '' }),
  });
  assert.equal(outdatedInfo.found, true);
  assert.equal(outdatedInfo.version, '0.3.2');
  assert.equal(outdatedInfo.outdated, true);
  assert.equal(outdatedInfo.upgradeHint, 'crew-flashmob graph upgrade');

  const currentInfo = graphOwner.inspectCrewGraphVersion({
    env: withBinEnv,
    includeDefaultDirs: false,
    spawnFn: () => ({ status: 0, stdout: 'crew-graph 0.4.0\n', stderr: '' }),
  });
  assert.equal(currentInfo.outdated, false);
  assert.equal(currentInfo.upgradeHint, null);

  // CLI flag parsing for --upgrade and --enclave
  const parsedFlags = installTools.parseCliArgs(['--tools', 'crew-graph', '--upgrade', '--enclave', '--dry-run']);
  assert.equal(parsedFlags.upgrade, true);
  assert.equal(parsedFlags.enclave, true);
  assert.equal(parsedFlags.dryRun, true);

  // FlashMob-owned outdated check reports outdated + crew-flashmob graph upgrade hint; --upgrade delegates
  const fmCheckPlan = installTools.buildInstallPlan({
    platform: 'linux',
    tools: ['crew-graph'],
    env: withBinEnv,
    includeDefaultDirs: false,
    managers: { cargo: '/usr/local/bin/cargo' },
    versionSpawnFn: () => ({ status: 0, stdout: 'crew-graph 0.3.2\n', stderr: '' }),
  });
  assert.equal(fmCheckPlan.outdated, 1);
  assert.equal(fmCheckPlan.items[0].installedVersion, '0.3.2');
  assert.equal(fmCheckPlan.items[0].outdated, true);
  assert.match(fmCheckPlan.items[0].note, /crew-flashmob graph upgrade/);

  // Solo --upgrade adds cargo --force (and --enclave hard-blocks with zero spawn calls)
  fs.rmSync(path.join(env.CREW_CONFIG_DIR, 'graph-owner.json'));
  const soloUpgradePlan = installTools.buildInstallPlan({
    platform: 'linux',
    tools: ['crew-graph'],
    upgrade: true,
    env: withBinEnv,
    includeDefaultDirs: false,
    managers: { cargo: '/usr/local/bin/cargo' },
    versionSpawnFn: () => ({ status: 0, stdout: 'crew-graph 0.3.2\n', stderr: '' }),
  });
  assert.equal(soloUpgradePlan.items[0].action, 'upgrade');
  assert.equal(soloUpgradePlan.items[0].args.includes('--force'), true);
  const dryUpgradeReport = installTools.executeInstallPlan(soloUpgradePlan, {
    dryRun: true,
    spawnFn: () => {
      throw new Error('dryRun must never spawn installer');
    },
  });
  assert.equal(dryUpgradeReport.results[0].status, 'would-upgrade');
  assert.equal(dryUpgradeReport.summary.wouldUpgrade, 1);

  const enclavePlan = installTools.buildInstallPlan({
    platform: 'linux',
    tools: ['crew-graph'],
    upgrade: true,
    enclave: true,
    env: withBinEnv,
    includeDefaultDirs: false,
    managers: { cargo: '/usr/local/bin/cargo' },
    versionSpawnFn: () => ({ status: 0, stdout: 'crew-graph 0.3.2\n', stderr: '' }),
  });
  assert.equal(enclavePlan.enclave, true);
  assert.equal(enclavePlan.blockedEnclave, 1);
  assert.equal(enclavePlan.items[0].action, 'blocked-enclave');
  const enclaveReport = installTools.executeInstallPlan(enclavePlan, {
    dryRun: false,
    spawnFn: () => {
      throw new Error('--enclave must hard-block remote install/upgrade');
    },
  });
  assert.equal(enclaveReport.results[0].status, 'blocked-enclave');
  assert.equal(enclaveReport.summary.blockedEnclave, 1);

  await assert.rejects(
    () => installTools.installCrewGraphRelease({
      platform: 'linux',
      arch: 'x64',
      enclave: true,
      env: withBinEnv,
      downloadFn: () => {
        throw new Error('Must never attempt network download in --enclave mode');
      },
    }),
    /enclave/i
  );
});
