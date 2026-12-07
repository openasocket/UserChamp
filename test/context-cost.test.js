'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const SUPPORT_ENGINE_SCRIPT = path.join(ROOT, 'engine', 'support-engine.js');
const INSTALL_TOOLS_SCRIPT = path.join(ROOT, 'scripts', 'install-tools.js');

const supportEngine = require('../engine/support-engine');
const datasets = require('../engine/datasets');
const mcpConnectors = require('../engine/mcp-connectors');
const installTools = require('../scripts/install-tools');
const installer = require('../scripts/install-all');
const ensemble = require('../hooks/ensemble');
const { INBOX_MAX_LINE_BYTES, USERCHAMP_FILE } = require('../hooks/store');

const MAX_BUDGET_BYTES = 8192;

function makeSandbox(t, prefix = 'userchamp-ctx-cost-') {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => fs.rmSync(tmpRoot, { recursive: true, force: true }));

  const repoDir = path.join(tmpRoot, 'repo');
  const homeDir = path.join(tmpRoot, 'home');
  const crewDir = path.join(tmpRoot, 'crew-config');
  const tempDir = path.join(tmpRoot, 'tmp');

  fs.mkdirSync(repoDir, { recursive: true });
  fs.mkdirSync(homeDir, { recursive: true });
  fs.mkdirSync(crewDir, { recursive: true });
  fs.mkdirSync(tempDir, { recursive: true });

  const env = {
    PATH: process.env.PATH || '',
    HOME: homeDir,
    USERPROFILE: homeDir,
    CREW_CONFIG_DIR: crewDir,
    TMPDIR: tempDir,
    TEMP: tempDir,
    TMP: tempDir,
  };

  return { tmpRoot, repoDir, homeDir, crewDir, tempDir, env };
}

function runCli(scriptPath, args, options = {}) {
  return spawnSync(process.execPath, [scriptPath, ...args], {
    cwd: options.cwd || ROOT,
    env: options.env || process.env,
    input: options.input,
    encoding: 'utf8',
    timeout: 25000,
    shell: false,
  });
}

test('Phase 4 metadata: crew-persona.json declares complete, anti-hijack-clean tooling metadata matching engine, CLI tools, datasets, and MCP connectors', (t) => {
  const manifestPath = path.join(ROOT, 'crew-persona.json');
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));

  // 1. Validate via hooks/ensemble.js (anti-hijack: no URLs, secrets, emails, local paths, <= 32 KiB)
  const validation = ensemble.validatePersonaDescriptorFile(manifestPath, {
    baseDir: ROOT,
    mode: 'repo-root',
    checkInstallerExists: true,
  });
  assert.equal(validation.valid, true, `crew-persona.json failed validation: ${validation.errors.join(' | ')}`);
  assert.ok(manifest.tooling && typeof manifest.tooling === 'object' && !Array.isArray(manifest.tooling));

  const { tooling } = manifest;
  assert.equal(tooling.schemaVersion, 1);
  assert.equal(tooling.contextBudgetBytes, MAX_BUDGET_BYTES);
  assert.equal(tooling.enclaveSafe, true);

  // 2. Support engine subcommands & npm script parity
  assert.equal(tooling.engine.entrypoint, 'engine/support-engine.js');
  assert.equal(fs.existsSync(path.join(ROOT, tooling.engine.entrypoint)), true);
  assert.equal(typeof pkg.scripts[tooling.engine.npmScript], 'string');
  assert.deepEqual(tooling.engine.subcommands, [...supportEngine.VALID_SUBCOMMANDS]);

  // 3. CLI tools catalog parity
  assert.equal(tooling.cliTools.installerScript, 'scripts/install-tools.js');
  assert.equal(fs.existsSync(path.join(ROOT, tooling.cliTools.installerScript)), true);
  assert.equal(typeof pkg.scripts[tooling.cliTools.checkScript], 'string');
  assert.equal(typeof pkg.scripts[tooling.cliTools.installScript], 'string');
  assert.equal(tooling.cliTools.allOptionalWithFallback, true);
  const catalogIds = Object.keys(installTools.TOOL_CATALOG).sort();
  assert.deepEqual(
    tooling.cliTools.tools.map((x) => x.id).sort(),
    catalogIds
  );
  for (const tool of tooling.cliTools.tools) {
    const spec = installTools.TOOL_CATALOG[tool.id];
    assert.equal(tool.category, spec.category);
    assert.equal(tool.purpose, spec.purpose);
  }

  // 4. Offline datasets parity
  assert.equal(tooling.datasets.module, 'engine/datasets.js');
  assert.equal(tooling.datasets.seedDir, 'engine/dataset-seeds');
  assert.equal(fs.existsSync(path.join(ROOT, tooling.datasets.module)), true);
  assert.equal(fs.existsSync(path.join(ROOT, tooling.datasets.seedDir)), true);
  assert.equal(tooling.datasets.sha256Verified, true);
  assert.equal(tooling.datasets.offlineOnly, true);
  assert.deepEqual([...tooling.datasets.ids].sort(), [...datasets.SUPPORTED_DATASETS].sort());

  // 5. Read-only MCP connectors parity
  assert.equal(tooling.mcpConnectors.module, 'engine/mcp-connectors.js');
  assert.equal(tooling.mcpConnectors.templateDir, 'mcp');
  assert.equal(tooling.mcpConnectors.mode, 'read-only');
  assert.equal(tooling.mcpConnectors.enclaveBlocked, true);
  const diskMcpIds = fs
    .readdirSync(path.join(ROOT, 'mcp'))
    .filter((f) => f.endsWith('.readonly.mcp.json'))
    .map((f) => f.replace(/\.readonly\.mcp\.json$/, ''))
    .sort();
  assert.deepEqual([...tooling.mcpConnectors.templates].sort(), diskMcpIds);

  // 6. Optional tooling integrations
  assert.deepEqual(tooling.integrations, {
    sloptimize: 'auto',
    graphNavigation: 'auto',
  });

  // 7. registerPersonaPresence strips repo-only `tooling` and `installerTargets` from drop-in registry JSON
  const { crewDir, env } = makeSandbox(t, 'userchamp-dropin-tooling-');
  const reg = installer.registerPersonaPresence({ env, dryRun: false });
  assert.equal(reg.registered, true);
  const dropInPath = path.join(crewDir, 'registry', 'personas', 'userchamp.json');
  const dropIn = JSON.parse(fs.readFileSync(dropInPath, 'utf8'));
  assert.equal(Object.prototype.hasOwnProperty.call(dropIn, 'tooling'), false);
  assert.equal(Object.prototype.hasOwnProperty.call(dropIn, 'installerTargets'), false);
});

test('Context-cost budget: every support-engine subcommand and install-tools CLI stays strictly <= 8192 UTF-8 bytes on stdout', (t) => {
  const { repoDir, env } = makeSandbox(t, 'userchamp-all-subcmds-8k-');

  // Seed a noisy repo fixture for all subcommands
  const srcDir = path.join(repoDir, 'src');
  const docsDir = path.join(repoDir, 'docs');
  fs.mkdirSync(srcDir, { recursive: true });
  fs.mkdirSync(docsDir, { recursive: true });

  fs.writeFileSync(path.join(repoDir, 'package.json'), JSON.stringify({ name: 'demo-app', version: '2.4.0' }, null, 2) + '\n', 'utf8');
  fs.writeFileSync(path.join(srcDir, 'handler.js'), 'function processWebhook() { return "--active-flag"; }\nmodule.exports = { processWebhook };\n', 'utf8');

  const kbLines = ['# Help Center', 'Current version: v1.0.0', ''];
  for (let i = 0; i < 90; i++) {
    kbLines.push(`Use \`--stale-flag-${i}\` when error \`ERR_GONE_${i}\` appears. See [missing ${i}](./missing-${i}.md).`);
  }
  fs.writeFileSync(path.join(docsDir, 'help.md'), kbLines.join('\n') + '\n', 'utf8');

  const tickets = [];
  for (let i = 0; i < 80; i++) {
    tickets.push({
      id: `BUD-${String(i + 1).padStart(3, '0')}`,
      subject: `Topic${i % 25} outage HTTP 503 failure on worker${i % 25}`,
      body: `Repeated worker${i % 25} crash with HTTP 503 and timeout across cluster ${i % 25}.`,
      reproVerified: true,
      reopened: i % 2 === 0,
      sentiment: 'negative',
    });
  }
  const ticketsPath = path.join(repoDir, 'tickets.jsonl');
  fs.writeFileSync(ticketsPath, tickets.map((x) => JSON.stringify(x)).join('\n') + '\n', 'utf8');

  const crashLines = ['TypeError: HTTP 503 failure in processWebhook'];
  for (let i = 0; i < 120; i++) {
    crashLines.push(`    at processWebhook${i} (src/handler.js:1:1)`);
  }
  const logPath = path.join(repoDir, 'crash.log');
  fs.writeFileSync(logPath, crashLines.join('\n') + '\n', 'utf8');

  const replyLines = [];
  for (let i = 0; i < 40; i++) {
    replyLines.push(`Thank you for reaching out! We apologize for any inconvenience #${i}. Guaranteed fixed by tomorrow.`);
  }
  const replyPath = path.join(repoDir, 'reply.txt');
  fs.writeFileSync(replyPath, replyLines.join('\n') + '\n', 'utf8');

  const storeTickets = [];
  for (let i = 0; i < 45; i++) {
    storeTickets.push({
      id: `UC-${String(i + 1).padStart(3, '0')}`,
      severity: 'P1',
      category: 'verified-bug',
      status: 'open',
      reproVerified: false,
      kbUpdated: false,
      summary: `Synthetic unclosed bug report #${i + 1} awaiting KB patch and inbox triage`,
    });
  }
  fs.writeFileSync(
    path.join(repoDir, USERCHAMP_FILE),
    JSON.stringify({ kbPaths: ['docs'], activeTickets: storeTickets }, null, 2) + '\n',
    'utf8'
  );

  const hugeUntrustedPayload = `${'Customer pasted huge noisy ticket log with 🎟️ emoji and details.\n'.repeat(1800)}`;

  const invocations = [
    ['doctor', ['doctor', '--root', repoDir, '--json']],
    ['datasets status', ['datasets', 'status', '--json']],
    ['datasets sync', ['datasets', 'sync', '--json']],
    ['datasets verify', ['datasets', 'verify', '--json']],
    ['datasets query', ['datasets', 'query', '--dataset', 'userchamp-error-codes', '--query', 'HTTP', '--limit', '50', '--json']],
    ['mcp list', ['mcp', 'list', '--json']],
    ['mcp validate', ['mcp', 'validate', '--file', path.join(ROOT, 'mcp', 'zendesk.readonly.mcp.json'), '--json']],
    ['mcp fence', ['mcp', 'fence', '--source', 'zendesk:ticket-1', '--json'], { input: hugeUntrustedPayload }],
    ['kb-drift', ['kb-drift', '--root', repoDir, '--kb-paths', 'docs', '--src', 'src', '--no-rg', '--check-links', '--enclave', '--json']],
    ['cluster-tickets', ['cluster-tickets', '--root', repoDir, '--input', ticketsPath, '--no-sqlite', '--json']],
    ['lint-reply', ['lint-reply', '--root', repoDir, '--input', replyPath, '--no-foundry', '--json']],
    ['correlate-repro', ['correlate-repro', '--root', repoDir, '--log', logPath, '--src', 'src', '--no-rg', '--no-git', '--json']],
    ['loop-audit', ['loop-audit', '--root', repoDir, '--json']],
  ];

  for (const [label, args, extra] of invocations) {
    const res = runCli(SUPPORT_ENGINE_SCRIPT, args, { cwd: repoDir, env, ...(extra || {}) });
    assert.equal(res.status, 0, `${label} exited ${res.status}: ${res.stderr || res.stdout}`);
    const outBytes = Buffer.byteLength(res.stdout, 'utf8');
    assert.ok(
      outBytes <= MAX_BUDGET_BYTES,
      `${label} exceeded ${MAX_BUDGET_BYTES}B budget: ${outBytes}B`
    );
    const parsed = JSON.parse(res.stdout.trim());
    assert.equal(typeof parsed, 'object', `${label} must emit valid JSON object`);
  }

  // Also verify scripts/install-tools.js --check --json and --dry-run --json stay <= 8192 bytes
  for (const flag of ['--check', '--dry-run']) {
    const toolRes = runCli(INSTALL_TOOLS_SCRIPT, [flag, '--json'], { cwd: repoDir, env });
    assert.equal(toolRes.status, 0, `install-tools ${flag} exited ${toolRes.status}: ${toolRes.stderr}`);
    const bytes = Buffer.byteLength(toolRes.stdout, 'utf8');
    assert.ok(bytes <= MAX_BUDGET_BYTES, `install-tools ${flag} exceeded 8192B: ${bytes}B`);
    assert.doesNotThrow(() => JSON.parse(toolRes.stdout.trim()));
  }
});

test('Context-cost budget: formatBoundedJsonOutput, formatCompactJson, fenceExternalPayload, and inbox framing enforce hard ceilings on multi-byte UTF-8 and tight caps', () => {
  const hugePayload = {
    ok: true,
    command: 'stress-test',
    details: '🔥🚀日本語テスト'.repeat(2000),
    clusters: Array.from({ length: 120 }, (_, i) => ({
      id: `CL-${i}`,
      summary: `Multi-byte cluster summary #${i} — 日本語データと絵文字 🎯`.repeat(4),
      items: Array.from({ length: 15 }, (_, j) => `item-${i}-${j}`),
    })),
    warnings: Array.from({ length: 60 }, (_, i) => ({ kind: 'warn', detail: `Warning #${i}: ${'x'.repeat(120)}` })),
  };

  for (const cap of [512, 1024, 4096, MAX_BUDGET_BYTES]) {
    const serialized = supportEngine.formatBoundedJsonOutput(hugePayload, {
      maxBytes: cap,
      outPath: '.local/stress-artifact.json',
    });
    const bytes = Buffer.byteLength(serialized, 'utf8');
    assert.ok(bytes <= cap, `formatBoundedJsonOutput exceeded cap ${cap}B: got ${bytes}B`);
    const parsed = JSON.parse(serialized);
    assert.equal(parsed.truncated, true);
    assert.equal(parsed.ok, true);
  }

  // scripts/install-tools.js formatCompactJson hard cap
  const bigInstallReport = {
    platform: 'darwin',
    dryRun: true,
    checkOnly: true,
    noSudo: false,
    managers: ['brew'],
    summary: { total: 4, alreadyInstalled: 0, installed: 0, wouldInstall: 4, failed: 0, manualRequired: 0 },
    results: Array.from({ length: 80 }, (_, i) => ({
      id: `tool-${i}`,
      category: 'search',
      installed: false,
      action: 'install',
      status: 'would-install',
      ok: true,
      note: 'Verbose installation note '.repeat(30),
    })),
  };
  const compactTools = installTools.formatCompactJson(bigInstallReport, MAX_BUDGET_BYTES);
  assert.ok(Buffer.byteLength(compactTools, 'utf8') <= MAX_BUDGET_BYTES);
  assert.equal(JSON.parse(compactTools).truncated, true);

  // engine/mcp-connectors.js fenceExternalPayload default <= 8192B cap
  const fenced = mcpConnectors.fenceExternalPayload('A'.repeat(40000) + '🎉'.repeat(4000), {
    source: 'intercom:conv-99',
  });
  assert.ok(Buffer.byteLength(fenced.fenced, 'utf8') <= MAX_BUDGET_BYTES);
  assert.equal(fenced.truncated, true);

  // engine/datasets.js queryDataset <= 8192B cap
  const dsQuery = datasets.queryDataset('userchamp-error-codes', 'error', { limit: 50, maxBytes: 2048 });
  assert.ok(Buffer.byteLength(JSON.stringify(dsQuery), 'utf8') <= 2048);

  // Inbox framing constant strictly < 4096B
  assert.equal(INBOX_MAX_LINE_BYTES, 4096);
});
