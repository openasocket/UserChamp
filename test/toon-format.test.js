'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const TICKET_CLUSTER_SCRIPT = path.join(ROOT, 'engine', 'ticket-cluster.js');
const KB_DRIFT_SCRIPT = path.join(ROOT, 'engine', 'kb-drift.js');
const REPRO_SCRIPT = path.join(ROOT, 'engine', 'repro-correlator.js');
const SUPPORT_ENGINE_SCRIPT = path.join(ROOT, 'engine', 'support-engine.js');

const toon = require('../engine/toon-format');
const kbDrift = require('../engine/kb-drift');
const ticketCluster = require('../engine/ticket-cluster');
const reproCorrelator = require('../engine/repro-correlator');
const supportEngine = require('../engine/support-engine');
const { USERCHAMP_FILE } = require('../hooks/store');

function makeSandbox(t, prefix = 'userchamp-toon-') {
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

function extractToonHeaderCount(toonStr, key) {
  const re = new RegExp(`^\\s*${key}\\[(\\d+)\\](?:\\{[^}]*\\})?:`, 'm');
  const m = String(toonStr).match(re);
  return m ? Number(m[1]) : null;
}

// ---------------------------------------------------------------------------
// 1. Core Contract Parity (`engine/toon-format.js`)
// ---------------------------------------------------------------------------

test('1a. Zero external dependencies & value normalization parity', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.dependencies, undefined, 'UserChamp must maintain zero runtime npm dependencies');

  assert.equal(toon.MAX_TOON_OUTPUT_BYTES, 8192);
  assert.equal(toon.DEFAULT_FEED_TOON_MAX_BYTES, 4096);
  assert.equal(toon.MAX_TOON_DEPTH, 16);

  assert.equal(toon.encodeToon(null), 'null');
  assert.equal(toon.encodeToon(undefined), 'null');
  assert.equal(toon.encodeToon(-0), '0');
  assert.equal(toon.encodeToon(NaN), 'null');
  assert.equal(toon.encodeToon(Infinity), 'null');
  assert.equal(toon.encodeToon(-Infinity), 'null');
  assert.equal(toon.encodeToon(42n), '42');
  assert.equal(toon.encodeToon(9007199254740993n), '"9007199254740993"');

  const d = new Date('2026-12-23T06:00:00.000Z');
  assert.equal(toon.encodeToon({ at: d, fn: () => 1, undef: undefined, ok: true }), 'at: "2026-12-23T06:00:00.000Z"\nok: true');

  const protoObj = Object.create(null);
  protoObj.safe = 'ok';
  protoObj.__proto__ = 'bad';
  protoObj.constructor = 'bad';
  protoObj.prototype = 'bad';
  assert.equal(toon.encodeToon(protoObj), 'safe: ok');
});

test('1b. O(N) linear quoting, numeric-like strings, control-byte stripping, and two-pass HTML board-marker neutralization', () => {
  const numericStrings = ['0', '42', '01', '0x1f', '0x10', '0o755', '0b1010', '3.14', '-3.14', '+1', '.5', '1e-6', '100_000', '2026-12-23'];
  for (const s of numericStrings) {
    assert.equal(toon.encodeToon(s), `"${s}"`, `numeric-like string ${s} must be quoted`);
  }

  for (const unquoted of ['F-01', 'src/auth.js', 'v1.2.0', 'CL-001']) {
    assert.equal(toon.encodeToon(unquoted), unquoted, `identifier ${unquoted} must stay unquoted`);
  }

  for (const reserved of ['true', 'false', 'null', 'NaN', 'Infinity', '-Infinity', '+Infinity', '', ' lead', 'trail ', '-flag', '#tag', 'a:b', 'a,b', 'a[0]', 'a{x}']) {
    const enc = toon.encodeToon(reserved);
    assert.ok(enc.startsWith('"') && enc.endsWith('"'), `scalar ${JSON.stringify(reserved)} must be quoted, got ${enc}`);
  }

  // Control byte stripping & lone surrogate replacement
  const dirty = `ok\x00\x07\x1f\x7f\uD800end\nline2\tcol`;
  const cleanEnc = toon.encodeToon(dirty);
  assert.equal(cleanEnc, '"ok\ufffdend\\nline2\\tcol"');

  // Two-pass HTML comment neutralization on BOTH keys and values (including overlapping patterns)
  const openTok = '<!' + '--';
  const closeTok = '--' + '>';
  const adversarial = {
    [`k${openTok}x${closeTok}`]: `${openTok}spoof${closeTok}`,
    overlap1: '<!' + '---' + '>',
    overlap2: '<!' + '----' + '>',
    overlap3: '---' + '>',
    overlap4: '--' + '><!' + '--',
  };
  const boardSafe = toon.encodeToon(adversarial);
  assert.equal(boardSafe.includes(openTok), false, 'raw HTML comment open must never survive');
  assert.equal(boardSafe.includes(closeTok), false, 'raw HTML comment close must never survive');
});

test('1c. Uniform tabular collapsing, lossless YAML list fallback, delimiters, cycle rejection, and MAX_TOON_DEPTH = 16', () => {
  const rows = [
    { id: 'CL-001', sev: 'high', count: 5 },
    { count: 2, id: 'CL-002', sev: 'low' }, // different key insertion order still uniform!
  ];
  assert.deepEqual(toon.isUniformPrimitiveObjectArray(rows), { uniform: true, columns: ['id', 'sev', 'count'] });
  assert.equal(
    toon.encodeToon({ clusters: rows }),
    'clusters[2]{id,sev,count}:\n  CL-001,high,5\n  CL-002,low,2'
  );

  // Alternate delimiters declare marker in length header
  assert.equal(
    toon.encodeToon({ clusters: rows }, { delimiter: '|' }),
    'clusters[2|]{id|sev|count}:\n  CL-001|high|5\n  CL-002|low|2'
  );
  assert.throws(() => toon.encodeToon({ a: 1 }, { delimiter: ';' }), (err) => err.code === 'INVALID_DELIMITER');

  // Non-uniform / nested array falls back losslessly to YAML-style list
  const mixed = [
    { id: 'E-01', paths: ['a.js', 'b.js'] },
    { id: 'E-02', detail: { round: 2 } },
  ];
  assert.deepEqual(toon.isUniformPrimitiveObjectArray(mixed), { uniform: false, columns: [] });
  const mixedOut = toon.encodeToon({ events: mixed });
  assert.match(mixedOut, /^events\[2\]:\n  - id: E-01\n    paths\[2\]: a\.js,b\.js\n  - id: E-02\n    detail:\n      round: 2$/);

  // Shared DAG reference succeeds; true active-ancestor cycle throws fail-closed
  const shared = { mode: 'enclave', ok: true };
  assert.doesNotThrow(() => toon.encodeToon({ a: shared, b: shared }));

  const cyclic = { name: 'loop' };
  cyclic.self = cyclic;
  assert.throws(() => toon.encodeToon(cyclic), (err) => err.code === 'CIRCULAR_REFERENCE');

  // Depth limit fail-closed above MAX_TOON_DEPTH (16)
  let deep = { leaf: 1 };
  for (let i = 0; i < 17; i++) deep = { next: deep };
  assert.throws(() => toon.encodeToon(deep), (err) => err.code === 'MAX_DEPTH_EXCEEDED');
  assert.throws(() => toon.encodeToon({ a: 1 }, { maxDepth: 17 }), (err) => err.code === 'MAX_DEPTH_EXCEEDED');
});

test('1d. capToonPayload enforces <= maxBytes cleanly without mid-line slicing, stale [N], or input mutation', () => {
  const original = {
    ok: true,
    command: 'cluster-tickets',
    clusters: Array.from({ length: 250 }, (_, i) => ({
      clusterId: `CL-${String(i + 1).padStart(3, '0')}`,
      severity: i % 2 === 0 ? 'high' : 'medium',
      size: i + 1,
      route: 'propellerhead',
      subject: `Recurring webhook timeout failure on worker shard ${i + 1}`,
    })),
    fullReportPath: '.local/ticket-clusters.json',
    truncated: false,
  };
  const snapshot = JSON.stringify(original);

  const capped = toon.capToonPayload(original, 8191, { minTabularRows: 1 });
  assert.equal(JSON.stringify(original), snapshot, 'capToonPayload must never mutate caller input');
  assert.ok(Buffer.byteLength(`${capped}\n`, 'utf8') <= 8192, 'capped TOON + LF must be <= 8192 bytes');
  assert.match(capped, /^truncated: true$/m);
  assert.match(capped, /^omittedRows: \d+$/m);

  // Verify declared [N] header matches exact count of emitted tabular data rows (zero stale counts)
  const headerCount = extractToonHeaderCount(capped, 'clusters');
  assert.ok(headerCount > 0 && headerCount < 250, `expected trimmed cluster rows, got ${headerCount}`);
  const lines = capped.split('\n');
  const headerIdx = lines.findIndex((l) => l.startsWith(`clusters[${headerCount}]{`));
  assert.ok(headerIdx >= 0, 'clusters tabular header must exist');
  let rowCount = 0;
  for (let i = headerIdx + 1; i < lines.length && lines[i].startsWith('  '); i++) rowCount += 1;
  assert.equal(rowCount, headerCount, 'emitted row count must exactly match [N] header');

  // Stage B oversized string clamping with multi-byte UTF-8
  const bigStr = { ok: true, id: 'S-1', note: '日本語テスト🚀'.repeat(400) };
  const clamped = toon.capToonPayload(bigStr, 256);
  assert.ok(Buffer.byteLength(clamped, 'utf8') <= 256);
  assert.match(clamped, /truncated: true/);

  // Fail-closed invalid maxBytes
  assert.throws(() => toon.capToonPayload({ ok: true }, 32), (err) => err.code === 'INVALID_MAX_BYTES');
  assert.throws(() => toon.capToonPayload({ ok: true }, 8192.5), (err) => err.code === 'INVALID_MAX_BYTES');
});

test('1e. parseOutputFormatFlag and resolveCliOutputFormat fail closed on unknown or contradictory flags', () => {
  assert.equal(toon.parseOutputFormatFlag(undefined, 'json'), 'json');
  assert.equal(toon.parseOutputFormatFlag('TOON'), 'toon');
  assert.equal(toon.parseOutputFormatFlag(' json '), 'json');
  for (const bad of ['', 'yaml', 'csv', 'bogus', 'xml', 123]) {
    assert.throws(() => toon.parseOutputFormatFlag(bad), (err) => err.code === 'INVALID_OUTPUT_FORMAT');
  }

  assert.equal(toon.resolveCliOutputFormat({}), 'human');
  assert.equal(toon.resolveCliOutputFormat({ json: true }), 'json');
  assert.equal(toon.resolveCliOutputFormat({ format: 'json' }), 'json');
  assert.equal(toon.resolveCliOutputFormat({ json: true, format: 'json' }), 'json');
  assert.equal(toon.resolveCliOutputFormat({ toon: true }), 'toon');
  assert.equal(toon.resolveCliOutputFormat({ format: 'toon' }), 'toon');
  assert.equal(toon.resolveCliOutputFormat({ toon: true, format: 'toon' }), 'toon');

  assert.throws(() => toon.resolveCliOutputFormat({ json: true, toon: true }), (err) => err.code === 'CONFLICTING_OUTPUT_FORMAT');
  assert.throws(() => toon.resolveCliOutputFormat({ json: true, format: 'toon' }), (err) => err.code === 'CONFLICTING_OUTPUT_FORMAT');
  assert.throws(() => toon.resolveCliOutputFormat({ toon: true, format: 'json' }), (err) => err.code === 'CONFLICTING_OUTPUT_FORMAT');
});

// ---------------------------------------------------------------------------
// 2. End-to-End CLI Adoption, Empirical >= 30% Savings & Higher Row Density
// ---------------------------------------------------------------------------

test('2a. Real UserChamp fixtures achieve >= 30% UTF-8 savings and fit strictly more rows under 8,192 B in TOON than compact JSON', async (t) => {
  const { repoDir, env } = makeSandbox(t, 'userchamp-toon-savings-');
  const srcDir = path.join(repoDir, 'src');
  const docsDir = path.join(repoDir, 'docs');
  fs.mkdirSync(srcDir, { recursive: true });
  fs.mkdirSync(docsDir, { recursive: true });

  fs.writeFileSync(path.join(repoDir, 'package.json'), JSON.stringify({ name: 'demo-app', version: '2.4.0' }, null, 2) + '\n', 'utf8');
  fs.writeFileSync(path.join(srcDir, 'handler.js'), 'function processWebhook() { return "--active-flag"; }\nmodule.exports = { processWebhook };\n', 'utf8');

  // 1. KB-Drift fixture (120 drifted flags + 60 missing errors)
  const kbLines = ['# Help Center', 'Current version: v1.0.0', ''];
  for (let i = 0; i < 120; i++) {
    kbLines.push(`Use \`--stale-flag-${String(i).padStart(3, '0')}\` when error \`ERR_GONE_${String(i).padStart(3, '0')}\` occurs.`);
  }
  fs.writeFileSync(path.join(docsDir, 'help.md'), kbLines.join('\n') + '\n', 'utf8');

  const kbRaw = kbDrift.runKbDrift({
    root: repoDir,
    kbPaths: 'docs',
    src: 'src',
    noRg: true,
    enclave: true,
    skipByteCap: true,
    env,
  });
  const kbToonModel = kbDrift.toToonKbDriftPayload(kbRaw);
  const kbSavings = toon.estimateToonSavings(kbToonModel, { minTabularRows: 1 });
  assert.ok(
    kbSavings.savedPct >= 30,
    `kb-drift TOON savings must be >= 30%, got ${kbSavings.savedPct}% (${kbSavings.jsonBytes}B -> ${kbSavings.toonBytes}B)`
  );

  // Compare JSON vs TOON CLI row density under 8,192 B ceiling (anti-double-truncation proof)
  const kbJsonRes = runCli(KB_DRIFT_SCRIPT, ['--root', repoDir, '--kb-paths', 'docs', '--src', 'src', '--no-rg', '--enclave', '--json'], { cwd: repoDir, env });
  const kbToonRes = runCli(KB_DRIFT_SCRIPT, ['--root', repoDir, '--kb-paths', 'docs', '--src', 'src', '--no-rg', '--enclave', '--format', 'toon'], { cwd: repoDir, env });
  assert.equal(kbJsonRes.status, 0, kbJsonRes.stderr);
  assert.equal(kbToonRes.status, 0, kbToonRes.stderr);
  assert.ok(Buffer.byteLength(kbJsonRes.stdout, 'utf8') <= 8192);
  assert.ok(Buffer.byteLength(kbToonRes.stdout, 'utf8') <= 8192);

  const kbJsonParsed = JSON.parse(kbJsonRes.stdout);
  const kbJsonRows = kbJsonParsed.driftedFlags.length + kbJsonParsed.missingErrors.length;
  const kbToonRows =
    (extractToonHeaderCount(kbToonRes.stdout, 'driftedFlags') || 0) +
    (extractToonHeaderCount(kbToonRes.stdout, 'missingErrors') || 0);
  assert.ok(
    kbToonRows > kbJsonRows,
    `kb-drift TOON must fit strictly more rows under 8,192 B than JSON (toon=${kbToonRows} vs json=${kbJsonRows})`
  );

  // Verify on-disk report remains 100% valid JSON
  const kbDiskReport = JSON.parse(fs.readFileSync(path.join(repoDir, '.local', 'kb-drift-report.json'), 'utf8'));
  assert.equal(kbDiskReport.ok, true);
  assert.equal(kbDiskReport.driftedFlags.length, 120);

  // 2. Ticket-Cluster fixture (30 distinct support topics producing 30 distinct clusters > 8,192 B in JSON)
  const distinctTopics = [
    ['billing', 'invoice', 'stripe', 'proration', 'tax'],
    ['saml', 'okta', 'sso', 'assertion', 'certificate'],
    ['webhook', 'hmac', 'signature', 'delivery', 'retry'],
    ['docker', 'volume', 'mount', 'overlay', 'container'],
    ['graphql', 'cursor', 'pagination', 'resolver', 'schema'],
    ['export', 'spreadsheet', 'utf8', 'bom', 'delimiter'],
    ['mobile', 'push', 'apns', 'badge', 'notification'],
    ['search', 'reindex', 'stemmer', 'synonym', 'ranking'],
    ['audit', 'retention', 'archive', 'compliance', 'export'],
    ['rbac', 'permission', 'role', 'inherit', 'workspace'],
    ['oauth', 'pkce', 'refresh', 'revoke', 'consent'],
    ['import', 'migration', 'mapping', 'duplicate', 'column'],
    ['calendar', 'timezone', 'dst', 'recurrence', 'ics'],
    ['email', 'dkim', 'spf', 'bounce', 'deliverability'],
    ['sandbox', 'staging', 'snapshot', 'clone', 'seed'],
    ['sdk', 'typescript', 'esm', 'bundler', 'treeshake'],
    ['cli', 'autocomplete', 'zsh', 'keychain', 'profile'],
    ['metrics', 'prometheus', 'histogram', 'bucket', 'scrape'],
    ['cache', 'redis', 'eviction', 'ttl', 'invalidation'],
    ['queue', 'deadletter', 'backoff', 'consumer', 'poison'],
    ['upload', 'multipart', 'presigned', 'checksum', 's3'],
    ['preview', 'thumbnail', 'webp', 'aspect', 'transcode'],
    ['comment', 'mention', 'markdown', 'emoji', 'thread'],
    ['filter', 'savedview', 'groupby', 'sort', 'facet'],
    ['alert', 'pagerduty', 'silence', 'escalation', 'oncall'],
    ['backup', 'restore', 'pointintime', 'wal', 'checksum'],
    ['proxy', 'mtls', 'ca', 'corporate', 'firewall'],
    ['locale', 'i18n', 'plural', 'rtl', 'currency'],
    ['theme', 'darkmode', 'contrast', 'font', 'sidebar'],
    ['plugin', 'manifest', 'sandbox', 'lifecycle', 'hook'],
  ];
  const tickets = [];
  for (let i = 0; i < distinctTopics.length; i++) {
    const [a, b, c, d, e] = distinctTopics[i];
    tickets.push({
      id: `TKT-${String(i + 1).padStart(3, '0')}`,
      subject: `${a} ${b} ${c} broken after upgrade`,
      body: `Users report ${a} ${b} ${c} ${d} ${e} failing intermittently in production.`,
      reproVerified: true,
      reopened: i % 3 === 0,
      sentiment: 'negative',
    });
  }
  const ticketsPath = path.join(repoDir, 'tickets.jsonl');
  fs.writeFileSync(ticketsPath, tickets.map((x) => JSON.stringify(x)).join('\n') + '\n', 'utf8');

  const clusterRaw = await ticketCluster.runTicketCluster({
    root: repoDir,
    input: ticketsPath,
    noSqlite: true,
    skipByteCap: true,
    env,
  });
  const clusterToonModel = ticketCluster.toToonTicketClusterPayload(clusterRaw);
  const clusterSavings = toon.estimateToonSavings(clusterToonModel, { minTabularRows: 1 });
  assert.ok(
    clusterSavings.savedPct >= 30,
    `ticket-cluster TOON savings must be >= 30%, got ${clusterSavings.savedPct}% (${clusterSavings.jsonBytes}B -> ${clusterSavings.toonBytes}B)`
  );

  const clJsonRes = runCli(TICKET_CLUSTER_SCRIPT, ['--root', repoDir, '--input', ticketsPath, '--no-sqlite', '--json'], { cwd: repoDir, env });
  const clToonRes = runCli(TICKET_CLUSTER_SCRIPT, ['--root', repoDir, '--input', ticketsPath, '--no-sqlite', '--format', 'toon'], { cwd: repoDir, env });
  assert.equal(clJsonRes.status, 0, clJsonRes.stderr);
  assert.equal(clToonRes.status, 0, clToonRes.stderr);
  assert.ok(Buffer.byteLength(clJsonRes.stdout, 'utf8') <= 8192);
  assert.ok(Buffer.byteLength(clToonRes.stdout, 'utf8') <= 8192);

  const clJsonParsed = JSON.parse(clJsonRes.stdout);
  const clJsonRows = clJsonParsed.clusters.length + clJsonParsed.inbox.proposals.length;
  const clToonRows =
    (extractToonHeaderCount(clToonRes.stdout, 'clusters') || 0) +
    (extractToonHeaderCount(clToonRes.stdout, 'proposals') || 0);
  assert.ok(
    clToonRows > clJsonRows,
    `ticket-cluster TOON must fit strictly more rows under 8,192 B than JSON (toon=${clToonRows} vs json=${clJsonRows})`
  );

  const clDiskReport = JSON.parse(fs.readFileSync(path.join(repoDir, '.local', 'ticket-clusters.json'), 'utf8'));
  assert.equal(clDiskReport.ok, true);

  // 3. Repro-Correlator fixture (stack frames + error codes)
  const crashLines = ['TypeError: HTTP 503 failure in processWebhook'];
  for (let i = 0; i < 40; i++) {
    crashLines.push(`    at processWebhook${i} (src/handler.js:1:${i + 1})`);
  }
  const logPath = path.join(repoDir, 'crash.log');
  fs.writeFileSync(logPath, crashLines.join('\n') + '\n', 'utf8');

  const reproRaw = reproCorrelator.correlateRepro({
    root: repoDir,
    log: logPath,
    src: 'src',
    noRg: true,
    noGit: true,
    skipByteCap: true,
    env,
  });
  const reproToonModel = reproCorrelator.toToonReproPayload(reproRaw);
  const reproSavings = toon.estimateToonSavings(reproToonModel, { minTabularRows: 1 });
  assert.ok(
    reproSavings.savedPct >= 30,
    `repro-correlator TOON savings must be >= 30%, got ${reproSavings.savedPct}% (${reproSavings.jsonBytes}B -> ${reproSavings.toonBytes}B)`
  );

  // 4. Loop-Audit fixture (unclosedTickets tabular rows)
  const storeTickets = Array.from({ length: 45 }, (_, i) => ({
    id: `UC-${String(i + 1).padStart(3, '0')}`,
    severity: 'P1',
    category: 'verified-bug',
    status: 'open',
    reproVerified: false,
    kbUpdated: false,
    summary: `Unclosed customer bug #${i + 1} awaiting KB patch and inbox triage`,
  }));
  fs.writeFileSync(
    path.join(repoDir, USERCHAMP_FILE),
    JSON.stringify({ kbPaths: ['docs'], activeTickets: storeTickets }, null, 2) + '\n',
    'utf8'
  );
  const loopRaw = supportEngine.runLoopAudit({ root: repoDir, skipByteCap: true, env });
  const loopToonModel = supportEngine.toToonLoopAuditPayload(loopRaw);
  const loopSavings = toon.estimateToonSavings(loopToonModel, { minTabularRows: 1 });
  assert.ok(
    loopSavings.savedPct >= 30,
    `loop-audit TOON savings must be >= 30%, got ${loopSavings.savedPct}% (${loopSavings.jsonBytes}B -> ${loopSavings.toonBytes}B)`
  );
});

test('2b. All 4 target CLIs support --format toon, --toon, --format json, preserve defaults, and fail closed on invalid/conflicting flags', (t) => {
  const { repoDir, env } = makeSandbox(t, 'userchamp-toon-clis-');
  const srcDir = path.join(repoDir, 'src');
  const docsDir = path.join(repoDir, 'docs');
  fs.mkdirSync(srcDir, { recursive: true });
  fs.mkdirSync(docsDir, { recursive: true });

  fs.writeFileSync(path.join(srcDir, 'app.js'), 'function handleAuth() { return "ERR_AUTH_EXPIRED"; }\nmodule.exports = { handleAuth };\n', 'utf8');
  fs.writeFileSync(path.join(docsDir, 'faq.md'), '# FAQ\n\nUse `--removed-flag-a` and `--removed-flag-b`.\n', 'utf8');
  const ticketsPath = path.join(repoDir, 'tickets.json');
  fs.writeFileSync(
    ticketsPath,
    JSON.stringify([
      { id: 'T-1', subject: 'Auth timeout HTTP 503', body: 'Seeing HTTP 503 in handleAuth', reproVerified: true },
      { id: 'T-2', subject: 'Billing sync HTTP 502', body: 'Seeing HTTP 502 in billing sync', reproVerified: true },
    ]),
    'utf8'
  );
  const logPath = path.join(repoDir, 'err.log');
  fs.writeFileSync(
    logPath,
    'Error: HTTP 503 in handleAuth\n    at handleAuth (src/app.js:1:1)\n    at runAuth (src/app.js:1:10)\n',
    'utf8'
  );
  fs.writeFileSync(
    path.join(repoDir, USERCHAMP_FILE),
    JSON.stringify({
      kbPaths: ['docs'],
      activeTickets: [
        { id: 'UC-1', severity: 'P1', category: 'verified-bug', status: 'open', reproVerified: false, summary: 'Auth bug 1' },
        { id: 'UC-2', severity: 'P1', category: 'verified-bug', status: 'open', reproVerified: false, summary: 'Auth bug 2' },
      ],
    }),
    'utf8'
  );

  // Positive cases: --format toon, --toon, and --format json across direct CLIs and support-engine
  const positiveCases = [
    ['ticket-cluster --format toon', TICKET_CLUSTER_SCRIPT, ['--root', repoDir, '--input', ticketsPath, '--no-sqlite', '--format', 'toon'], 'toon', /clusters\[\d+\]\{/],
    ['ticket-cluster --toon', TICKET_CLUSTER_SCRIPT, ['--root', repoDir, '--input', ticketsPath, '--no-sqlite', '--toon'], 'toon', /clusters\[\d+\]\{/],
    ['ticket-cluster --format json', TICKET_CLUSTER_SCRIPT, ['--root', repoDir, '--input', ticketsPath, '--no-sqlite', '--format=json'], 'json', null],
    ['kb-drift --format toon', KB_DRIFT_SCRIPT, ['--root', repoDir, '--kb-paths', 'docs', '--src', 'src', '--no-rg', '--format=toon'], 'toon', /driftedFlags\[2\]\{/],
    ['kb-drift --toon', KB_DRIFT_SCRIPT, ['--root', repoDir, '--kb-paths', 'docs', '--src', 'src', '--no-rg', '--toon'], 'toon', /driftedFlags\[2\]\{/],
    ['kb-drift --format json', KB_DRIFT_SCRIPT, ['--root', repoDir, '--kb-paths', 'docs', '--src', 'src', '--no-rg', '--format', 'json'], 'json', null],
    ['repro-correlator --format toon', REPRO_SCRIPT, ['--root', repoDir, '--log', logPath, '--src', 'src', '--no-rg', '--no-git', '--format', 'toon'], 'toon', /frames\[2\]\{/],
    ['repro-correlator --toon', REPRO_SCRIPT, ['--root', repoDir, '--log', logPath, '--src', 'src', '--no-rg', '--no-git', '--toon'], 'toon', /frames\[2\]\{/],
    ['repro-correlator --format json', REPRO_SCRIPT, ['--root', repoDir, '--log', logPath, '--src', 'src', '--no-rg', '--no-git', '--format=json'], 'json', null],
    ['support-engine kb-drift --format toon', SUPPORT_ENGINE_SCRIPT, ['kb-drift', '--root', repoDir, '--kb-paths', 'docs', '--src', 'src', '--no-rg', '--format', 'toon'], 'toon', /driftedFlags\[2\]\{/],
    ['support-engine cluster-tickets --toon', SUPPORT_ENGINE_SCRIPT, ['cluster-tickets', '--root', repoDir, '--input', ticketsPath, '--no-sqlite', '--toon'], 'toon', /clusters\[\d+\]\{/],
    ['support-engine correlate-repro --format=toon', SUPPORT_ENGINE_SCRIPT, ['correlate-repro', '--root', repoDir, '--log', logPath, '--src', 'src', '--no-rg', '--no-git', '--format=toon'], 'toon', /frames\[2\]\{/],
    ['support-engine loop-audit --format toon', SUPPORT_ENGINE_SCRIPT, ['loop-audit', '--root', repoDir, '--format', 'toon'], 'toon', /unclosedTickets\[2\]\{/],
    ['support-engine doctor --toon', SUPPORT_ENGINE_SCRIPT, ['doctor', '--root', repoDir, '--toon'], 'toon', /items\[\d+\]\{/],
  ];

  for (const [label, script, args, mode, pattern] of positiveCases) {
    const res = runCli(script, args, { cwd: repoDir, env });
    assert.equal(res.status, 0, `${label} failed (${res.status}): ${res.stderr || res.stdout}`);
    assert.ok(Buffer.byteLength(res.stdout, 'utf8') <= 8192, `${label} exceeded 8192B`);
    if (mode === 'json') {
      const parsed = JSON.parse(res.stdout.trim());
      assert.equal(parsed.ok, true, `${label} JSON ok must be true`);
    } else {
      assert.match(res.stdout, /^ok: true$/m, `${label} must emit ok: true in TOON`);
      assert.match(res.stdout, pattern, `${label} must emit collapsed TOON table header`);
    }
  }

  // Fail-closed negative cases: unknown --format & contradictory --json + --format toon / --toon
  const negativeCases = [
    ['ticket-cluster --format bogus', TICKET_CLUSTER_SCRIPT, ['--root', repoDir, '--input', ticketsPath, '--format', 'bogus']],
    ['ticket-cluster --json --toon', TICKET_CLUSTER_SCRIPT, ['--root', repoDir, '--input', ticketsPath, '--json', '--toon']],
    ['ticket-cluster --json --format toon', TICKET_CLUSTER_SCRIPT, ['--root', repoDir, '--input', ticketsPath, '--json', '--format', 'toon']],
    ['kb-drift --format yaml', KB_DRIFT_SCRIPT, ['--root', repoDir, '--format', 'yaml']],
    ['kb-drift --json --format=toon', KB_DRIFT_SCRIPT, ['--root', repoDir, '--json', '--format=toon']],
    ['repro-correlator --format csv', REPRO_SCRIPT, ['--root', repoDir, '--log', logPath, '--format', 'csv']],
    ['repro-correlator --json --toon', REPRO_SCRIPT, ['--root', repoDir, '--log', logPath, '--json', '--toon']],
    ['support-engine kb-drift --format bogus', SUPPORT_ENGINE_SCRIPT, ['kb-drift', '--root', repoDir, '--format', 'bogus']],
    ['support-engine cluster-tickets --json --format toon', SUPPORT_ENGINE_SCRIPT, ['cluster-tickets', '--root', repoDir, '--input', ticketsPath, '--json', '--format', 'toon']],
    ['support-engine correlate-repro --toon --format json', SUPPORT_ENGINE_SCRIPT, ['correlate-repro', '--root', repoDir, '--log', logPath, '--toon', '--format', 'json']],
    ['support-engine loop-audit --json --toon', SUPPORT_ENGINE_SCRIPT, ['loop-audit', '--root', repoDir, '--json', '--toon']],
    ['support-engine doctor --format=xml', SUPPORT_ENGINE_SCRIPT, ['doctor', '--root', repoDir, '--format=xml']],
  ];

  for (const [label, script, args] of negativeCases) {
    const res = runCli(script, args, { cwd: repoDir, env });
    assert.notEqual(res.status, 0, `${label} must exit non-zero fail-closed`);
    assert.match(res.stderr || res.stdout, /Invalid --format|Conflicting output format/i, `${label} must report format error`);
  }
});
