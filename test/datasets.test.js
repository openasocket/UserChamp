'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const DATASETS_SCRIPT = path.join(ROOT, 'engine', 'datasets.js');
const datasets = require('../engine/datasets');

function makeSandbox(t, prefix = 'userchamp-datasets-') {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => fs.rmSync(tmpRoot, { recursive: true, force: true }));

  const homeDir = path.join(tmpRoot, 'home');
  const crewDir = path.join(tmpRoot, 'crew-config');
  const tempDir = path.join(tmpRoot, 'tmp');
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

  return { tmpRoot, homeDir, crewDir, tempDir, env };
}

function runDatasetsCliProc(args, env) {
  return spawnSync(process.execPath, [DATASETS_SCRIPT, ...args], {
    env,
    encoding: 'utf8',
    timeout: 15000,
    shell: false,
  });
}

test('1. Offline sync into isolated CREW_CONFIG_DIR activates datasets/<id>/<version>/ + current.json and passes verifyDatasets', (t) => {
  const { crewDir, env } = makeSandbox(t, 'userchamp-ds-sync-');

  // Before sync: verifyDatasets falls back cleanly to local seeds, while requireSynced fails closed.
  const preVerify = datasets.verifyDatasets({ env });
  assert.equal(preVerify.ok, true);
  assert.equal(preVerify.verifiedCount, 3);
  for (const row of preVerify.results) {
    assert.equal(row.source, 'local-seed');
    assert.equal(row.status, 'seed-fallback-verified');
  }

  const preStrict = datasets.verifyDatasets({ env, requireSynced: true });
  assert.equal(preStrict.ok, false);
  assert.equal(preStrict.failedCount, 3);
  for (const row of preStrict.results) {
    assert.equal(row.errorCode, 'DATASET_NOT_SYNCED');
  }

  // Offline sync into isolated CREW_CONFIG_DIR.
  const syncRes = datasets.syncDatasets({ env });
  assert.equal(syncRes.ok, true);
  assert.equal(syncRes.syncedCount, 3);
  assert.equal(syncRes.failedCount, 0);
  assert.equal(syncRes.datasetsRoot, path.join(crewDir, 'datasets'));

  // Confirm on-disk layout matches `$CREW_CONFIG_DIR/datasets/<id>/<version>/<file>` + `current.json`.
  for (const id of datasets.SUPPORTED_DATASETS) {
    const entry = datasets.DATASET_CATALOG[id];
    const datasetDir = path.join(crewDir, 'datasets', id);
    const versionDir = path.join(datasetDir, entry.version);
    const bundlePath = path.join(versionDir, entry.file);
    const pointerPath = path.join(datasetDir, 'current.json');

    assert.equal(fs.lstatSync(bundlePath).isFile(), true, `Expected synced regular bundle at ${bundlePath}`);
    assert.equal(fs.lstatSync(pointerPath).isFile(), true, `Expected synced current.json at ${pointerPath}`);

    const rawBundle = fs.readFileSync(bundlePath);
    const actualSha = crypto.createHash('sha256').update(rawBundle).digest('hex');
    assert.equal(actualSha, entry.sha256, `Synced SHA-256 mismatch for ${id}`);

    const pointer = JSON.parse(fs.readFileSync(pointerPath, 'utf8'));
    assert.equal(pointer.id, id);
    assert.equal(pointer.version, entry.version);
    assert.equal(pointer.sha256, entry.sha256);
    assert.equal(pointer.relPath, `${entry.version}/${entry.file}`);
    assert.ok(Array.isArray(pointer.files) && pointer.files.length === 1);
  }

  // verifyDatasets with requireSynced passes all 3 synced bundles.
  const postVerify = datasets.verifyDatasets({ env, requireSynced: true });
  assert.equal(postVerify.ok, true);
  assert.equal(postVerify.verifiedCount, 3);
  assert.equal(postVerify.failedCount, 0);
  for (const row of postVerify.results) {
    assert.equal(row.source, 'synced');
    assert.equal(row.status, 'verified');
    assert.equal(row.sha256, datasets.DATASET_CATALOG[row.id].sha256);
  }

  // CLI verify --require-synced --json exits 0 and stays <= 8192 bytes.
  const cliVerify = runDatasetsCliProc(['verify', '--require-synced', '--json'], env);
  assert.equal(cliVerify.status, 0, cliVerify.stderr || cliVerify.stdout);
  assert.ok(Buffer.byteLength(cliVerify.stdout.trim(), 'utf8') <= datasets.MAX_QUERY_OUTPUT_BYTES);
  const cliParsed = JSON.parse(cliVerify.stdout.trim());
  assert.equal(cliParsed.ok, true);
  assert.equal(cliParsed.verifiedCount, 3);
});

test('2. Tampered dataset file or bad SHA-256 fails closed without replacing active current.json', (t) => {
  const { tmpRoot, crewDir, env } = makeSandbox(t, 'userchamp-ds-tamper-');

  // Establish a verified active sync first.
  const initialSync = datasets.syncDatasets({ env });
  assert.equal(initialSync.ok, true);

  const targetId = 'userchamp-error-codes';
  const entry = datasets.DATASET_CATALOG[targetId];
  const datasetDir = path.join(crewDir, 'datasets', targetId);
  const pointerPath = path.join(datasetDir, 'current.json');
  const bundlePath = path.join(datasetDir, entry.version, entry.file);
  const originalPointerBytes = fs.readFileSync(pointerPath, 'utf8');
  const originalBundleBytes = fs.readFileSync(bundlePath);

  // 2a. Attempt to sync a tampered local source file -> must fail closed and leave current.json untouched.
  const tamperedSrc = path.join(tmpRoot, 'tampered-error-codes.json');
  const tamperedContent = `${originalBundleBytes.toString('utf8').trimEnd()}\n `;
  fs.writeFileSync(tamperedSrc, tamperedContent, 'utf8');

  assert.throws(
    () => datasets.syncDataset(targetId, { env, sourceFile: tamperedSrc }),
    (err) => err && err.code === 'DATASET_SHA256_MISMATCH'
  );
  assert.equal(fs.readFileSync(pointerPath, 'utf8'), originalPointerBytes, 'Active current.json must not be replaced on tampered source');

  // 2b. Attempt to sync with a mismatched expectedSha256 -> must fail closed and leave current.json untouched.
  assert.throws(
    () => datasets.syncDataset(targetId, { env, expectedSha256: '0'.repeat(64) }),
    (err) => err && err.code === 'DATASET_SHA256_MISMATCH'
  );
  assert.equal(fs.readFileSync(pointerPath, 'utf8'), originalPointerBytes, 'Active current.json must not be replaced on bad expectedSha256');

  // 2c. Attempt to sync tampered content whose own SHA-256 is supplied as expectedSha256 (pinned catalog digest still blocks it).
  const tamperedSha = datasets.sha256Hex(tamperedContent);
  assert.throws(
    () => datasets.syncDataset(targetId, { env, sourceFile: tamperedSrc, expectedSha256: tamperedSha }),
    (err) => err && err.code === 'DATASET_SHA256_MISMATCH'
  );
  assert.equal(fs.readFileSync(pointerPath, 'utf8'), originalPointerBytes, 'Active current.json must remain intact after pinned digest rejection');

  // Active store must still verify cleanly after rejected sync attempts.
  assert.equal(datasets.verifyDatasets({ env, requireSynced: true }).ok, true);

  // 2d. Direct on-disk tamper of synced bundle -> verify, load, and query MUST fail closed (no silent seed fallback).
  fs.writeFileSync(bundlePath, tamperedContent, 'utf8');
  const verifyAfterTamper = datasets.verifyDatasets({ env, datasets: [targetId], requireSynced: true });
  assert.equal(verifyAfterTamper.ok, false);
  assert.equal(verifyAfterTamper.results[0].errorCode, 'DATASET_SHA256_MISMATCH');

  assert.throws(
    () => datasets.verifyDatasets({ env, datasets: [targetId], strict: true }),
    (err) => err && err.code === 'DATASET_SHA256_MISMATCH'
  );
  assert.throws(
    () => datasets.loadDataset(targetId, { env }),
    (err) => err && err.code === 'DATASET_SHA256_MISMATCH'
  );
  assert.throws(
    () => datasets.queryDataset(targetId, '429', { env }),
    (err) => err && err.code === 'DATASET_SHA256_MISMATCH'
  );

  // 2e. Path traversal in current.json fails closed.
  fs.writeFileSync(bundlePath, originalBundleBytes);
  const evilPointer = JSON.stringify({
    schemaVersion: 1,
    id: targetId,
    version: entry.version,
    files: [{ path: '../outside.json', sha256: entry.sha256 }],
  });
  fs.writeFileSync(pointerPath, evilPointer, 'utf8');
  assert.throws(
    () => datasets.loadDataset(targetId, { env }),
    (err) => err && err.code === 'DATASET_PATH_TRAVERSAL'
  );
});

test('3. Symlinked datasets/ directory, symlinked bundle file, and symlinked current.json are rejected before read or write', (t) => {
  // 3a. Symlinked `$CREW_CONFIG_DIR/datasets/` directory rejected before read or write.
  {
    const { tmpRoot, crewDir, env } = makeSandbox(t, 'userchamp-ds-symdir-');
    const outsideDir = path.join(tmpRoot, 'outside-target');
    fs.mkdirSync(outsideDir, { recursive: true });
    fs.symlinkSync(outsideDir, path.join(crewDir, 'datasets'));

    assert.throws(
      () => datasets.syncDatasets({ env }),
      (err) => err && err.code === 'DATASET_SYMLINK_REJECTED'
    );
    assert.deepEqual(fs.readdirSync(outsideDir), [], 'Symlinked datasets/ target must never be written to');

    const verifyReport = datasets.verifyDatasets({ env });
    assert.equal(verifyReport.ok, false);
    assert.equal(verifyReport.errors[0].code, 'DATASET_SYMLINK_REJECTED');

    assert.throws(
      () => datasets.verifyDatasets({ env, strict: true }),
      (err) => err && err.code === 'DATASET_SYMLINK_REJECTED'
    );
    assert.throws(
      () => datasets.queryDataset('userchamp-error-codes', '404', { env }),
      (err) => err && err.code === 'DATASET_SYMLINK_REJECTED'
    );
  }

  // 3b. Symlinked bundle file inside synced dataset rejected before read or write.
  {
    const { tmpRoot, crewDir, env } = makeSandbox(t, 'userchamp-ds-symfile-');
    assert.equal(datasets.syncDatasets({ env }).ok, true);

    const targetId = 'userchamp-support-taxonomy';
    const entry = datasets.DATASET_CATALOG[targetId];
    const bundlePath = path.join(crewDir, 'datasets', targetId, entry.version, entry.file);

    // Point bundle symlink at a decoy outside file (even one with valid seed bytes!).
    const decoyOutside = path.join(tmpRoot, 'decoy-taxonomy.json');
    fs.copyFileSync(path.join(datasets.DEFAULT_SEED_DIR, entry.file), decoyOutside);
    fs.unlinkSync(bundlePath);
    fs.symlinkSync(decoyOutside, bundlePath);

    const verifyRes = datasets.verifyDataset(targetId, { env });
    assert.equal(verifyRes.ok, false);
    assert.equal(verifyRes.errorCode, 'DATASET_SYMLINK_REJECTED');

    assert.throws(
      () => datasets.loadDataset(targetId, { env }),
      (err) => err && err.code === 'DATASET_SYMLINK_REJECTED'
    );
    assert.throws(
      () => datasets.queryDataset(targetId, 'breach', { env }),
      (err) => err && err.code === 'DATASET_SYMLINK_REJECTED'
    );
    assert.throws(
      () => datasets.syncDataset(targetId, { env }),
      (err) => err && err.code === 'DATASET_SYMLINK_REJECTED'
    );
  }

  // 3c. Symlinked current.json rejected before read or write without touching decoy.
  {
    const { tmpRoot, crewDir, env } = makeSandbox(t, 'userchamp-ds-symptr-');
    assert.equal(datasets.syncDatasets({ env }).ok, true);

    const targetId = 'userchamp-churn-checklists';
    const pointerPath = path.join(crewDir, 'datasets', targetId, 'current.json');
    const decoyPtr = path.join(tmpRoot, 'decoy-current.json');
    fs.writeFileSync(decoyPtr, '{"decoy":true}\n', 'utf8');
    fs.unlinkSync(pointerPath);
    fs.symlinkSync(decoyPtr, pointerPath);

    assert.throws(
      () => datasets.loadDataset(targetId, { env }),
      (err) => err && err.code === 'DATASET_SYMLINK_REJECTED'
    );
    assert.throws(
      () => datasets.syncDataset(targetId, { env }),
      (err) => err && err.code === 'DATASET_SYMLINK_REJECTED'
    );
    assert.equal(fs.readFileSync(decoyPtr, 'utf8'), '{"decoy":true}\n', 'Decoy pointer target must remain untouched');
  }

  // 3d. Symlinked seed directory rejected before read.
  {
    const { tmpRoot, env } = makeSandbox(t, 'userchamp-ds-symseed-');
    const symSeedDir = path.join(tmpRoot, 'sym-seeds');
    fs.symlinkSync(datasets.DEFAULT_SEED_DIR, symSeedDir);

    assert.throws(
      () => datasets.queryDataset('userchamp-error-codes', '500', { env, seedDir: symSeedDir }),
      (err) => err && err.code === 'DATASET_SYMLINK_REJECTED'
    );
  }
});

test('4. --enclave mode serves synced and local-seed queries with zero network I/O and blocks remote sources', (t) => {
  const { env } = makeSandbox(t, 'userchamp-ds-enclave-');

  // Static check: engine/datasets.js imports zero network modules and never calls fetch().
  const src = fs.readFileSync(DATASETS_SCRIPT, 'utf8');
  assert.equal(/require\(\s*['"](?:node:)?(?:http|https|net|tls|dgram|dns)['"]\s*\)/.test(src), false);
  assert.equal(/\bfetch\s*\(/.test(src), false);

  // Runtime guard: monkey-patch http/https/net/fetch to throw if any outbound I/O is attempted.
  const origHttpReq = http.request;
  const origHttpsReq = https.request;
  const origNetConnect = net.connect;
  const origFetch = globalThis.fetch;

  const failOnNetwork = () => {
    throw new Error('Unexpected outbound network I/O in --enclave mode');
  };
  http.request = failOnNetwork;
  https.request = failOnNetwork;
  net.connect = failOnNetwork;
  globalThis.fetch = failOnNetwork;
  t.after(() => {
    http.request = origHttpReq;
    https.request = origHttpsReq;
    net.connect = origNetConnect;
    globalThis.fetch = origFetch;
  });

  // 4a. Unsynced local-seed query in --enclave mode succeeds with zero network I/O.
  const seedQuery = datasets.queryDataset('userchamp-error-codes', '429', { env, enclave: true });
  assert.equal(seedQuery.ok, true);
  assert.equal(seedQuery.enclave, true);
  assert.equal(seedQuery.source, 'local-seed');
  assert.equal(seedQuery.matches[0].code, 'HTTP 429');

  // CLI local-seed query with --enclave flag.
  const cliSeed = runDatasetsCliProc(
    ['query', '--dataset', 'userchamp-error-codes', '--query', 'ENOENT', '--enclave', '--json'],
    env
  );
  assert.equal(cliSeed.status, 0, cliSeed.stderr || cliSeed.stdout);
  const cliSeedParsed = JSON.parse(cliSeed.stdout.trim());
  assert.equal(cliSeedParsed.ok, true);
  assert.equal(cliSeedParsed.enclave, true);
  assert.equal(cliSeedParsed.source, 'local-seed');
  assert.equal(cliSeedParsed.matches[0].code, 'ENOENT');

  // 4b. Sync in --enclave mode (also via CREW_ENCLAVE=1) and query synced bundle.
  const enclaveEnv = { ...env, CREW_ENCLAVE: '1' };
  const syncRes = datasets.syncDatasets({ env: enclaveEnv });
  assert.equal(syncRes.ok, true);
  assert.equal(syncRes.enclave, true);
  assert.equal(syncRes.syncedCount, 3);

  const syncedQuery = datasets.queryDataset('userchamp-support-taxonomy', 'breach', { env: enclaveEnv });
  assert.equal(syncedQuery.ok, true);
  assert.equal(syncedQuery.enclave, true);
  assert.equal(syncedQuery.source, 'synced');
  assert.equal(syncedQuery.matches[0].id, 'security-breach-or-leak');

  const cliSynced = runDatasetsCliProc(
    ['query', '--dataset', 'userchamp-churn-checklists', '--query', 'reopen', '--enclave', '--json'],
    env
  );
  assert.equal(cliSynced.status, 0, cliSynced.stderr || cliSynced.stdout);
  const cliSyncedParsed = JSON.parse(cliSynced.stdout.trim());
  assert.equal(cliSyncedParsed.ok, true);
  assert.equal(cliSyncedParsed.enclave, true);
  assert.equal(cliSyncedParsed.source, 'synced');
  assert.equal(cliSyncedParsed.matches[0].id, 'reopen-spike');

  // 4c. Remote URL sources are explicitly blocked in --enclave mode (and outside enclave).
  const unsyncedSandbox = makeSandbox(t, 'userchamp-ds-enclave-remote-');
  assert.throws(
    () => datasets.syncDataset('userchamp-error-codes', { env, enclave: true, remoteUrl: 'https://example.invalid/ds.json' }),
    (err) => err && err.code === 'DATASET_ENCLAVE_NETWORK_BLOCKED'
  );
  assert.throws(
    () => datasets.loadDataset('userchamp-error-codes', { env, enclave: true, sourceUrl: 'https://example.invalid/ds.json' }),
    (err) => err && err.code === 'DATASET_ENCLAVE_NETWORK_BLOCKED'
  );
  assert.throws(
    () => datasets.queryDataset('userchamp-error-codes', '500', { env: unsyncedSandbox.env, enclave: true, seedDir: 'https://example.invalid/seeds' }),
    (err) => err && err.code === 'DATASET_ENCLAVE_NETWORK_BLOCKED'
  );
  assert.throws(
    () => datasets.syncDataset('userchamp-error-codes', { env, enclave: false, sourceFile: 'https://example.invalid/ds.json' }),
    (err) => err && err.code === 'DATASET_NETWORK_DISABLED'
  );
});

test('5. queryDataset returns accurate matches for HTTP/OS error codes, taxonomy, and churn checklists while strictly honoring the 8192-byte JSON cap', (t) => {
  const { tmpRoot, env } = makeSandbox(t, 'userchamp-ds-query-');
  assert.equal(datasets.syncDatasets({ env }).ok, true);

  // 5a. Error codes accuracy across HTTP, POSIX, Node, and Windows families.
  const errorCases = [
    { query: '429', expectedCode: 'HTTP 429', expectedFamily: 'http', expectedSeverity: 'P1' },
    { query: '503', expectedCode: 'HTTP 503', expectedFamily: 'http', expectedSeverity: 'P0' },
    { query: 'ENOENT', expectedCode: 'ENOENT', expectedFamily: 'posix', expectedSeverity: 'P2' },
    { query: 'ELOOP', expectedCode: 'ELOOP', expectedFamily: 'posix', expectedSeverity: 'P1' },
    { query: 'CERT_HAS_EXPIRED', expectedCode: 'CERT_HAS_EXPIRED', expectedFamily: 'node', expectedSeverity: 'P0' },
    { query: 'ERROR_SHARING_VIOLATION', expectedCode: 'ERROR_SHARING_VIOLATION', expectedFamily: 'windows', expectedSeverity: 'P2' },
  ];
  for (const tc of errorCases) {
    const res = datasets.queryDataset('userchamp-error-codes', tc.query, { env });
    assert.equal(res.ok, true);
    assert.ok(res.matches.length >= 1, `Expected match for ${tc.query}`);
    assert.equal(res.matches[0].code, tc.expectedCode, `Top match mismatch for ${tc.query}`);
    assert.equal(res.matches[0].family, tc.expectedFamily);
    assert.equal(res.matches[0].severity, tc.expectedSeverity);
    assert.ok(Buffer.byteLength(JSON.stringify(res), 'utf8') <= datasets.MAX_QUERY_OUTPUT_BYTES);
  }

  // 5b. Support taxonomy accuracy (categories, severity tiers, trust ladder, Crew routing).
  const breachRes = datasets.queryDataset('userchamp-support-taxonomy', 'breach', { env });
  assert.equal(breachRes.matches[0].id, 'security-breach-or-leak');
  assert.equal(breachRes.matches[0].severity, 'P0');
  assert.equal(breachRes.matches[0].trustStep, 'draft_only');
  assert.equal(breachRes.matches[0].inboxKind, 'safe-gate');
  assert.ok(breachRes.matches[0].crewRoute.includes('PropellerHead'));
  assert.ok(breachRes.matches[0].crewRoute.includes('HeadHoncho'));

  const routeRes = datasets.queryDataset('userchamp-support-taxonomy', 'PropellerHead', { env });
  assert.ok(routeRes.matches.some((m) => m.recordType === 'crew-route' && m.id === 'PropellerHead'));

  // 5c. Churn checklists accuracy (weighted indicators + threshold rules + checklists).
  const reopenRes = datasets.queryDataset('userchamp-churn-checklists', 'reopen', { env });
  assert.equal(reopenRes.matches[0].id, 'reopen-spike');
  assert.equal(reopenRes.matches[0].weight, 25);
  assert.equal(reopenRes.matches[0].inboxKind, 'churn-risk');
  assert.ok(reopenRes.thresholds && reopenRes.thresholds.breakerRules.reopenRateThreshold === 0.25);

  const billingRes = datasets.queryDataset('userchamp-churn-checklists', 'billing lockout', { env });
  assert.equal(billingRes.matches[0].id, 'billing-lockout');
  assert.equal(billingRes.matches[0].weight, 30);

  // 5d. Strict 8192-byte JSON cap under broad max-limit queries + long query strings across all 3 datasets.
  for (const id of datasets.SUPPORTED_DATASETS) {
    const broad = datasets.queryDataset(id, '', { env, limit: 50 });
    const broadBytes = Buffer.byteLength(JSON.stringify(broad), 'utf8');
    assert.ok(
      broadBytes <= datasets.MAX_QUERY_OUTPUT_BYTES,
      `${id} broad query exceeded 8192B cap: ${broadBytes}B`
    );
    assert.ok(broad.returnedCount > 0, `${id} broad query should return at least 1 match`);

    const longQuery = `429 ${'padding '.repeat(300)}`;
    const echoed = datasets.queryDataset(id, longQuery, { env, limit: 50 });
    assert.ok(
      Buffer.byteLength(JSON.stringify(echoed), 'utf8') <= datasets.MAX_QUERY_OUTPUT_BYTES,
      `${id} long query exceeded 8192B cap`
    );
    assert.ok(echoed.query.length <= 256, 'Echoed query string must be bounded');
  }

  // Explicitly verify truncation triggers on userchamp-error-codes (46 entries > 8192B) while --out gets full payload.
  const outPath = path.join(tmpRoot, 'full-error-codes.json');
  const fullWithOut = datasets.queryDataset('userchamp-error-codes', '', {
    env,
    limit: 50,
    out: outPath,
  });
  const compactBytes = Buffer.byteLength(JSON.stringify(fullWithOut), 'utf8');
  assert.ok(compactBytes <= datasets.MAX_QUERY_OUTPUT_BYTES, `Compact JSON exceeded 8192B: ${compactBytes}B`);
  assert.equal(fullWithOut.truncated, true, 'All 46 error codes exceed 8 KiB so compact output must truncate');
  assert.ok(fullWithOut.returnedCount < fullWithOut.totalMatches);
  assert.equal(fullWithOut.fullOutputPath, path.resolve(outPath));

  const fullExport = JSON.parse(fs.readFileSync(outPath, 'utf8'));
  assert.equal(fullExport.truncated, false);
  assert.equal(fullExport.returnedCount, fullExport.totalMatches);
  assert.equal(fullExport.matches.length, fullExport.totalMatches);
  assert.ok(fullExport.matches.length >= 40);

  // Tight custom maxBytes cap (1024B) is also honored strictly.
  const tight = datasets.queryDataset('userchamp-error-codes', '', { env, limit: 50, maxBytes: 1024 });
  assert.ok(Buffer.byteLength(JSON.stringify(tight), 'utf8') <= 1024);
  assert.equal(tight.truncated, true);

  // Verify zero inline dataset files leaked into skills/, agents/, rules/, or AGENTS.md.
  for (const dir of ['skills', 'agents', 'rules']) {
    const absDir = path.join(ROOT, dir);
    if (!fs.existsSync(absDir)) continue;
    const entries = fs.readdirSync(absDir, { recursive: true });
    for (const rel of entries) {
      assert.equal(
        String(rel).includes('dataset-seeds') || String(rel).endsWith('error-codes.json'),
        false,
        `Dataset bundle must not live inside ${dir}/${rel}`
      );
    }
  }
});
