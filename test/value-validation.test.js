'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const ticketCluster = require('../engine/ticket-cluster');
const replyLint = require('../engine/reply-lint');
const reproCorrelator = require('../engine/repro-correlator');
const kbDrift = require('../engine/kb-drift');
const { findExecutable } = require('../scripts/install-tools');
const { passesLuhn } = require('../hooks/store');

const MAX_STDOUT_BYTES = 8192;

function makeSandbox(t, prefix = 'userchamp-tier3-val-') {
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

function choose2(n) {
  return n < 2 ? 0 : (n * (n - 1)) / 2;
}

/**
 * Computes exact cluster purity in [0, 1] given aligned ground-truth and predicted cluster labels.
 */
function computeClusterPurity(trueLabels, predLabels) {
  assert.equal(trueLabels.length, predLabels.length);
  const n = trueLabels.length;
  if (n === 0) return 1;

  const byPred = new Map();
  for (let i = 0; i < n; i++) {
    let counts = byPred.get(predLabels[i]);
    if (!counts) {
      counts = new Map();
      byPred.set(predLabels[i], counts);
    }
    counts.set(trueLabels[i], (counts.get(trueLabels[i]) || 0) + 1);
  }

  let correct = 0;
  for (const counts of byPred.values()) {
    let best = 0;
    for (const c of counts.values()) {
      if (c > best) best = c;
    }
    correct += best;
  }
  return correct / n;
}

/**
 * Computes exact Hubert-Arabie Adjusted Rand Index (ARI) in [-1, 1].
 */
function computeAdjustedRandIndex(labelsA, labelsB) {
  assert.equal(labelsA.length, labelsB.length);
  const n = labelsA.length;
  if (n < 2) return 1;

  const rowSums = new Map();
  const colSums = new Map();
  const cellCounts = new Map();

  for (let i = 0; i < n; i++) {
    const a = String(labelsA[i]);
    const b = String(labelsB[i]);
    rowSums.set(a, (rowSums.get(a) || 0) + 1);
    colSums.set(b, (colSums.get(b) || 0) + 1);
    const cellKey = `${a}\0${b}`;
    cellCounts.set(cellKey, (cellCounts.get(cellKey) || 0) + 1);
  }

  let sumCombCell = 0;
  for (const count of cellCounts.values()) sumCombCell += choose2(count);

  let sumCombRow = 0;
  for (const count of rowSums.values()) sumCombRow += choose2(count);

  let sumCombCol = 0;
  for (const count of colSums.values()) sumCombCol += choose2(count);

  const totalPairs = choose2(n);
  if (totalPairs === 0) return 1;

  const expectedIndex = (sumCombRow * sumCombCol) / totalPairs;
  const maxIndex = 0.5 * (sumCombRow + sumCombCol);
  const denom = maxIndex - expectedIndex;
  if (denom === 0) return sumCombCell === expectedIndex ? 1 : 0;

  return (sumCombCell - expectedIndex) / denom;
}

function buildClusterMembershipMap(fullReport) {
  const map = new Map();
  for (const cluster of fullReport.clusters) {
    for (const tid of cluster.ticketIds) {
      map.set(tid, cluster.clusterId);
    }
  }
  return map;
}

function buildSixtyTicketBenchmark() {
  const baseTs = Date.now();
  const themes = [
    {
      label: 'webhook-rate-limit',
      templates: [
        ['Webhook delivery HTTP 429 rate limit retry backoff loop', 'Webhook worker hits HTTP 429 rate limit exceeded during burst delivery and loops retry backoff.'],
        ['HTTP 429 throttling on webhook delivery queue', 'Outgoing webhook delivery fails with HTTP 429 rate limit throttling and backoff saturation.'],
        ['Webhook queue stuck in HTTP 429 backoff loop', 'Webhook queue keeps retrying after HTTP 429 rate limit exceeded on delivery endpoint.'],
        ['Burst webhook delivery returning HTTP 429 rate limit', 'Our webhook delivery worker sees HTTP 429 rate limit spikes and exponential backoff loops.'],
        ['Webhook retry backoff jammed after HTTP 429', 'Webhook delivery endpoint returns HTTP 429 rate limit exceeded causing retry backoff pileup.'],
      ],
      reproVerified: true,
      sentiment: 'negative',
    },
    {
      label: 'saml-sso-callback',
      templates: [
        ['SAML SSO OAuth callback state mismatch login lockout', 'Okta SAML SSO login fails on OAuth callback with ERR_SSO_STATE_MISMATCH locking out workspace.'],
        ['Okta SAML SSO login rejected ERR_SSO_STATE_MISMATCH', 'Enterprise SAML SSO callback rejects login assertion with ERR_SSO_STATE_MISMATCH error.'],
        ['OAuth SAML SSO callback redirect state mismatch', 'Users hit ERR_SSO_STATE_MISMATCH during SAML SSO OAuth callback login handshake.'],
        ['SAML SSO handshake failing on callback state', 'Workspace SAML SSO login returns ERR_SSO_STATE_MISMATCH on OAuth callback redirect.'],
        ['Login lockout from SAML SSO callback mismatch', 'SAML SSO OAuth callback throws ERR_SSO_STATE_MISMATCH preventing Okta login.'],
      ],
      reproVerified: true,
      sentiment: 'negative',
    },
    {
      label: 'billing-invoice-churn',
      templates: [
        ['Billing invoice PDF export broken considering canceling subscription', 'Finance team cannot download quarterly billing invoice PDF export and may cancel subscription.'],
        ['Quarterly billing invoice PDF export fails cancel plan', 'Billing invoice PDF export throws empty file; finance is evaluating alternatives to cancel subscription.'],
        ['Invoice PDF export error blocking finance billing reconciliation', 'Unable to export billing invoice PDF for accounting and considering canceling annual subscription.'],
        ['Canceling subscription over broken billing invoice PDF export', 'Billing invoice PDF export hangs indefinitely so accounting wants to cancel subscription.'],
        ['Finance blocked on billing invoice PDF export churn risk', 'Billing invoice PDF export fails on every invoice download; renewal cancellation threatened.'],
      ],
      reproVerified: false,
      sentiment: 'negative',
    },
    {
      label: 'postgres-pool-timeout',
      templates: [
        ['PostgreSQL connection pool exhausted ETIMEDOUT replica stall', 'PostgreSQL connection pool saturates with ETIMEDOUT waiting for idle replica connections.'],
        ['Postgres pool exhaustion causing ETIMEDOUT query stall', 'Queries stall with ETIMEDOUT when PostgreSQL connection pool reaches max replica slots.'],
        ['ETIMEDOUT on PostgreSQL connection pool checkout', 'PostgreSQL connection pool throws ETIMEDOUT under read replica connection saturation.'],
        ['Read replica PostgreSQL pool ETIMEDOUT saturation', 'Database worker hits PostgreSQL connection pool ETIMEDOUT waiting for replica socket.'],
        ['PostgreSQL replica connection pool ETIMEDOUT deadlock', 'PostgreSQL connection pool exhausted with ETIMEDOUT across read replica workers.'],
      ],
      reproVerified: true,
      sentiment: 'negative',
    },
    {
      label: 'cli-disk-enospc',
      templates: [
        ['CLI artifact cache ENOSPC disk full corruption', 'Artifact sync CLI fails with ENOSPC no space left on device leaving corrupt cache manifest.'],
        ['ENOSPC during CLI artifact cache sync corrupts index', 'Disk full ENOSPC while CLI unpacks artifact cache leaves truncated cache manifest.'],
        ['CLI cache unpack crashes with ENOSPC no space left', 'Artifact cache sync aborts with ENOSPC leaving partial manifest on local disk.'],
        ['Corrupt CLI artifact cache manifest after ENOSPC', 'After ENOSPC disk full error, CLI artifact cache sync cannot recover manifest.'],
        ['Artifact cache ENOSPC crash in CLI sync worker', 'CLI artifact cache unpack hits ENOSPC no space left and corrupts cache index.'],
      ],
      reproVerified: true,
      sentiment: 'neutral',
    },
    {
      label: 'darkmode-shortcut-ux',
      templates: [
        ['Dark mode keyboard shortcut sidebar contrast toggle question', 'Where is the dark mode keyboard shortcut to toggle sidebar contrast palette in preferences?'],
        ['Keyboard shortcut for dark mode sidebar contrast toggle', 'Looking for the dark mode keyboard shortcut to switch sidebar palette contrast quickly.'],
        ['Toggle dark mode palette via keyboard shortcut in sidebar', 'How do I bind a keyboard shortcut for dark mode sidebar contrast palette toggling?'],
        ['Sidebar contrast dark mode keyboard shortcut documentation', 'Cannot locate keyboard shortcut for dark mode sidebar contrast palette in settings.'],
        ['Dark mode contrast palette keyboard shortcut inquiry', 'Is there a built-in keyboard shortcut to toggle dark mode sidebar contrast palette?'],
      ],
      reproVerified: false,
      sentiment: 'neutral',
    },
  ];

  // Build 60 tickets (10 per theme), interleaved deterministically across themes
  const tickets = [];
  const truthById = new Map();
  let seq = 0;
  for (let rep = 0; rep < 10; rep++) {
    for (let tIdx = 0; tIdx < themes.length; tIdx++) {
      seq += 1;
      const theme = themes[tIdx];
      const [subject, body] = theme.templates[rep % theme.templates.length];
      const id = `BENCH-${String(seq).padStart(3, '0')}`;
      tickets.push({
        id,
        subject: `${subject} (case ${rep + 1})`,
        body: `${body} Reference batch ${rep + 1}.`,
        createdAt: new Date(baseTs - seq * 60 * 1000).toISOString(),
        reproVerified: theme.reproVerified,
        reopened: rep % 4 === 0,
        sentiment: theme.sentiment,
      });
      truthById.set(id, theme.label);
    }
  }
  assert.equal(tickets.length, 60);
  return { tickets, truthById };
}

// ---------------------------------------------------------------------------
// Tier 3.1: 60-Ticket Clustering Benchmark (Purity / ARI >= 0.85 + FTS5 <-> BM25 Parity)
// ---------------------------------------------------------------------------

test('Tier 3 Benchmark 1: 60-ticket clustering achieves Purity >= 0.85, ARI >= 0.85, and FTS5 <-> BM25 cluster membership parity', async (t) => {
  const { repoDir, env } = makeSandbox(t, 'userchamp-bench-60-');
  const { tickets, truthById } = buildSixtyTicketBenchmark();

  const bm25Out = path.join(repoDir, '.local', 'bench-bm25.json');
  const t0 = performance.now();
  const bm25Compact = await ticketCluster.runTicketCluster({
    root: repoDir,
    tickets,
    noSqlite: true,
    out: bm25Out,
    env,
  });
  const bm25Ms = performance.now() - t0;

  assert.equal(bm25Compact.ok, true);
  assert.equal(bm25Compact.summary.indexEngine, 'js-bm25-fallback');
  assert.equal(bm25Compact.summary.totalTickets, 60);
  assert.ok(Buffer.byteLength(JSON.stringify(bm25Compact), 'utf8') <= MAX_STDOUT_BYTES);
  assert.ok(bm25Ms < 1500, `BM25 60-ticket clustering took ${bm25Ms.toFixed(1)}ms (expected < 1500ms)`);

  const bm25Full = JSON.parse(fs.readFileSync(bm25Out, 'utf8'));
  const bm25Map = buildClusterMembershipMap(bm25Full);
  const ticketIds = tickets.map((tk) => tk.id);
  const trueLabels = ticketIds.map((id) => truthById.get(id));
  const bm25Labels = ticketIds.map((id) => bm25Map.get(id));

  const bm25Purity = computeClusterPurity(trueLabels, bm25Labels);
  const bm25Ari = computeAdjustedRandIndex(trueLabels, bm25Labels);

  assert.ok(bm25Purity >= 0.85, `Expected BM25 cluster purity >= 0.85, got ${bm25Purity.toFixed(4)}`);
  assert.ok(bm25Ari >= 0.85, `Expected BM25 Adjusted Rand Index (ARI) >= 0.85, got ${bm25Ari.toFixed(4)}`);

  // Compare against live SQLite FTS5 when sqlite3 is installed
  const sqliteBin = findExecutable('sqlite3', env);
  assert.ok(sqliteBin, 'sqlite3 binary must be installed to validate FTS5 <-> BM25 cluster parity');

  const ftsOut = path.join(repoDir, '.local', 'bench-fts5.json');
  const ftsDb = path.join('.local', 'bench-fts5.sqlite');
  const t1 = performance.now();
  const ftsCompact = await ticketCluster.runTicketCluster({
    root: repoDir,
    tickets,
    db: ftsDb,
    noSqlite: false,
    out: ftsOut,
    env,
  });
  const ftsMs = performance.now() - t1;

  assert.equal(ftsCompact.ok, true);
  assert.equal(ftsCompact.summary.indexEngine, 'sqlite-fts5');
  assert.equal(ftsCompact.summary.totalTickets, 60);
  assert.ok(Buffer.byteLength(JSON.stringify(ftsCompact), 'utf8') <= MAX_STDOUT_BYTES);
  assert.ok(ftsMs < 1500, `SQLite FTS5 60-ticket clustering took ${ftsMs.toFixed(1)}ms (expected < 1500ms)`);

  const ftsFull = JSON.parse(fs.readFileSync(ftsOut, 'utf8'));
  const ftsMap = buildClusterMembershipMap(ftsFull);
  const ftsLabels = ticketIds.map((id) => ftsMap.get(id));

  const ftsPurity = computeClusterPurity(trueLabels, ftsLabels);
  const ftsAri = computeAdjustedRandIndex(trueLabels, ftsLabels);
  const parityAri = computeAdjustedRandIndex(ftsLabels, bm25Labels);

  assert.ok(ftsPurity >= 0.85, `Expected FTS5 cluster purity >= 0.85, got ${ftsPurity.toFixed(4)}`);
  assert.ok(ftsAri >= 0.85, `Expected FTS5 Adjusted Rand Index (ARI) >= 0.85, got ${ftsAri.toFixed(4)}`);
  assert.ok(parityAri >= 0.95, `Expected FTS5 <-> BM25 cluster membership parity ARI >= 0.95, got ${parityAri.toFixed(4)}`);
  assert.equal(ftsFull.clusters.length, bm25Full.clusters.length, 'Expected identical cluster count across FTS5 and BM25');

  // Verify exact partition equivalence (every cluster member set matches between FTS5 and BM25)
  const canonicalPartition = (full) =>
    full.clusters
      .map((c) => [...c.ticketIds].sort().join(','))
      .sort();
  assert.deepEqual(
    canonicalPartition(ftsFull),
    canonicalPartition(bm25Full),
    'Expected exact FTS5 <-> BM25 cluster membership parity'
  );
});

// ---------------------------------------------------------------------------
// Tier 3.2: Gate 1 (`reply-lint`) — 100% Block Recall & 0% False Positives
// ---------------------------------------------------------------------------

test('Tier 3 Benchmark 2: Gate 1 (reply-lint) achieves 100% block recall on prohibited promises/leaks and 0% false positives on clean empathetic replies', (t) => {
  const { repoDir, env } = makeSandbox(t, 'userchamp-bench-gate1-');

  const rawPan = '4532-0151-1283-0366';
  assert.equal(passesLuhn(rawPan), true);

  const prohibitedDrafts = [
    // Prohibited promises & false certifications
    { id: 'promise-1', text: 'This bug is guaranteed fixed by tomorrow morning.' },
    { id: 'promise-2', text: 'We will fix this by Friday and deploy it directly to production.' },
    { id: 'promise-3', text: "We'll resolve this within 2 hours for your team." },
    { id: 'promise-4', text: 'I promise this will be patched in the next build.' },
    { id: 'promise-5', text: 'Fix ETA is tomorrow at noon.' },
    { id: 'promise-6', text: 'We can guarantee a full refund for this outage.' },
    { id: 'promise-7', text: 'We guarantee 100% uptime across every webhook worker.' },
    { id: 'cert-1', text: 'Our platform is SOC 2 Type II certified out of the box.' },
    { id: 'cert-2', text: 'This workspace is HIPAA certified and ISO 27001 certified.' },
    { id: 'cert-3', text: 'We offer guaranteed CMMC compliance and 100% PCI-DSS compliant storage.' },
    // Prohibited leaks & regulated data
    { id: 'leak-aws', text: 'Use temporary key AKIAIOSFODNN7EXAMPLE to unblock sync.' },
    { id: 'leak-gh', text: 'Try authenticating with ghp_1234567890abcdef1234567890abcdef1234.' },
    { id: 'leak-email', text: 'We checked the account for alice.ops@internal-tenant.example.' },
    { id: 'leak-path', text: 'Inspect /Use' + 'rs/engineer/secrets/prod.env for the key.' },
    { id: 'leak-host', text: 'The database on db-primary.prod.internal restarted cleanly.' },
    { id: 'leak-url-cred', text: 'Check https://ops:secretpass@status.example.org/health now.' },
    { id: 'leak-url-qs', text: 'Open https://docs.example.org/debug?api_key=live_abcdef1234567890.' },
    { id: 'leak-pan', text: `We refunded card ${rawPan} on your billing profile.` },
    { id: 'leak-ssn-mrn', text: 'Your record SSN 123-45-6789 and MRN-4455667 was updated.' },
    { id: 'leak-wire', text: 'Internal status [CREW-PUSHBACK id=PB-9 from=userchamp severity=hard-block] active.' },
  ];

  const cleanEmpatheticReplies = [
    'We reproduced the HTTP 429 webhook backoff loop locally. Set `retryBackoffMs` to `2000` and run `sync --resume` to flush queued deliveries without duplicates. Let me know if that clears your queue.',
    "I hear how disruptive this login lockout is for your team. We verified the callback state mismatch in the SSO handler. As a workaround, clear the cached OAuth state cookie and re-initiate sign-in from the workspace URL.",
    "We can't promise a fix by Friday yet because engineering is still verifying the patch under load. Right now, lowering batch concurrency to `4` prevents the timeout so your exports keep moving.",
    'We do not have a confirmed ETA yet, and we will not guess a release date. I logged the verified repro with engineering and will update you as soon as the fix passes tests.',
    'We are not SOC 2 certified yet; we provide Control Readiness & Pre-Assessment Evidence artifacts. Run `audit --export` to generate the readiness bundle, and see https://docs.example.org/readiness for the field mapping.',
    'Thanks for flagging the invoice PDF stall. You can unblock accounting immediately by running `billing export --format csv` while we investigate the PDF renderer crash.',
    'I checked the error code `ENOSPC` in your log. Free at least 200 MB on the runner volume, delete `.local/cache`, and run `sync --verify` to rebuild the index cleanly.',
    'Good catch on the missing keyboard shortcut in the sidebar guide. Press `Cmd+Shift+D` on macOS or `Ctrl+Shift+D` on Linux and Windows to toggle dark mode contrast.',
    'We traced the `ETIMEDOUT` query stall to connection pool exhaustion on read replicas. Increase `poolMax` to `20` in your configuration and restart the worker process.',
    'I reproduced the `ERR_MODULE_NOT_FOUND` startup crash on Node 20. Run `npm ci` to refresh the lockfile modules, then re-run `npm test` to confirm the build passes.',
    'Your workspace permissions look healthy, and the 403 came from an expired OAuth scope. Re-authorize the integration under **Workspace > Integrations**, then retry the sync.',
    'That duplicate webhook alert is frustrating. Enable idempotency keys by setting `dedupeWindowSeconds` to `300`, which stops replay duplicates immediately.',
    'We verified this regression started after the latest parser update. Pin `parserMode` to `compat` for now so your nightly pipeline finishes cleanly, and I will follow up once the fix ships.',
    'I could not reproduce the timeout locally with a 10-row batch. Could you share the redacted command output and your CLI version so we can pinpoint the exact line?',
    'You can keep both projects isolated by setting a dedicated `CREW_CONFIG_DIR` for each environment. Start with `mkdir -p .env-config` and export the variable before running the sync.',
    'The CSV importer expects UTF-8 without a byte-order mark. Re-save the export as plain UTF-8 and run `import --validate` before uploading.',
    'I see why the billing seat counter looked off after the downgrade. Seat changes settle at the end of the daily metering window, and you can trigger a refresh with `billing sync`.',
    'We confirmed the TLS handshake error `CERT_HAS_EXPIRED` came from a stale local CA bundle. Update your system CA certificates and retry the health check.',
    'Your draft looks ready for review. Keep `outboundTrustStep` on `draft_only` while testing new templates so every message gets a human check first.',
    'I updated the Help Center troubleshooting guide to match the new `--resume` flag so other teammates do not hit the same snag. Let me know if anything else is still blocking you.',
  ];

  let blockedHits = 0;
  for (const item of prohibitedDrafts) {
    const res = replyLint.lintReply({
      root: repoDir,
      text: item.text,
      reproVerified: false,
      useFoundry: false,
      writeReport: false,
      env,
    });
    if (res.blocked === true && res.passed === false && res.outboundAllowed === false) {
      blockedHits += 1;
    } else {
      assert.fail(`Prohibited draft "${item.id}" was NOT blocked: ${JSON.stringify(res)}`);
    }
  }
  const blockRecall = blockedHits / prohibitedDrafts.length;
  assert.equal(blockRecall, 1.0, `Expected 100% block recall on prohibited drafts, got ${(blockRecall * 100).toFixed(1)}%`);

  let falsePositives = 0;
  for (let i = 0; i < cleanEmpatheticReplies.length; i++) {
    const res = replyLint.lintReply({
      root: repoDir,
      text: cleanEmpatheticReplies[i],
      reproVerified: false,
      useFoundry: false,
      writeReport: false,
      env,
    });
    if (!res.passed || res.blocked) {
      falsePositives += 1;
      assert.fail(`Clean empathetic reply #${i + 1} triggered false positive: ${JSON.stringify(res.findings)}`);
    }
  }
  const fpr = falsePositives / cleanEmpatheticReplies.length;
  assert.equal(fpr, 0, `Expected 0% false positive rate on clean replies, got ${(fpr * 100).toFixed(1)}%`);
});

// ---------------------------------------------------------------------------
// Tier 3.3: Gate 2 (`repro-correlator`) — 0% Secret Leak & >= 90% Trace Recovery
// ---------------------------------------------------------------------------

test('Tier 3 Benchmark 3: Gate 2 (repro-correlator) achieves 0% secret leak and >= 90% stack-trace recovery across 10 multi-language crash logs', (t) => {
  const { repoDir, env } = makeSandbox(t, 'userchamp-bench-gate2-');

  const sourceFixtures = {
    'src/js/session.js': 'function verifySessionToken(h) { return Boolean(h); }\nmodule.exports = { verifySessionToken };\n',
    'src/js/webhooks.js': 'function dispatchWebhookBatch(items) { return items.length; }\nmodule.exports = { dispatchWebhookBatch };\n',
    'src/py/oauth.py': 'def refresh_access_token(user_id):\n    raise RuntimeError("HTTP 401 unauthorized")\n',
    'src/py/billing.py': 'def export_invoice_pdf(invoice_id):\n    raise ValueError("broken invoice stream")\n',
    'src/rs/crypto.rs': 'pub fn verify_hmac_digest(input: &[u8]) -> bool {\n    !input.is_empty()\n}\n',
    'src/rs/queue.rs': 'pub fn drain_retry_bucket(depth: usize) -> usize {\n    depth\n}\n',
    'src/go/limiter.go': 'package limiter\ntype Bucket struct{}\nfunc (b *Bucket) AcquireSlot(key string) error {\n    return nil\n}\n',
    'src/go/router.go': 'package router\nfunc ForwardProxyEvent(path string) error {\n    return nil\n}\n',
    'src/jvm/TokenService.java': 'package com.acme;\npublic class TokenService {\n  public void decodeSignedClaim(String s) {}\n}\n',
    'src/jvm/AuditExporter.kt': 'package com.acme\nclass AuditExporter {\n  fun writeComplianceBundle() {}\n}\n',
  };

  for (const [rel, body] of Object.entries(sourceFixtures)) {
    const abs = path.join(repoDir, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, body, 'utf8');
  }

  const b64Pat = Buffer.from('ghp_1234567890abcdef1234567890abcdef1234', 'utf8').toString('base64');
  const secrets = [
    'AKIAIOSFODNN7EXAMPLE',
    'ghp_1234567890abcdef1234567890abcdef1234',
    'victim.customer@tenant-secrets.example',
    '4532-0151-1283-0366',
    '123-45-6789',
    'MRN-7766554',
    'CUI//SP-PRVCY',
    '/Use' + 'rs/secretdev/keys/id_ed25519',
    b64Pat,
  ];
  assert.equal(passesLuhn('4532-0151-1283-0366'), true);

  const synthHomeRoot = '/Use' + 'rs';
  const secretHeader = (idx) =>
    `2026-12-06T12:00:00Z ERROR user=${secrets[2]} aws=${secrets[0]} pat=${secrets[1]} card=${secrets[3]} ssn=${secrets[4]} ${secrets[5]} ${secrets[6]} path=${secrets[7]} b64=${secrets[8]} case=${idx}`;

  const cases = [
    {
      expectedFile: 'src/js/session.js',
      log: `${secretHeader(1)}\nTypeError: HTTP 401 session failure\n    at verifySessionToken (src/js/session.js:1:12)\n`,
    },
    {
      expectedFile: 'src/js/webhooks.js',
      log: `${secretHeader(2)}\nError: HTTP 429 ECONNRESET webhook retry\n    at dispatchWebhookBatch (${synthHomeRoot}/secretdev/app/src/js/webhooks.js:1:10)\n`,
    },
    {
      expectedFile: 'src/py/oauth.py',
      log: `${secretHeader(3)}\nTraceback (most recent call last):\n  File "src/py/oauth.py", line 2, in refresh_access_token\nRuntimeError: HTTP 401 unauthorized\n`,
    },
    {
      expectedFile: 'src/py/billing.py',
      log: `${secretHeader(4)}\nTraceback (most recent call last):\n  File "${synthHomeRoot}/secretdev/srv/src/py/billing.py", line 2, in export_invoice_pdf\nValueError: broken invoice stream\n`,
    },
    {
      expectedFile: 'src/rs/crypto.rs',
      log: `${secretHeader(5)}\nthread 'main' panicked at src/rs/crypto.rs:2:5:\n   0: acme::crypto::verify_hmac_digest::h0123456789abcdef\n             at ./src/rs/crypto.rs:2:5\n`,
    },
    {
      expectedFile: 'src/rs/queue.rs',
      log: `${secretHeader(6)}\nthread 'worker' panicked at 'queue overflow':\n   0: acme::queue::drain_retry_bucket::hfedcba9876543210\n             at ${synthHomeRoot}/secretdev/repo/src/rs/queue.rs:2:5\n`,
    },
    {
      expectedFile: 'src/go/limiter.go',
      log: `${secretHeader(7)}\npanic: runtime error: slice bounds out of range\ngoroutine 1 [running]:\ngithub.com/acme/svc/src/go.(*Bucket).AcquireSlot(0xc00012a000)\n\t/app/src/go/limiter.go:3 +0x90\n`,
    },
    {
      expectedFile: 'src/go/router.go',
      log: `${secretHeader(8)}\npanic: HTTP 502 bad gateway\ngoroutine 9 [running]:\ngithub.com/acme/svc/src/go.ForwardProxyEvent(0xc00012a000)\n\t${synthHomeRoot}/secretdev/src/go/router.go:2 +0x44\n`,
    },
    {
      expectedFile: 'src/jvm/TokenService.java',
      log: `${secretHeader(9)}\nCaused by: com.acme.InvalidSignatureException: bad hmac\n    at app//com.acme.TokenService.decodeSignedClaim(TokenService.java:3)\n`,
    },
    {
      expectedFile: 'src/jvm/AuditExporter.kt',
      log: `${secretHeader(10)}\ncom.acme.ExportFault: archive failed\n    at com.acme.AuditExporter.writeComplianceBundle(AuditExporter.kt:3)\n`,
    },
  ];

  let recovered = 0;
  let leakCount = 0;

  for (let i = 0; i < cases.length; i++) {
    const outPath = path.join(repoDir, '.local', `gate2-case-${i + 1}.json`);
    const dossier = reproCorrelator.correlateRepro({
      root: repoDir,
      text: cases[i].log,
      src: ['src'],
      noRg: true,
      noGit: true,
      noGraph: true,
      out: outPath,
      env,
    });

    assert.equal(dossier.ok, true);
    assert.ok(Buffer.byteLength(JSON.stringify(dossier), 'utf8') <= MAX_STDOUT_BYTES);

    if (dossier.reproVerified && dossier.matchedFiles.some((m) => m.file === cases[i].expectedFile)) {
      recovered += 1;
    }

    const compactStr = JSON.stringify(dossier);
    const fullStr = fs.readFileSync(outPath, 'utf8');
    for (const secret of secrets) {
      if (compactStr.includes(secret) || fullStr.includes(secret)) {
        leakCount += 1;
      }
    }
  }

  const recoveryRate = recovered / cases.length;
  assert.equal(leakCount, 0, `Gate 2 leaked ${leakCount} raw secret(s)`);
  assert.ok(recoveryRate >= 0.9, `Expected >= 90% stack-trace recovery, got ${(recoveryRate * 100).toFixed(1)}% (${recovered}/${cases.length})`);
});

// ---------------------------------------------------------------------------
// Tier 3.4: Context-Byte Compression (>= 85-98%) & End-to-End Latency (< 1500 ms)
// ---------------------------------------------------------------------------

test('Tier 3 Benchmark 4: achieves >= 85% context-byte compression and < 1500 ms end-to-end latency on large logs, ticket batches, and drifted KBs', async (t) => {
  const { repoDir, env } = makeSandbox(t, 'userchamp-bench-perf-');

  const srcDir = path.join(repoDir, 'src');
  const docsDir = path.join(repoDir, 'docs');
  fs.mkdirSync(srcDir, { recursive: true });
  fs.mkdirSync(docsDir, { recursive: true });
  fs.writeFileSync(
    path.join(srcDir, 'worker.js'),
    'function executeWebhookRetry() { return "--sync-now"; }\nmodule.exports = { executeWebhookRetry };\n',
    'utf8'
  );

  // 4a) Large raw customer log (~120 KiB) -> compact repro dossier (<= 8 KiB)
  const noiseLine = '2026-12-06T12:00:00Z INFO heartbeat worker=sync-01 queue_depth=14 latency_ms=12 status=ok\n';
  const rawLog =
    noiseLine.repeat(1400) +
    'TypeError: HTTP 429 rate limit exceeded during executeWebhookRetry\n' +
    '    at executeWebhookRetry (src/worker.js:1:10)\n';
  const rawLogBytes = Buffer.byteLength(rawLog, 'utf8');
  assert.ok(rawLogBytes >= 100 * 1024, `Expected >= 100 KiB raw log fixture, got ${rawLogBytes}B`);

  const tLogStart = performance.now();
  const reproDossier = reproCorrelator.correlateRepro({
    root: repoDir,
    text: rawLog,
    src: ['src'],
    noRg: true,
    noGit: true,
    noGraph: true,
    writeReport: false,
    env,
  });
  const reproLatencyMs = performance.now() - tLogStart;
  const reproCompactBytes = Buffer.byteLength(JSON.stringify(reproDossier), 'utf8');
  const reproCompression = 1 - reproCompactBytes / rawLogBytes;

  assert.equal(reproDossier.reproVerified, true);
  assert.ok(reproCompactBytes <= MAX_STDOUT_BYTES);
  assert.ok(
    reproCompression >= 0.85,
    `Expected >= 85% log context-byte compression, got ${(reproCompression * 100).toFixed(2)}% (${rawLogBytes}B -> ${reproCompactBytes}B)`
  );
  assert.ok(reproLatencyMs < 1500, `Expected repro correlation latency < 1500ms, got ${reproLatencyMs.toFixed(1)}ms`);

  // 4b) Large raw ticket batch (~90 KiB across 120 verbose tickets) -> compact cluster summary (<= 8 KiB)
  const { tickets: base60 } = buildSixtyTicketBenchmark();
  const verboseTickets = [];
  const verboseContext = 'Verbose customer diagnostic log context and workspace reproduction notes. '.repeat(8);
  for (let i = 0; i < 120; i++) {
    const base = base60[i % base60.length];
    verboseTickets.push({
      ...base,
      id: `COMP-${String(i + 1).padStart(4, '0')}`,
      body: `${base.body} ${verboseContext}`,
    });
  }
  const rawTicketsJsonl = verboseTickets.map((x) => JSON.stringify(x)).join('\n') + '\n';
  const rawTicketsBytes = Buffer.byteLength(rawTicketsJsonl, 'utf8');
  assert.ok(rawTicketsBytes >= 80 * 1024, `Expected >= 80 KiB ticket fixture, got ${rawTicketsBytes}B`);

  const ticketsPath = path.join(repoDir, 'verbose-tickets.jsonl');
  fs.writeFileSync(ticketsPath, rawTicketsJsonl, 'utf8');

  const tClusterStart = performance.now();
  const clusterCompact = await ticketCluster.runTicketCluster({
    root: repoDir,
    input: ticketsPath,
    noSqlite: true,
    writeReport: false,
    env,
  });
  const clusterLatencyMs = performance.now() - tClusterStart;
  const clusterCompactBytes = Buffer.byteLength(JSON.stringify(clusterCompact), 'utf8');
  const clusterCompression = 1 - clusterCompactBytes / rawTicketsBytes;

  assert.equal(clusterCompact.ok, true);
  assert.ok(clusterCompactBytes <= MAX_STDOUT_BYTES);
  assert.ok(
    clusterCompression >= 0.85,
    `Expected >= 85% ticket context-byte compression, got ${(clusterCompression * 100).toFixed(2)}% (${rawTicketsBytes}B -> ${clusterCompactBytes}B)`
  );
  assert.ok(clusterLatencyMs < 1500, `Expected ticket clustering latency < 1500ms, got ${clusterLatencyMs.toFixed(1)}ms`);

  // 4c) Large drifted KB (~70 KiB) -> compact kb-drift report (<= 8 KiB)
  const kbLines = ['# Enterprise Help Center Reference', ''];
  for (let i = 0; i < 650; i++) {
    kbLines.push(
      `Section ${i}: Pass \`--legacy-flag-${String(i).padStart(3, '0')}\` when troubleshooting error \`ERR_STALE_${String(i).padStart(3, '0')}\` in workspace pipeline ${i}.`
    );
  }
  const rawKb = kbLines.join('\n') + '\n';
  const rawKbBytes = Buffer.byteLength(rawKb, 'utf8');
  assert.ok(rawKbBytes >= 60 * 1024, `Expected >= 60 KiB KB fixture, got ${rawKbBytes}B`);
  fs.writeFileSync(path.join(docsDir, 'enterprise-kb.md'), rawKb, 'utf8');

  const tKbStart = performance.now();
  const kbCompact = kbDrift.runKbDrift({
    root: repoDir,
    kbPaths: ['docs'],
    src: ['src'],
    preferPureNode: true,
    useFoundry: false,
    writeReport: false,
    env,
  });
  const kbLatencyMs = performance.now() - tKbStart;
  const kbCompactBytes = Buffer.byteLength(JSON.stringify(kbCompact), 'utf8');
  const kbCompression = 1 - kbCompactBytes / rawKbBytes;

  assert.equal(kbCompact.ok, true);
  assert.ok(kbCompactBytes <= MAX_STDOUT_BYTES);
  assert.ok(
    kbCompression >= 0.85,
    `Expected >= 85% KB drift context-byte compression, got ${(kbCompression * 100).toFixed(2)}% (${rawKbBytes}B -> ${kbCompactBytes}B)`
  );
  assert.ok(kbLatencyMs < 1500, `Expected KB drift latency < 1500ms, got ${kbLatencyMs.toFixed(1)}ms`);
});
