#!/usr/bin/env node
'use strict';
// UserChamp Enclave-Safe Offline Dataset Store & Query API (`engine/datasets.js`).
//
// Manages SHA-256-verified offline support datasets stored under
// `$CREW_CONFIG_DIR/datasets/<id>/<version>/` with a `current.json` pointer
// (matching Crew's `crew datasets` layout), with graceful fallback to verified
// local seed bundles in `engine/dataset-seeds/` when unsynced.
//
// Security & context-budget invariants:
//   - Zero external runtime dependencies (Node >= 18) and zero outbound network I/O.
//   - `--enclave` / `CREW_ENCLAVE=1` explicitly blocks any remote source and serves
//     strictly from verified local files.
//   - Rejects symlinks and path escapes fail-closed via `lib/fs-safe.js` (`O_NOFOLLOW`,
//     `assertPathWithinRoot`, `assertNoSymlinksInAncestors`, `assertNoSymlinksInTree`,
//     `readRegularFileBounded`, `writeFileAtomicSafe`).
//   - Verifies SHA-256 digests (`crypto.timingSafeEqual`) before reading or activating
//     `current.json`; tampered files fail closed without replacing active `current.json`.
//   - `queryDataset()` and CLI `--json` outputs are strictly capped at <= 8192 UTF-8 bytes
//     (full untruncated query output is written only when `--out` is explicitly provided).

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const {
  assertNoSymlinksInAncestors,
  assertNoSymlinksInTree,
  assertNotSymlinkIfExists,
  assertPathWithinRoot,
  isPlainObject,
  parseJsonPlainObject,
  readRegularFileBounded,
  writeFileAtomicSafe,
} = require('../lib/fs-safe');
const { crewConfigDir } = require('../hooks/lib');

const MAX_QUERY_OUTPUT_BYTES = 8192;
const MIN_QUERY_OUTPUT_BYTES = 512;
const MAX_DATASET_FILE_BYTES = 4 * 1024 * 1024; // 4 MiB
const MAX_POINTER_BYTES = 64 * 1024;            // 64 KiB
const DEFAULT_QUERY_LIMIT = 8;
const MAX_QUERY_LIMIT = 50;
const MAX_QUERY_ECHO_CHARS = 256;

const SHA256_HEX_RE = /^[a-f0-9]{64}$/i;
const DATASET_ID_RE = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;
const VERSION_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const REMOTE_URL_RE = /^[a-z][a-z0-9+.-]*:\/\//i;

const DEFAULT_SEED_DIR = path.join(__dirname, 'dataset-seeds');

const DATASET_CATALOG = Object.freeze({
  'userchamp-support-taxonomy': Object.freeze({
    id: 'userchamp-support-taxonomy',
    version: '1.0.0',
    file: 'userchamp-support-taxonomy.json',
    sha256: '7c371600353774833299eea9f033e7e603f96cbe101f44fa68ef79e3cfcc0bb0',
    description:
      'Anonymized support categories, severity tiers (P0-P3), trust-ladder mappings, and Crew routing targets',
    anonymized: true,
    piiFree: true,
  }),
  'userchamp-churn-checklists': Object.freeze({
    id: 'userchamp-churn-checklists',
    version: '1.0.0',
    file: 'userchamp-churn-checklists.json',
    sha256: 'b5af963700bfe117d1b783783a37b67dfaeb412016a054f7629a5e21d7aed891',
    description:
      'Weighted churn-signal indicators (reopen spikes, billing/auth lockouts, workflow regression, migration friction, competitor mentions, SLA misses) and threshold rules',
    anonymized: true,
    piiFree: true,
  }),
  'userchamp-error-codes': Object.freeze({
    id: 'userchamp-error-codes',
    version: '1.0.0',
    file: 'userchamp-error-codes.json',
    sha256: '5546f237eee1cbfc43c6aa5991dccf13cbc0e2ad4b216fce9fa4073cbcbb02f5',
    description:
      'Compact lookup table of HTTP status codes, POSIX errno codes, and Windows/Node error codes with deterministic triage hints',
    anonymized: true,
    piiFree: true,
  }),
});

const SUPPORTED_DATASETS = Object.freeze(Object.keys(DATASET_CATALOG));

function makeDatasetError(code, message) {
  const err = new Error(message);
  err.code = code;
  return err;
}

function wrapFsError(err, defaultCode = 'DATASET_FS_ERROR') {
  if (err && typeof err.code === 'string' && err.code.startsWith('DATASET_')) {
    return err;
  }
  const msg = String((err && err.message) || err || 'Filesystem safety error');
  if (/symlink|ELOOP/i.test(msg) || (err && err.code === 'ELOOP')) {
    return makeDatasetError('DATASET_SYMLINK_REJECTED', msg);
  }
  if (/escapes root|traversal/i.test(msg)) {
    return makeDatasetError('DATASET_PATH_TRAVERSAL', msg);
  }
  if (/oversized|EFBIG/i.test(msg) || (err && err.code === 'EFBIG')) {
    return makeDatasetError('DATASET_TOO_LARGE', msg);
  }
  if (/non-regular|directory/i.test(msg)) {
    return makeDatasetError('DATASET_INVALID_FILE', msg);
  }
  return makeDatasetError(defaultCode, msg);
}

function sha256Hex(bufferOrString) {
  return crypto.createHash('sha256').update(bufferOrString).digest('hex');
}

function timingSafeHexEqual(actualHex, expectedHex) {
  const a = String(actualHex || '').trim().toLowerCase();
  const b = String(expectedHex || '').trim().toLowerCase();
  if (!SHA256_HEX_RE.test(a) || !SHA256_HEX_RE.test(b)) return false;
  return crypto.timingSafeEqual(Buffer.from(a, 'hex'), Buffer.from(b, 'hex'));
}

function isEnclaveMode(options = {}, env = process.env) {
  if (options && typeof options.enclave === 'boolean') {
    return options.enclave;
  }
  const targetEnv = (options && options.env) || env || process.env;
  const raw = String((targetEnv && targetEnv.CREW_ENCLAVE) || '').trim().toLowerCase();
  return raw === '1' || raw === 'true' || raw === 'yes';
}

function assertNoRemoteSource(source, enclave) {
  if (typeof source !== 'string' || !source.trim()) return;
  const trimmed = source.trim();
  if (REMOTE_URL_RE.test(trimmed)) {
    if (enclave) {
      throw makeDatasetError(
        'DATASET_ENCLAVE_NETWORK_BLOCKED',
        `Enclave mode forbids outbound network dataset source: ${trimmed.slice(0, 80)}`
      );
    }
    throw makeDatasetError(
      'DATASET_NETWORK_DISABLED',
      `Offline dataset store does not perform outbound network I/O: ${trimmed.slice(0, 80)}`
    );
  }
}

function assertValidDatasetId(id) {
  if (typeof id !== 'string' || !DATASET_ID_RE.test(id) || !Object.prototype.hasOwnProperty.call(DATASET_CATALOG, id)) {
    throw makeDatasetError(
      'DATASET_UNKNOWN_ID',
      `Unknown dataset ID "${String(id || '')}". Supported datasets: ${SUPPORTED_DATASETS.join(', ')}`
    );
  }
  return DATASET_CATALOG[id];
}

function assertSafeRelativePath(relPath, label = 'dataset path') {
  if (typeof relPath !== 'string') {
    throw makeDatasetError('DATASET_PATH_TRAVERSAL', `Invalid ${label}: expected string`);
  }
  const trimmed = relPath.trim();
  if (!trimmed || trimmed.includes('\0') || trimmed.length > 512) {
    throw makeDatasetError('DATASET_PATH_TRAVERSAL', `Invalid ${label}: empty, oversized, or NUL-bearing path`);
  }
  if (/^[A-Za-z]:/.test(trimmed) || trimmed.startsWith('/') || trimmed.startsWith('\\') || REMOTE_URL_RE.test(trimmed)) {
    throw makeDatasetError('DATASET_PATH_TRAVERSAL', `Refusing absolute or URL ${label}`);
  }
  const normalized = trimmed.replace(/\\/g, '/').replace(/^\.\//, '');
  const segments = normalized.split('/');
  if (segments.some((seg) => !seg || seg === '.' || seg === '..')) {
    throw makeDatasetError('DATASET_PATH_TRAVERSAL', `Refusing path traversal in ${label}`);
  }
  return segments.join('/');
}

function normalizeDatasetList(datasetsOption) {
  if (datasetsOption === undefined || datasetsOption === null || datasetsOption === '') {
    return [...SUPPORTED_DATASETS];
  }
  const rawList = Array.isArray(datasetsOption)
    ? datasetsOption
    : String(datasetsOption)
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
  if (rawList.length === 0) {
    throw makeDatasetError('DATASET_UNKNOWN_ID', 'Dataset list must not be empty');
  }
  const seen = new Set();
  const out = [];
  for (const id of rawList) {
    assertValidDatasetId(id);
    if (!seen.has(id)) {
      seen.add(id);
      out.push(id);
    }
  }
  return out;
}

/**
 * Resolves `$CREW_CONFIG_DIR/datasets` and verifies neither `$CREW_CONFIG_DIR`
 * nor `datasets/` nor any ancestor is a symlink (fail-closed).
 */
function resolveDatasetsRoot(options = {}) {
  const env = (options && options.env) || process.env;
  const rawConfigDir =
    options && typeof options.crewConfigDir === 'string' && options.crewConfigDir.trim()
      ? options.crewConfigDir.trim()
      : crewConfigDir(env);
  if (!rawConfigDir || rawConfigDir.includes('\0')) {
    throw makeDatasetError('DATASET_INVALID_ROOT', 'Invalid CREW_CONFIG_DIR');
  }
  const configDir = path.resolve(rawConfigDir);
  const datasetsRoot = path.join(configDir, 'datasets');

  try {
    assertNoSymlinksInAncestors(configDir);
    const cfgStat = assertNotSymlinkIfExists(configDir, 'CREW_CONFIG_DIR');
    if (cfgStat && !cfgStat.isDirectory()) {
      throw makeDatasetError('DATASET_INVALID_ROOT', 'CREW_CONFIG_DIR exists but is not a directory');
    }
    assertNoSymlinksInAncestors(datasetsRoot);
    const rootStat = assertNotSymlinkIfExists(datasetsRoot, 'datasets directory');
    if (rootStat && !rootStat.isDirectory()) {
      throw makeDatasetError('DATASET_INVALID_ROOT', 'Datasets root exists but is not a directory');
    }
    return {
      configDir,
      datasetsRoot,
      exists: Boolean(rootStat),
    };
  } catch (err) {
    throw wrapFsError(err, 'DATASET_SYMLINK_REJECTED');
  }
}

/**
 * Resolves the local seed bundle directory and verifies it is symlink-free.
 */
function resolveSeedDir(options = {}) {
  const enclave = isEnclaveMode(options, options.env);
  if (options && typeof options.seedDir === 'string') {
    assertNoRemoteSource(options.seedDir, enclave);
  }
  const rawDir =
    options && typeof options.seedDir === 'string' && options.seedDir.trim()
      ? options.seedDir.trim()
      : DEFAULT_SEED_DIR;
  if (rawDir.includes('\0')) {
    throw makeDatasetError('DATASET_INVALID_SEED_DIR', 'Invalid seed directory');
  }
  const seedDir = path.resolve(rawDir);
  try {
    assertNoSymlinksInAncestors(seedDir);
    const st = assertNotSymlinkIfExists(seedDir, 'dataset seeds directory');
    if (!st || !st.isDirectory()) {
      throw makeDatasetError('DATASET_INVALID_SEED_DIR', `Dataset seeds directory unavailable: ${seedDir}`);
    }
    return seedDir;
  } catch (err) {
    throw wrapFsError(err, 'DATASET_SYMLINK_REJECTED');
  }
}

/**
 * Reads a regular file contained within `rootDir` using `O_NOFOLLOW` + bounded read,
 * and verifies its SHA-256 digest with `crypto.timingSafeEqual`.
 */
function readAndVerifyRegularFile(rootDir, relPath, expectedSha256, options = {}) {
  const label = options.label || 'dataset file';
  const maxBytes =
    typeof options.maxBytes === 'number' && options.maxBytes > 0
      ? options.maxBytes
      : MAX_DATASET_FILE_BYTES;

  if (!SHA256_HEX_RE.test(String(expectedSha256 || '').trim())) {
    throw makeDatasetError('DATASET_INVALID_CHECKSUM', `Missing or malformed expected SHA-256 for ${label}`);
  }

  const safeRel = assertSafeRelativePath(relPath, label);
  let targetPath;
  try {
    targetPath = assertPathWithinRoot(rootDir, safeRel, label);
    const st = assertNotSymlinkIfExists(targetPath, label);
    if (!st) {
      throw makeDatasetError('DATASET_FILE_MISSING', `Missing ${label}: ${safeRel}`);
    }
    if (!st.isFile()) {
      throw makeDatasetError('DATASET_INVALID_FILE', `Refusing non-regular ${label}: ${safeRel}`);
    }
  } catch (err) {
    throw wrapFsError(err, 'DATASET_SYMLINK_REJECTED');
  }

  let buffer;
  try {
    buffer = readRegularFileBounded(targetPath, {
      encoding: null,
      maxBytes,
      baseDir: rootDir,
      label,
    });
  } catch (err) {
    throw wrapFsError(err, 'DATASET_READ_ERROR');
  }

  const actualSha256 = sha256Hex(buffer);
  if (!timingSafeHexEqual(actualSha256, expectedSha256)) {
    throw makeDatasetError(
      'DATASET_SHA256_MISMATCH',
      `SHA-256 mismatch for ${label} (${safeRel}): expected ${String(expectedSha256).toLowerCase()}, got ${actualSha256}`
    );
  }

  return {
    absPath: targetPath,
    relPath: safeRel,
    bytes: buffer.length,
    sha256: actualSha256,
    buffer,
  };
}

function extractPointerFiles(pointer, version, catalogEntry) {
  const entries = [];
  const normalizeEntryPath = (rawPath) => {
    const safe = assertSafeRelativePath(rawPath, 'pointer file path');
    if (safe === version || safe.startsWith(`${version}/`)) {
      return safe;
    }
    return `${version}/${safe}`;
  };

  if (Array.isArray(pointer.files) && pointer.files.length > 0) {
    for (const item of pointer.files) {
      if (!isPlainObject(item)) {
        throw makeDatasetError('DATASET_INVALID_MANIFEST', 'current.json files entries must be objects');
      }
      const p = item.path || item.relPath || item.file;
      const sha = item.sha256;
      entries.push({
        relPath: normalizeEntryPath(p),
        sha256: String(sha || '').trim().toLowerCase(),
      });
    }
  } else if (isPlainObject(pointer.files) && Object.keys(pointer.files).length > 0) {
    for (const [k, v] of Object.entries(pointer.files)) {
      if (typeof v === 'string') {
        entries.push({
          relPath: normalizeEntryPath(k),
          sha256: v.trim().toLowerCase(),
        });
      } else if (isPlainObject(v)) {
        const p = v.path || v.relPath || v.file || k;
        entries.push({
          relPath: normalizeEntryPath(p),
          sha256: String(v.sha256 || '').trim().toLowerCase(),
        });
      } else {
        throw makeDatasetError('DATASET_INVALID_MANIFEST', 'Invalid current.json files map entry');
      }
    }
  } else if (pointer.relPath || pointer.path || pointer.file) {
    const p = pointer.relPath || pointer.path || pointer.file;
    entries.push({
      relPath: normalizeEntryPath(p),
      sha256: String(pointer.sha256 || '').trim().toLowerCase(),
    });
  } else if (catalogEntry && catalogEntry.file && pointer.sha256) {
    entries.push({
      relPath: `${version}/${catalogEntry.file}`,
      sha256: String(pointer.sha256).trim().toLowerCase(),
    });
  }

  if (entries.length === 0) {
    throw makeDatasetError('DATASET_INVALID_MANIFEST', 'current.json declares no bundle files');
  }
  return entries;
}

/**
 * Inspects a synced dataset under `$CREW_CONFIG_DIR/datasets/<id>/`.
 * Returns `{ synced: false }` if unsynced, or verified dataset payload if synced.
 * Throws fail-closed on symlink traversal, corrupt `current.json`, or SHA-256 mismatch.
 */
function inspectSyncedDataset(id, options = {}) {
  const catalogEntry = assertValidDatasetId(id);
  const { datasetsRoot, exists } = resolveDatasetsRoot(options);
  if (!exists) {
    return {
      synced: false,
      status: 'unsynced',
      id,
      datasetsRoot,
    };
  }

  let datasetDir;
  let datasetDirStat;
  try {
    datasetDir = assertPathWithinRoot(datasetsRoot, id, `dataset directory (${id})`);
    datasetDirStat = assertNotSymlinkIfExists(datasetDir, `dataset directory (${id})`);
  } catch (err) {
    throw wrapFsError(err, 'DATASET_SYMLINK_REJECTED');
  }

  if (!datasetDirStat) {
    return {
      synced: false,
      status: 'unsynced',
      id,
      datasetsRoot,
      datasetDir,
    };
  }
  if (!datasetDirStat.isDirectory()) {
    throw makeDatasetError('DATASET_INVALID_DIR', `Dataset path is not a directory: ${id}`);
  }

  // Reject any symlinks anywhere inside the dataset directory tree before reading.
  try {
    assertNoSymlinksInTree(datasetDir, `dataset directory (${id})`);
  } catch (err) {
    throw wrapFsError(err, 'DATASET_SYMLINK_REJECTED');
  }

  let pointerPath;
  let pointerStat;
  try {
    pointerPath = assertPathWithinRoot(datasetDir, 'current.json', `dataset pointer (${id})`);
    pointerStat = assertNotSymlinkIfExists(pointerPath, `dataset pointer (${id})`);
  } catch (err) {
    throw wrapFsError(err, 'DATASET_SYMLINK_REJECTED');
  }

  if (!pointerStat) {
    return {
      synced: false,
      status: 'unsynced',
      id,
      datasetsRoot,
      datasetDir,
    };
  }

  let rawPointer;
  try {
    rawPointer = readRegularFileBounded(pointerPath, {
      encoding: 'utf8',
      maxBytes: MAX_POINTER_BYTES,
      baseDir: datasetDir,
      label: `dataset pointer (${id})`,
    });
  } catch (err) {
    throw wrapFsError(err, 'DATASET_READ_ERROR');
  }

  let pointer;
  try {
    pointer = parseJsonPlainObject(rawPointer, `dataset pointer (${id})`);
  } catch (err) {
    throw makeDatasetError('DATASET_INVALID_MANIFEST', err.message);
  }

  if (pointer.id !== undefined && pointer.id !== id) {
    throw makeDatasetError(
      'DATASET_INVALID_MANIFEST',
      `Pointer id mismatch for ${id}: found "${String(pointer.id)}"`
    );
  }

  const version = typeof pointer.version === 'string' ? pointer.version.trim() : '';
  if (!VERSION_RE.test(version)) {
    throw makeDatasetError('DATASET_INVALID_MANIFEST', `Invalid or missing version in current.json for ${id}`);
  }

  let versionDir;
  try {
    versionDir = assertPathWithinRoot(datasetDir, version, `dataset version directory (${id}@${version})`);
    const vStat = assertNotSymlinkIfExists(versionDir, `dataset version directory (${id}@${version})`);
    if (!vStat || !vStat.isDirectory()) {
      throw makeDatasetError('DATASET_FILE_MISSING', `Missing dataset version directory: ${id}/${version}`);
    }
  } catch (err) {
    throw wrapFsError(err, 'DATASET_SYMLINK_REJECTED');
  }

  const fileEntries = extractPointerFiles(pointer, version, catalogEntry);
  const verifiedFiles = [];
  for (const entry of fileEntries) {
    // Ensure file stays within BOTH datasetDir and versionDir.
    const withinVersionRel = entry.relPath.slice(version.length + 1);
    if (!withinVersionRel) {
      throw makeDatasetError('DATASET_PATH_TRAVERSAL', `Bundle file must live inside version directory ${version}/`);
    }
    try {
      assertPathWithinRoot(versionDir, withinVersionRel, `dataset bundle (${id})`);
    } catch (err) {
      throw wrapFsError(err, 'DATASET_PATH_TRAVERSAL');
    }
    const verified = readAndVerifyRegularFile(datasetDir, entry.relPath, entry.sha256, {
      maxBytes: MAX_DATASET_FILE_BYTES,
      label: `dataset bundle (${id})`,
    });
    verifiedFiles.push(verified);
  }

  const primary = verifiedFiles[0];
  if (
    options.allowUnpinned !== true &&
    catalogEntry.sha256 &&
    version === catalogEntry.version &&
    !timingSafeHexEqual(primary.sha256, catalogEntry.sha256)
  ) {
    throw makeDatasetError(
      'DATASET_SHA256_MISMATCH',
      `Pinned catalog SHA-256 mismatch for ${id}@${version}: expected ${catalogEntry.sha256}, got ${primary.sha256}`
    );
  }

  let data;
  try {
    data = parseJsonPlainObject(primary.buffer.toString('utf8'), `dataset bundle (${id})`);
  } catch (err) {
    throw makeDatasetError('DATASET_INVALID_JSON', err.message);
  }
  if (data.id !== undefined && data.id !== id) {
    throw makeDatasetError(
      'DATASET_INVALID_JSON',
      `Dataset bundle id mismatch for ${id}: found "${String(data.id)}"`
    );
  }

  return {
    synced: true,
    status: 'verified',
    source: 'synced',
    id,
    version,
    sha256: primary.sha256,
    bytes: primary.bytes,
    datasetsRoot,
    datasetDir,
    pointerPath,
    bundlePath: primary.absPath,
    data,
  };
}

/**
 * Loads and verifies a local seed bundle under `engine/dataset-seeds/` (fallback when unsynced).
 */
function loadVerifiedSeed(id, options = {}) {
  const catalogEntry = assertValidDatasetId(id);
  const seedDir = resolveSeedDir(options);
  const expectedSha = options.expectedSha256 || catalogEntry.sha256;

  const verified = readAndVerifyRegularFile(seedDir, catalogEntry.file, expectedSha, {
    maxBytes: MAX_DATASET_FILE_BYTES,
    label: `local seed (${id})`,
  });

  let data;
  try {
    data = parseJsonPlainObject(verified.buffer.toString('utf8'), `local seed (${id})`);
  } catch (err) {
    throw makeDatasetError('DATASET_INVALID_JSON', err.message);
  }
  if (data.id !== undefined && data.id !== id) {
    throw makeDatasetError(
      'DATASET_INVALID_JSON',
      `Local seed id mismatch for ${id}: found "${String(data.id)}"`
    );
  }

  return {
    synced: false,
    status: 'seed-fallback',
    source: 'local-seed',
    id,
    version: catalogEntry.version,
    sha256: verified.sha256,
    bytes: verified.bytes,
    bundlePath: verified.absPath,
    data,
  };
}

/**
 * Loads a verified dataset from `$CREW_CONFIG_DIR/datasets/<id>/`, falling back
 * to the verified local seed bundle ONLY when the dataset has not been synced yet.
 * Fails closed on any tamper, symlink, path escape, or remote URL request.
 */
function loadDataset(id, options = {}) {
  assertValidDatasetId(id);
  const enclave = isEnclaveMode(options, options.env);
  assertNoRemoteSource(options.remoteUrl || options.sourceUrl || options.source, enclave);

  const synced = inspectSyncedDataset(id, options);
  if (synced.synced) {
    return { ...synced, enclave };
  }
  if (options.allowSeedFallback === false) {
    throw makeDatasetError('DATASET_NOT_SYNCED', `Dataset "${id}" is not synced in ${synced.datasetsRoot}`);
  }
  const seed = loadVerifiedSeed(id, options);
  return { ...seed, enclave };
}

/**
 * Atomically syncs one dataset from verified local seed (or local `sourceFile`) into
 * `$CREW_CONFIG_DIR/datasets/<id>/<version>/<file>` and activates `current.json` ONLY
 * after SHA-256 and JSON verification succeed. Never replaces an active `current.json`
 * on failure.
 */
function syncDataset(id, options = {}) {
  const catalogEntry = assertValidDatasetId(id);
  const enclave = isEnclaveMode(options, options.env);
  assertNoRemoteSource(options.remoteUrl || options.sourceUrl || options.sourceFile, enclave);

  // 1. Validate datasetsRoot has no symlinks BEFORE reading or writing.
  const { datasetsRoot } = resolveDatasetsRoot(options);

  // 2. Read & verify candidate source bundle BEFORE mutating destination or current.json.
  const expectedSha =
    typeof options.expectedSha256 === 'string' && options.expectedSha256.trim()
      ? options.expectedSha256.trim().toLowerCase()
      : catalogEntry.sha256;

  if (!SHA256_HEX_RE.test(expectedSha)) {
    throw makeDatasetError('DATASET_INVALID_CHECKSUM', `Malformed expected SHA-256 for ${id}`);
  }

  let candidate;
  if (typeof options.sourceFile === 'string' && options.sourceFile.trim()) {
    const srcAbs = path.resolve(options.sourceFile.trim());
    const srcDir = path.dirname(srcAbs);
    const srcBase = path.basename(srcAbs);
    try {
      assertNoSymlinksInAncestors(srcAbs);
    } catch (err) {
      throw wrapFsError(err, 'DATASET_SYMLINK_REJECTED');
    }
    candidate = readAndVerifyRegularFile(srcDir, srcBase, expectedSha, {
      maxBytes: MAX_DATASET_FILE_BYTES,
      label: `source bundle (${id})`,
    });
  } else {
    const seedDir = resolveSeedDir(options);
    candidate = readAndVerifyRegularFile(seedDir, catalogEntry.file, expectedSha, {
      maxBytes: MAX_DATASET_FILE_BYTES,
      label: `seed bundle (${id})`,
    });
  }

  // Enforce pinned catalog digest unless caller explicitly opted into unpinned version.
  let parsed;
  try {
    parsed = parseJsonPlainObject(candidate.buffer.toString('utf8'), `dataset bundle (${id})`);
  } catch (err) {
    throw makeDatasetError('DATASET_INVALID_JSON', err.message);
  }
  if (parsed.id !== undefined && parsed.id !== id) {
    throw makeDatasetError(
      'DATASET_INVALID_JSON',
      `Source bundle id mismatch for ${id}: found "${String(parsed.id)}"`
    );
  }

  const version =
    typeof options.version === 'string' && VERSION_RE.test(options.version.trim())
      ? options.version.trim()
      : typeof parsed.version === 'string' && VERSION_RE.test(parsed.version.trim())
      ? parsed.version.trim()
      : catalogEntry.version;

  if (
    options.allowUnpinned !== true &&
    version === catalogEntry.version &&
    !timingSafeHexEqual(candidate.sha256, catalogEntry.sha256)
  ) {
    throw makeDatasetError(
      'DATASET_SHA256_MISMATCH',
      `Pinned catalog SHA-256 mismatch for ${id}@${version}: expected ${catalogEntry.sha256}, got ${candidate.sha256}`
    );
  }

  // 3. Validate destination paths are strictly contained and symlink-free.
  let datasetDir;
  let versionDir;
  let bundlePath;
  let pointerPath;
  const bundleRelInDataset = `${version}/${catalogEntry.file}`;
  try {
    datasetDir = assertPathWithinRoot(datasetsRoot, id, `dataset directory (${id})`);
    const existingDatasetStat = assertNotSymlinkIfExists(datasetDir, `dataset directory (${id})`);
    if (existingDatasetStat) {
      if (!existingDatasetStat.isDirectory()) {
        throw makeDatasetError('DATASET_INVALID_DIR', `Dataset path exists and is not a directory: ${id}`);
      }
      assertNoSymlinksInTree(datasetDir, `dataset directory (${id})`);
    }
    versionDir = assertPathWithinRoot(datasetDir, version, `dataset version directory (${id}@${version})`);
    bundlePath = assertPathWithinRoot(versionDir, catalogEntry.file, `dataset bundle (${id})`);
    pointerPath = assertPathWithinRoot(datasetDir, 'current.json', `dataset pointer (${id})`);
    assertNotSymlinkIfExists(bundlePath, `dataset bundle (${id})`);
    assertNotSymlinkIfExists(pointerPath, `dataset pointer (${id})`);
  } catch (err) {
    throw wrapFsError(err, 'DATASET_SYMLINK_REJECTED');
  }

  // 4. Write bundle atomically first, verify written file on disk, then atomically activate current.json.
  try {
    fs.mkdirSync(versionDir, { recursive: true, mode: 0o700 });
    assertNoSymlinksInAncestors(bundlePath, datasetsRoot);

    writeFileAtomicSafe(bundlePath, candidate.buffer, {
      mode: 0o600,
      dirMode: 0o700,
      baseDir: datasetsRoot,
      label: `dataset bundle (${id})`,
    });

    // Re-verify persisted bundle on disk before updating active pointer.
    const verifiedOnDisk = readAndVerifyRegularFile(datasetDir, bundleRelInDataset, candidate.sha256, {
      maxBytes: MAX_DATASET_FILE_BYTES,
      label: `persisted bundle (${id})`,
    });

    const pointerObj = {
      schemaVersion: 1,
      id,
      version,
      file: catalogEntry.file,
      relPath: bundleRelInDataset,
      sha256: verifiedOnDisk.sha256,
      bytes: verifiedOnDisk.bytes,
      files: [
        {
          path: bundleRelInDataset,
          sha256: verifiedOnDisk.sha256,
          bytes: verifiedOnDisk.bytes,
        },
      ],
      source: options.sourceFile ? 'local-file' : 'local-seed',
      syncedAt: new Date().toISOString(),
    };

    writeFileAtomicSafe(pointerPath, `${JSON.stringify(pointerObj, null, 2)}\n`, {
      mode: 0o600,
      dirMode: 0o700,
      baseDir: datasetsRoot,
      label: `dataset pointer (${id})`,
    });

    return {
      ok: true,
      id,
      version,
      sha256: verifiedOnDisk.sha256,
      bytes: verifiedOnDisk.bytes,
      bundlePath,
      pointerPath,
      source: pointerObj.source,
      enclave,
    };
  } catch (err) {
    throw wrapFsError(err, 'DATASET_WRITE_ERROR');
  }
}

/**
 * Offline-syncs one or all catalog datasets into `$CREW_CONFIG_DIR/datasets/`.
 */
function syncDatasets(options = {}) {
  const enclave = isEnclaveMode(options, options.env);
  assertNoRemoteSource(options.remoteUrl || options.sourceUrl, enclave);
  const ids = normalizeDatasetList(options.datasets);

  // Fail closed early if datasets root is a symlink.
  const { datasetsRoot } = resolveDatasetsRoot(options);

  const synced = [];
  const errors = [];
  for (const id of ids) {
    try {
      const res = syncDataset(id, options);
      synced.push({
        id: res.id,
        version: res.version,
        sha256: res.sha256,
        bytes: res.bytes,
        source: res.source,
      });
    } catch (err) {
      errors.push({
        id,
        code: (err && err.code) || 'DATASET_SYNC_FAILED',
        message: (err && err.message) || String(err),
      });
    }
  }

  return {
    ok: errors.length === 0,
    enclave,
    datasetsRoot,
    syncedCount: synced.length,
    failedCount: errors.length,
    synced,
    errors,
  };
}

/**
 * Verifies a single dataset (synced bundle if present; otherwise local seed unless `requireSynced`).
 */
function verifyDataset(id, options = {}) {
  const catalogEntry = assertValidDatasetId(id);
  const enclave = isEnclaveMode(options, options.env);
  try {
    const synced = inspectSyncedDataset(id, options);
    if (synced.synced) {
      return {
        ok: true,
        id,
        version: synced.version,
        source: 'synced',
        status: 'verified',
        sha256: synced.sha256,
        bytes: synced.bytes,
        enclave,
      };
    }
    if (options.requireSynced === true) {
      return {
        ok: false,
        id,
        version: catalogEntry.version,
        source: 'none',
        status: 'unsynced',
        errorCode: 'DATASET_NOT_SYNCED',
        error: `Dataset "${id}" is not synced in ${synced.datasetsRoot}`,
        enclave,
      };
    }
    const seed = loadVerifiedSeed(id, options);
    return {
      ok: true,
      id,
      version: seed.version,
      source: 'local-seed',
      status: 'seed-fallback-verified',
      sha256: seed.sha256,
      bytes: seed.bytes,
      enclave,
    };
  } catch (err) {
    const wrapped = wrapFsError(err, 'DATASET_VERIFY_FAILED');
    return {
      ok: false,
      id,
      version: catalogEntry.version,
      source: 'synced',
      status: 'failed',
      errorCode: wrapped.code || 'DATASET_VERIFY_FAILED',
      error: wrapped.message,
      enclave,
    };
  }
}

/**
 * Verifies all (or requested) datasets for symlink safety and SHA-256 integrity.
 */
function verifyDatasets(options = {}) {
  const enclave = isEnclaveMode(options, options.env);
  const ids = normalizeDatasetList(options.datasets);

  let datasetsRoot = null;
  try {
    datasetsRoot = resolveDatasetsRoot(options).datasetsRoot;
  } catch (err) {
    const wrapped = wrapFsError(err, 'DATASET_SYMLINK_REJECTED');
    if (options.strict === true) throw wrapped;
    return {
      ok: false,
      enclave,
      datasetsRoot: null,
      verifiedCount: 0,
      failedCount: ids.length,
      results: ids.map((id) => ({
        ok: false,
        id,
        status: 'failed',
        errorCode: wrapped.code,
        error: wrapped.message,
      })),
      errors: [{ id: '*', code: wrapped.code, message: wrapped.message }],
    };
  }

  const results = [];
  const errors = [];
  for (const id of ids) {
    const item = verifyDataset(id, options);
    results.push(item);
    if (!item.ok) {
      errors.push({
        id,
        code: item.errorCode || 'DATASET_VERIFY_FAILED',
        message: item.error || 'Verification failed',
      });
    }
  }

  const report = {
    ok: errors.length === 0,
    enclave,
    datasetsRoot,
    verifiedCount: results.filter((r) => r.ok).length,
    failedCount: errors.length,
    results,
    errors,
  };

  if (options.strict === true && !report.ok) {
    throw makeDatasetError(errors[0].code, errors[0].message);
  }
  return report;
}

function listDatasets(options = {}) {
  const enclave = isEnclaveMode(options, options.env);
  const verification = verifyDatasets({ ...options, strict: false });
  const byId = new Map(verification.results.map((r) => [r.id, r]));

  const datasets = SUPPORTED_DATASETS.map((id) => {
    const entry = DATASET_CATALOG[id];
    const state = byId.get(id) || { ok: false, status: 'unknown', source: 'none' };
    return {
      id: entry.id,
      version: state.version || entry.version,
      file: entry.file,
      sha256: entry.sha256,
      description: entry.description,
      status: state.status,
      source: state.source || 'none',
      verified: Boolean(state.ok),
      ...(state.errorCode ? { errorCode: state.errorCode } : {}),
    };
  });

  return {
    ok: verification.ok,
    enclave,
    datasetsRoot: verification.datasetsRoot,
    totalCount: datasets.length,
    syncedCount: datasets.filter((d) => d.source === 'synced' && d.verified).length,
    readyCount: datasets.filter((d) => d.verified).length,
    datasets,
  };
}

function getDatasetsStatus(options = {}) {
  return listDatasets(options);
}

// ---------------------------------------------------------------------------
// Deterministic Query Engine + <= 8192 UTF-8 Byte Context-Budget Cap
// ---------------------------------------------------------------------------

function tokenizeQuery(rawQuery) {
  const text = String(rawQuery || '').trim().toLowerCase();
  if (!text) return [];
  const rawTokens = text.match(/[a-z0-9][a-z0-9._/-]*/g) || [];
  const tokens = new Set();
  for (const tok of rawTokens) {
    tokens.add(tok);
    for (const part of tok.split(/[._/-]+/)) {
      if (part.length >= 2 || /^\d+$/.test(part)) {
        tokens.add(part);
      }
    }
  }
  return [...tokens];
}

function scoreRecordText(queryLower, tokens, fields) {
  if (!queryLower) return 1;
  let score = 0;

  for (const exact of fields.exact || []) {
    const norm = String(exact || '').trim().toLowerCase();
    if (!norm) continue;
    if (norm === queryLower) {
      score += 120;
    } else if (tokens.includes(norm)) {
      score += 80;
    } else if (
      (queryLower.length >= 3 && norm.includes(queryLower)) ||
      (norm.length >= 3 && queryLower.length >= 3 && queryLower.includes(norm))
    ) {
      score += 45;
    }
  }

  const highText = (fields.high || []).map((v) => String(v || '').toLowerCase()).join(' ');
  const bodyText = (fields.body || []).map((v) => String(v || '').toLowerCase()).join(' ');

  if (queryLower.length >= 2 && highText.includes(queryLower)) {
    score += 35;
  }
  if (queryLower.length >= 3 && bodyText.includes(queryLower)) {
    score += 20;
  }

  for (const tok of tokens) {
    if (highText.includes(tok)) score += 16;
    if (bodyText.includes(tok)) score += 8;
  }

  return score;
}

function buildSearchableRecords(id, data) {
  if (id === 'userchamp-error-codes' && Array.isArray(data.entries)) {
    return data.entries.map((entry) => ({
      sortKey: String(entry.code || ''),
      record: {
        code: entry.code,
        aliases: entry.aliases || [],
        family: entry.family,
        name: entry.name,
        severity: entry.severity,
        retryable: Boolean(entry.retryable),
        summary: entry.summary,
        triageHint: entry.triageHint,
        crewRoute: entry.crewRoute || [],
      },
      fields: {
        exact: [entry.code, ...(entry.aliases || [])],
        high: [entry.code, entry.name, entry.family, entry.severity, ...(entry.aliases || [])],
        body: [entry.summary, entry.triageHint, ...(entry.crewRoute || [])],
      },
    }));
  }

  if (id === 'userchamp-support-taxonomy') {
    const items = [];
    if (Array.isArray(data.categories)) {
      for (const cat of data.categories) {
        items.push({
          sortKey: `1:${cat.id}`,
          record: {
            recordType: 'category',
            id: cat.id,
            name: cat.name,
            severity: cat.severity,
            resolutionStep: cat.resolutionStep,
            trustStep: cat.trustStep,
            inboxKind: cat.inboxKind,
            crewRoute: cat.crewRoute || [],
            keywords: cat.keywords || [],
            guidance: cat.guidance,
          },
          fields: {
            exact: [cat.id, cat.severity, cat.trustStep, cat.inboxKind],
            high: [cat.name, ...(cat.keywords || []), ...(cat.crewRoute || [])],
            body: [cat.guidance],
          },
        });
      }
    }
    if (isPlainObject(data.severityTiers)) {
      for (const [tier, info] of Object.entries(data.severityTiers)) {
        items.push({
          sortKey: `2:${tier}`,
          record: {
            recordType: 'severity-tier',
            id: tier,
            ...info,
          },
          fields: {
            exact: [tier, info.defaultTrustStep, info.inboxKind, info.pushbackSeverity],
            high: [tier, info.label, ...(info.escalationTargets || [])],
            body: [info.description, info.breakerAction],
          },
        });
      }
    }
    if (isPlainObject(data.crewRoutes)) {
      for (const [persona, info] of Object.entries(data.crewRoutes)) {
        items.push({
          sortKey: `3:${persona}`,
          record: {
            recordType: 'crew-route',
            id: persona,
            ...info,
          },
          fields: {
            exact: [persona],
            high: [persona, info.role, ...(info.handles || [])],
            body: [info.wireFormat],
          },
        });
      }
    }
    if (isPlainObject(data.trustLadder)) {
      for (const [stepId, info] of Object.entries(data.trustLadder)) {
        items.push({
          sortKey: `4:${stepId}`,
          record: {
            recordType: 'trust-step',
            id: stepId,
            ...info,
          },
          fields: {
            exact: [stepId],
            high: [stepId, info.label, ...(info.allowedSeverities || [])],
            body: [info.notes],
          },
        });
      }
    }
    return items;
  }

  if (id === 'userchamp-churn-checklists') {
    const items = [];
    if (Array.isArray(data.indicators)) {
      for (const ind of data.indicators) {
        items.push({
          sortKey: `1:${ind.id}`,
          record: {
            recordType: 'indicator',
            id: ind.id,
            category: ind.category,
            name: ind.name,
            weight: ind.weight,
            severityHint: ind.severityHint,
            inboxKind: ind.inboxKind,
            crewRoute: ind.crewRoute || [],
            keywords: ind.keywords || [],
            signals: ind.signals || [],
            mitigation: ind.mitigation,
          },
          fields: {
            exact: [ind.id, ind.category, ind.severityHint, ind.inboxKind],
            high: [ind.name, ...(ind.keywords || []), ...(ind.signals || []), ...(ind.crewRoute || [])],
            body: [ind.mitigation],
          },
        });
      }
    }
    if (isPlainObject(data.checklists)) {
      for (const [band, steps] of Object.entries(data.checklists)) {
        const bandInfo =
          isPlainObject(data.thresholds) &&
          isPlainObject(data.thresholds.severityBands) &&
          data.thresholds.severityBands[band]
            ? data.thresholds.severityBands[band]
            : null;
        items.push({
          sortKey: `2:${band}`,
          record: {
            recordType: 'checklist',
            id: `checklist-${band}`,
            band,
            ...(bandInfo ? { threshold: bandInfo } : {}),
            steps: Array.isArray(steps) ? steps : [],
          },
          fields: {
            exact: [band, `checklist-${band}`, 'threshold', 'breaker'],
            high: [band, bandInfo ? bandInfo.action : '', bandInfo ? bandInfo.inboxKind : ''],
            body: Array.isArray(steps) ? steps : [],
          },
        });
      }
    }
    return items;
  }

  // Generic fallback for any array-backed dataset object.
  const listKey = ['entries', 'items', 'categories', 'indicators'].find((k) => Array.isArray(data[k]));
  if (listKey) {
    return data[listKey].map((item, idx) => ({
      sortKey: String((item && (item.id || item.code || item.name)) || idx),
      record: item,
      fields: {
        exact: item && typeof item === 'object' ? [item.id, item.code, item.name] : [],
        high: item && typeof item === 'object' ? Object.values(item).filter((v) => typeof v === 'string') : [String(item)],
        body: [],
      },
    }));
  }
  return [];
}

function truncateStringFields(obj, maxStrLen) {
  if (!isPlainObject(obj)) return obj;
  const copy = {};
  for (const [k, v] of Object.entries(obj)) {
    if (typeof v === 'string' && v.length > maxStrLen) {
      copy[k] = `${v.slice(0, Math.max(0, maxStrLen - 3))}...`;
    } else if (Array.isArray(v)) {
      copy[k] = v.slice(0, 6).map((el) =>
        typeof el === 'string' && el.length > maxStrLen ? `${el.slice(0, Math.max(0, maxStrLen - 3))}...` : el
      );
    } else {
      copy[k] = v;
    }
  }
  return copy;
}

/**
 * Enforces a strict UTF-8 byte ceiling on serialized JSON payloads (default <= 8192 bytes).
 */
function enforceJsonByteCap(payload, maxBytes = MAX_QUERY_OUTPUT_BYTES) {
  const cap = Math.max(MIN_QUERY_OUTPUT_BYTES, Math.min(MAX_QUERY_OUTPUT_BYTES, Math.floor(Number(maxBytes) || MAX_QUERY_OUTPUT_BYTES)));
  const out = { ...payload };
  if (Array.isArray(out.matches)) {
    out.matches = out.matches.slice();
  }
  if (typeof out.query === 'string' && out.query.length > MAX_QUERY_ECHO_CHARS) {
    out.query = `${out.query.slice(0, MAX_QUERY_ECHO_CHARS - 3)}...`;
  }

  const measure = () => Buffer.byteLength(JSON.stringify(out), 'utf8');
  if (measure() <= cap) {
    return out;
  }

  // Drop optional supplementary summary fields before dropping primary matches.
  for (const optionalKey of ['thresholds', 'summary']) {
    if (Object.prototype.hasOwnProperty.call(out, optionalKey)) {
      delete out[optionalKey];
      out.truncated = true;
      if (measure() <= cap) return out;
    }
  }

  // Trim matches array via O(log N) binary search until within byte budget.
  if (Array.isArray(out.matches) && out.matches.length > 0 && measure() > cap) {
    const origMatches = out.matches;
    out.truncated = true;
    let lo = 0;
    let hi = origMatches.length;
    while (lo < hi) {
      const mid = Math.ceil((lo + hi) / 2);
      out.matches = origMatches.slice(0, mid);
      out.returnedCount = out.matches.length;
      if (measure() <= cap) lo = mid;
      else hi = mid - 1;
    }
    out.matches = origMatches.slice(0, lo);
    out.returnedCount = out.matches.length;
  }

  // Also trim generic list keys via O(log N) binary search if used by non-query CLI responses.
  for (const listKey of ['datasets', 'results', 'synced', 'errors']) {
    if (Array.isArray(out[listKey]) && out[listKey].length > 0 && measure() > cap) {
      const origList = out[listKey].slice();
      out.truncated = true;
      let lo = 0;
      let hi = origList.length;
      while (lo < hi) {
        const mid = Math.ceil((lo + hi) / 2);
        out[listKey] = origList.slice(0, mid);
        if (measure() <= cap) lo = mid;
        else hi = mid - 1;
      }
      out[listKey] = origList.slice(0, lo);
    }
  }

  // Last-resort compaction if metadata alone is somehow over budget.
  if (measure() > cap && Array.isArray(out.matches) && out.matches.length > 0) {
    out.matches = out.matches.map((m) => truncateStringFields(m, 48));
    out.truncated = true;
  }

  if (measure() > cap) {
    const minimal = {
      ok: Boolean(out.ok),
      dataset: out.dataset || null,
      truncated: true,
      returnedCount: 0,
      totalMatches: Number(out.totalMatches) || 0,
      matches: [],
    };
    if (out.fullOutputPath) {
      minimal.fullOutputPath = String(out.fullOutputPath).slice(0, 256);
    }
    return minimal;
  }

  return out;
}

/**
 * Queries a verified offline dataset and returns compact structured JSON
 * strictly capped at `<= 8192` UTF-8 bytes. When `options.out` is explicitly
 * provided, writes the full untruncated query result atomically via `writeFileAtomicSafe`.
 */
function queryDataset(id, query = '', options = {}) {
  const loaded = loadDataset(id, options);
  const rawQuery = String(query == null ? '' : query).trim();
  const queryLower = rawQuery.toLowerCase();
  const tokens = tokenizeQuery(rawQuery);

  const limitRaw = Number(options.limit);
  const limit = Number.isFinite(limitRaw) && limitRaw > 0
    ? Math.min(MAX_QUERY_LIMIT, Math.floor(limitRaw))
    : DEFAULT_QUERY_LIMIT;
  const maxBytes =
    Number.isFinite(Number(options.maxBytes)) && Number(options.maxBytes) > 0
      ? Math.min(MAX_QUERY_OUTPUT_BYTES, Math.max(MIN_QUERY_OUTPUT_BYTES, Math.floor(Number(options.maxBytes))))
      : MAX_QUERY_OUTPUT_BYTES;

  const searchable = buildSearchableRecords(id, loaded.data);
  const scored = [];
  for (const item of searchable) {
    const score = scoreRecordText(queryLower, tokens, item.fields);
    if (score > 0) {
      scored.push({
        score,
        sortKey: item.sortKey,
        record: item.record,
      });
    }
  }

  scored.sort((a, b) => {
    if (b.score !== a.score) return b.score - a.score;
    return a.sortKey.localeCompare(b.sortKey);
  });

  const allMatchedRecords = scored.map((s) => s.record);
  const selected = allMatchedRecords.slice(0, limit);

  let fullOutputPath = null;
  if (typeof options.out === 'string' && options.out.trim()) {
    const outRaw = options.out.trim();
    if (outRaw.includes('\0')) {
      throw makeDatasetError('DATASET_INVALID_OUT', 'Invalid --out path: contains NUL byte');
    }
    assertNoRemoteSource(outRaw, loaded.enclave);
    fullOutputPath = path.resolve(outRaw);
    const fullPayload = {
      ok: true,
      dataset: id,
      version: loaded.version,
      source: loaded.source,
      sha256: loaded.sha256,
      enclave: loaded.enclave,
      query: rawQuery,
      totalMatches: allMatchedRecords.length,
      returnedCount: allMatchedRecords.length,
      truncated: false,
      ...(id === 'userchamp-churn-checklists' && isPlainObject(loaded.data.thresholds)
        ? { thresholds: loaded.data.thresholds }
        : {}),
      matches: allMatchedRecords,
    };
    try {
      writeFileAtomicSafe(fullOutputPath, `${JSON.stringify(fullPayload, null, 2)}\n`, {
        mode: 0o600,
        label: 'dataset query output',
      });
    } catch (err) {
      throw wrapFsError(err, 'DATASET_WRITE_ERROR');
    }
  }

  const compactPayload = {
    ok: true,
    dataset: id,
    version: loaded.version,
    source: loaded.source,
    sha256: loaded.sha256,
    enclave: loaded.enclave,
    query: rawQuery.length > MAX_QUERY_ECHO_CHARS ? `${rawQuery.slice(0, MAX_QUERY_ECHO_CHARS - 3)}...` : rawQuery,
    totalMatches: allMatchedRecords.length,
    returnedCount: selected.length,
    truncated: selected.length < allMatchedRecords.length,
    ...(id === 'userchamp-churn-checklists' && isPlainObject(loaded.data.thresholds)
      ? { thresholds: loaded.data.thresholds }
      : {}),
    ...(fullOutputPath ? { fullOutputPath } : {}),
    matches: selected,
  };

  return enforceJsonByteCap(compactPayload, maxBytes);
}

// ---------------------------------------------------------------------------
// CLI Support (`node engine/datasets.js <list|status|sync|verify|query> ...`)
// ---------------------------------------------------------------------------

const VALID_SUBCOMMANDS = Object.freeze(new Set(['list', 'status', 'sync', 'verify', 'query']));

function formatHelp() {
  return [
    'Usage: node engine/datasets.js <list|status|sync|verify|query> [options]',
    '',
    'Subcommands:',
    '  list      List catalog datasets and verification status',
    '  status    Show $CREW_CONFIG_DIR/datasets/ sync and verification status',
    '  sync      Sync verified local seed bundles into $CREW_CONFIG_DIR/datasets/',
    '  verify    Verify SHA-256 integrity and symlink safety of datasets',
    '  query     Query a verified dataset (compact JSON strictly <= 8192 bytes)',
    '',
    'Options:',
    '  --dataset <id>       Target dataset ID',
    '  --datasets <csv>     Comma-separated dataset IDs (for sync/verify)',
    '  --query <text>       Search query text (for query)',
    '  --limit <n>          Maximum matches to return (1..50, default 8)',
    '  --max-bytes <n>      Output JSON byte cap (512..8192, default 8192)',
    '  --source-dir <dir>   Local verified seed directory override',
    '  --out <path>         Write full untruncated query output atomically to path',
    '  --require-synced     Fail verify if any dataset has not been synced yet',
    '  --enclave            Forbid all outbound network I/O; serve strictly local files',
    '  --json               Emit compact JSON output (<= 8192 bytes)',
    '  -h, --help           Show this help',
  ].join('\n');
}

function parseCliArgs(argv) {
  const args = Array.isArray(argv) ? argv : [];
  const opts = {
    subcommand: null,
    dataset: null,
    datasets: null,
    query: '',
    limit: DEFAULT_QUERY_LIMIT,
    maxBytes: MAX_QUERY_OUTPUT_BYTES,
    seedDir: null,
    out: null,
    requireSynced: false,
    enclave: undefined,
    json: false,
    help: false,
  };

  const nextValue = (idx, flag) => {
    if (idx + 1 >= args.length || String(args[idx + 1]).startsWith('--')) {
      throw makeDatasetError('DATASET_CLI_INVALID', `Missing value for ${flag}`);
    }
    return String(args[idx + 1]);
  };

  for (let i = 0; i < args.length; i++) {
    const arg = String(args[i]);
    if (arg === '-h' || arg === '--help') {
      opts.help = true;
      continue;
    }
    if (!arg.startsWith('-') && !opts.subcommand) {
      if (!VALID_SUBCOMMANDS.has(arg)) {
        throw makeDatasetError(
          'DATASET_CLI_INVALID',
          `Unknown subcommand "${arg}". Expected one of: ${[...VALID_SUBCOMMANDS].join(', ')}`
        );
      }
      opts.subcommand = arg;
      continue;
    }
    if (arg === '--json') {
      opts.json = true;
    } else if (arg === '--enclave') {
      opts.enclave = true;
    } else if (arg === '--require-synced') {
      opts.requireSynced = true;
    } else if (arg === '--dataset') {
      opts.dataset = nextValue(i, '--dataset');
      i += 1;
    } else if (arg.startsWith('--dataset=')) {
      opts.dataset = arg.slice('--dataset='.length);
    } else if (arg === '--datasets') {
      opts.datasets = nextValue(i, '--datasets');
      i += 1;
    } else if (arg.startsWith('--datasets=')) {
      opts.datasets = arg.slice('--datasets='.length);
    } else if (arg === '--query') {
      opts.query = nextValue(i, '--query');
      i += 1;
    } else if (arg.startsWith('--query=')) {
      opts.query = arg.slice('--query='.length);
    } else if (arg === '--limit') {
      const raw = Number(nextValue(i, '--limit'));
      if (!Number.isInteger(raw) || raw < 1 || raw > MAX_QUERY_LIMIT) {
        throw makeDatasetError('DATASET_CLI_INVALID', `--limit must be an integer between 1 and ${MAX_QUERY_LIMIT}`);
      }
      opts.limit = raw;
      i += 1;
    } else if (arg.startsWith('--limit=')) {
      const raw = Number(arg.slice('--limit='.length));
      if (!Number.isInteger(raw) || raw < 1 || raw > MAX_QUERY_LIMIT) {
        throw makeDatasetError('DATASET_CLI_INVALID', `--limit must be an integer between 1 and ${MAX_QUERY_LIMIT}`);
      }
      opts.limit = raw;
    } else if (arg === '--max-bytes') {
      const raw = Number(nextValue(i, '--max-bytes'));
      if (!Number.isInteger(raw) || raw < MIN_QUERY_OUTPUT_BYTES || raw > MAX_QUERY_OUTPUT_BYTES) {
        throw makeDatasetError(
          'DATASET_CLI_INVALID',
          `--max-bytes must be an integer between ${MIN_QUERY_OUTPUT_BYTES} and ${MAX_QUERY_OUTPUT_BYTES}`
        );
      }
      opts.maxBytes = raw;
      i += 1;
    } else if (arg.startsWith('--max-bytes=')) {
      const raw = Number(arg.slice('--max-bytes='.length));
      if (!Number.isInteger(raw) || raw < MIN_QUERY_OUTPUT_BYTES || raw > MAX_QUERY_OUTPUT_BYTES) {
        throw makeDatasetError(
          'DATASET_CLI_INVALID',
          `--max-bytes must be an integer between ${MIN_QUERY_OUTPUT_BYTES} and ${MAX_QUERY_OUTPUT_BYTES}`
        );
      }
      opts.maxBytes = raw;
    } else if (arg === '--source-dir') {
      opts.seedDir = nextValue(i, '--source-dir');
      i += 1;
    } else if (arg.startsWith('--source-dir=')) {
      opts.seedDir = arg.slice('--source-dir='.length);
    } else if (arg === '--out') {
      opts.out = nextValue(i, '--out');
      i += 1;
    } else if (arg.startsWith('--out=')) {
      opts.out = arg.slice('--out='.length);
    } else {
      throw makeDatasetError('DATASET_CLI_INVALID', `Unknown flag or unexpected argument: ${arg}`);
    }
  }

  return opts;
}

function runDatasetsCli(argv, runtimeOptions = {}) {
  const env = runtimeOptions.env || process.env;
  let parsed;
  try {
    parsed = parseCliArgs(argv);
  } catch (err) {
    return {
      exitCode: 2,
      output: JSON.stringify(
        enforceJsonByteCap({
          ok: false,
          errorCode: err.code || 'DATASET_CLI_INVALID',
          error: err.message,
        })
      ),
      isJson: true,
    };
  }

  if (parsed.help || !parsed.subcommand) {
    return {
      exitCode: parsed.help ? 0 : 2,
      output: formatHelp(),
      isJson: false,
    };
  }

  const sharedOpts = {
    env,
    enclave: parsed.enclave,
    seedDir: parsed.seedDir || undefined,
    crewConfigDir: runtimeOptions.crewConfigDir,
  };

  try {
    let result;
    if (parsed.subcommand === 'list' || parsed.subcommand === 'status') {
      result = listDatasets(sharedOpts);
    } else if (parsed.subcommand === 'sync') {
      const targetList = parsed.datasets || (parsed.dataset ? [parsed.dataset] : undefined);
      result = syncDatasets({ ...sharedOpts, datasets: targetList });
    } else if (parsed.subcommand === 'verify') {
      const targetList = parsed.datasets || (parsed.dataset ? [parsed.dataset] : undefined);
      result = verifyDatasets({
        ...sharedOpts,
        datasets: targetList,
        requireSynced: parsed.requireSynced,
      });
    } else if (parsed.subcommand === 'query') {
      if (!parsed.dataset) {
        throw makeDatasetError(
          'DATASET_CLI_INVALID',
          `query requires --dataset <${SUPPORTED_DATASETS.join('|')}>`
        );
      }
      result = queryDataset(parsed.dataset, parsed.query, {
        ...sharedOpts,
        limit: parsed.limit,
        maxBytes: parsed.maxBytes,
        out: parsed.out,
      });
    }

    const bounded = enforceJsonByteCap(result, parsed.maxBytes);
    const exitCode = bounded.ok === false ? 1 : 0;
    return {
      exitCode,
      output: JSON.stringify(bounded),
      isJson: true,
      result: bounded,
    };
  } catch (err) {
    const code = (err && err.code) || 'DATASET_ERROR';
    const exitCode = code === 'DATASET_CLI_INVALID' || code === 'DATASET_UNKNOWN_ID' ? 2 : 1;
    const errPayload = enforceJsonByteCap({
      ok: false,
      errorCode: code,
      error: (err && err.message) || String(err),
    });
    return {
      exitCode,
      output: JSON.stringify(errPayload),
      isJson: true,
      result: errPayload,
    };
  }
}

if (require.main === module) {
  const res = runDatasetsCli(process.argv.slice(2));
  process.stdout.write(`${res.output}\n`);
  process.exit(res.exitCode);
}

module.exports = {
  MAX_QUERY_OUTPUT_BYTES,
  MIN_QUERY_OUTPUT_BYTES,
  MAX_DATASET_FILE_BYTES,
  MAX_POINTER_BYTES,
  DEFAULT_SEED_DIR,
  DATASET_CATALOG,
  SUPPORTED_DATASETS,
  isEnclaveMode,
  sha256Hex,
  timingSafeHexEqual,
  resolveDatasetsRoot,
  resolveSeedDir,
  syncDataset,
  syncDatasets,
  verifyDataset,
  verifyDatasets,
  loadDataset,
  listDatasets,
  getDatasetsStatus,
  queryDataset,
  enforceJsonByteCap,
  parseCliArgs,
  runDatasetsCli,
};
