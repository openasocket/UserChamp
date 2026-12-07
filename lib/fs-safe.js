'use strict';

// Cross-platform fail-closed filesystem safety primitives (Node >=18, zero external deps).
// Guards against symlink traversal/TOCTOU, unbounded reads, non-object JSON configs,
// predictable temp files, and leaked staging artifacts.

const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const DEFAULT_MAX_READ_BYTES = 2 * 1024 * 1024; // 2 MiB
const SAFE_WIN_PATHEXT_LIST = Object.freeze(['.exe', '.cmd', '.bat']);
const SAFE_WIN_PATHEXT = new Set(SAFE_WIN_PATHEXT_LIST);

const DARWIN_SYSTEM_SYMLINKS = new Map([
  ['/var', new Set(['private/var', '/private/var'])],
  ['/tmp', new Set(['private/tmp', '/private/tmp'])],
  ['/etc', new Set(['private/etc', '/private/etc'])],
]);

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function isMacOsSystemSymlink(targetPath) {
  if (process.platform !== 'darwin') return false;
  const expected = DARWIN_SYSTEM_SYMLINKS.get(targetPath);
  if (!expected) return false;
  try {
    const linkTarget = fs.readlinkSync(targetPath);
    return expected.has(linkTarget);
  } catch {
    return false;
  }
}

function isPathWithin(basePath, targetPath) {
  const rel = path.relative(basePath, targetPath);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

/**
 * Filters a Windows `PATHEXT` string down to the safe executable extension allowlist
 * (`.exe`, `.cmd`, `.bat`), matching `hooks/tooling.js` `SAFE_WIN_PATHEXT`.
 * Falls back to `['.exe', '.cmd', '.bat']` when input is empty or contains no safe entries.
 */
function filterWindowsPathext(pathext) {
  if (typeof pathext !== 'string' || !pathext.trim()) {
    return [...SAFE_WIN_PATHEXT_LIST];
  }
  const seen = new Set();
  const filtered = [];
  for (const entry of pathext.split(';')) {
    const ext = entry.trim().toLowerCase();
    if (!ext || seen.has(ext)) continue;
    if (SAFE_WIN_PATHEXT.has(ext)) {
      seen.add(ext);
      filtered.push(ext);
    }
  }
  return filtered.length > 0 ? filtered : [...SAFE_WIN_PATHEXT_LIST];
}

/**
 * Cross-platform home directory resolver (`env.HOME || env.USERPROFILE || os.homedir()`),
 * compatible with `hooks/ensemble.js`.
 */
function getHomeDir(env = process.env) {
  const safeEnv = env && typeof env === 'object' ? env : process.env;
  const fromHome = typeof safeEnv.HOME === 'string' ? safeEnv.HOME.trim() : '';
  const fromProfile = typeof safeEnv.USERPROFILE === 'string' ? safeEnv.USERPROFILE.trim() : '';
  const raw = fromHome || fromProfile || os.homedir();
  if (typeof raw !== 'string' || !raw.trim() || raw.includes('\0')) {
    throw new Error('Invalid home directory: expected non-empty path without null bytes');
  }
  return raw;
}

/**
 * Resolves `rootDir` and `targetPath`, rejects `..` or cross-root escapes via
 * `isPathWithin`, and rejects symlink traversal in ancestors (including `rootDir`
 * and `targetPath`) via `assertNoSymlinksInAncestors`. Returns the resolved target path.
 */
function assertPathWithinRoot(rootDir, targetPath, label = 'path') {
  if (typeof rootDir !== 'string' || !rootDir.trim() || rootDir.includes('\0')) {
    throw new Error(`Invalid root directory for ${label}: expected non-empty path`);
  }
  if (typeof targetPath !== 'string' || !targetPath.trim() || targetPath.includes('\0')) {
    throw new Error(`Invalid ${label}: expected non-empty path`);
  }
  const resolvedRoot = path.resolve(rootDir);
  const resolvedTarget = path.resolve(resolvedRoot, targetPath);
  if (!isPathWithin(resolvedRoot, resolvedTarget)) {
    throw new Error(
      `Anti-hijack violation: ${label} escapes root directory (${resolvedRoot})`
    );
  }
  assertNoSymlinksInAncestors(resolvedTarget, resolvedRoot);
  return resolvedTarget;
}

/**
 * Walks path components from `path.resolve(targetPath)` upward (stopping at `stopAt`
 * if provided and an ancestor of `targetPath`, otherwise at the filesystem root).
 * Calls `lstatSync` on each existing component and throws if any is a symlink.
 * Skips macOS SIP system symlinks (`/var -> private/var`, `/tmp -> private/tmp`,
 * `/etc -> private/etc`) so tests running under `os.tmpdir()` do not false-positive.
 */
function assertNoSymlinksInAncestors(targetPath, stopAt) {
  if (typeof targetPath !== 'string' || !targetPath.trim()) {
    throw new Error('Invalid targetPath: expected non-empty path');
  }
  const resolvedTarget = path.resolve(targetPath);
  const resolvedStop =
    typeof stopAt === 'string' && stopAt.trim() ? path.resolve(stopAt) : null;
  const useStop = Boolean(resolvedStop && isPathWithin(resolvedStop, resolvedTarget));

  let current = resolvedTarget;
  while (true) {
    let st = null;
    try {
      st = fs.lstatSync(current);
    } catch (err) {
      if (!err || err.code !== 'ENOENT') {
        throw err;
      }
    }

    if (st && st.isSymbolicLink() && !isMacOsSystemSymlink(current)) {
      throw new Error(
        `Anti-hijack violation: ancestor path must not be a symlink (${current})`
      );
    }

    if (useStop && current === resolvedStop) {
      break;
    }
    const parent = path.dirname(current);
    if (parent === current) {
      break;
    }
    current = parent;
  }
}

/**
 * Calls `lstatSync` on `targetPath` if it exists; returns `null` on `ENOENT`,
 * throws if it is a symbolic link, or returns the `fs.Stats` object.
 */
function assertNotSymlinkIfExists(targetPath, label = 'path') {
  if (typeof targetPath !== 'string' || !targetPath.trim()) {
    throw new Error(`Invalid ${label}: expected non-empty path`);
  }
  let st;
  try {
    st = fs.lstatSync(targetPath);
  } catch (err) {
    if (err && err.code === 'ENOENT') return null;
    throw err;
  }
  if (st.isSymbolicLink()) {
    throw new Error(
      `Anti-hijack violation: ${label} must not be a symlink (${targetPath})`
    );
  }
  return st;
}

/**
 * Recursively walks `rootPath` using `lstatSync` (never following symlinks).
 * Throws if `rootPath` or any nested file/subdirectory is a symbolic link,
 * or if traversal exceeds `maxDepth` or `maxEntries`. Tracks `(dev, ino)` to
 * guard against bind-mount/filesystem cycles.
 */
function assertNoSymlinksInTree(rootPath, label = 'path', options = {}) {
  const rootStat = assertNotSymlinkIfExists(rootPath, label);
  if (!rootStat || !rootStat.isDirectory()) return;

  const maxDepth =
    typeof options.maxDepth === 'number' && options.maxDepth >= 0
      ? Math.floor(options.maxDepth)
      : 64;
  const maxEntries =
    typeof options.maxEntries === 'number' && options.maxEntries > 0
      ? Math.floor(options.maxEntries)
      : 50000;

  const visitedDirs = new Set();
  if (typeof rootStat.dev === 'number' && typeof rootStat.ino === 'number') {
    visitedDirs.add(`${rootStat.dev}:${rootStat.ino}`);
  }

  const stack = [{ dir: path.resolve(rootPath), depth: 0 }];
  let entryCount = 0;

  while (stack.length > 0) {
    const { dir, depth } = stack.pop();
    if (depth > maxDepth) {
      throw new Error(
        `Anti-hijack guardrail: ${label} exceeded max directory depth (${maxDepth}) at ${dir}`
      );
    }
    const entries = fs.readdirSync(dir);
    for (const entry of entries) {
      entryCount += 1;
      if (entryCount > maxEntries) {
        throw new Error(
          `Anti-hijack guardrail: ${label} exceeded max tree entries (${maxEntries})`
        );
      }
      const full = path.join(dir, entry);
      const st = fs.lstatSync(full);
      if (st.isSymbolicLink()) {
        throw new Error(
          `Anti-hijack violation: ${label} contains symlink (${full})`
        );
      }
      if (st.isDirectory()) {
        const key =
          typeof st.dev === 'number' && typeof st.ino === 'number'
            ? `${st.dev}:${st.ino}`
            : null;
        if (key && visitedDirs.has(key)) continue;
        if (key) visitedDirs.add(key);
        if (depth + 1 > maxDepth) {
          throw new Error(
            `Anti-hijack guardrail: ${label} exceeded max directory depth (${maxDepth}) at ${full}`
          );
        }
        stack.push({ dir: full, depth: depth + 1 });
      }
    }
  }
}

/**
 * Opens and reads a regular file with `O_NOFOLLOW` and a strict byte cap.
 * Rejects symlinks, non-regular files (directories/FIFOs/devices), and files
 * larger than `maxBytes`.
 */
function readRegularFileBounded(filePath, options = {}) {
  const maxBytes =
    typeof options.maxBytes === 'number' && options.maxBytes >= 0
      ? options.maxBytes
      : DEFAULT_MAX_READ_BYTES;
  const encoding = options.encoding === undefined ? 'utf8' : options.encoding;
  const label = options.label || 'file';

  const resolved = path.resolve(filePath);
  assertNoSymlinksInAncestors(resolved, options.baseDir);
  assertNotSymlinkIfExists(resolved, label);

  const openFlags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  let fd;
  try {
    fd = fs.openSync(resolved, openFlags);
    const st = fs.fstatSync(fd);
    if (!st.isFile()) {
      throw new Error(`Refused non-regular ${label}: ${resolved}`);
    }
    if (st.size > maxBytes) {
      throw new Error(
        `Refused oversized ${label} (${st.size}B > ${maxBytes}B): ${resolved}`
      );
    }

    const chunks = [];
    let total = 0;
    const chunkSize = Math.min(65536, Math.max(1, maxBytes + 1));
    const scratch = Buffer.allocUnsafe(chunkSize);
    while (true) {
      const bytesRead = fs.readSync(fd, scratch, 0, chunkSize, null);
      if (bytesRead === 0) break;
      total += bytesRead;
      if (total > maxBytes) {
        throw new Error(
          `Refused oversized ${label} (> ${maxBytes}B): ${resolved}`
        );
      }
      chunks.push(Buffer.from(scratch.subarray(0, bytesRead)));
    }
    const buf = Buffer.concat(chunks, total);
    return encoding === null ? buf : buf.toString(encoding);
  } finally {
    if (fd !== undefined) {
      fs.closeSync(fd);
    }
  }
}

/**
 * Parses `rawText` as JSON and verifies the result is a non-null, non-array plain object.
 */
function parseJsonPlainObject(rawText, label = 'JSON') {
  let parsed;
  try {
    parsed = JSON.parse(String(rawText));
  } catch (err) {
    const detail = err && err.message ? err.message : String(err);
    throw new Error(`Invalid ${label}: failed to parse JSON (${detail})`);
  }
  if (!isPlainObject(parsed)) {
    throw new Error(`Invalid ${label}: expected a JSON plain object`);
  }
  return parsed;
}

/**
 * Atomically writes `content` to `filePath` via an unpredictable sibling temp file
 * opened with `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW`, `fsyncSync`, and `renameSync`.
 * Cleans up the temp file on any error so `.tmp` files never leak.
 */
function writeFileAtomicSafe(filePath, content, options = {}) {
  const mode = options.mode !== undefined ? options.mode : 0o600;
  const encoding = options.encoding || 'utf8';
  const label = options.label || 'file';
  const resolved = path.resolve(filePath);
  const dir = path.dirname(resolved);

  assertNoSymlinksInAncestors(resolved, options.baseDir);
  const existing = assertNotSymlinkIfExists(resolved, label);
  if (existing && existing.isDirectory()) {
    throw new Error(`Refused overwriting directory with ${label}: ${resolved}`);
  }

  if (options.mkdir !== false) {
    assertNoSymlinksInAncestors(dir, options.baseDir);
    fs.mkdirSync(
      dir,
      options.dirMode !== undefined
        ? { recursive: true, mode: options.dirMode }
        : { recursive: true }
    );
  }
  const dirStat = assertNotSymlinkIfExists(dir, 'parent directory');
  if (!dirStat || !dirStat.isDirectory()) {
    throw new Error(`Parent directory unavailable for ${label}: ${dir}`);
  }

  const tmpPath = `${resolved}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`;
  const data = Buffer.isBuffer(content)
    ? content
    : Buffer.from(String(content), encoding);
  const openFlags =
    fs.constants.O_WRONLY |
    fs.constants.O_CREAT |
    fs.constants.O_EXCL |
    (fs.constants.O_NOFOLLOW || 0);

  let fd;
  let createdTmp = false;
  try {
    fd = fs.openSync(tmpPath, openFlags, mode);
    createdTmp = true;
    let offset = 0;
    while (offset < data.length) {
      offset += fs.writeSync(fd, data, offset, data.length - offset);
    }
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;

    // Re-check target right before rename to narrow any TOCTOU window
    assertNotSymlinkIfExists(resolved, label);
    fs.renameSync(tmpPath, resolved);
  } catch (err) {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {
        // Ignore close error during cleanup
      }
    }
    if (createdTmp) {
      try {
        fs.unlinkSync(tmpPath);
      } catch {
        // Ignore unlink error during cleanup
      }
    }
    throw err;
  }
}

/**
 * Safely copies a directory tree from `srcPath` to `destPath` without ever following
 * existing destination symlinks. Stages into a fresh sibling directory, verifies the
 * staged tree contains zero symlinks, and swaps cleanly into `destPath`.
 */
function copyDirTreeSafe(srcPath, destPath, options = {}) {
  const label = options.label || 'destination directory';
  const resolvedSrc = path.resolve(srcPath);
  const resolvedDest = path.resolve(destPath);

  const srcStat = assertNotSymlinkIfExists(resolvedSrc, 'source directory');
  if (!srcStat || !srcStat.isDirectory()) {
    throw new Error(`Source directory unavailable: ${resolvedSrc}`);
  }

  assertNoSymlinksInAncestors(resolvedDest, options.baseDir);
  const destStat = assertNotSymlinkIfExists(resolvedDest, label);
  if (destStat) {
    if (!destStat.isDirectory()) {
      throw new Error(`Refused overwriting non-directory ${label}: ${resolvedDest}`);
    }
    assertNoSymlinksInTree(resolvedDest, label);
  }

  const parentDir = path.dirname(resolvedDest);
  assertNoSymlinksInAncestors(parentDir, options.baseDir);
  fs.mkdirSync(parentDir, { recursive: true });
  assertNotSymlinkIfExists(parentDir, 'parent directory');

  const nonce = `${process.pid}-${crypto.randomBytes(6).toString('hex')}`;
  const stageDir = `${resolvedDest}.stage-${nonce}`;
  const backupDir = `${resolvedDest}.bak-${nonce}`;
  let movedToBackup = false;

  try {
    fs.cpSync(resolvedSrc, stageDir, {
      recursive: true,
      force: true,
      dereference: false,
      filter: options.filter,
    });
    assertNoSymlinksInTree(stageDir, 'staged directory');

    const currentDest = assertNotSymlinkIfExists(resolvedDest, label);
    if (currentDest) {
      if (!currentDest.isDirectory()) {
        throw new Error(`Refused overwriting non-directory ${label}: ${resolvedDest}`);
      }
      fs.renameSync(resolvedDest, backupDir);
      movedToBackup = true;
    }

    fs.renameSync(stageDir, resolvedDest);

    if (movedToBackup) {
      try {
        fs.rmSync(backupDir, { recursive: true, force: true });
      } catch {
        // Backup removal failure after successful swap is non-fatal
      }
    }
  } catch (err) {
    if (movedToBackup) {
      try {
        if (!fs.existsSync(resolvedDest) && fs.existsSync(backupDir)) {
          fs.renameSync(backupDir, resolvedDest);
        }
      } catch {
        // Ignore rollback failure
      }
    }
    try {
      fs.rmSync(stageDir, { recursive: true, force: true });
    } catch {
      // Ignore staging cleanup failure
    }
    throw err;
  }
}

/**
 * Safely copies a bounded regular file from `srcPath` to `destPath` using
 * `readRegularFileBounded` and `writeFileAtomicSafe`.
 */
function copyFileSafe(srcPath, destPath, options = {}) {
  const buf = readRegularFileBounded(srcPath, {
    encoding: null,
    maxBytes: options.maxBytes,
    baseDir: options.srcBaseDir,
    label: options.srcLabel || 'source file',
  });
  writeFileAtomicSafe(destPath, buf, {
    mode: options.mode !== undefined ? options.mode : 0o644,
    mkdir: options.mkdir,
    baseDir: options.baseDir,
    label: options.label || 'destination file',
  });
}

module.exports = {
  DEFAULT_MAX_READ_BYTES,
  SAFE_WIN_PATHEXT,
  isPlainObject,
  isPathWithin,
  filterWindowsPathext,
  getHomeDir,
  assertPathWithinRoot,
  assertNoSymlinksInAncestors,
  assertNotSymlinkIfExists,
  assertNoSymlinksInTree,
  readRegularFileBounded,
  parseJsonPlainObject,
  writeFileAtomicSafe,
  copyDirTreeSafe,
  copyFileSafe,
};
