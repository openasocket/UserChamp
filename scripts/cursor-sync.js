'use strict';
// Cross-platform Cursor IDE / CLI sync helper (scripts/cursor-sync.js).
// Zero external dependencies, zero shell interpolation, fail-closed symlink checks,
// and idempotent multi-persona merging into ~/.cursor/hooks.json.

const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {
  isPlainObject,
  assertNoSymlinksInAncestors,
  assertNotSymlinkIfExists,
  assertNoSymlinksInTree,
  readRegularFileBounded,
  parseJsonPlainObject,
  writeFileAtomicSafe,
  copyDirTreeSafe,
  copyFileSafe,
} = require('../lib/fs-safe');

const CURSOR_EVENTS = [
  { event: 'sessionStart' },
  { event: 'subagentStart' },
  { event: 'beforeSubmitPrompt' },
  { event: 'preToolUse', matcher: 'Write|Edit|MultiEdit|StrReplace|Shell|Bash' },
];

const UNSAFE_ADAPTER_PATH_RE = /["\r\n\0%$`]|\\$/;

function isExcludedFromInstall(srcDir, candidatePath) {
  const rel = path.relative(srcDir, candidatePath).replace(/\\/g, '/');
  return rel === '.crew/flashmob' || rel.startsWith('.crew/flashmob/');
}

function assertSafeAdapterPath(adapterPath) {
  if (
    typeof adapterPath !== 'string' ||
    !adapterPath.trim() ||
    UNSAFE_ADAPTER_PATH_RE.test(adapterPath)
  ) {
    throw new Error(
      `Unsafe Cursor adapter path rejected: ${JSON.stringify(String(adapterPath).slice(0, 128))}`
    );
  }
}

function resolveCursorRoot(home, env = process.env) {
  if (env && env.CURSOR_CONFIG_DIR && String(env.CURSOR_CONFIG_DIR).trim()) {
    return path.resolve(String(env.CURSOR_CONFIG_DIR).trim());
  }
  return path.join(home || os.homedir(), '.cursor');
}

function findCursorBinary(env = process.env) {
  const isWin = process.platform === 'win32';
  const home = (env && (env.HOME || env.USERPROFILE)) || os.homedir();
  const pathSep = isWin ? ';' : ':';
  const hasExplicitEmptyPath =
    env && Object.prototype.hasOwnProperty.call(env, 'PATH') && env.PATH === '';
  const rawDirs = ((env && env.PATH) || '').split(pathSep).filter(Boolean);
  const userExtraDirs = isWin
    ? [path.join(home, 'AppData', 'Local', 'Programs', 'cursor', 'resources', 'app', 'bin')]
    : [path.join(home, '.local', 'bin')];
  const systemExtraDirs = isWin ? [] : ['/usr/local/bin', '/opt/homebrew/bin'];
  const extraDirs = hasExplicitEmptyPath
    ? userExtraDirs
    : [...userExtraDirs, ...systemExtraDirs];
  const dirs = [...new Set([...rawDirs, ...extraDirs])];
  const names = isWin
    ? ['cursor.cmd', 'cursor.exe', 'cursor-agent.cmd', 'cursor-agent.exe']
    : ['cursor', 'cursor-agent'];
  for (const dir of dirs) {
    for (const name of names) {
      const candidate = path.join(dir, name);
      try {
        const st = fs.statSync(candidate);
        if (!st.isFile()) continue;
        if (!isWin) {
          if ((st.mode & 0o111) === 0) continue;
          fs.accessSync(candidate, fs.constants.X_OK);
        }
        return candidate;
      } catch {
        /* next */
      }
    }
  }
  return null;
}

function mergeCursorHooksJson(existing, pluginId, pluginDir) {
  if (typeof pluginId !== 'string' || !pluginId.trim() || /[\r\n\0]/.test(pluginId)) {
    throw new Error('Invalid Cursor pluginId');
  }
  if (typeof pluginDir !== 'string' || !pluginDir.trim()) {
    throw new Error('Invalid Cursor pluginDir');
  }
  const adapterPath = path.join(pluginDir, 'hooks', 'cursor-adapter.js');
  assertSafeAdapterPath(adapterPath);

  if (existing !== undefined && existing !== null && !isPlainObject(existing)) {
    throw new Error('Invalid Cursor hooks.json: expected a JSON plain object');
  }
  const base = existing ? { ...existing } : {};
  if (base.hooks !== undefined && !isPlainObject(base.hooks)) {
    throw new Error('Invalid Cursor hooks.json: "hooks" field must be a JSON plain object');
  }

  base.version = 1;
  const hooks = base.hooks ? { ...base.hooks } : {};
  const marker = `/${pluginId}/hooks/cursor-adapter.js`;
  const winMarker = `\\${pluginId}\\hooks\\cursor-adapter.js`;

  for (const spec of CURSOR_EVENTS) {
    const prev = Array.isArray(hooks[spec.event]) ? hooks[spec.event] : [];
    const filtered = prev.filter((item) => {
      if (!item || typeof item !== 'object') return true;
      const cmd = String(item.command || '');
      return !cmd.includes(marker) && !cmd.includes(winMarker) && item._crewPersona !== pluginId;
    });
    const entry = {
      command: `node "${adapterPath}" ${spec.event}`,
      timeout: 10,
    };
    if (spec.matcher) entry.matcher = spec.matcher;
    filtered.push(entry);
    hooks[spec.event] = filtered;
  }

  base.hooks = hooks;
  return base;
}

function copyPluginItemsSafe(rootDir, pluginDest, items, baseDir) {
  const resolvedDest = path.resolve(pluginDest);
  assertNoSymlinksInAncestors(resolvedDest, baseDir);
  const existingDest = assertNotSymlinkIfExists(resolvedDest, 'cursor plugin dir');
  if (existingDest) {
    if (!existingDest.isDirectory()) {
      throw new Error(`Refused overwriting non-directory cursor plugin dir: ${resolvedDest}`);
    }
    assertNoSymlinksInTree(resolvedDest, 'cursor plugin dir');
  }

  const parentDir = path.dirname(resolvedDest);
  assertNoSymlinksInAncestors(parentDir, baseDir);
  fs.mkdirSync(parentDir, { recursive: true });
  assertNotSymlinkIfExists(parentDir, 'cursor plugins dir');

  const nonce = `${process.pid}-${crypto.randomBytes(6).toString('hex')}`;
  const stageDir = `${resolvedDest}.stage-${nonce}`;
  const backupDir = `${resolvedDest}.bak-${nonce}`;
  let movedToBackup = false;

  try {
    fs.mkdirSync(stageDir, { mode: 0o755 });
    for (const item of items) {
      const src = path.join(rootDir, item);
      if (!fs.existsSync(src)) continue;
      assertNotSymlinkIfExists(src, `source item ${item}`);
      fs.cpSync(src, path.join(stageDir, item), {
        recursive: true,
        force: true,
        dereference: false,
        filter: (candidate) => !isExcludedFromInstall(rootDir, candidate),
      });
    }
    assertNoSymlinksInTree(stageDir, 'staged cursor plugin dir');

    const currentDest = assertNotSymlinkIfExists(resolvedDest, 'cursor plugin dir');
    if (currentDest) {
      fs.renameSync(resolvedDest, backupDir);
      movedToBackup = true;
    }
    fs.renameSync(stageDir, resolvedDest);
    if (movedToBackup) {
      try {
        fs.rmSync(backupDir, { recursive: true, force: true });
      } catch {
        // Non-fatal cleanup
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

function syncCursorHarness({ rootDir, pluginId, version, env = process.env, home, dryRun = false, noHooks = false, syncItems = [] }) {
  const resolvedHome = home || (env && (env.HOME || env.USERPROFILE)) || os.homedir();
  const cursorRoot = resolveCursorRoot(resolvedHome, env);
  const binPath = findCursorBinary(env);
  const hasDir = fs.existsSync(cursorRoot);

  if (!binPath && !hasDir) {
    return {
      harness: 'Cursor',
      id: 'cursor',
      detected: false,
      status: 'skipped',
      pruned: [],
      targets: [],
      copiedCount: 0,
      action: 'skipped (not installed)',
    };
  }

  if (dryRun) {
    return {
      harness: 'Cursor',
      id: 'cursor',
      detected: true,
      binary: binPath || cursorRoot,
      status: 'would-sync',
      pruned: [],
      targets: [cursorRoot],
      copiedCount: 0,
      action: `would sync plugin, rules, skills, agents & hooks -> v${version}`,
    };
  }

  assertNoSymlinksInAncestors(cursorRoot, resolvedHome);
  const cursorRootStat = assertNotSymlinkIfExists(cursorRoot, 'cursor root');
  if (cursorRootStat && !cursorRootStat.isDirectory()) {
    throw new Error(`Invalid cursor root: expected directory at ${cursorRoot}`);
  }
  fs.mkdirSync(cursorRoot, { recursive: true });

  const pluginsDir = path.join(cursorRoot, 'plugins');
  const pluginDest = path.join(pluginsDir, pluginId);
  assertNotSymlinkIfExists(pluginsDir, 'cursor plugins dir');

  // Validate hooks.json and adapterPath BEFORE mutating plugin files so corrupt
  // hooks.json or unsafe paths fail closed cleanly without partial writes.
  const hooksFile = path.join(cursorRoot, 'hooks.json');
  let mergedHooks = null;
  if (!noHooks) {
    const hooksStat = assertNotSymlinkIfExists(hooksFile, 'cursor hooks.json');
    let existingHooks = {};
    if (hooksStat) {
      if (!hooksStat.isFile()) {
        throw new Error(`Invalid cursor hooks.json: expected regular file at ${hooksFile}`);
      }
      const rawHooks = readRegularFileBounded(hooksFile, {
        baseDir: cursorRoot,
        label: 'cursor hooks.json',
      });
      existingHooks = parseJsonPlainObject(rawHooks, 'cursor hooks.json');
    }
    mergedHooks = mergeCursorHooksJson(existingHooks, pluginId, pluginDest);
  }

  const items =
    syncItems.length > 0
      ? syncItems
      : [
          'AGENTS.md',
          'README.md',
          'package.json',
          'crew-persona.json',
          '.cursor-plugin',
          'rules',
          'skills',
          'agents',
          'hooks',
          'lib',
          'assets',
        ];
  copyPluginItemsSafe(rootDir, pluginDest, items, cursorRoot);

  // Sync skills into ~/.cursor/skills/<skill-name>
  const srcSkills = path.join(rootDir, 'skills');
  if (fs.existsSync(srcSkills)) {
    const destSkills = path.join(cursorRoot, 'skills');
    assertNotSymlinkIfExists(destSkills, 'cursor skills dir');
    fs.mkdirSync(destSkills, { recursive: true });
    for (const ent of fs.readdirSync(srcSkills, { withFileTypes: true })) {
      if (!ent.isDirectory()) continue;
      if (!fs.existsSync(path.join(srcSkills, ent.name, 'SKILL.md'))) continue;
      const target = path.join(destSkills, ent.name);
      copyDirTreeSafe(path.join(srcSkills, ent.name), target, {
        baseDir: cursorRoot,
        label: 'cursor skill dir',
      });
    }
  }

  // Sync agents into ~/.cursor/agents/
  const srcAgents = path.join(rootDir, 'agents');
  if (fs.existsSync(srcAgents)) {
    const destAgents = path.join(cursorRoot, 'agents');
    assertNotSymlinkIfExists(destAgents, 'cursor agents dir');
    fs.mkdirSync(destAgents, { recursive: true });
    for (const ent of fs.readdirSync(srcAgents, { withFileTypes: true })) {
      if (!ent.isFile() || !ent.name.endsWith('.md')) continue;
      const target = path.join(destAgents, ent.name);
      copyFileSafe(path.join(srcAgents, ent.name), target, {
        mode: 0o644,
        baseDir: cursorRoot,
        srcBaseDir: rootDir,
        label: 'cursor agent file',
      });
    }
  }

  // Sync Cursor MDC rule into ~/.cursor/rules/<pluginId>.mdc
  const srcRules = path.join(rootDir, 'rules');
  if (fs.existsSync(srcRules)) {
    const destRules = path.join(cursorRoot, 'rules');
    assertNotSymlinkIfExists(destRules, 'cursor rules dir');
    fs.mkdirSync(destRules, { recursive: true });
    for (const ent of fs.readdirSync(srcRules, { withFileTypes: true })) {
      if (!ent.isFile() || !ent.name.endsWith('.mdc')) continue;
      const target = path.join(destRules, ent.name);
      copyFileSafe(path.join(srcRules, ent.name), target, {
        mode: 0o644,
        baseDir: cursorRoot,
        srcBaseDir: rootDir,
        label: 'cursor rule file',
      });
    }
  }

  if (!noHooks && mergedHooks) {
    writeFileAtomicSafe(hooksFile, JSON.stringify(mergedHooks, null, 2) + '\n', {
      mode: 0o600,
      baseDir: cursorRoot,
      label: 'cursor hooks.json',
    });
  }

  return {
    harness: 'Cursor',
    id: 'cursor',
    detected: true,
    binary: binPath || cursorRoot,
    status: 'synced',
    pruned: [],
    targets: [pluginDest],
    copiedCount: items.length,
    action: noHooks
      ? `synced plugin, rules, skills & agents -> v${version} (managed/--no-hooks)`
      : `synced plugin, rules, skills, agents & hooks -> v${version}`,
  };
}

module.exports = {
  CURSOR_EVENTS,
  resolveCursorRoot,
  findCursorBinary,
  mergeCursorHooksJson,
  syncCursorHarness,
};
