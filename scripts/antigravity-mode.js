'use strict';

// Zero-dependency helper for reversible Antigravity 1x skills vs. 4x custom-agents mode.
// Avoids Antigravity CLI >= 1.5.17's 4x custom-agent quota billing multiplier while keeping
// a clean one-flag rollback (--antigravity-mode=agents) and fail-closed symlink checks.

const fs = require('node:fs');
const path = require('node:path');
const {
  assertNoSymlinksInAncestors,
  assertNotSymlinkIfExists,
  assertNoSymlinksInTree,
  readRegularFileBounded,
  parseJsonPlainObject,
  writeFileAtomicSafe,
  copyDirTreeSafe,
} = require('../lib/fs-safe');

const SKILLS_ALIASES = new Set(['skills', 'skill', '1x', 'off', 'disabled', 'false', '0']);
const AGENTS_ALIASES = new Set(['agents', 'agent', 'custom', '4x', 'on', 'enabled', 'true', '1']);

const RULE_START = '<!-- crew-antigravity-1x:start -->';
const RULE_END = '<!-- crew-antigravity-1x:end -->';

function normalizeAntigravityMode(raw, flagName = '--antigravity-mode', opts = {}) {
  const requireValue = Boolean(opts && opts.requireValue);
  if (raw === undefined || raw === null) {
    if (requireValue) {
      throw new Error(`Invalid ${flagName}: expected skills or agents`);
    }
    return 'skills';
  }
  const normalized = String(raw).trim().toLowerCase();
  if (normalized === '') {
    if (requireValue) {
      throw new Error(`Invalid ${flagName}: expected skills or agents`);
    }
    return 'skills';
  }
  if (SKILLS_ALIASES.has(normalized)) return 'skills';
  if (AGENTS_ALIASES.has(normalized)) return 'agents';
  throw new Error(`Invalid ${flagName}: expected skills or agents`);
}

function resolveAntigravityMode(options = {}, env = process.env) {
  if (
    options &&
    options.antigravityMode !== undefined &&
    options.antigravityMode !== null &&
    String(options.antigravityMode).trim() !== ''
  ) {
    return normalizeAntigravityMode(options.antigravityMode, '--antigravity-mode');
  }
  if (
    env &&
    env.CREW_ANTIGRAVITY_MODE !== undefined &&
    env.CREW_ANTIGRAVITY_MODE !== null &&
    String(env.CREW_ANTIGRAVITY_MODE).trim() !== ''
  ) {
    return normalizeAntigravityMode(env.CREW_ANTIGRAVITY_MODE, 'CREW_ANTIGRAVITY_MODE');
  }
  return 'skills';
}

function syncAntigravityManifestAgentsField(pluginDir, resolvedMode) {
  const agentsDir = path.join(pluginDir, 'agents');
  const agentsDirStat = assertNotSymlinkIfExists(agentsDir, 'Antigravity agents');
  const hasAgentsDir = Boolean(agentsDirStat && agentsDirStat.isDirectory());

  const manifestRelPaths = [
    'plugin.json',
    path.join('.cursor-plugin', 'plugin.json'),
  ];

  let changed = false;
  for (const relPath of manifestRelPaths) {
    const manifestPath = path.join(pluginDir, relPath);
    const parentDir = path.dirname(manifestPath);
    if (parentDir !== pluginDir) {
      assertNotSymlinkIfExists(parentDir, `Antigravity manifest directory (${relPath})`);
    }
    const manifestStat = assertNotSymlinkIfExists(manifestPath, `Antigravity ${relPath}`);
    if (!manifestStat) continue;
    if (!manifestStat.isFile()) {
      throw new Error(`Invalid Antigravity manifest path: expected regular file at ${manifestPath}`);
    }

    const raw = readRegularFileBounded(manifestPath, {
      baseDir: pluginDir,
      label: `Antigravity ${relPath}`,
    });
    const manifest = parseJsonPlainObject(raw, `Antigravity ${relPath}`);

    if (resolvedMode === 'skills') {
      if (Object.prototype.hasOwnProperty.call(manifest, 'agents')) {
        delete manifest.agents;
        writeFileAtomicSafe(manifestPath, JSON.stringify(manifest, null, 2) + '\n', {
          mode: 0o644,
          baseDir: pluginDir,
          label: `Antigravity ${relPath}`,
        });
        changed = true;
      }
    } else if (resolvedMode === 'agents' && hasAgentsDir) {
      if (manifest.agents !== './agents') {
        manifest.agents = './agents';
        writeFileAtomicSafe(manifestPath, JSON.stringify(manifest, null, 2) + '\n', {
          mode: 0o644,
          baseDir: pluginDir,
          label: `Antigravity ${relPath}`,
        });
        changed = true;
      }
    }
  }
  return changed;
}

function applyAntigravityPluginMode(pluginDir, mode = 'skills', opts = {}) {
  if (typeof pluginDir !== 'string' || !pluginDir.trim()) {
    throw new Error('Invalid Antigravity pluginDir: expected non-empty path');
  }
  const resolvedMode = normalizeAntigravityMode(mode, 'mode');
  const agentsDir = path.join(pluginDir, 'agents');
  const disabledDir = path.join(pluginDir, 'agents.disabled');

  const pluginStat = assertNotSymlinkIfExists(pluginDir, 'Antigravity pluginDir');
  assertNoSymlinksInAncestors(pluginDir, opts && opts.baseDir);
  const agentsStat = assertNotSymlinkIfExists(agentsDir, 'Antigravity agents');
  const disabledStat = assertNotSymlinkIfExists(disabledDir, 'Antigravity agents.disabled');

  if (!pluginStat) {
    return { mode: resolvedMode, changed: false, pluginDir, agentsDir, disabledDir };
  }
  if (!pluginStat.isDirectory()) {
    throw new Error(`Invalid Antigravity pluginDir: expected directory at ${pluginDir}`);
  }

  // Fail closed on any nested symlink anywhere inside pluginDir (including agents/ or agents.disabled/)
  assertNoSymlinksInTree(pluginDir, 'Antigravity pluginDir');

  let dirChanged = false;
  if (resolvedMode === 'skills') {
    if (agentsStat) {
      if (!agentsStat.isDirectory()) {
        throw new Error(`Invalid Antigravity agents path: expected directory at ${agentsDir}`);
      }
      if (disabledStat && !disabledStat.isDirectory()) {
        throw new Error(`Invalid Antigravity agents.disabled path: expected directory at ${disabledDir}`);
      }
      copyDirTreeSafe(agentsDir, disabledDir, {
        baseDir: pluginDir,
        label: 'Antigravity agents.disabled',
      });
      assertNotSymlinkIfExists(agentsDir, 'Antigravity agents');
      fs.rmSync(agentsDir, { recursive: true, force: true });
      dirChanged = true;
    }
  } else {
    // resolvedMode === 'agents'
    if (disabledStat) {
      if (!disabledStat.isDirectory()) {
        throw new Error(`Invalid Antigravity agents.disabled path: expected directory at ${disabledDir}`);
      }
      if (agentsStat && !agentsStat.isDirectory()) {
        throw new Error(`Invalid Antigravity agents path: expected directory at ${agentsDir}`);
      }
      copyDirTreeSafe(disabledDir, agentsDir, {
        baseDir: pluginDir,
        label: 'Antigravity agents',
      });
      assertNotSymlinkIfExists(disabledDir, 'Antigravity agents.disabled');
      fs.rmSync(disabledDir, { recursive: true, force: true });
      dirChanged = true;
    }
  }

  const manifestChanged = syncAntigravityManifestAgentsField(pluginDir, resolvedMode);
  return {
    mode: resolvedMode,
    changed: dirChanged || manifestChanged,
    pluginDir,
    agentsDir,
    disabledDir,
  };
}

function buildAntigravity1xRuleBlock() {
  return [
    RULE_START,
    '## Crew / Plugin 1x Delegation Rule (Antigravity CLI >= 1.5.17)',
    '- Never use `define_subagent` or custom plugin agents on Antigravity (avoids 4x custom-agent quota billing).',
    '- Use inline skills or built-in `research` / `self` and read `~/.gemini/config/plugins/<persona>/agents.disabled/<role>.md` or `skills/<skill>/SKILL.md` for role instructions.',
    '- Revert to native custom agents anytime by re-running the installer with `--antigravity-mode=agents`.',
    RULE_END,
  ].join('\n');
}

function upsertFencedBlock(existingContent, fencedBlock) {
  const startIdx = existingContent.indexOf(RULE_START);
  const endIdx = startIdx === -1 ? -1 : existingContent.indexOf(RULE_END, startIdx);
  if (startIdx !== -1 && endIdx !== -1) {
    const endPos = endIdx + RULE_END.length;
    return existingContent.slice(0, startIdx) + fencedBlock + existingContent.slice(endPos);
  }
  const trimmed = existingContent.replace(/\s+$/, '');
  return trimmed ? `${trimmed}\n\n${fencedBlock}\n` : `${fencedBlock}\n`;
}

function removeFencedBlock(existingContent) {
  const startIdx = existingContent.indexOf(RULE_START);
  const endIdx = startIdx === -1 ? -1 : existingContent.indexOf(RULE_END, startIdx);
  if (startIdx === -1 || endIdx === -1) {
    return { content: existingContent, found: false };
  }
  const before = existingContent.slice(0, startIdx);
  const after = existingContent.slice(endIdx + RULE_END.length);
  const hasBefore = before.trim().length > 0;
  const hasAfter = after.trim().length > 0;

  let next;
  if (!hasBefore && !hasAfter) {
    next = '';
  } else if (!hasBefore) {
    next = after.replace(/^(?:\r?\n)+/, '');
  } else if (!hasAfter) {
    next = before.replace(/\s+$/, '') + '\n';
  } else {
    next = before.replace(/\s+$/, '') + '\n\n' + after.replace(/^(?:\r?\n)+/, '');
  }
  return { content: next, found: true };
}

function writeFileAtomicSameDir(filePath, content, options = {}) {
  writeFileAtomicSafe(filePath, content, {
    mode: 0o644,
    ...options,
  });
}

function syncAntigravityGlobalRule(home, mode = 'skills') {
  if (typeof home !== 'string' || !home.trim()) {
    throw new Error('Invalid home directory: expected non-empty path');
  }
  const resolvedMode = normalizeAntigravityMode(mode, 'mode');
  const geminiDir = path.join(home, '.gemini');
  const geminiMdPath = path.join(geminiDir, 'GEMINI.md');

  const geminiDirStat = assertNotSymlinkIfExists(geminiDir, '.gemini directory');
  if (geminiDirStat && !geminiDirStat.isDirectory()) {
    throw new Error(`Invalid .gemini path: expected directory at ${geminiDir}`);
  }
  const geminiMdStat = assertNotSymlinkIfExists(geminiMdPath, 'GEMINI.md');
  if (geminiMdStat && !geminiMdStat.isFile()) {
    throw new Error(`Invalid GEMINI.md path: expected regular file at ${geminiMdPath}`);
  }
  assertNoSymlinksInAncestors(geminiMdPath, home);

  if (resolvedMode === 'agents') {
    if (!geminiMdStat) {
      return { mode: resolvedMode, changed: false, filePath: geminiMdPath };
    }
    const prev = readRegularFileBounded(geminiMdPath, { baseDir: home, label: 'GEMINI.md' });
    const { content: next, found } = removeFencedBlock(prev);
    if (!found || next === prev) {
      return { mode: resolvedMode, changed: false, filePath: geminiMdPath };
    }
    writeFileAtomicSameDir(geminiMdPath, next, { baseDir: home, label: 'GEMINI.md' });
    return { mode: resolvedMode, changed: true, filePath: geminiMdPath };
  }

  // resolvedMode === 'skills'
  if (!geminiDirStat) {
    fs.mkdirSync(geminiDir, { recursive: true });
  }
  const prev = geminiMdStat
    ? readRegularFileBounded(geminiMdPath, { baseDir: home, label: 'GEMINI.md' })
    : '';
  const next = upsertFencedBlock(prev, buildAntigravity1xRuleBlock());
  if (geminiMdStat && next === prev) {
    return { mode: resolvedMode, changed: false, filePath: geminiMdPath };
  }
  writeFileAtomicSameDir(geminiMdPath, next, { baseDir: home, label: 'GEMINI.md' });
  return { mode: resolvedMode, changed: true, filePath: geminiMdPath };
}

module.exports = {
  RULE_START,
  RULE_END,
  normalizeAntigravityMode,
  resolveAntigravityMode,
  applyAntigravityPluginMode,
  syncAntigravityGlobalRule,
};
