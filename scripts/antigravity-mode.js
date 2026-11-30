'use strict';

// Zero-dependency helper for reversible Antigravity 1x skills vs. 4x custom-agents mode.
// Avoids Antigravity CLI >= 1.5.17's 4x custom-agent quota billing multiplier while keeping
// a clean one-flag rollback (--antigravity-mode=agents) and fail-closed symlink checks.

const fs = require('node:fs');
const path = require('node:path');

const SKILLS_ALIASES = new Set(['skills', 'skill', '1x', 'off', 'disabled', 'false', '0']);
const AGENTS_ALIASES = new Set(['agents', 'agent', 'custom', '4x', 'on', 'enabled', 'true', '1']);

const RULE_START = '<!-- crew-antigravity-1x:start -->';
const RULE_END = '<!-- crew-antigravity-1x:end -->';

let atomicNonce = 0;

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

function lstatIfExists(targetPath, label) {
  let st;
  try {
    st = fs.lstatSync(targetPath);
  } catch (err) {
    if (err && err.code === 'ENOENT') return null;
    throw err;
  }
  if (st.isSymbolicLink()) {
    throw new Error(`Anti-hijack violation: ${label} must not be a symlink (${targetPath})`);
  }
  return st;
}

function applyAntigravityPluginMode(pluginDir, mode = 'skills') {
  if (typeof pluginDir !== 'string' || !pluginDir.trim()) {
    throw new Error('Invalid Antigravity pluginDir: expected non-empty path');
  }
  const resolvedMode = normalizeAntigravityMode(mode, 'mode');
  const agentsDir = path.join(pluginDir, 'agents');
  const disabledDir = path.join(pluginDir, 'agents.disabled');

  const pluginStat = lstatIfExists(pluginDir, 'Antigravity pluginDir');
  const agentsStat = lstatIfExists(agentsDir, 'Antigravity agents');
  const disabledStat = lstatIfExists(disabledDir, 'Antigravity agents.disabled');

  if (!pluginStat) {
    return { mode: resolvedMode, changed: false, pluginDir, agentsDir, disabledDir };
  }
  if (!pluginStat.isDirectory()) {
    throw new Error(`Invalid Antigravity pluginDir: expected directory at ${pluginDir}`);
  }

  if (resolvedMode === 'skills') {
    if (agentsStat) {
      if (!agentsStat.isDirectory()) {
        throw new Error(`Invalid Antigravity agents path: expected directory at ${agentsDir}`);
      }
      if (disabledStat && !disabledStat.isDirectory()) {
        throw new Error(`Invalid Antigravity agents.disabled path: expected directory at ${disabledDir}`);
      }
      fs.cpSync(agentsDir, disabledDir, { recursive: true, force: true, dereference: false });
      fs.rmSync(agentsDir, { recursive: true, force: true });
      return { mode: resolvedMode, changed: true, pluginDir, agentsDir, disabledDir };
    }
    return { mode: resolvedMode, changed: false, pluginDir, agentsDir, disabledDir };
  }

  // resolvedMode === 'agents'
  if (disabledStat) {
    if (!disabledStat.isDirectory()) {
      throw new Error(`Invalid Antigravity agents.disabled path: expected directory at ${disabledDir}`);
    }
    if (agentsStat && !agentsStat.isDirectory()) {
      throw new Error(`Invalid Antigravity agents path: expected directory at ${agentsDir}`);
    }
    fs.cpSync(disabledDir, agentsDir, { recursive: true, force: true, dereference: false });
    fs.rmSync(disabledDir, { recursive: true, force: true });
    return { mode: resolvedMode, changed: true, pluginDir, agentsDir, disabledDir };
  }
  return { mode: resolvedMode, changed: false, pluginDir, agentsDir, disabledDir };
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
    next = after.replace(/^\r?\n+/, '');
  } else if (!hasAfter) {
    next = before.replace(/\s+$/, '') + '\n';
  } else {
    next = before.replace(/\s+$/, '') + '\n\n' + after.replace(/^\r?\n+/, '');
  }
  return { content: next, found: true };
}

function writeFileAtomicSameDir(filePath, content) {
  const dir = path.dirname(filePath);
  const base = path.basename(filePath);
  const tmpPath = path.join(dir, `.${base}.${process.pid}.${Date.now()}-${++atomicNonce}.tmp`);
  try {
    fs.writeFileSync(tmpPath, content, { encoding: 'utf8', mode: 0o644 });
    fs.renameSync(tmpPath, filePath);
  } catch (err) {
    try {
      fs.rmSync(tmpPath, { force: true });
    } catch {
      // Ignore cleanup error
    }
    throw err;
  }
}

function syncAntigravityGlobalRule(home, mode = 'skills') {
  if (typeof home !== 'string' || !home.trim()) {
    throw new Error('Invalid home directory: expected non-empty path');
  }
  const resolvedMode = normalizeAntigravityMode(mode, 'mode');
  const geminiDir = path.join(home, '.gemini');
  const geminiMdPath = path.join(geminiDir, 'GEMINI.md');

  const geminiDirStat = lstatIfExists(geminiDir, '.gemini directory');
  if (geminiDirStat && !geminiDirStat.isDirectory()) {
    throw new Error(`Invalid .gemini path: expected directory at ${geminiDir}`);
  }
  const geminiMdStat = lstatIfExists(geminiMdPath, 'GEMINI.md');
  if (geminiMdStat && !geminiMdStat.isFile()) {
    throw new Error(`Invalid GEMINI.md path: expected regular file at ${geminiMdPath}`);
  }

  if (resolvedMode === 'agents') {
    if (!geminiMdStat) {
      return { mode: resolvedMode, changed: false, filePath: geminiMdPath };
    }
    const prev = fs.readFileSync(geminiMdPath, 'utf8');
    const { content: next, found } = removeFencedBlock(prev);
    if (!found || next === prev) {
      return { mode: resolvedMode, changed: false, filePath: geminiMdPath };
    }
    writeFileAtomicSameDir(geminiMdPath, next);
    return { mode: resolvedMode, changed: true, filePath: geminiMdPath };
  }

  // resolvedMode === 'skills'
  if (!geminiDirStat) {
    fs.mkdirSync(geminiDir, { recursive: true });
  }
  const prev = geminiMdStat ? fs.readFileSync(geminiMdPath, 'utf8') : '';
  const next = upsertFencedBlock(prev, buildAntigravity1xRuleBlock());
  if (geminiMdStat && next === prev) {
    return { mode: resolvedMode, changed: false, filePath: geminiMdPath };
  }
  writeFileAtomicSameDir(geminiMdPath, next);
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
