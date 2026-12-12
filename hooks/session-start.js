'use strict';
const _act = require('./activation');
// SessionStart: load the UserChamp (Rescue Ray / Rae) ruleset for this session's level and persona,
// adapt rules cleanly for Singleton vs. 13-Persona Multi-Peer Ensemble mode, append the compact
// <= 800-token .userchamp.json digest (never dumping raw JSON; gating Crew Peers [active] to
// ensembleInfo.isEnsembleLeader), inject Deviation-Driven top-K memories from unified
// $CREW_CONFIG_DIR (~/.config/crew) within <= 2,000 tok default / <= 2,500 tok hard cap,
// and surface Crew Spark (✦) status (.crew/sparks.yaml primary, .maestro/cue.yaml read-fallback).
// Zero external dependencies, Node >=18.

const {
  readInput,
  readLevel,
  writeLevel,
  defaultPersona,
  emitContext,
  rules,
  detectCrewEnsemble,
  formatEnsembleRules,
  defaultLevel,
  stateDir,
} = require('./lib');
const {
  STORE_DIGEST_MAX_TOKENS,
  readStore,
  detectSparkConfig,
  readVibesContext,
  readCrewPeerStores,
  formatStoreDigest,
} = require('./store');
const {
  DEFAULT_INJECT_MAX_TOKENS,
  HARD_INJECT_MAX_TOKENS,
  selectMemoriesForTurn,
} = require('./memory');
const {
  evaluateToolingState,
  formatToolingRuntimeHint,
} = require('./tooling');
const {
  maybeSpawnBackgroundUpdateCheck,
} = require('../lib/auto-update');

function buildQueryContext(cfg, input) {
  const tags = [];
  const parts = [];
  if (input && typeof input.prompt === 'string' && input.prompt.trim()) {
    parts.push(input.prompt.trim());
  }
  if (input && typeof input.source === 'string' && input.source.trim()) {
    tags.push(input.source.trim().toLowerCase());
  }
  if (cfg && Array.isArray(cfg.activeTickets)) {
    for (const t of cfg.activeTickets.slice(0, 5)) {
      if (t && t.status !== 'loop_closed' && t.status !== 'closed') {
        if (t.category) tags.push(String(t.category).toLowerCase());
        if (t.summary) parts.push(String(t.summary));
      }
    }
  }
  if (cfg && Array.isArray(cfg.churnSignals)) {
    for (const c of cfg.churnSignals.slice(0, 3)) {
      if (c && c.theme) parts.push(String(c.theme));
    }
  }
  return {
    text: parts.join(' '),
    tags,
  };
}

function buildSessionStartContext(input = {}, env = process.env) {
  const sessionId = input && input.session_id;
  const level = readLevel(sessionId, env);
  try {
    writeLevel(sessionId, level, env);
  } catch {
    // Best-effort per-session level marker
  }
  if (level === 'off') return '';

  const cwd = (input && input.cwd) || process.cwd();
  const cfg = readStore(cwd, env);
  const persona = (cfg && cfg.persona) || defaultPersona(env);
  const compartment = (cfg && cfg.complianceCompartment) || 'commercial';
  const enclaveId = (cfg && cfg.enclaveId) || null;
  const teamSlug = (cfg && cfg.teamSlug) || 'default';

  const maxDigestTokens = Math.min(
    STORE_DIGEST_MAX_TOKENS,
    Math.max(64, Number(cfg && cfg.memoryConfig && cfg.memoryConfig.maxDigestTokens) || STORE_DIGEST_MAX_TOKENS)
  );
  const maxInjectTokens = Math.min(
    HARD_INJECT_MAX_TOKENS,
    Math.max(100, Number(cfg && cfg.memoryConfig && cfg.memoryConfig.maxInjectTokens) || DEFAULT_INJECT_MAX_TOKENS)
  );

  const ensembleInfo = detectCrewEnsemble('userchamp', cwd, env);
  let text = formatEnsembleRules(rules(level, persona), ensembleInfo);

  try {
    const toolingHint = formatToolingRuntimeHint(evaluateToolingState({ cwd, env }));
    if (toolingHint) {
      text += '\n\n' + toolingHint;
    }
  } catch {
    // Best-effort runtime tooling hint
  }

  try {
    const spark = detectSparkConfig(cwd);
    const vibes = readVibesContext(cwd);
    const peerInfo = readCrewPeerStores(cwd);
    const hasWorkspaceSignals =
      Boolean(cfg) ||
      spark.present ||
      Boolean(vibes) ||
      peerInfo.inboxPending > 0 ||
      (ensembleInfo.isEnsembleLeader && Object.keys(peerInfo.peers).length > 0);
    if (hasWorkspaceSignals) {
      const digest = formatStoreDigest(cwd, env, {
        includeCrewPeers: ensembleInfo.isEnsembleLeader,
        maxTokens: maxDigestTokens,
      });
      if (digest) {
        text += '\n\n' + digest;
      }
    }
  } catch {
    // Best-effort compact store digest
  }

  try {
    const selected = selectMemoriesForTurn(buildQueryContext(cfg, input), {
      env,
      classification: compartment,
      enclaveId,
      teamSlug,
      maxTokens: maxInjectTokens,
    });
    if (selected && selected.formatted) {
      text += '\n\n' + selected.formatted;
    }
  } catch {
    // Best-effort unified 3-Tier Memory injection
  }

  return text;
}

module.exports = { buildSessionStartContext };


async function _runActivatedSessionStart() {
  const input = await readInput();
  try {
    maybeSpawnBackgroundUpdateCheck({
      env: process.env,
      harness: input && typeof input.harness === 'string' ? input.harness : null,
    });
  } catch {
    // Non-blocking, zero-stdout daily solo auto-update trigger
  }
  const sessionId = input.session_id || input.sessionId || '';
  const cwd = input.cwd || process.cwd();
  const sDir = typeof stateDir === 'function' ? stateDir(process.env) : null;
  const act = _act.resolveActivation('userchamp', sessionId, process.env, {
    personaStateDir: sDir,
    defaultLevelFn: typeof defaultLevel === 'function' ? defaultLevel : null,
  });
  if (!act.active) return;
  try { writeLevel(sessionId, act.level, process.env); } catch { /* best-effort */ }
  const ensembleInfo = detectCrewEnsemble('userchamp', cwd, process.env);
  if (act.mode === 'crew') {
    if (ensembleInfo.isEnsembleLeader || (ensembleInfo.installedPeers && ensembleInfo.installedPeers.length <= 1)) {
      const roster = _act.formatCrewRosterBanner(ensembleInfo, act.level);
      if (roster) emitContext('SessionStart', roster);
    }
    return;
  }
  const text = buildSessionStartContext(input, { ...process.env, USERCHAMP_LEVEL: act.level });
  _act.markHydrated('userchamp', sessionId, sDir);
  if (text) emitContext('SessionStart', text);
}

if (require.main === module) {
  _runActivatedSessionStart()
    .catch(() => {})
    .finally(() => setTimeout(() => process.exit(0), 0));
}

module.exports.buildFullContext = function buildFullContext(input = {}, env = process.env, _ens = null, levelOverride = null) {
  const e = levelOverride ? { ...(env || process.env), USERCHAMP_LEVEL: levelOverride } : (env || process.env);
  return buildSessionStartContext(input, e);
};
