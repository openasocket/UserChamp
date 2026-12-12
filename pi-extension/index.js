// UserChamp (Rescue Ray / Rae) native extension for Pi and Oh My Pi (omp).
// Renders live TUI status indicator (e.g. ● 🛟 userchamp(ray): FULL · draft_only),
// registers /userchamp, /ray, /rae, and /userchamp-triage|kb|churn|ticket|memory commands
// with tab completion, and injects the ensemble-adapted ruleset, compact <= 800-token
// .userchamp.json digest, and Deviation-Driven top-K unified $CREW_CONFIG_DIR memories
// (<= 2,000 tok) on before_agent_start.
// Zero external dependencies, Node >=18.

import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const {
  LEVELS,
  DEFAULT_LEVEL,
  normalizeLevel,
  normalizePersona,
  personaLabel,
  defaultLevel,
  defaultPersona,
  readGuardStats,
  rules,
  detectCrewEnsemble,
  formatEnsembleRules,
} = require('../hooks/lib.js');
const {
  STORE_DIGEST_MAX_TOKENS,
  readStore,
  writeStore,
  detectSparkConfig,
  formatStoreDigest,
} = require('../hooks/store.js');
const {
  DEFAULT_INJECT_MAX_TOKENS,
  HARD_INJECT_MAX_TOKENS,
  selectMemoriesForTurn,
} = require('../hooks/memory.js');
const { parseCommand, handleSubcommand } = require('../hooks/prompt.js');
const { maybeSpawnBackgroundUpdateCheck } = require('../lib/auto-update.js');

export function parseUserchampCommand(rawInput, currentLevel = DEFAULT_LEVEL) {
  const trimmed = String(rawInput || '').trim();
  if (!trimmed) {
    return currentLevel && currentLevel !== 'off'
      ? { type: 'status' }
      : { type: 'set-level', level: DEFAULT_LEVEL };
  }
  const verb = trimmed.split(/\s+/)[0].toLowerCase();
  if (verb === 'status') return { type: 'status' };

  const parsed = parseCommand(`/userchamp ${trimmed}`);
  if (!parsed || parsed === 'unknown') return { type: 'invalid' };
  if (parsed === 'on') {
    return {
      type: 'set-level',
      level: currentLevel === 'off' ? DEFAULT_LEVEL : currentLevel,
    };
  }
  if (typeof parsed === 'string') {
    const lvl = normalizeLevel(parsed);
    return lvl ? { type: 'set-level', level: lvl } : { type: 'invalid' };
  }
  if (typeof parsed === 'object' && parsed.action) {
    return { type: 'subcommand', cmd: parsed };
  }
  return { type: 'invalid' };
}

function buildQueryContext(cfg) {
  const tags = [];
  const parts = [];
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
  return { text: parts.join(' '), tags };
}

export default function registerUserchampPi(host) {
  let activeLevel = defaultLevel();
  let agentBusy = false;

  function renderStatusStrip(ctx) {
    const ui = ctx?.ui;
    if (!ui?.setStatus) return;
    if (activeLevel === 'off') {
      ui.setStatus('userchamp', undefined);
      return;
    }
    let paint = (_tone, text) => text;
    try {
      if (ui.theme && typeof ui.theme.fg === 'function') {
        paint = (t, s) => ui.theme.fg(t, s);
      }
    } catch {
      return;
    }

    const cwd = process.cwd();
    const cfg = readStore(cwd);
    const persona = (cfg && cfg.persona) || defaultPersona();
    const trustStep = (cfg && cfg.outboundTrustStep) || 'draft_only';
    const breakerTripped = Boolean(cfg && cfg.crisisBreaker && cfg.crisisBreaker.tripped);
    const compartment = (cfg && cfg.complianceCompartment) || 'commercial';
    const openTickets =
      cfg && Array.isArray(cfg.activeTickets)
        ? cfg.activeTickets.filter((t) => t && t.status !== 'loop_closed' && t.status !== 'closed').length
        : 0;
    const guard = readGuardStats();

    const dot = agentBusy ? paint('accent', '●') : paint('dim', '○');
    const badge = `${dot} 🛟 ${paint('muted', `userchamp(${persona}):`)} ${paint('text', activeLevel.toUpperCase())}`;
    const details = [trustStep];
    if (breakerTripped) details.push('🚨 BREAKER');
    if (compartment !== 'commercial') details.push(compartment.toUpperCase());
    if (openTickets > 0) details.push(`🎫 ${openTickets}`);
    if (guard && guard.total > 0) details.push(`🛡️ ${guard.total} blocked`);
    const suffix = details.length ? paint('muted', ` · ${details.join(' · ')}`) : '';
    ui.setStatus('userchamp', badge + suffix);
  }

  const commandCompletions = [
    ...LEVELS,
    'ultra',
    'off',
    'status',
    'persona ray',
    'persona rae',
    'trust-step draft_only',
    'trust-step supervised_auto_reply',
    'trust-step autonomous_circuit_breaker',
    'breaker status',
    'breaker trip ',
    'breaker reset',
    'kb ',
    'compartment commercial',
    'compartment cmmc',
    'compartment finsec',
    'compartment hipaa',
    'memory inspect',
    'memory pin ',
    'memory unpin ',
    'memory edit ',
    'memory forget ',
    'memory reset',
    'crew',
    'share on',
    'share off',
  ];

  const commandSpec = {
    description:
      'Configure UserChamp level (lite|full|paranoid|off), persona (ray|rae), trust-step, breaker, kb, compartment, memory, crew, or git sharing',
    getArgumentCompletions: (prefix) => {
      const p = String(prefix || '').trimStart();
      return commandCompletions
        .filter((opt) => opt.startsWith(p))
        .map((value) => ({ value, label: value }));
    },
    handler: async (args, ctx) => {
      const parsed = parseUserchampCommand(args, activeLevel);
      const cwd = process.cwd();

      if (parsed.type === 'status') {
        const cfg = readStore(cwd);
        const persona = (cfg && cfg.persona) || defaultPersona();
        const trustStep = (cfg && cfg.outboundTrustStep) || 'draft_only';
        const breaker = cfg && cfg.crisisBreaker && cfg.crisisBreaker.tripped ? 'TRIPPED' : 'armed';
        const comp = (cfg && cfg.complianceCompartment) || 'commercial';
        ctx?.ui?.notify?.(
          `UserChamp [${activeLevel}] • ${personaLabel(persona)} • trust=${trustStep} • breaker=${breaker} • compartment=${comp}`,
          'info'
        );
        return;
      }

      if (parsed.type === 'set-level') {
        activeLevel = parsed.level;
        host.appendEntry?.('userchamp-level', { level: activeLevel });
        renderStatusStrip(ctx);
        ctx?.ui?.notify?.(`UserChamp level switched to ${activeLevel}.`, 'info');
        return;
      }

      if (parsed.type === 'subcommand') {
        const response = handleSubcommand(parsed.cmd, cwd, process.env, { level: activeLevel });
        renderStatusStrip(ctx);
        const firstLine = String(response || '').split('\n')[0] || 'UserChamp command completed.';
        const tone = /refused|rejected|failed|blocked|TRIPPED/i.test(firstLine) ? 'warning' : 'info';
        ctx?.ui?.notify?.(firstLine, tone);
        return;
      }

      ctx?.ui?.notify?.(
        'Usage: /userchamp [lite|full|paranoid|off|persona ray|rae|trust-step <step>|breaker status|trip|reset|kb <paths>|compartment <scope>|memory inspect|pin|edit|forget|reset|crew|share on|off]',
        'warning'
      );
    },
  };

  host.registerCommand('userchamp', commandSpec);

  for (const personaAlias of ['ray', 'rae']) {
    host.registerCommand(personaAlias, {
      description: `Switch to ${personaLabel(personaAlias)} or run a /userchamp command`,
      getArgumentCompletions: commandSpec.getArgumentCompletions,
      handler: async (args, ctx) => {
        const trimmed = String(args || '').trim();
        if (!trimmed) {
          const saved = writeStore(process.cwd(), { persona: normalizePersona(personaAlias) });
          renderStatusStrip(ctx);
          ctx?.ui?.notify?.(`UserChamp persona switched to ${personaLabel(saved.persona)}.`, 'info');
          return;
        }
        return commandSpec.handler(trimmed, ctx);
      },
    });
  }

  for (const skillCmd of ['userchamp-triage', 'userchamp-kb', 'userchamp-churn', 'userchamp-ticket']) {
    host.registerCommand(skillCmd, {
      description: `Run /skill:${skillCmd}`,
      handler: (args, ctx) => {
        const trimmed = String(args || '').trim();
        const prompt = trimmed ? `/skill:${skillCmd} ${trimmed}` : `/skill:${skillCmd}`;
        if (ctx?.isIdle?.() === false) {
          host.sendUserMessage(prompt, { expandPromptTemplates: true, deliverAs: 'followUp' });
        } else {
          host.sendUserMessage(prompt, { expandPromptTemplates: true });
        }
      },
    });
  }

  const memoryCompletions = ['inspect', 'pin ', 'unpin ', 'edit ', 'forget ', 'reset'];
  host.registerCommand('userchamp-memory', {
    description: 'Inspect, pin, edit, forget, or reset UserChamp unified $CREW_CONFIG_DIR 3-Tier Memory',
    getArgumentCompletions: (prefix) => {
      const p = String(prefix || '').trimStart();
      return memoryCompletions
        .filter((opt) => opt.startsWith(p))
        .map((value) => ({ value, label: value }));
    },
    handler: async (args, ctx) => {
      const trimmed = String(args || '').trim();
      const parsed = parseCommand(`/userchamp-memory ${trimmed}`.trim());
      if (parsed && typeof parsed === 'object') {
        const response = handleSubcommand(parsed, process.cwd(), process.env, { level: activeLevel });
        renderStatusStrip(ctx);
        const firstLine = String(response || '').split('\n')[0] || 'UserChamp memory command completed.';
        const tone = /failed|rejected|blocked/i.test(firstLine) ? 'warning' : 'info';
        ctx?.ui?.notify?.(firstLine, tone);
        return;
      }
      ctx?.ui?.notify?.(
        'Usage: /userchamp-memory [inspect|pin <bucket> <id>|unpin <bucket> <id>|edit <bucket> <id> <text>|forget <bucket> <id>|reset [bucket]]',
        'warning'
      );
    },
  });

  host.on('session_start', async (_evt, ctx) => {
    try {
      maybeSpawnBackgroundUpdateCheck({ env: process.env, harness: 'pi' });
    } catch {
      // Non-blocking, zero-stdout daily solo auto-update trigger
    }
    activeLevel = defaultLevel();
    renderStatusStrip(ctx);
  });

  host.on('agent_start', async (_evt, ctx) => {
    agentBusy = true;
    renderStatusStrip(ctx);
  });

  host.on('agent_end', async (_evt, ctx) => {
    agentBusy = false;
    renderStatusStrip(ctx);
  });

  host.on('before_agent_start', async (evt) => {
    if (!activeLevel || activeLevel === 'off') {
      if (evt?.systemPromptOptions?.sections) {
        delete evt.systemPromptOptions.sections.userchamp;
      }
      return;
    }

    const cwd = process.cwd();
    const cfg = readStore(cwd);
    const persona = (cfg && cfg.persona) || defaultPersona();
    const compartment = (cfg && cfg.complianceCompartment) || 'commercial';
    const enclaveId = (cfg && cfg.enclaveId) || null;
    const teamSlug = (cfg && cfg.teamSlug) || 'default';

    const maxDigestTokens = Math.min(
      STORE_DIGEST_MAX_TOKENS,
      Math.max(
        64,
        Number(cfg && cfg.memoryConfig && cfg.memoryConfig.maxDigestTokens) || STORE_DIGEST_MAX_TOKENS
      )
    );
    const maxInjectTokens = Math.min(
      HARD_INJECT_MAX_TOKENS,
      Math.max(
        100,
        Number(cfg && cfg.memoryConfig && cfg.memoryConfig.maxInjectTokens) || DEFAULT_INJECT_MAX_TOKENS
      )
    );

    const ensembleInfo = detectCrewEnsemble('userchamp', cwd, process.env);
    const parts = [formatEnsembleRules(rules(activeLevel, persona), ensembleInfo)];

    try {
      const digest = formatStoreDigest(cwd, process.env, {
        includeCrewPeers: ensembleInfo.isEnsembleLeader,
        maxTokens: maxDigestTokens,
      });
      if (digest) {
        parts.push(digest);
      } else {
        const spark = detectSparkConfig(cwd);
        parts.push(
          spark.present
            ? `Crew Spark (✦): ${spark.mode === 'spark' ? spark.path : `fallback ${spark.path}`}`
            : 'Crew Spark (✦): none'
        );
      }
    } catch {
      // Best-effort compact store digest
    }

    try {
      const selected = selectMemoriesForTurn(buildQueryContext(cfg), {
        env: process.env,
        classification: compartment,
        enclaveId,
        teamSlug,
        maxTokens: maxInjectTokens,
      });
      if (selected && selected.formatted) {
        parts.push(selected.formatted);
      }
    } catch {
      // Best-effort unified $CREW_CONFIG_DIR 3-Tier Memory injection
    }

    const bundle = parts.join('\n\n');
    if (evt?.systemPromptOptions?.sections && typeof evt.systemPromptOptions.sections === 'object') {
      evt.systemPromptOptions.sections.userchamp = bundle;
      return;
    }
    if (Array.isArray(evt?.systemPrompt)) {
      return { systemPrompt: [...evt.systemPrompt, bundle] };
    }
    const prefix = evt?.systemPrompt ? `${evt.systemPrompt}\n\n` : '';
    return { systemPrompt: `${prefix}${bundle}` };
  });
}
