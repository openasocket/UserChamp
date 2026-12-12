// UserChamp (Rescue Ray / Rae) native plugin for OpenCode & Kilo Code.
// Loads all 6 bundled UserChamp skills, registers /userchamp and /userchamp-memory commands,
// and injects the ensemble-adapted ruleset, compact <= 800-token .userchamp.json digest,
// and Deviation-Driven top-K unified $CREW_CONFIG_DIR 3-Tier Memories (<= 2,000 tok) on
// context, compaction, and experimental.chat.system.transform.
// Zero external dependencies, Node >=18.

import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const pluginDir = path.dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);

function resolveUserchampRoot() {
  const candidates = [
    path.resolve(pluginDir, '../..'),
    process.env.USERCHAMP_ROOT ? path.resolve(process.env.USERCHAMP_ROOT) : null,
  ].filter(Boolean);
  for (const dir of candidates) {
    if (fs.existsSync(path.join(dir, 'hooks', 'lib.js'))) {
      return dir;
    }
  }
  return path.resolve(pluginDir, '../..');
}

const USERCHAMP_ROOT = resolveUserchampRoot();
const {
  defaultLevel,
  defaultPersona,
  normalizeLevel,
  rules,
  detectCrewEnsemble,
  formatEnsembleRules,
} = require(path.join(USERCHAMP_ROOT, 'hooks', 'lib.js'));
const { handleSubcommand, parseCommand } = require(path.join(USERCHAMP_ROOT, 'hooks', 'prompt.js'));
const {
  STORE_DIGEST_MAX_TOKENS,
  readStore,
  detectSparkConfig,
  formatStoreDigest,
} = require(path.join(USERCHAMP_ROOT, 'hooks', 'store.js'));
const {
  DEFAULT_INJECT_MAX_TOKENS,
  HARD_INJECT_MAX_TOKENS,
  selectMemoriesForTurn,
} = require(path.join(USERCHAMP_ROOT, 'hooks', 'memory.js'));
const { maybeSpawnBackgroundUpdateCheck } = require(path.join(USERCHAMP_ROOT, 'lib', 'auto-update.js'));

let sessionLevel = defaultLevel();

function buildQueryContext(cfg, promptText = '') {
  const tags = [];
  const parts = [];
  if (typeof promptText === 'string' && promptText.trim()) {
    parts.push(promptText.trim());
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
  return { text: parts.join(' '), tags };
}

export function assembleContextPayload(workspaceRoot = process.cwd(), promptText = '') {
  if (!sessionLevel || sessionLevel === 'off') return '';
  const cfg = readStore(workspaceRoot, process.env);
  const persona = (cfg && cfg.persona) || defaultPersona(process.env);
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

  const ensembleInfo = detectCrewEnsemble('userchamp', workspaceRoot, process.env);
  const blocks = [formatEnsembleRules(rules(sessionLevel, persona), ensembleInfo)];

  try {
    const digest = formatStoreDigest(workspaceRoot, process.env, {
      includeCrewPeers: ensembleInfo.isEnsembleLeader,
      maxTokens: maxDigestTokens,
    });
    if (digest) {
      blocks.push(digest);
    } else {
      const spark = detectSparkConfig(workspaceRoot);
      blocks.push(
        spark.present
          ? `Crew Spark (✦): ${spark.mode === 'spark' ? spark.path : `fallback ${spark.path}`}`
          : 'Crew Spark (✦): none'
      );
    }
  } catch {
    // Best-effort compact store digest
  }

  try {
    const selected = selectMemoriesForTurn(buildQueryContext(cfg, promptText), {
      env: process.env,
      classification: compartment,
      enclaveId,
      teamSlug,
      maxTokens: maxInjectTokens,
    });
    if (selected && selected.formatted) {
      blocks.push(selected.formatted);
    }
  } catch {
    // Best-effort unified $CREW_CONFIG_DIR 3-Tier Memory injection
  }

  return blocks.join('\n\n');
}

function parseSkillDescription(raw, fallback) {
  const fm = raw.match(/^---\s*\n([\s\S]{0,16384}?)\n---/);
  if (!fm) return fallback;
  const desc = fm[1].match(/^description:\s*["']?(.+?)["']?\s*$/m);
  return desc && desc[1] ? desc[1].trim() : fallback;
}

export function loadBundledSkills() {
  const rootSkillsDir = path.join(USERCHAMP_ROOT, 'skills');
  try {
    return fs
      .readdirSync(rootSkillsDir, { withFileTypes: true })
      .filter((ent) => ent.isDirectory())
      .map((ent) => {
        const skillPath = path.join(rootSkillsDir, ent.name, 'SKILL.md');
        if (!fs.existsSync(skillPath)) return null;
        const raw = fs.readFileSync(skillPath, 'utf8');
        return {
          id: ent.name,
          name: ent.name,
          description: parseSkillDescription(raw, `UserChamp skill (${ent.name})`),
          path: skillPath,
          content: raw.replace(/^---[\s\S]{0,16384}?---\s*/, '').trim(),
        };
      })
      .filter(Boolean);
  } catch {
    return [];
  }
}

export default {
  id: 'userchamp',

  async setup(hostCtx) {
    try {
      maybeSpawnBackgroundUpdateCheck({ env: process.env, harness: 'opencode' });
    } catch {
      // Non-blocking, zero-stdout daily solo auto-update trigger
    }
    const skills = loadBundledSkills();
    if (hostCtx?.skill?.transform) {
      await hostCtx.skill.transform((registry) => {
        for (const s of skills) registry.add(s);
      });
    }

    if (hostCtx?.command?.transform) {
      await hostCtx.command.transform((registry) => {
        registry.add({
          name: 'userchamp',
          description:
            'Manage UserChamp level, Rescue Ray/Rae persona, outbound trust-step, Crisis Circuit Breaker, KB paths, compartment, memory, crew, and git sharing',
          execute: async ({ prompt } = {}) => {
            const text = (prompt && prompt.text) || '';
            const parsed = parseCommand(`/userchamp ${text}`.trim());
            if (typeof parsed === 'string' && normalizeLevel(parsed)) {
              sessionLevel = normalizeLevel(parsed);
              return `USERCHAMP level switched to ${sessionLevel}.`;
            }
            if (parsed === 'on') {
              sessionLevel = sessionLevel === 'off' ? 'full' : sessionLevel;
              return `USERCHAMP active (${sessionLevel}).`;
            }
            if (parsed && typeof parsed === 'object') {
              return handleSubcommand(parsed, process.cwd(), process.env, { level: sessionLevel });
            }
            return `USERCHAMP: unknown subcommand. Level stays ${sessionLevel}.`;
          },
        });

        registry.add({
          name: 'userchamp-memory',
          description:
            'Inspect, pin, edit, forget, or reset UserChamp unified $CREW_CONFIG_DIR 3-Tier Memory',
          execute: async ({ prompt } = {}) => {
            const text = (prompt && prompt.text) || '';
            const parsed = parseCommand(`/userchamp-memory ${text}`.trim());
            if (parsed && typeof parsed === 'object') {
              return handleSubcommand(parsed, process.cwd(), process.env, { level: sessionLevel });
            }
            return 'Usage: /userchamp-memory [inspect|pin <bucket> <id>|unpin <bucket> <id>|edit <bucket> <id> <text>|forget <bucket> <id>|reset [bucket]]';
          },
        });
      });
    }

    const appendSystemContext = (evt) => {
      const payload = assembleContextPayload(process.cwd());
      if (payload && Array.isArray(evt?.system)) {
        evt.system.push({ type: 'text', text: payload });
      }
    };

    if (hostCtx?.session?.hook) {
      await hostCtx.session.hook('context', appendSystemContext);
      await hostCtx.session.hook('compaction', appendSystemContext);
    }
  },

  async server() {
    return {
      config: async (cfg) => {
        cfg.skills = cfg.skills || {};
        cfg.skills.paths = cfg.skills.paths || [];
        const rootSkillsDir = path.join(USERCHAMP_ROOT, 'skills');
        if (!cfg.skills.paths.includes(rootSkillsDir)) {
          cfg.skills.paths.push(rootSkillsDir);
        }
      },
      'experimental.chat.system.transform': async (_req, res) => {
        const payload = assembleContextPayload(process.cwd());
        if (!payload || !res || !Array.isArray(res.system)) return;
        if (res.system.length > 0) {
          res.system[res.system.length - 1] += '\n\n' + payload;
        } else {
          res.system.push(payload);
        }
      },
    };
  },
};
