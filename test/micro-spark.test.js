'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const SESSION_START_SCRIPT = path.join(ROOT, 'hooks', 'session-start.js');

const MICRO_SPARK_BULLET_MAX_BYTES = 480;
const AGENTS_MD_MAX_BYTES = 4150;
const SKILL_MD_MAX_BYTES = 4400;
const FRONTMATTER_DESCRIPTION_MAX_BYTES = 140;

function readText(relPath) {
  return fs.readFileSync(path.join(ROOT, relPath), 'utf8');
}

function parseFrontmatter(raw, relPath) {
  const match = raw.match(/^---\r?\n([\s\S]*?)\r?\n---(?:\r?\n)+/);
  assert.ok(match, `${relPath} must begin with YAML frontmatter`);
  return {
    frontmatter: match[1],
    body: raw.slice(match[0].length),
  };
}

function extractMicroSparkBullet(docText, label) {
  const toolingMatch = docText.match(
    /## Tooling: SlopTimize & Graph Navigation \(On-Demand\)\n[\s\S]*?(?=\n## |\s*$)/
  );
  assert.ok(
    toolingMatch,
    `${label} must contain "## Tooling: SlopTimize & Graph Navigation (On-Demand)"`
  );
  const lines = toolingMatch[0].trimEnd().split('\n');
  const microSparkLines = lines.filter((line) => line.startsWith('- **Micro-Spark:**'));
  assert.equal(
    microSparkLines.length,
    1,
    `${label} must declare exactly one "- **Micro-Spark:**" bullet (found ${microSparkLines.length})`
  );
  return {
    sectionLines: lines,
    bullet: microSparkLines[0],
  };
}

test('Micro-Spark (a): gate & zero-bloat skip conditions are explicitly enforced in AGENTS.md and skills/userchamp/SKILL.md', () => {
  const agents = readText('AGENTS.md');
  const { body: skillBody } = parseFrontmatter(
    readText('skills/userchamp/SKILL.md'),
    'skills/userchamp/SKILL.md'
  );
  assert.equal(
    skillBody,
    agents,
    'skills/userchamp/SKILL.md body must remain byte-for-byte identical to AGENTS.md'
  );

  for (const [label, text] of [
    ['AGENTS.md', agents],
    ['skills/userchamp/SKILL.md', skillBody],
  ]) {
    const { bullet } = extractMicroSparkBullet(text, label);

    // Env and config gates
    assert.equal(
      bullet.includes('CREW_MICROSPARK!=off/0/false'),
      true,
      `${label}: Micro-Spark must gate on CREW_MICROSPARK!=off/0/false`
    );
    assert.equal(
      bullet.includes('CREW_MICROSPARK_STANDALONE!=0/false'),
      true,
      `${label}: Micro-Spark must gate on CREW_MICROSPARK_STANDALONE!=0/false`
    );
    assert.equal(
      bullet.includes('$CREW_CONFIG_DIR/microspark.json'),
      true,
      `${label}: Micro-Spark must gate on $CREW_CONFIG_DIR/microspark.json`
    );
    assert.equal(
      bullet.includes('personas.userchamp'),
      true,
      `${label}: Micro-Spark config gate must target personas.userchamp`
    );

    // Explicit zero-bloat skip conditions (off, trivial, no CLI)
    assert.equal(
      bullet.includes('0-tok skip if off/trivial/no CLI'),
      true,
      `${label}: Micro-Spark must enforce "0-tok skip if off/trivial/no CLI"`
    );
  }
});

test('Micro-Spark (b) & (d): standalone triggers (WHEN) and Wave 1 & 2 eligibility are explicitly declared', () => {
  const agents = readText('AGENTS.md');
  const { bullet } = extractMicroSparkBullet(agents, 'AGENTS.md');

  // Wave 1 & 2 eligibility bound directly to the When clause
  const whenMatch = bullet.match(/When\s*\(([^)]+)\):\s*([^.]+\.)/);
  assert.ok(whenMatch, 'Micro-Spark bullet must contain a structured "When (<waves>): <triggers>." clause');

  const waveSpec = whenMatch[1];
  const triggerList = whenMatch[2];

  // (d) Wave 1 & 2 eligibility
  assert.equal(
    waveSpec,
    'Wave 1/2',
    `Micro-Spark wave eligibility must explicitly specify "Wave 1/2" (got "${waveSpec}")`
  );
  assert.match(waveSpec, /\bWave\s+1\/2\b/, 'Wave 1 & 2 eligibility must cover both Wave 1 and Wave 2');

  // (b) UserChamp standalone triggers (WHEN to use)
  for (const trigger of ['support/workflow', 'error recovery', 'ideation']) {
    assert.equal(
      triggerList.includes(trigger),
      true,
      `Micro-Spark When clause missing UserChamp standalone trigger: ${trigger}`
    );
  }
});

test('Micro-Spark (c): SPARK_HYPOTHESIS wire format, zero-tool check, and CLI toggle command (HOW) are explicitly specified', () => {
  const agents = readText('AGENTS.md');
  const { bullet } = extractMicroSparkBullet(agents, 'AGENTS.md');

  // Toggle and persona-contract CLI command
  assert.equal(
    bullet.includes('crew-flashmob microspark persona-contract|toggle --persona userchamp'),
    true,
    'Micro-Spark bullet must document crew-flashmob microspark persona-contract|toggle --persona userchamp'
  );
  assert.match(
    bullet,
    /crew-flashmob microspark\b[^\n]*\btoggle\b[^\n]*--persona userchamp/,
    'Micro-Spark toggle command must target --persona userchamp'
  );

  // HOW clause: 1 zero-tool check + bounded 1-3 SPARK_HYPOTHESIS emission on real gap/cut
  const howMatch = bullet.match(/How:\s*(.+)$/);
  assert.ok(howMatch, 'Micro-Spark bullet must contain an explicit "How:" clause');
  const howClause = howMatch[1];

  assert.equal(
    howClause.includes('1 zero-tool check'),
    true,
    'Micro-Spark How clause must require "1 zero-tool check"'
  );
  assert.equal(
    howClause.includes('workday abandon/distrust?'),
    true,
    'Micro-Spark How clause must preserve UserChamp customer-friction check lens'
  );
  assert.equal(
    howClause.includes('emit 1-3'),
    true,
    'Micro-Spark How clause must bound hypothesis emission to "emit 1-3"'
  );
  assert.equal(
    howClause.includes('on real gap/cut'),
    true,
    'Micro-Spark How clause must restrict emission to "on real gap/cut"'
  );

  // Exact SPARK_HYPOTHESIS | wire format and all required structured fields
  const expectedFormat =
    'SPARK_HYPOTHESIS | id=SPK-## | breaks=A#|none | target= | hypothesis= | check=';
  assert.equal(
    howClause.includes(expectedFormat),
    true,
    `Micro-Spark How clause must preserve exact wire format: ${expectedFormat}`
  );
  for (const field of ['SPARK_HYPOTHESIS |', 'id=SPK-##', 'breaks=A#|none', 'target=', 'hypothesis=', 'check=']) {
    assert.equal(
      howClause.includes(field),
      true,
      `SPARK_HYPOTHESIS format missing required field: ${field}`
    );
  }
});

test('Micro-Spark (e): SKILL.md byte budget, bullet budget, disable-model-invocation: true, description <= 140 B, and zero startup bloat', (t) => {
  const agents = readText('AGENTS.md');
  const skillRaw = readText('skills/userchamp/SKILL.md');
  const { frontmatter, body } = parseFrontmatter(skillRaw, 'skills/userchamp/SKILL.md');

  assert.equal(body, agents, 'skills/userchamp/SKILL.md body must equal AGENTS.md');

  // 1. Byte budgets: Micro-Spark bullet <= 480 B, AGENTS.md <= 4150 B, SKILL.md <= 4400 B
  const { bullet, sectionLines } = extractMicroSparkBullet(agents, 'AGENTS.md');
  const bulletBytes = Buffer.byteLength(`${bullet}\n`, 'utf8');
  const agentsBytes = Buffer.byteLength(agents, 'utf8');
  const skillBytes = Buffer.byteLength(skillRaw, 'utf8');

  assert.ok(
    sectionLines.length <= 5,
    `Tooling section exceeded 5-line compact cap (${sectionLines.length} lines)`
  );
  assert.ok(
    bulletBytes <= MICRO_SPARK_BULLET_MAX_BYTES,
    `Micro-Spark bullet exceeded ${MICRO_SPARK_BULLET_MAX_BYTES}B budget (${bulletBytes}B)`
  );
  assert.ok(
    agentsBytes <= AGENTS_MD_MAX_BYTES,
    `AGENTS.md exceeded ${AGENTS_MD_MAX_BYTES}B compact budget (${agentsBytes}B)`
  );
  assert.ok(
    skillBytes <= SKILL_MD_MAX_BYTES,
    `skills/userchamp/SKILL.md exceeded ${SKILL_MD_MAX_BYTES}B compact budget (${skillBytes}B)`
  );

  // 2. Primary SKILL.md frontmatter invariants: disable-model-invocation: true & description <= 140 B
  assert.match(
    frontmatter,
    /^disable-model-invocation:\s*true$/m,
    'skills/userchamp/SKILL.md must declare disable-model-invocation: true'
  );
  const descMatch = frontmatter.match(/^description:\s*"?([^\r\n"]+?)"?\s*$/m);
  assert.ok(descMatch, 'skills/userchamp/SKILL.md must declare a frontmatter description');
  const descBytes = Buffer.byteLength(descMatch[1], 'utf8');
  assert.ok(
    descBytes > 0 && descBytes <= FRONTMATTER_DESCRIPTION_MAX_BYTES,
    `skills/userchamp/SKILL.md description must be 1..${FRONTMATTER_DESCRIPTION_MAX_BYTES}B (got ${descBytes}B)`
  );

  // 3. All UserChamp skills keep disable-model-invocation: true so standalone Micro-Spark never causes auto-invocation
  const skillDirs = fs
    .readdirSync(path.join(ROOT, 'skills'), { withFileTypes: true })
    .filter((d) => d.isDirectory())
    .map((d) => `skills/${d.name}/SKILL.md`)
    .filter((rel) => fs.existsSync(path.join(ROOT, rel)))
    .sort();
  assert.ok(skillDirs.length >= 6, `Expected at least 6 skills/*/SKILL.md files, found ${skillDirs.length}`);
  for (const rel of skillDirs) {
    const { frontmatter: fm } = parseFrontmatter(readText(rel), rel);
    assert.match(
      fm,
      /^disable-model-invocation:\s*true$/m,
      `${rel} must declare disable-model-invocation: true`
    );
  }

  // 4. Zero eager Micro-Spark full-guide bloat in persona docs and zero SessionStart standby bloat
  const eagerMicroSparkBloat = [
    '# Micro-Spark Persona Contract',
    '## Micro-Spark Protocol',
    '## Wave 1 / Wave 2 Playbook',
  ];
  for (const rel of ['AGENTS.md', ...skillDirs, 'agents/userchamp.md', 'agents/userchamp-triage.md']) {
    const text = readText(rel);
    for (const marker of eagerMicroSparkBloat) {
      assert.equal(
        text.includes(marker),
        false,
        `Eager Micro-Spark guide bloat marker "${marker}" found in ${rel}`
      );
    }
  }

  // Runtime zero-token standby check on SessionStart with isolated HOME / CREW_CONFIG_DIR
  const tmpRoot = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'userchamp-microspark-')));
  t.after(() => fs.rmSync(tmpRoot, { recursive: true, force: true }));
  const emptyRepo = path.join(tmpRoot, 'empty-repo');
  const homeDir = path.join(tmpRoot, 'home');
  const crewDir = path.join(tmpRoot, 'crew-config');
  fs.mkdirSync(emptyRepo, { recursive: true });
  fs.mkdirSync(homeDir, { recursive: true });
  fs.mkdirSync(crewDir, { recursive: true });

  const res = spawnSync(process.execPath, [SESSION_START_SCRIPT], {
    cwd: emptyRepo,
    input: JSON.stringify({ cwd: emptyRepo, source: 'startup' }),
    encoding: 'utf8',
    timeout: 10000,
    env: {
      PATH: process.env.PATH || '',
      HOME: homeDir,
      USERPROFILE: homeDir,
      CREW_CONFIG_DIR: crewDir,
      CREW_AUTO_UPDATE: '0',
    },
  });
  assert.equal(res.status, 0, `SessionStart exited ${res.status}: ${res.stderr}`);
  assert.equal(
    Buffer.byteLength(res.stdout, 'utf8'),
    0,
    `Standby SessionStart must emit 0 bytes (got ${Buffer.byteLength(res.stdout, 'utf8')}B)`
  );
});
