#!/usr/bin/env node
// BooByte ThreadDrift CLI: zero-dependency local AI thread archive, topic-drift chaptering, and OTP-safe MCP server.
// Default-deny privacy model: zero chats are indexed until the user explicitly opts in via "threaddrift allow".
// Checks Node.js >= 22.13.0 and suppresses Node 22's SQLite ExperimentalWarning BEFORE dynamically importing node:sqlite.
import fs from 'node:fs';
import process from 'node:process';

function checkNodeVersion() {
  const [maj, min] = String(process.versions.node || '0.0.0').split('.').map((n) => Number(n) || 0);
  if (maj < 22 || (maj === 22 && min < 13)) {
    console.error(`threaddrift requires Node.js 22.13+ for unflagged built-in node:sqlite FTS5 (detected v${process.versions.node}).`);
    process.exit(2);
  }
}

function suppressSqliteExperimentalWarning() {
  const origEmit = process.emitWarning.bind(process);
  process.emitWarning = (warning, ...args) => {
    const type = typeof args[0] === 'string' ? args[0] : (args[0]?.type || warning?.name || '');
    const msg = typeof warning === 'string' ? warning : String(warning?.message || '');
    if (type === 'ExperimentalWarning' && /SQLite/i.test(msg)) {
      return;
    }
    return origEmit(warning, ...args);
  };
}

checkNodeVersion();
suppressSqliteExperimentalWarning();

if (
  Object.prototype.hasOwnProperty.call(process.env, 'NO_COLOR') &&
  Object.prototype.hasOwnProperty.call(process.env, 'FORCE_COLOR')
) {
  delete process.env.FORCE_COLOR;
}

process.stdout.on('error', (err) => {
  if (err && (err.code === 'EPIPE' || err.code === 'EOF')) {
    process.exit(0);
  }
  throw err;
});

class CliUsageError extends Error {
  constructor(message) {
    super(message);
    this.name = 'CliUsageError';
    this.exitCode = 2;
  }
}

function shouldUseStdoutColor({
  noColor = false,
  json = false,
  env = process.env,
  isTTY = Boolean(process.stdout && process.stdout.isTTY),
} = {}) {
  if (noColor || json) return false;
  if (env && Object.prototype.hasOwnProperty.call(env, 'NO_COLOR')) return false;
  if (env && String(env.TERM || '').toLowerCase() === 'dumb') return false;
  if (env && String(env.FORCE_COLOR || '') === '0') return false;
  return Boolean(isTTY);
}

// Dynamic imports run strictly AFTER version check + SQLite ExperimentalWarning suppression
const [
  { DatabaseSync },
  { getArchiveDbPath, openArchiveStore },
  { MCP_TOOLS, THREADDRIFT_VERSION, startStdioMcpServer },
  { VALID_MCP_ACCESS_MODES, VALID_SOURCES, evaluateThreadPermission, getPolicyPath, loadPolicy, savePolicy },
  { scrubText },
  { detectAvailableLocalSources, previewLocalArchive, seedDemoArchive, syncLocalArchive },
] = await Promise.all([
  import('node:sqlite'),
  import('../src/archive-store.mjs'),
  import('../src/mcp-server.mjs'),
  import('../src/policy.mjs'),
  import('../src/scrubber.mjs'),
  import('../src/sync-engine.mjs'),
]);

const VALUE_FLAGS = new Set([
  '--data-dir',
  '--sources',
  '--source',
  '--mcp-access',
  '--include-project',
  '--exclude-project',
  '--exclude-title',
  '--import',
  '--opencode-db',
  '--cursor-db',
  '--claude-dir',
  '--antigravity-dir',
  '--lmstudio-dir',
  '--llm-url',
  '--llm-model',
  '--limit',
]);

function parseArgs(argv) {
  const opts = {
    command: '',
    positional: [],
    demo: false,
    doctor: false,
    mcp: false,
    json: false,
    force: false,
    noColor: false,
    help: false,
    version: false,
    dataDir: null,
    sources: [],
    sourceFilter: null,
    importPath: null,
    openCodeDb: null,
    cursorDb: null,
    claudeDir: null,
    antigravityDir: null,
    lmStudioDir: null,
    llmUrl: '',
    llmModel: 'local',
    allowRemoteLlm: false,
    limit: 8,
    mcpAccess: null,
    allowMcpSync: null,
    includeProject: [],
    excludeProject: [],
    excludeTitle: [],
    redactEmails: null,
  };

  const nextVal = (flag, idx) => {
    if (idx + 1 >= argv.length) {
      throw new CliUsageError(`Flag ${flag} requires a value.`);
    }
    const next = argv[idx + 1];
    if (next.startsWith('--') || next === '-h' || next === '-v') {
      throw new CliUsageError(`Flag ${flag} requires a value.`);
    }
    return next;
  };

  let endOfFlags = false;
  for (let i = 0; i < argv.length; i += 1) {
    const rawArg = argv[i];
    if (endOfFlags) {
      if (!opts.command) opts.command = rawArg;
      else opts.positional.push(rawArg);
      continue;
    }
    if (rawArg === '--') {
      endOfFlags = true;
      continue;
    }
    if (rawArg === '-h' || rawArg === '--help') { opts.help = true; continue; }
    if (rawArg === '-v' || rawArg === '--version') { opts.version = true; continue; }
    if (rawArg === '--demo') { opts.demo = true; continue; }
    if (rawArg === '--doctor') { opts.doctor = true; continue; }
    if (rawArg === '--mcp') { opts.mcp = true; continue; }
    if (rawArg === '--json') { opts.json = true; continue; }
    if (rawArg === '--force') { opts.force = true; continue; }
    if (rawArg === '--no-color') { opts.noColor = true; continue; }
    if (rawArg === '--allow-remote-llm') { opts.allowRemoteLlm = true; continue; }
    if (rawArg === '--allow-mcp-sync') { opts.allowMcpSync = true; continue; }
    if (rawArg === '--deny-mcp-sync') { opts.allowMcpSync = false; continue; }
    if (rawArg === '--redact-emails') { opts.redactEmails = true; continue; }
    if (rawArg === '--keep-emails') { opts.redactEmails = false; continue; }

    let a = rawArg;
    let inlineVal = null;
    if (rawArg.startsWith('--') && rawArg.includes('=')) {
      const eqIdx = rawArg.indexOf('=');
      const candidateFlag = rawArg.slice(0, eqIdx);
      if (VALUE_FLAGS.has(candidateFlag)) {
        a = candidateFlag;
        inlineVal = rawArg.slice(eqIdx + 1);
      }
    }

    if (VALUE_FLAGS.has(a)) {
      const val = inlineVal !== null ? inlineVal : nextVal(a, i);
      if (inlineVal === null) {
        i += 1;
      }
      if (a === '--data-dir') opts.dataDir = val;
      else if (a === '--sources') opts.sources.push(...val.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean));
      else if (a === '--source') { const v = val.trim().toLowerCase(); opts.sourceFilter = v; opts.sources.push(v); }
      else if (a === '--mcp-access') opts.mcpAccess = val.trim().toLowerCase();
      else if (a === '--include-project') opts.includeProject.push(val.trim().toLowerCase());
      else if (a === '--exclude-project') opts.excludeProject.push(val.trim().toLowerCase());
      else if (a === '--exclude-title') opts.excludeTitle.push(val.trim().toLowerCase());
      else if (a === '--import') opts.importPath = val;
      else if (a === '--opencode-db') opts.openCodeDb = val;
      else if (a === '--cursor-db') opts.cursorDb = val;
      else if (a === '--claude-dir') opts.claudeDir = val;
      else if (a === '--antigravity-dir') opts.antigravityDir = val;
      else if (a === '--lmstudio-dir') opts.lmStudioDir = val;
      else if (a === '--llm-url') opts.llmUrl = val;
      else if (a === '--llm-model') opts.llmModel = val;
      else if (a === '--limit') {
        const n = Number(val);
        if (!Number.isInteger(n) || n < 1 || n > 50) throw new CliUsageError('--limit must be an integer between 1 and 50.');
        opts.limit = n;
      }
      continue;
    }
    if (rawArg.startsWith('-')) {
      throw new CliUsageError(`Unknown flag: ${rawArg} (use "--" before queries starting with "-")`);
    }
    if (!opts.command) {
      opts.command = rawArg;
    } else {
      opts.positional.push(rawArg);
    }
  }
  return opts;
}

function validateSourceNames(list) {
  const invalid = list.filter((s) => !VALID_SOURCES.includes(s));
  if (invalid.length) {
    throw new CliUsageError(`Invalid source(s): ${invalid.join(', ')}. Valid: ${VALID_SOURCES.join(', ')}`);
  }
}

function printHelp() {
  console.log(`threaddrift v${THREADDRIFT_VERSION} - zero-dep local AI thread archiver, topic-drift chaptering, and OTP-safe MCP server`);
  console.log('Privacy-first default-deny: zero chats are indexed until you explicitly opt in.');
  console.log('Sub-5ms SQLite FTS5 BM25 chapter recall (~250 tokens returned vs re-feeding 200,000-token raw logs).');
  console.log('');
  console.log('Usage: threaddrift [command] [options]');
  console.log('');
  console.log('Quickstart:');
  console.log('  npx -y threaddrift --demo                     Instant in-memory demo (0 user files read)');
  console.log('  npx -y threaddrift doctor                     Zero-write FTS5, scrubber & policy preflight');
  console.log('  npx -y threaddrift preview --source cursor    Dry-run title preview (0 bytes written)');
  console.log('  npx -y threaddrift allow --source cursor      Explicitly opt in a local AI coding tool');
  console.log('  npx -y threaddrift sync                       Read-only incremental sync + OTP scrubbing');
  console.log('  npx -y threaddrift search "d1 migration"      Sub-5ms BM25 chapter search');
  console.log('');
  console.log('Permission & Privacy Commands (Explicit Opt-In):');
  console.log('  preview --source <name>       Dry-run list of detected titles & verdicts (writes ZERO bytes; redacts private titles)');
  console.log('  allow --source <name>         Explicitly opt in a source (claude-code, cursor, opencode, antigravity, lmstudio)');
  console.log('  revoke --source <name>        Revoke a source and securely purge its threads from archive.db');
  console.log('  forget <session-id>           Hard-delete + VACUUM thread from archive.db and permanently blocklist its session ID');
  console.log('  policy [options]              View or update privacy guardrails (immediately purges newly excluded threads)');
  console.log('');
  console.log('Archive & Recall Commands:');
  console.log('  sync                          Passive read-only index of explicitly opted-in sources into archive.db');
  console.log('  search [--] <query>           Sub-5ms FTS5 search across drifted chapters and deleted 30-day threads');
  console.log('  chapters <session-or-title>   List auto-detected topic-drift chapters for a thread');
  console.log('  excerpt <session> <chapter>   Read scrubbed turns from a specific chapter number');
  console.log('  status                        Show active consent policy, indexed sources, rescued deleted threads, and scrub totals');
  console.log('  doctor                        Zero-risk read-only diagnostic check (SQLite FTS5, scrubber, policy, archive integrity)');
  console.log('');
  console.log('Modes & Key Flags:');
  console.log('  --demo                        Run an instant offline demo (0 user files touched, 0 deps, 0 LLM calls)');
  console.log('  --doctor                      Run zero-risk read-only diagnostic summary (writes 0 bytes to disk)');
  console.log('  --mcp                         Start zero-dep read-only stdio MCP server (respects policy.json strictly)');
  console.log('  --mcp-access <mode>           Set MCP exposure ceiling: disabled | titles-only | snippets (default) | excerpts');
  console.log('  --allow-mcp-sync              Allow MCP agents to trigger read-only sync of opted-in sources (default: denied)');
  console.log('  --exclude-project <slug>      Never index threads matching this workspace/source-path substring');
  console.log('  --exclude-title <word>        Never index threads whose title/content matches this substring');
  console.log('  --import <file>               Explicitly import a ChatGPT or Claude conversations.json (backward DAG walk)');
  console.log('  --opencode-db <path>          Custom path to OpenCode opencode.db (overrides default path, strictly read-only)');
  console.log('  --data-dir <dir>              Custom archive & policy directory (default: ~/.threaddrift)');
  console.log('  --llm-url <url>               Optional localhost OpenAI-compatible URL for Tier-2 chapter title polish');
  console.log('  --json                        Emit machine-readable JSON output');
  console.log('  --no-color                    Disable ANSI color codes on interactive TTY stdout (NO_COLOR is also respected)');
  console.log('  --version, -v                 Print version');
  console.log('  --help, -h                    Print help');
  console.log('');
  console.log('Built by BooByte (MIT, 0 npm deps) - https://github.com/BooByteStudio/ThreadDrift');
}

async function runDemo(opts) {
  const store = openArchiveStore({ inMemory: true });
  try {
    const syncInfo = await seedDemoArchive(store);
    const status = store.getStatus();
    const demoThreads = status.recentThreads.map((t) => store.getThreadChapters(t.threadKey));
    const q1 = store.searchChapters('cloudflare d1 migration');
    const q2 = store.searchChapters('stripe webhook');
    const q3 = store.searchChapters('ffmpeg drawtext');

    if (opts.json) {
      console.log(JSON.stringify({ ok: true, version: THREADDRIFT_VERSION, demo: true, syncInfo, status, demoThreads, sampleQueries: [q1, q2, q3] }, null, 2));
      return;
    }

    console.log(`BooByte ThreadDrift v${THREADDRIFT_VERSION} [OFFLINE DEMO MODE - 0 user files read, 0 deps, 0 LLM calls]`);
    console.log(`Indexed ${status.threadCount} threads -> ${status.chapterCount} auto-detected chapters in ${syncInfo.durationMs} ms | Rescued deleted: ${status.rescuedDeletedCount} | Secrets/OTPs scrubbed: ${syncInfo.secretsScrubbed}`);
    console.log('');
    for (const th of demoThreads) {
      const badge = th.rescuedDeleted ? ' [RESCUED: DELETED ON DISK]' : '';
      console.log(`[${th.source}] Original title: "${th.originalTitle}" (${th.turnCount} turns -> ${th.chapterCount} chapters)${badge}`);
      for (const ch of th.chapters) {
        const files = ch.topPaths.length ? ` | files: ${ch.topPaths.join(', ')}` : '';
        console.log(`  [Ch.${ch.chapterNum}] ${ch.turnRange} (${ch.date}): ${ch.title}${files}`);
      }
      if (th.resumeCommand) console.log(`  Resume: ${th.resumeCommand}`);
      console.log('');
    }
    console.log('Instant FTS5 Recall (bypassing misleading original thread titles):');
    for (const res of [q1, q2, q3]) {
      const top = res.hits[0];
      if (!top) continue;
      console.log(`  Query "${res.query}" (${res.latencyMs} ms) -> [${top.source}] "${top.originalTitle}" -> [Ch.${top.chapterNum}: ${top.chapterTitle}] (${top.turnRange})`);
      console.log(`    ${top.snippet}`);
    }
    console.log('');
    console.log('Explicit Opt-In Quickstart (zero silent scanning):');
    console.log('  npx -y threaddrift preview --source claude-code     # review titles first (0 bytes written)');
    console.log('  npx -y threaddrift allow --source claude-code       # explicitly opt in only the tools you want');
    console.log('  npx -y threaddrift sync                             # passive read-only index + OTP scrubbing');
    console.log('  npx -y threaddrift search "your drifted topic"      # sub-5ms FTS5 chapter recall');
    console.log('  npx -y threaddrift --mcp --demo                     # test read-only MCP stdio server (0 files read)');
  } finally {
    store.close();
  }
}

function runDoctor(opts, syncOptions) {
  const checks = [];

  // 1. Node.js runtime check
  checks.push({
    id: 'node_runtime',
    ok: true,
    detail: `Node.js v${process.versions.node} (>= 22.13.0 verified)`,
  });

  // 2. Built-in node:sqlite + FTS5 in-memory self-check (0 disk bytes written)
  let ftsOk = false;
  let ftsDetail = '';
  try {
    const memDb = new DatabaseSync(':memory:');
    try {
      memDb.exec('CREATE VIRTUAL TABLE doctor_fts USING fts5(body);');
      memDb.prepare('INSERT INTO doctor_fts(body) VALUES (?)').run('cloudflare d1 migration');
      const row = memDb.prepare("SELECT count(*) AS n FROM doctor_fts WHERE doctor_fts MATCH 'cloudflare'").get();
      ftsOk = Number(row?.n) === 1;
      ftsDetail = ftsOk ? 'in-memory node:sqlite FTS5 BM25 verified (0 disk writes)' : 'unexpected FTS5 count';
    } finally {
      memDb.close();
    }
  } catch (err) {
    ftsDetail = `FTS5 check failed: ${err?.message || String(err)}`;
  }
  checks.push({ id: 'sqlite_fts5', ok: ftsOk, detail: ftsDetail });

  // 3. OTP & API-key scrubber self-check in RAM
  const canaryKey = ['sk', 'live', 'DoctorCanary00000000001'].join('_');
  const canaryOtp = '847291';
  const scrubbedSample = scrubText(`key=${canaryKey} Verification code: ${canaryOtp}`, { redactEmails: true });
  const scrubOk = !scrubbedSample.includes(canaryKey) && !scrubbedSample.includes(canaryOtp);
  checks.push({
    id: 'scrubber_otp_guard',
    ok: scrubOk,
    detail: scrubOk ? 'OTP_LEAK_COUNT=0 canary redaction verified' : 'scrubber canary leaked',
  });

  // 4. Privacy policy read-only inspection
  const policyPath = getPolicyPath(opts.dataDir);
  const policyExists = fs.existsSync(policyPath);
  const policy = loadPolicy(opts.dataDir);
  checks.push({
    id: 'privacy_policy',
    ok: true,
    detail: `consent=${policy.consentGranted}, sources=${policy.allowedSources.length ? policy.allowedSources.join(',') : 'none (default-deny)'}, mcpAccess=${policy.mcpAccess}, mcpAllowSync=${policy.mcpAllowSync}`,
  });

  // 5. Local archive SQLite read-only quick_check (never creates archive.db if missing)
  const dbPath = getArchiveDbPath(opts.dataDir);
  const dbExists = fs.existsSync(dbPath);
  let archiveInfo = {
    path: dbPath,
    exists: dbExists,
    integrity: 'not_created_yet',
    threadCount: 0,
    chapterCount: 0,
  };
  let archiveOk = true;
  if (dbExists) {
    try {
      const roDb = new DatabaseSync(dbPath, { readOnly: true });
      try {
        const qc = roDb.prepare('PRAGMA quick_check').get();
        const integrityVal = String(qc?.quick_check || 'unknown');
        const hasThreads = roDb.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='threads'").get();
        const tCount = hasThreads ? Number(roDb.prepare('SELECT count(*) AS n FROM threads').get()?.n || 0) : 0;
        const hasChapters = roDb.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='chapters_meta'").get();
        const cCount = hasChapters ? Number(roDb.prepare('SELECT count(*) AS n FROM chapters_meta').get()?.n || 0) : 0;
        archiveOk = integrityVal.toLowerCase() === 'ok';
        archiveInfo = {
          path: dbPath,
          exists: true,
          integrity: integrityVal,
          threadCount: tCount,
          chapterCount: cCount,
        };
      } finally {
        roDb.close();
      }
    } catch (err) {
      archiveOk = false;
      archiveInfo.integrity = `error: ${err?.message || String(err)}`;
    }
  }
  checks.push({
    id: 'archive_integrity',
    ok: archiveOk,
    detail: dbExists
      ? `integrity=${archiveInfo.integrity}, threads=${archiveInfo.threadCount}, chapters=${archiveInfo.chapterCount} (read-only)`
      : 'archive.db not created yet (default-deny preserved, 0 bytes written)',
  });

  // 6. Local source file/db metadata discovery (0 chat content read)
  const detectedSources = detectAvailableLocalSources(syncOptions);
  const detectedSummary = Object.entries(detectedSources)
    .map(([k, v]) => `${k}=${v}`)
    .join(', ');
  checks.push({
    id: 'local_sources_discovery',
    ok: true,
    detail: `${detectedSummary} (metadata count only, 0 unconsented chats read)`,
  });

  // 7. Read-only 4-tool MCP contract check
  const mcpToolNames = MCP_TOOLS.map((t) => t.name);
  const mcpOk = MCP_TOOLS.length === 4 && MCP_TOOLS.every((t) => t.annotations?.readOnlyHint === true);
  checks.push({
    id: 'mcp_stdio_contract',
    ok: mcpOk,
    detail: `${MCP_TOOLS.length} read-only tools (${mcpToolNames.join(', ')})`,
  });

  const allOk = checks.every((c) => c.ok);
  if (!allOk) process.exitCode = 1;

  if (opts.json) {
    console.log(
      JSON.stringify(
        {
          ok: allOk,
          version: THREADDRIFT_VERSION,
          zeroDiskWrites: true,
          checks,
          policyPath,
          policyFileExists: policyExists,
          policy,
          archive: archiveInfo,
          detectedSources,
          mcpTools: mcpToolNames,
        },
        null,
        2,
      ),
    );
    return;
  }

  const useColor = shouldUseStdoutColor({ noColor: opts.noColor, json: opts.json });
  console.log(`BooByte ThreadDrift Doctor v${THREADDRIFT_VERSION} (read-only diagnostics, 0 bytes written)`);
  for (const c of checks) {
    const rawTag = `[${c.ok ? 'PASS' : 'FAIL'}]`;
    const tag = useColor ? (c.ok ? `\x1b[32m${rawTag}\x1b[0m` : `\x1b[31m${rawTag}\x1b[0m`) : rawTag;
    console.log(`  ${tag} ${c.id.padEnd(24)} ${c.detail}`);
  }
  console.log(`Verdict: ${allOk ? 'HEALTHY' : 'ISSUES DETECTED'}`);
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));

  if (opts.version) {
    console.log(`threaddrift v${THREADDRIFT_VERSION}`);
    return;
  }
  if (opts.help) {
    printHelp();
    return;
  }

  // If user passed policy mutation flags without typing the "policy" subcommand, route cleanly to policy
  const hasPolicyFlags = Boolean(
    opts.mcpAccess !== null ||
    opts.allowMcpSync !== null ||
    opts.redactEmails !== null ||
    opts.includeProject.length > 0 ||
    opts.excludeProject.length > 0 ||
    opts.excludeTitle.length > 0,
  );

  // Reject conflicting mode combinations cleanly with exit 2 instead of silently running the wrong mode
  if (opts.mcp) {
    if (opts.doctor || opts.command || opts.importPath || opts.json || hasPolicyFlags) {
      throw new CliUsageError('Cannot combine --mcp with subcommands, --doctor, --import, --json, or policy mutation flags.');
    }
  }
  if ((opts.doctor || opts.command === 'doctor') && (opts.demo || (opts.command && opts.command !== 'doctor') || opts.importPath || hasPolicyFlags)) {
    throw new CliUsageError('Cannot combine doctor / --doctor with --demo, --import, policy flags, or other subcommands.');
  }
  if (opts.demo && !opts.mcp && (opts.command || opts.importPath || hasPolicyFlags)) {
    throw new CliUsageError('Cannot combine --demo with subcommands, --import, or policy mutation flags.');
  }

  if (!opts.command && !opts.mcp && !opts.demo && !opts.doctor && !opts.importPath && hasPolicyFlags) {
    opts.command = 'policy';
  }

  const syncOptions = {
    sources: opts.sources.length ? opts.sources : null,
    importPath: opts.importPath,
    openCodeDb: opts.openCodeDb,
    cursorDb: opts.cursorDb,
    claudeDir: opts.claudeDir,
    antigravityDir: opts.antigravityDir,
    lmStudioDir: opts.lmStudioDir,
    force: opts.force,
    llmUrl: opts.llmUrl,
    llmModel: opts.llmModel,
    allowRemoteLlm: opts.allowRemoteLlm,
    dataDir: opts.dataDir,
  };

  if (opts.mcp) {
    await startStdioMcpServer({ dataDir: opts.dataDir, demoMode: opts.demo, syncOptions });
    return;
  }

  if (opts.doctor || opts.command === 'doctor') {
    runDoctor(opts, syncOptions);
    return;
  }

  if (opts.demo) {
    await runDemo(opts);
    return;
  }

  if (!opts.command && !opts.importPath) {
    printHelp();
    return;
  }

  if (opts.command === 'preview') {
    if (opts.sources.length) validateSourceNames(opts.sources);
    const res = previewLocalArchive(syncOptions);
    if (opts.json) {
      console.log(JSON.stringify({ ok: true, ...res }, null, 2));
    } else if (res.requiresSourceFlag) {
      console.log(res.message);
      if (res.detectedSourcesOnDisk) {
        console.log('Detected local tools on disk (ZERO content read):');
        for (const [k, v] of Object.entries(res.detectedSourcesOnDisk)) {
          if (v > 0) console.log(`  - ${k}: ${v} file(s)/db(s) -> preview with: threaddrift preview --source ${k}`);
        }
      }
    } else {
      console.log(`ThreadDrift Dry-Run Preview (${res.durationMs} ms, ZERO bytes written to archive):`);
      console.log(`  Opted-in sources: ${res.allowedSources.length ? res.allowedSources.join(', ') : '(none yet - default deny)'}`);
      console.log(`  Detected threads: ${res.totalFound} | Would index: ${res.wouldIndex} | Would skip: ${res.wouldSkip}`);
      for (const item of res.items.slice(0, 30)) {
        const tag = item.allowed ? '[ALLOW]' : `[SKIP: ${item.reason}]`;
        console.log(`  ${tag} [${item.source}] ${item.sessionId} (${item.turns}t, ${item.date}) "${item.originalTitle}"`);
      }
      if (res.items.length > 30) console.log(`  ... and ${res.items.length - 30} more (use --json to inspect all)`);
      if (!res.consentGranted) {
        console.log('');
        console.log('To opt in explicitly: threaddrift allow --source claude-code');
        console.log('To block private chats first: threaddrift forget <session-id> or threaddrift policy --exclude-title "tax"');
      }
    }
    return;
  }

  if (opts.command === 'allow') {
    const requested = [...opts.sources, ...opts.positional.map((s) => s.toLowerCase())].filter(Boolean);
    if (!requested.length) {
      throw new CliUsageError(`Usage: threaddrift allow --source <${VALID_SOURCES.join('|')}>`);
    }
    validateSourceNames(requested);
    const pol = loadPolicy(opts.dataDir);
    for (const s of requested) {
      if (!pol.allowedSources.includes(s)) pol.allowedSources.push(s);
    }
    pol.consentGranted = pol.allowedSources.length > 0;
    const saved = savePolicy(pol, opts.dataDir);
    if (opts.json) {
      console.log(JSON.stringify({ ok: true, policyPath: getPolicyPath(opts.dataDir), policy: saved }, null, 2));
    } else {
      console.log(`Explicit consent saved to ${getPolicyPath(opts.dataDir)}`);
      console.log(`  Opted-in sources: ${saved.allowedSources.join(', ')}`);
      console.log(`  MCP exposure ceiling: ${saved.mcpAccess} (threads_get_excerpt=${saved.mcpAccess === 'excerpts' ? 'ENABLED' : 'DENIED'}, mcpAllowSync=${saved.mcpAllowSync})`);
    }
    return;
  }

  if (opts.command === 'revoke') {
    const requested = [...opts.sources, ...opts.positional.map((s) => s.toLowerCase())].filter(Boolean);
    if (!requested.length) {
      throw new CliUsageError(`Usage: threaddrift revoke --source <${VALID_SOURCES.join('|')}>`);
    }
    validateSourceNames(requested);
    const pol = loadPolicy(opts.dataDir);
    pol.allowedSources = pol.allowedSources.filter((s) => !requested.includes(s));
    pol.consentGranted = pol.allowedSources.length > 0;
    const saved = savePolicy(pol, opts.dataDir);
    const dbPath = getArchiveDbPath(opts.dataDir);
    let purgedCount = 0;
    if (fs.existsSync(dbPath)) {
      const store = openArchiveStore({ dataDir: opts.dataDir });
      try {
        const purged = store.purgeExcludedByPolicy((stub) => ({
          allowed: !requested.includes(stub.source) && (stub.source === 'chatgpt-export' || stub.source === 'claude-export' || saved.allowedSources.includes(stub.source)),
          reason: 'revoked_source',
        }));
        purgedCount = purged.length;
      } finally {
        store.close();
      }
    }
    if (opts.json) {
      console.log(JSON.stringify({ ok: true, purgedCount, policy: saved }, null, 2));
    } else {
      console.log(`Revoked source(s): ${requested.join(', ')} (securely purged ${purgedCount} archived threads from local DB).`);
      console.log(`  Remaining opted-in sources: ${saved.allowedSources.length ? saved.allowedSources.join(', ') : '(none)'}`);
    }
    return;
  }

  if (opts.command === 'forget') {
    const target = opts.positional.join(' ').trim();
    if (!target) {
      throw new CliUsageError('Usage: threaddrift forget <session-id>');
    }
    const pol = loadPolicy(opts.dataDir);
    const dbPath = getArchiveDbPath(opts.dataDir);
    let removed = null;
    if (fs.existsSync(dbPath)) {
      const store = openArchiveStore({ dataDir: opts.dataDir });
      try {
        removed = store.forgetThread(target);
      } finally {
        store.close();
      }
    }
    const idToBlock = removed ? removed.sessionId : target;
    if (!pol.ignoredSessions.includes(idToBlock)) pol.ignoredSessions.push(idToBlock);
    const saved = savePolicy(pol, opts.dataDir);
    if (opts.json) {
      console.log(JSON.stringify({ ok: true, forgotten: idToBlock, removedFromDb: Boolean(removed), policy: saved }, null, 2));
    } else {
      console.log(`Forgotten & permanently blocklisted: ${idToBlock}${removed ? ` (securely purged "${removed.originalTitle}" from archive.db)` : ' (added to ignoredSessions)'}`);
    }
    return;
  }

  if (opts.command === 'policy') {
    const pol = loadPolicy(opts.dataDir);
    let mutated = false;
    let tightenedExclusions = false;
    if (opts.mcpAccess) {
      if (!VALID_MCP_ACCESS_MODES.includes(opts.mcpAccess)) {
        throw new CliUsageError(`Invalid --mcp-access "${opts.mcpAccess}". Valid: ${VALID_MCP_ACCESS_MODES.join(', ')}`);
      }
      pol.mcpAccess = opts.mcpAccess;
      mutated = true;
    }
    if (opts.allowMcpSync !== null) {
      pol.mcpAllowSync = opts.allowMcpSync;
      mutated = true;
    }
    if (opts.redactEmails !== null) {
      pol.redactEmails = opts.redactEmails;
      mutated = true;
    }
    for (const p of opts.includeProject) {
      if (!pol.includeProjects.includes(p)) { pol.includeProjects.push(p); mutated = true; tightenedExclusions = true; }
    }
    for (const p of opts.excludeProject) {
      if (!pol.excludeProjects.includes(p)) { pol.excludeProjects.push(p); mutated = true; tightenedExclusions = true; }
    }
    for (const pat of opts.excludeTitle) {
      if (!pol.excludeTitlePatterns.includes(pat)) { pol.excludeTitlePatterns.push(pat); mutated = true; tightenedExclusions = true; }
    }
    const finalPol = mutated ? savePolicy(pol, opts.dataDir) : pol;

    let purgedCount = 0;
    const dbPath = getArchiveDbPath(opts.dataDir);
    if (tightenedExclusions && fs.existsSync(dbPath)) {
      const store = openArchiveStore({ dataDir: opts.dataDir });
      try {
        const purged = store.purgeExcludedByPolicy((stub) => {
          const isPriorImport = stub.source === 'chatgpt-export' || stub.source === 'claude-export';
          return evaluateThreadPermission(stub, finalPol, { bypassSourceConsent: isPriorImport });
        });
        purgedCount = purged.length;
      } finally {
        store.close();
      }
    }

    if (opts.json) {
      console.log(JSON.stringify({ ok: true, policyPath: getPolicyPath(opts.dataDir), purgedCount, policy: finalPol }, null, 2));
    } else {
      console.log(`ThreadDrift Privacy Policy (${getPolicyPath(opts.dataDir)}):`);
      console.log(`  Consent granted:        ${finalPol.consentGranted}`);
      console.log(`  Opted-in sources:       ${finalPol.allowedSources.length ? finalPol.allowedSources.join(', ') : '(none - default deny)'}`);
      console.log(`  MCP access ceiling:     ${finalPol.mcpAccess} (excerpts ${finalPol.mcpAccess === 'excerpts' ? 'ALLOWED' : 'DENIED'})`);
      console.log(`  MCP disk sync allowed:  ${finalPol.mcpAllowSync}`);
      console.log(`  Redact emails:          ${finalPol.redactEmails}`);
      console.log(`  Include projects only:  ${finalPol.includeProjects.length ? finalPol.includeProjects.join(', ') : '(all non-excluded)'}`);
      console.log(`  Excluded projects:      ${finalPol.excludeProjects.length ? finalPol.excludeProjects.join(', ') : '(none)'}`);
      console.log(`  Excluded title markers: ${finalPol.excludeTitlePatterns.join(', ')}`);
      console.log(`  Ignored sessions:       ${finalPol.ignoredSessions.length}`);
      if (purgedCount > 0) {
        console.log(`  Immediately purged:     ${purgedCount} existing archived thread(s) matching new exclusions`);
      }
    }
    return;
  }

  if (opts.command === 'sync' || opts.importPath) {
    if (opts.sources.length) validateSourceNames(opts.sources);
    const policy = loadPolicy(opts.dataDir);
    const isExplicitImport = Boolean(opts.importPath);
    if (!isExplicitImport && (!policy.consentGranted || policy.allowedSources.length === 0)) {
      const detected = detectAvailableLocalSources(syncOptions);
      const blocked = {
        ok: false,
        mode: 'local',
        consentRequired: true,
        message: 'Zero sources indexed: ThreadDrift enforces explicit opt-in consent. Run "threaddrift preview --source <name>" or "threaddrift allow --source <name>" first.',
        detectedSources: detected,
        indexedThreads: 0,
        totalChapters: 0,
      };
      if (opts.json) {
        console.log(JSON.stringify(blocked, null, 2));
      } else {
        console.log(blocked.message);
        console.log('Detected local tools on disk (ZERO content read, ZERO archive.db created):');
        for (const [k, v] of Object.entries(detected)) {
          if (v > 0) console.log(`  - ${k}: ${v} file(s)/db(s) -> opt in with: threaddrift allow --source ${k}`);
        }
      }
      return;
    }

    const store = openArchiveStore({ dataDir: opts.dataDir });
    try {
      const res = await syncLocalArchive(store, { ...syncOptions, policy });
      if (opts.json) {
        console.log(JSON.stringify({ ok: !res.consentRequired, ...res, status: store.getStatus() }, null, 2));
      } else if (res.consentRequired) {
        console.log(res.message);
      } else {
        console.log(`ThreadDrift sync complete in ${res.durationMs} ms`);
        console.log(`  Opted-in sources: ${res.allowedSources.join(', ')}`);
        console.log(`  Indexed: ${res.indexedThreads} threads (${res.totalChapters} chapters) | Unchanged: ${res.skippedUnchanged} | Skipped by privacy policy: ${res.skippedByPolicy} | Rescued deleted: ${res.newlyRescuedDeleted} | Secrets/OTPs scrubbed: ${res.secretsScrubbed}`);
        console.log(`  Archive: ${store.dbPath}`);
        if (res.errors.length) {
          console.log(`  Skipped with warnings: ${res.errors.length}`);
        }
      }
    } finally {
      store.close();
    }
    return;
  }

  if (opts.command === 'status') {
    const policy = loadPolicy(opts.dataDir);
    const dbPath = getArchiveDbPath(opts.dataDir);
    let status;
    if (fs.existsSync(dbPath)) {
      const store = openArchiveStore({ dataDir: opts.dataDir });
      try { status = store.getStatus(); } finally { store.close(); }
    } else {
      status = {
        archivePath: dbPath,
        inMemory: false,
        threadCount: 0,
        chapterCount: 0,
        turnCount: 0,
        rescuedDeletedCount: 0,
        secretsScrubbedTotal: 0,
        lastSyncAt: '',
        bySource: [],
        recentThreads: [],
      };
    }
    const detected = !policy.consentGranted ? detectAvailableLocalSources(syncOptions) : null;
    if (opts.json) {
      console.log(JSON.stringify({ ok: true, version: THREADDRIFT_VERSION, policy, ...status, ...(detected ? { detectedSources: detected } : {}) }, null, 2));
    } else {
      console.log(`BooByte ThreadDrift v${THREADDRIFT_VERSION}`);
      console.log(`  Archive: ${status.archivePath}${fs.existsSync(dbPath) ? '' : ' (not created yet)'}`);
      console.log(`  Consent: ${policy.consentGranted ? `OPTED IN (${policy.allowedSources.join(', ')})` : 'DEFAULT-DENY (zero sources opted in yet)'}`);
      console.log(`  MCP:     mcpAccess=${policy.mcpAccess}, mcpAllowSync=${policy.mcpAllowSync}, ignoredSessions=${policy.ignoredSessions.length}`);
      console.log(`  Stats:   ${status.threadCount} threads | ${status.chapterCount} chapters | ${status.turnCount} turns | ${status.rescuedDeletedCount} rescued deleted | ${status.secretsScrubbedTotal} secrets/OTPs scrubbed`);
      for (const s of status.bySource) {
        console.log(`  - ${s.source}: ${s.threads} threads, ${s.chapters} chapters (${s.rescued} rescued)`);
      }
    }
    return;
  }

  const KNOWN_READ_COMMANDS = new Set(['search', 'chapters', 'excerpt']);
  if (!KNOWN_READ_COMMANDS.has(opts.command)) {
    throw new CliUsageError(`Unknown command: ${opts.command} (run "threaddrift --help" for usage)`);
  }

  // Validate read-command CLI arguments BEFORE checking/opening archive.db so usage errors exit 2 cleanly
  if (opts.command === 'search') {
    if (opts.sourceFilter) validateSourceNames([opts.sourceFilter]);
    if (!opts.positional.join(' ').trim()) {
      throw new CliUsageError('Usage: threaddrift search [--] "<query>"');
    }
  } else if (opts.command === 'chapters') {
    if (!opts.positional.join(' ').trim()) {
      throw new CliUsageError('Usage: threaddrift chapters <session-id-or-title>');
    }
  } else if (opts.command === 'excerpt') {
    const session = opts.positional[0];
    const chNum = Number(opts.positional[1]);
    if (!session || !Number.isInteger(chNum) || chNum < 1) {
      throw new CliUsageError('Usage: threaddrift excerpt <session-id> <chapter-number>');
    }
  }

  const dbPath = getArchiveDbPath(opts.dataDir);
  if (!fs.existsSync(dbPath)) {
    console.error(`No local archive exists yet at ${dbPath}. Run "threaddrift allow --source <name>" and "threaddrift sync" first (or try "threaddrift --demo").`);
    process.exit(1);
  }

  const store = openArchiveStore({ dataDir: opts.dataDir });
  try {
    if (opts.command === 'search') {
      const q = opts.positional.join(' ').trim();
      const res = store.searchChapters(q, { source: opts.sourceFilter, limit: opts.limit });
      if (opts.json) {
        console.log(JSON.stringify({ ok: true, ...res }, null, 2));
      } else {
        console.log(`Query "${res.query}" (${res.latencyMs} ms, ${res.hits.length} hits):`);
        for (const h of res.hits) {
          const badge = h.rescuedDeleted ? ' [RESCUED]' : '';
          console.log(`  [${h.source}] "${h.originalTitle}" -> [Ch.${h.chapterNum}: ${h.chapterTitle}] (${h.turnRange}, ${h.date})${badge}`);
          if (h.topPaths.length) console.log(`    files: ${h.topPaths.join(', ')}`);
          console.log(`    ${h.snippet}`);
          if (h.resumeCommand) console.log(`    resume: ${h.resumeCommand}`);
        }
      }
      return;
    }

    if (opts.command === 'chapters') {
      const target = opts.positional.join(' ').trim();
      const res = store.getThreadChapters(target);
      if (!res) {
        console.error(`No archived thread matched "${target}". Run "threaddrift status" to list archived threads.`);
        process.exit(1);
      }
      if (opts.json) {
        console.log(JSON.stringify({ ok: true, ...res }, null, 2));
      } else {
        console.log(`[${res.source}] "${res.originalTitle}" (${res.sessionId}, ${res.turnCount} turns -> ${res.chapterCount} chapters)`);
        for (const ch of res.chapters) {
          const files = ch.topPaths.length ? ` | files: ${ch.topPaths.join(', ')}` : '';
          console.log(`  [Ch.${ch.chapterNum}] ${ch.turnRange} (${ch.date}): ${ch.title}${files}`);
          console.log(`      Start: "${ch.startPrompt}"`);
        }
      }
      return;
    }

    if (opts.command === 'excerpt') {
      const session = opts.positional[0];
      const chNum = Number(opts.positional[1]);
      const res = store.getChapterExcerpt(session, chNum);
      if (!res) {
        console.error(`No chapter ${chNum} found for "${session}".`);
        process.exit(1);
      }
      if (opts.json) {
        console.log(JSON.stringify({ ok: true, ...res }, null, 2));
      } else {
        console.log(`[${res.source}] "${res.originalTitle}" -> [Ch.${res.chapterNum}: ${res.chapterTitle}] (${res.turnRange})`);
        for (const t of res.turns) {
          console.log(`\n--- Turn ${t.turn} (${t.iso}) ---`);
          console.log(`USER: ${t.user}`);
          console.log(`ASSISTANT: ${t.assistant}`);
        }
      }
      return;
    }
  } finally {
    store.close();
  }
}

main().catch((err) => {
  const code = err && Number.isInteger(err.exitCode) ? err.exitCode : 1;
  console.error(`threaddrift error: ${err?.message || err}`);
  process.exit(code);
});
