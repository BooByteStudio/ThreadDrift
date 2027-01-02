// Coordinates passive read-only indexing with explicit default-deny consent & privacy filtering.
// Never indexes unapproved sources, ignored sessions, excluded projects, or #private/#nodrift threads.

import fs from 'node:fs';
import { performance } from 'node:perf_hooks';
import { buildDemoThreads } from './demo-data.mjs';
import { polishChapterTitlesWithLocalLlm, segmentThreadIntoChapters } from './drift-engine.mjs';
import {
  discoverLocalSources,
  parseAntigravityFile,
  parseClaudeCodeFile,
  parseCursorDb,
  parseExportConversationsFile,
  parseLmStudioFile,
  parseOpenCodeDb,
} from './parsers.mjs';
import { createDefaultPolicy, evaluateThreadPermission, loadPolicy } from './policy.mjs';
import { createScrubStats } from './scrubber.mjs';

async function indexThreads(store, threads, { force = false, llmUrl = '', llmModel = 'local', allowRemoteLlm = false } = {}) {
  let indexedThreads = 0;
  let skippedUnchanged = 0;
  let totalChapters = 0;

  for (const thread of threads) {
    if (!thread || !thread.turns || thread.turns.length === 0) continue;
    if (!force && store.hasUnchangedThread(thread.source, thread.sessionId, thread.sourceHash)) {
      skippedUnchanged += 1;
      continue;
    }
    const { chapters } = segmentThreadIntoChapters(thread);
    if (llmUrl) {
      await polishChapterTitlesWithLocalLlm(chapters, { llmUrl, model: llmModel, allowRemote: allowRemoteLlm });
    }
    store.saveThread(thread, chapters);
    indexedThreads += 1;
    totalChapters += chapters.length;
  }

  return { indexedThreads, skippedUnchanged, totalChapters };
}

export async function seedDemoArchive(store) {
  const t0 = performance.now();
  const scrubStats = createScrubStats();
  const demoThreads = buildDemoThreads(scrubStats);
  const res = await indexThreads(store, demoThreads, { force: true });
  store.recordScrubTotals(scrubStats);
  return {
    mode: 'demo',
    durationMs: Number((performance.now() - t0).toFixed(1)),
    ...res,
    skippedByPolicy: 0,
    newlyRescuedDeleted: 1,
    secretsScrubbed: scrubStats.total,
    scrubByType: scrubStats.byType,
    errors: [],
  };
}

export function detectAvailableLocalSources(options = {}) {
  const d = discoverLocalSources(options);
  return {
    'claude-code': d.claudeCodeFiles.length,
    cursor: d.cursorDbs.length,
    opencode: d.openCodeDbs.length,
    antigravity: d.antigravityFiles.length,
    lmstudio: d.lmStudioFiles.length,
  };
}

function collectCandidateThreads(options, scrubStats, redactEmails, errors) {
  const threads = [];

  if (options.importPath) {
    try {
      const imported = parseExportConversationsFile(options.importPath, { stats: scrubStats, redactEmails });
      threads.push(...imported);
    } catch (err) {
      errors.push({ source: 'import', path: options.importPath, error: err?.message || String(err) });
    }
    return threads;
  }

  const discovered = discoverLocalSources(options);

  for (const f of discovered.claudeCodeFiles) {
    try {
      const t = parseClaudeCodeFile(f, { stats: scrubStats, redactEmails });
      if (t) threads.push(t);
    } catch (err) {
      errors.push({ source: 'claude-code', path: f, error: err?.message || String(err) });
    }
  }

  for (const f of discovered.antigravityFiles) {
    try {
      const t = parseAntigravityFile(f, { stats: scrubStats, redactEmails });
      if (t) threads.push(t);
    } catch (err) {
      errors.push({ source: 'antigravity', path: f, error: err?.message || String(err) });
    }
  }

  for (const dbPath of discovered.openCodeDbs) {
    try {
      const list = parseOpenCodeDb(dbPath, { stats: scrubStats, redactEmails, onlySessionIds: options.onlySessionIds || null });
      threads.push(...list);
    } catch (err) {
      errors.push({ source: 'opencode', path: dbPath, error: err?.message || String(err) });
    }
  }

  for (const dbPath of discovered.cursorDbs) {
    try {
      const list = parseCursorDb(dbPath, { stats: scrubStats, redactEmails });
      threads.push(...list);
    } catch (err) {
      errors.push({ source: 'cursor', path: dbPath, error: err?.message || String(err) });
    }
  }

  for (const f of discovered.lmStudioFiles) {
    try {
      const t = parseLmStudioFile(f, { stats: scrubStats, redactEmails });
      if (t) threads.push(t);
    } catch (err) {
      errors.push({ source: 'lmstudio', path: f, error: err?.message || String(err) });
    }
  }

  if (Array.isArray(options.antigravityFilesExtra)) {
    for (const f of options.antigravityFilesExtra) {
      if (!fs.existsSync(f)) continue;
      try {
        const t = parseAntigravityFile(f, { stats: scrubStats, redactEmails });
        if (t) threads.push(t);
      } catch (err) {
        errors.push({ source: 'antigravity', path: f, error: err?.message || String(err) });
      }
    }
  }

  return threads;
}

// Dry-run preview: requires explicit --source (or already opted-in sources) so unconsented tools are never silently scanned.
// Redacts originalTitle on skipped/private threads and writes ZERO bytes to disk.
export function previewLocalArchive(options = {}) {
  const t0 = performance.now();
  const policy = options.policy || loadPolicy(options.dataDir);
  if (policy.policyCorrupt) {
    return {
      durationMs: Number((performance.now() - t0).toFixed(1)),
      consentGranted: false,
      allowedSources: [],
      requiresSourceFlag: false,
      policyCorrupt: true,
      message: 'policy.json contains invalid JSON; failing closed with zero files scanned until policy.json is fixed.',
      totalFound: 0,
      wouldIndex: 0,
      wouldSkip: 0,
      items: [],
      errors: [{ source: 'policy', path: 'policy.json', error: 'Corrupt policy.json (fail-closed)' }],
    };
  }
  const scrubStats = createScrubStats();
  const errors = [];
  const requestedSources = Array.isArray(options.sources) && options.sources.length ? options.sources : [];
  const effectiveSources = requestedSources.length ? requestedSources : policy.allowedSources;

  if (!options.importPath && effectiveSources.length === 0) {
    return {
      durationMs: Number((performance.now() - t0).toFixed(1)),
      consentGranted: policy.consentGranted,
      allowedSources: policy.allowedSources,
      requiresSourceFlag: true,
      message: 'Pass --source <name> to preview a specific tool without reading other tools (e.g. "threaddrift preview --source claude-code").',
      detectedSourcesOnDisk: detectAvailableLocalSources(options),
      totalFound: 0,
      wouldIndex: 0,
      wouldSkip: 0,
      items: [],
      errors: [],
    };
  }

  const candidates = collectCandidateThreads(
    { ...options, sources: options.importPath ? undefined : effectiveSources },
    scrubStats,
    policy.redactEmails,
    errors,
  );

  const items = candidates.map((t) => {
    const privacyVerdict = evaluateThreadPermission(t, policy, { bypassSourceConsent: true });
    if (!privacyVerdict.allowed) {
      return {
        source: t.source,
        sessionId: t.sessionId,
        originalTitle: '[excluded by privacy rule]',
        turns: t.turns.length,
        date: t.turns[t.turns.length - 1]?.iso?.slice(0, 10) || '',
        allowed: false,
        reason: privacyVerdict.reason,
      };
    }
    const fullVerdict = evaluateThreadPermission(t, policy, { bypassSourceConsent: Boolean(options.importPath) });
    return {
      source: t.source,
      sessionId: t.sessionId,
      originalTitle: t.originalTitle,
      turns: t.turns.length,
      date: t.turns[t.turns.length - 1]?.iso?.slice(0, 10) || '',
      allowed: fullVerdict.allowed,
      reason: fullVerdict.reason,
    };
  });

  return {
    durationMs: Number((performance.now() - t0).toFixed(1)),
    consentGranted: policy.consentGranted,
    allowedSources: policy.allowedSources,
    requiresSourceFlag: false,
    totalFound: items.length,
    wouldIndex: items.filter((i) => i.allowed).length,
    wouldSkip: items.filter((i) => !i.allowed).length,
    items,
    errors,
  };
}

export async function syncLocalArchive(store, options = {}) {
  const t0 = performance.now();
  const policy = options.policy || (options.dataDir ? loadPolicy(options.dataDir) : createDefaultPolicy());
  if (policy.policyCorrupt) {
    return {
      mode: 'local',
      consentRequired: true,
      policyCorrupt: true,
      message: 'Refusing to sync: policy.json contains invalid JSON (fail-closed). Fix policy.json syntax first.',
      durationMs: Number((performance.now() - t0).toFixed(1)),
      indexedThreads: 0,
      skippedUnchanged: 0,
      skippedByPolicy: 0,
      totalChapters: 0,
      newlyRescuedDeleted: 0,
      secretsScrubbed: 0,
      scrubByType: {},
      errors: [{ source: 'policy', path: 'policy.json', error: 'Corrupt policy.json (fail-closed)' }],
    };
  }
  const isExplicitImport = Boolean(options.importPath);

  // Enforce default-deny consent gate on local auto-discovery scans
  if (!isExplicitImport && (!policy.consentGranted || policy.allowedSources.length === 0)) {
    const detected = detectAvailableLocalSources(options);
    return {
      mode: 'local',
      consentRequired: true,
      message: 'Zero sources indexed: ThreadDrift enforces explicit opt-in consent. Run "threaddrift allow --source <name>" (or "threaddrift preview") first.',
      detectedSources: detected,
      durationMs: Number((performance.now() - t0).toFixed(1)),
      indexedThreads: 0,
      skippedUnchanged: 0,
      skippedByPolicy: 0,
      totalChapters: 0,
      newlyRescuedDeleted: 0,
      secretsScrubbed: 0,
      scrubByType: {},
      errors: [],
    };
  }

  // Intersect requested --sources with explicitly permitted allowedSources
  let effectiveSources = policy.allowedSources;
  if (!isExplicitImport && Array.isArray(options.sources) && options.sources.length > 0) {
    const disallowed = options.sources.filter((s) => !policy.allowedSources.includes(s));
    if (disallowed.length > 0) {
      return {
        mode: 'local',
        consentRequired: true,
        message: `Refusing unapproved source(s): ${disallowed.join(', ')}. Grant consent explicitly with "threaddrift allow --source ${disallowed[0]}".`,
        allowedSources: policy.allowedSources,
        durationMs: Number((performance.now() - t0).toFixed(1)),
        indexedThreads: 0,
        skippedUnchanged: 0,
        skippedByPolicy: 0,
        totalChapters: 0,
        newlyRescuedDeleted: 0,
        secretsScrubbed: 0,
        scrubByType: {},
        errors: [],
      };
    }
    effectiveSources = options.sources;
  }

  const scrubStats = createScrubStats();
  const errors = [];
  const candidates = collectCandidateThreads(
    { ...options, sources: isExplicitImport ? undefined : effectiveSources },
    scrubStats,
    policy.redactEmails,
    errors,
  );

  const permitted = [];
  const skippedByPolicy = [];
  for (const t of candidates) {
    const verdict = evaluateThreadPermission(t, policy, { bypassSourceConsent: isExplicitImport });
    if (verdict.allowed) {
      permitted.push(t);
    } else {
      skippedByPolicy.push({ source: t.source, sessionId: t.sessionId, reason: verdict.reason });
    }
  }

  const res = await indexThreads(store, permitted, {
    force: Boolean(options.force),
    llmUrl: options.llmUrl || '',
    llmModel: options.llmModel || 'local',
    allowRemoteLlm: Boolean(options.allowRemoteLlm),
  });

  // Also purge any previously archived threads that the user later ignored or excluded
  // (preserve explicitly imported chatgpt-export/claude-export threads unless ignored/excluded/revoked)
  const purged = store.purgeExcludedByPolicy((stub) => {
    const isPriorImport = stub.source === 'chatgpt-export' || stub.source === 'claude-export';
    return evaluateThreadPermission(stub, policy, { bypassSourceConsent: isExplicitImport || isPriorImport });
  });
  const newlyRescuedDeleted = store.markMissingSourcesRescued();
  store.recordScrubTotals(scrubStats);

  return {
    mode: 'local',
    consentRequired: false,
    allowedSources: policy.allowedSources,
    durationMs: Number((performance.now() - t0).toFixed(1)),
    ...res,
    skippedByPolicy: skippedByPolicy.length,
    purgedByPolicy: purged.length,
    newlyRescuedDeleted,
    secretsScrubbed: scrubStats.total,
    scrubByType: scrubStats.byType,
    errors,
  };
}
