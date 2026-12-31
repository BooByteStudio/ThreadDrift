// Zero-dependency read-only OTP-safe stdio MCP server (JSON-RPC 2.0) for BooByte ThreadDrift.
// Enforces explicit policy.json permission boundaries (mcpAccess, mcpAllowSync, allowedSources, ignoredSessions,
// excludeProjects, excludeTitlePatterns, strict type checks, and double-pass OTP_LEAK_COUNT=0 scrubbing).

import fs from 'node:fs';
import process from 'node:process';
import readline from 'node:readline';
import { getArchiveDbPath, openArchiveStore } from './archive-store.mjs';
import { createDefaultPolicy, evaluateThreadPermission, loadPolicy } from './policy.mjs';
import { scrubText } from './scrubber.mjs';
import { detectAvailableLocalSources, seedDemoArchive, syncLocalArchive } from './sync-engine.mjs';

export const THREADDRIFT_VERSION = '1.0.0';
export const MCP_SUPPORTED_PROTOCOL_VERSIONS = ['2025-06-18', '2025-03-26', '2024-11-05'];
export const MCP_DEFAULT_PROTOCOL_VERSION = '2024-11-05';

const READ_ONLY_ANNOTATIONS = Object.freeze({
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
});

export const MCP_TOOLS = Object.freeze([
  {
    name: 'threads_search',
    description:
      'Search user-approved locally archived AI chat chapters using SQLite FTS5 BM25 ranking. Strictly respects policy.json consent, ignored sessions, excluded private topics, mcpAccess ceiling, and OTP/API-key redaction.',
    inputSchema: {
      type: 'object',
      properties: {
        query: {
          type: 'string',
          description: 'Search keywords or phrases (e.g. "cloudflare d1 migration", "stripe webhook", "ffmpeg drawtext").',
        },
        source: {
          type: 'string',
          enum: ['claude-code', 'cursor', 'opencode', 'antigravity', 'lmstudio', 'chatgpt-export', 'claude-export'],
          description: 'Optional filter restricting results to a single opted-in AI tool source.',
        },
        limit: {
          type: 'integer',
          minimum: 1,
          maximum: 50,
          description: 'Maximum chapter matches to return (default 8).',
        },
      },
      required: ['query'],
      additionalProperties: false,
    },
    annotations: READ_ONLY_ANNOTATIONS,
  },
  {
    name: 'threads_chapters',
    description:
      'List auto-detected topic-drift chapter metadata (titles, turn ranges, dates, touched filenames) for an approved archived thread without loading raw chat text.',
    inputSchema: {
      type: 'object',
      properties: {
        session: {
          type: 'string',
          description: 'Session ID, thread_key (e.g. claude-code:abc123), or partial title match.',
        },
      },
      required: ['session'],
      additionalProperties: false,
    },
    annotations: READ_ONLY_ANNOTATIONS,
  },
  {
    name: 'threads_get_excerpt',
    description:
      'Read scrubbed user/assistant turns from one specific chapter of an approved thread. Disabled by default until the user explicitly grants mcpAccess="excerpts" via "threaddrift policy --mcp-access excerpts".',
    inputSchema: {
      type: 'object',
      properties: {
        session: {
          type: 'string',
          description: 'Session ID, thread_key, or partial original title.',
        },
        chapter: {
          type: 'integer',
          minimum: 1,
          description: '1-based chapter number returned by threads_search or threads_chapters.',
        },
        maxTurns: {
          type: 'integer',
          minimum: 1,
          maximum: 40,
          description: 'Maximum turns to return from this chapter (default 10).',
        },
      },
      required: ['session', 'chapter'],
      additionalProperties: false,
    },
    annotations: READ_ONLY_ANNOTATIONS,
  },
  {
    name: 'threads_status',
    description:
      'Inspect ThreadDrift archive stats and active privacy/consent policy (opted-in sources, mcpAccess level, rescued deleted threads, scrubbed secret count). Disk sync over MCP is blocked unless the user explicitly enabled mcpAllowSync.',
    inputSchema: {
      type: 'object',
      properties: {
        sync: {
          type: 'boolean',
          description: 'Trigger incremental read-only sync of opted-in sources (requires explicit mcpAllowSync=true in policy.json; default false).',
        },
      },
      additionalProperties: false,
    },
    annotations: READ_ONLY_ANNOTATIONS,
  },
]);

function deepScrubPayload(val) {
  if (typeof val === 'string') return scrubText(val, { redactEmails: true });
  if (Array.isArray(val)) return val.map(deepScrubPayload);
  if (val && typeof val === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(val)) out[k] = deepScrubPayload(v);
    return out;
  }
  return val;
}

function getEffectivePolicy({ dataDir, demoMode, policyOverride }) {
  if (policyOverride) return policyOverride;
  if (demoMode) {
    return {
      ...createDefaultPolicy(),
      consentGranted: true,
      allowedSources: ['claude-code', 'cursor'],
      mcpAccess: 'excerpts',
      mcpAllowSync: false,
    };
  }
  return loadPolicy(dataDir);
}

function requireStrictInt(val, name, { min = 1, max = 1000, defaultVal = undefined } = {}) {
  if (val === undefined) {
    if (defaultVal !== undefined) return defaultVal;
    throw new Error(`Missing required integer argument: ${name}`);
  }
  if (typeof val !== 'number' || !Number.isFinite(val) || !Number.isInteger(val) || val < min || val > max) {
    throw new Error(`Argument ${name} must be an integer between ${min} and ${max}.`);
  }
  return val;
}

function requireStrictString(val, name) {
  if (typeof val !== 'string' || !val.trim()) {
    throw new Error(`Argument ${name} must be a non-empty string.`);
  }
  return val.trim();
}

function makePolicyRowFilter(policy) {
  return (row) => {
    const isPriorImport = row.source === 'chatgpt-export' || row.source === 'claude-export';
    const verdict = evaluateThreadPermission(
      {
        source: row.source,
        sessionId: row.session_id,
        originalTitle: row.original_title,
        sourcePath: row.source_path || '',
        workspaceHint: row.workspace_hint || '',
        turns: [],
      },
      policy,
      { bypassSourceConsent: isPriorImport },
    );
    return verdict.allowed;
  };
}

export async function handleMcpRequest(req, { store = null, ensureStore = null, dataDir = null, demoMode = false, syncOptions = {}, policyOverride = null }) {
  if (!req || typeof req !== 'object' || Array.isArray(req)) {
    return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request' } };
  }

  const id = req.id;
  const method = req.method;
  const params = req.params && typeof req.params === 'object' && !Array.isArray(req.params) ? req.params : {};

  if (typeof method !== 'string' || !method) {
    return { jsonrpc: '2.0', id: id ?? null, error: { code: -32600, message: 'Invalid Request: missing method' } };
  }

  if (method === 'notifications/initialized' || method === 'notifications/cancelled') {
    return null;
  }

  if (method === 'initialize') {
    const requested = typeof params.protocolVersion === 'string' ? params.protocolVersion : '';
    const protocolVersion = MCP_SUPPORTED_PROTOCOL_VERSIONS.includes(requested)
      ? requested
      : MCP_DEFAULT_PROTOCOL_VERSION;
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion,
        capabilities: { tools: { listChanged: false } },
        serverInfo: {
          name: 'threaddrift',
          version: THREADDRIFT_VERSION,
        },
      },
    };
  }

  if (method === 'ping') {
    return { jsonrpc: '2.0', id, result: {} };
  }

  if (method === 'tools/list') {
    return {
      jsonrpc: '2.0',
      id,
      result: { tools: MCP_TOOLS },
    };
  }

  if (method === 'tools/call') {
    const name = params.name;
    const args = params.arguments && typeof params.arguments === 'object' && !Array.isArray(params.arguments)
      ? params.arguments
      : {};
    const policy = getEffectivePolicy({ dataDir, demoMode, policyOverride });

    try {
      // HARD GATE: mcpAccess="disabled" returns ZERO archive data across ALL 4 tools (including threads_status!)
      if (policy.mcpAccess === 'disabled') {
        throw new Error('MCP archive access is disabled by policy.json (mcpAccess="disabled"). Update with "threaddrift policy --mcp-access titles-only|snippets|excerpts".');
      }

      const rowFilter = makePolicyRowFilter(policy);
      const getStoreReadOnly = () => {
        if (store) return store;
        if (ensureStore) return ensureStore({ createIfMissing: false });
        return null;
      };
      const getStoreWritable = () => {
        if (store) return store;
        if (ensureStore) return ensureStore({ createIfMissing: true });
        return null;
      };

      let payload;

      if (name === 'threads_status') {
        if (args.sync !== undefined && typeof args.sync !== 'boolean') {
          throw new Error('Argument sync must be a boolean.');
        }
        let syncResult = null;
        let syncDeniedReason = '';
        if (args.sync === true && !demoMode) {
          if (!policy.mcpAllowSync) {
            syncDeniedReason = 'MCP disk sync is disabled by policy.json (mcpAllowSync=false). Run "threaddrift sync" locally or explicitly enable via "threaddrift policy --allow-mcp-sync".';
          } else if (!syncOptions.importPath && (!policy.consentGranted || policy.allowedSources.length === 0)) {
            syncDeniedReason = 'Zero sources opted in yet (default-deny). Run "threaddrift allow --source <name>" locally before syncing over MCP.';
          } else {
            const activeStore = getStoreWritable();
            syncResult = await syncLocalArchive(activeStore, { ...syncOptions, dataDir, policy });
          }
        }
        const activeStore = getStoreReadOnly();
        const status = activeStore
          ? activeStore.getStatus({ threadFilter: rowFilter })
          : {
              archivePath: getArchiveDbPath(dataDir),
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
        payload = {
          version: THREADDRIFT_VERSION,
          demoMode,
          policy: {
            consentGranted: policy.consentGranted,
            allowedSources: policy.allowedSources,
            mcpAccess: policy.mcpAccess,
            mcpAllowSync: policy.mcpAllowSync,
            ignoredSessionsCount: policy.ignoredSessions.length,
            excludeProjects: policy.excludeProjects,
            excludeTitlePatternsCount: policy.excludeTitlePatterns.length,
          },
          ...status,
          ...(!demoMode && !policy.consentGranted
            ? {
                consentRequired: true,
                detectedSourcesOnDisk: detectAvailableLocalSources(syncOptions),
                howToOptIn: 'Run "threaddrift preview --source <name>" to review titles, then "threaddrift allow --source <name>" and "threaddrift sync".',
              }
            : {}),
          ...(syncDeniedReason ? { syncDenied: syncDeniedReason } : {}),
          ...(syncResult ? { lastSyncRun: syncResult } : {}),
        };
      } else if (name === 'threads_search') {
        const query = requireStrictString(args.query, 'query');
        let source = null;
        if (args.source !== undefined) {
          source = requireStrictString(args.source, 'source').toLowerCase();
          const isImportSrc = source === 'chatgpt-export' || source === 'claude-export';
          if (!isImportSrc && !policy.allowedSources.includes(source)) {
            throw new Error(`Source "${source}" is not opted-in in policy.json.`);
          }
        }
        const limit = requireStrictInt(args.limit, 'limit', { min: 1, max: 50, defaultVal: 8 });
        const cleanQuery = scrubText(query, { redactEmails: true });
        const activeStore = getStoreReadOnly();
        const rawRes = activeStore
          ? activeStore.searchChapters(cleanQuery, { source, limit, threadFilter: rowFilter })
          : { query: cleanQuery, ftsQuery: '', latencyMs: 0, hits: [] };

        const filteredHits = rawRes.hits.map((h) => (policy.mcpAccess === 'titles-only'
          ? {
              threadKey: h.threadKey,
              source: h.source,
              sessionId: h.sessionId,
              originalTitle: h.originalTitle,
              rescuedDeleted: h.rescuedDeleted,
              resumeCommand: h.resumeCommand,
              chapterNum: h.chapterNum,
              chapterTitle: h.chapterTitle,
              turnRange: h.turnRange,
              turnCount: h.turnCount,
              date: h.date,
              topPaths: h.topPaths,
            }
          : h));
        payload = {
          ...rawRes,
          mcpAccess: policy.mcpAccess,
          hits: filteredHits,
        };
      } else if (name === 'threads_chapters') {
        const session = requireStrictString(args.session, 'session');
        const activeStore = getStoreReadOnly();
        const chRes = activeStore ? activeStore.getThreadChapters(session, { threadFilter: rowFilter }) : null;
        if (!chRes) throw new Error(`No permitted archived thread matched: ${session}`);
        const { sourcePath: _sp, workspaceHint: _wh, ...publicChRes } = chRes;
        payload = {
          ...publicChRes,
          mcpAccess: policy.mcpAccess,
          chapters: policy.mcpAccess === 'titles-only'
            ? chRes.chapters.map(({ startPrompt: _omitted, ...rest }) => rest)
            : chRes.chapters,
        };
      } else if (name === 'threads_get_excerpt') {
        if (policy.mcpAccess !== 'excerpts') {
          throw new Error(`Permission denied: threads_get_excerpt requires explicit opt-in (current mcpAccess="${policy.mcpAccess}"). To allow scrubbed chapter excerpts over MCP, run: threaddrift policy --mcp-access excerpts`);
        }
        const session = requireStrictString(args.session, 'session');
        const chapter = requireStrictInt(args.chapter, 'chapter', { min: 1, max: 1000 });
        const maxTurns = requireStrictInt(args.maxTurns, 'maxTurns', { min: 1, max: 40, defaultVal: 10 });
        const activeStore = getStoreReadOnly();
        const exRes = activeStore ? activeStore.getChapterExcerpt(session, chapter, { maxTurns, threadFilter: rowFilter }) : null;
        if (!exRes) throw new Error(`No permitted chapter ${chapter} found for thread: ${session}`);
        const { sourcePath: _sp, workspaceHint: _wh, ...publicExRes } = exRes;
        payload = publicExRes;
      } else {
        return {
          jsonrpc: '2.0',
          id,
          error: { code: -32601, message: `Unknown tool: ${name}` },
        };
      }

      const scrubbed = deepScrubPayload(payload);
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: JSON.stringify(scrubbed, null, 2) }],
          structuredContent: scrubbed,
          isError: false,
        },
      };
    } catch (err) {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: `Error: ${err?.message || String(err)}` }],
          isError: true,
        },
      };
    }
  }

  return {
    jsonrpc: '2.0',
    id,
    error: { code: -32601, message: `Method not found: ${method}` },
  };
}

export async function startStdioMcpServer({ dataDir = null, demoMode = false, syncOptions = {} } = {}) {
  let activeStore = null;
  if (demoMode) {
    activeStore = openArchiveStore({ inMemory: true });
    await seedDemoArchive(activeStore);
  }

  const ensureStore = ({ createIfMissing = false } = {}) => {
    if (activeStore) return activeStore;
    const dbPath = getArchiveDbPath(dataDir);
    if (!createIfMissing && !fs.existsSync(dbPath)) return null;
    activeStore = openArchiveStore({ dataDir });
    return activeStore;
  };

  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  const writeLine = (obj) => {
    process.stdout.write(`${JSON.stringify(obj)}\n`);
  };

  // Serialize JSON-RPC requests in FIFO order and drain before closing SQLite store on stdin EOF
  let queue = Promise.resolve();
  rl.on('line', (line) => {
    const trimmed = String(line || '').trim();
    if (!trimmed) return;
    queue = queue
      .then(async () => {
        let req;
        try {
          req = JSON.parse(trimmed);
        } catch {
          writeLine({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } });
          return;
        }
        const resp = await handleMcpRequest(req, { store: activeStore, ensureStore, dataDir, demoMode, syncOptions });
        if (resp) writeLine(resp);
      })
      .catch((err) => {
        writeLine({ jsonrpc: '2.0', id: null, error: { code: -32603, message: err?.message || 'Internal error' } });
      });
  });

  rl.on('close', () => {
    queue.finally(() => {
      if (activeStore) {
        activeStore.close();
        activeStore = null;
      }
    });
  });
}
