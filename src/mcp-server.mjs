// Zero-dependency read-only OTP-safe stdio MCP server (JSON-RPC 2.0) for BooByte ThreadDrift.
// Enforces explicit policy.json permission boundaries (mcpAccess, mcpAllowSync, allowedSources, ignoredSessions,
// excludeProjects, excludeTitlePatterns, strict type checks, and double-pass OTP_LEAK_COUNT=0 scrubbing).

import fs from 'node:fs';
import process from 'node:process';
import { getArchiveDbPath, openArchiveStore } from './archive-store.mjs';
import { createDefaultPolicy, evaluateThreadPermission, loadPolicy } from './policy.mjs';
import { scrubText } from './scrubber.mjs';
import { detectAvailableLocalSources, seedDemoArchive, syncLocalArchive } from './sync-engine.mjs';

export const THREADDRIFT_VERSION = '1.0.1';
export const MCP_SUPPORTED_PROTOCOL_VERSIONS = ['2025-06-18', '2025-03-26', '2024-11-05'];
export const MCP_DEFAULT_PROTOCOL_VERSION = '2024-11-05';
export const MAX_MCP_FRAME_BYTES = 4 * 1024 * 1024;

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

const KNOWN_TOOL_NAMES = new Set(MCP_TOOLS.map((t) => t.name));

export async function handleMcpRequest(req, { store = null, ensureStore = null, dataDir = null, demoMode = false, syncOptions = {}, policyOverride = null }) {
  if (!req || typeof req !== 'object' || Array.isArray(req)) {
    return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request' } };
  }

  const hasId = Object.prototype.hasOwnProperty.call(req, 'id') && req.id !== undefined;
  const id = hasId ? req.id : null;
  const method = req.method;

  if (typeof method !== 'string' || !method.trim()) {
    if (hasId || Object.keys(req).length === 0) {
      return { jsonrpc: '2.0', id, error: { code: -32600, message: 'Invalid Request: missing method' } };
    }
    return null;
  }

  // JSON-RPC 2.0 notifications (any message without "id" or starting with "notifications/") never receive a response
  if (!hasId || method.startsWith('notifications/')) {
    return null;
  }

  const params = req.params && typeof req.params === 'object' && !Array.isArray(req.params) ? req.params : {};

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
    if (!req.params || typeof req.params !== 'object' || Array.isArray(req.params)) {
      return { jsonrpc: '2.0', id, error: { code: -32602, message: 'Invalid params: expected params object' } };
    }
    const name = typeof req.params.name === 'string' ? req.params.name.trim() : '';
    if (!name) {
      return { jsonrpc: '2.0', id, error: { code: -32602, message: 'Invalid params: missing tool name' } };
    }
    if (
      req.params.arguments !== undefined &&
      (req.params.arguments === null || typeof req.params.arguments !== 'object' || Array.isArray(req.params.arguments))
    ) {
      return { jsonrpc: '2.0', id, error: { code: -32602, message: 'Invalid params: arguments must be a JSON object' } };
    }
    if (!KNOWN_TOOL_NAMES.has(name)) {
      return { jsonrpc: '2.0', id, error: { code: -32602, message: `Unknown tool: ${name}` } };
    }
    const args = req.params.arguments ?? {};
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
          error: { code: -32602, message: `Unknown tool: ${name}` },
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

export async function startStdioMcpServer({
  dataDir = null,
  demoMode = false,
  syncOptions = {},
  input = process.stdin,
  output = process.stdout,
  maxFrameBytes = MAX_MCP_FRAME_BYTES,
} = {}) {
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

  let buffer = Buffer.alloc(0);
  let discardingOversizedLine = false;
  let queue = Promise.resolve();

  const writeFramed = (obj, useContentLength = false) => {
    const jsonText = JSON.stringify(obj);
    if (useContentLength) {
      const bytes = Buffer.from(jsonText, 'utf8');
      output.write(`Content-Length: ${bytes.length}\r\n\r\n`);
      output.write(bytes);
    } else {
      output.write(`${jsonText}\n`);
    }
  };

  const enqueuePayload = (rawFrame, useContentLength) => {
    const cleaned = String(rawFrame || '').replace(/^\uFEFF/, '').trim();
    if (!cleaned) return;
    queue = queue
      .then(async () => {
        let req;
        try {
          req = JSON.parse(cleaned);
        } catch {
          writeFramed({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }, useContentLength);
          return;
        }
        const resp = await handleMcpRequest(req, { store: activeStore, ensureStore, dataDir, demoMode, syncOptions });
        if (resp) writeFramed(resp, useContentLength);
      })
      .catch((err) => {
        writeFramed(
          { jsonrpc: '2.0', id: null, error: { code: -32603, message: err?.message || 'Internal error' } },
          useContentLength,
        );
      });
  };

  const enqueueFrameError = (code, message, useContentLength) => {
    queue = queue.then(() => {
      writeFramed({ jsonrpc: '2.0', id: null, error: { code, message } }, useContentLength);
    });
  };

  const drainBuffer = () => {
    while (buffer.length > 0) {
      let start = 0;
      while (start < buffer.length && (buffer[start] === 0x0d || buffer[start] === 0x0a)) {
        start += 1;
      }
      if (start > 0) buffer = buffer.subarray(start);
      if (buffer.length === 0) break;

      // Strip leading UTF-8 BOM (0xEF 0xBB 0xBF) before checking Content-Length or NDJSON
      if (buffer.length >= 3 && buffer[0] === 0xef && buffer[1] === 0xbb && buffer[2] === 0xbf) {
        buffer = buffer.subarray(3);
        continue;
      }

      const peek = buffer.subarray(0, Math.min(32, buffer.length)).toString('ascii');
      if (/^content-length:/i.test(peek)) {
        const crlfSep = buffer.indexOf('\r\n\r\n');
        const lfSep = buffer.indexOf('\n\n');
        let sepIdx = -1;
        let sepLen = 0;
        if (crlfSep !== -1 && (lfSep === -1 || crlfSep < lfSep)) {
          sepIdx = crlfSep;
          sepLen = 4;
        } else if (lfSep !== -1) {
          sepIdx = lfSep;
          sepLen = 2;
        }
        if (sepIdx === -1) {
          if (buffer.length > 4096) {
            buffer = Buffer.alloc(0);
            enqueueFrameError(-32600, 'Invalid Request: oversized Content-Length header.', true);
          }
          break;
        }

        const headerBlock = buffer.subarray(0, sepIdx).toString('ascii');
        const lenMatch = headerBlock.match(/content-length:\s*(\d+)/i);
        const contentLength = lenMatch ? Number.parseInt(lenMatch[1], 10) : -1;
        if (!Number.isFinite(contentLength) || contentLength <= 0) {
          buffer = buffer.subarray(sepIdx + sepLen);
          enqueueFrameError(-32700, 'Parse error: invalid Content-Length.', true);
          continue;
        }
        if (contentLength > maxFrameBytes) {
          buffer = Buffer.alloc(0);
          enqueueFrameError(-32600, `Invalid Request: frame exceeds ${maxFrameBytes} byte limit.`, true);
          break;
        }
        const bodyStart = sepIdx + sepLen;
        if (buffer.length < bodyStart + contentLength) break;

        const bodyText = buffer.subarray(bodyStart, bodyStart + contentLength).toString('utf8');
        buffer = buffer.subarray(bodyStart + contentLength);
        enqueuePayload(bodyText, true);
        continue;
      }

      const nlIdx = buffer.indexOf(0x0a);
      if (nlIdx === -1) {
        if (buffer.length > maxFrameBytes) {
          buffer = Buffer.alloc(0);
          discardingOversizedLine = true;
        }
        break;
      }
      if (nlIdx > maxFrameBytes) {
        buffer = buffer.subarray(nlIdx + 1);
        enqueueFrameError(-32600, `Invalid Request: line exceeds ${maxFrameBytes} byte limit.`, false);
        continue;
      }
      const lineText = buffer.subarray(0, nlIdx).toString('utf8').replace(/\r$/, '');
      buffer = buffer.subarray(nlIdx + 1);
      enqueuePayload(lineText, false);
    }
  };

  return new Promise((resolve, reject) => {
    input.on('data', (chunk) => {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, 'utf8');
      if (discardingOversizedLine) {
        const nl = buf.indexOf(0x0a);
        if (nl === -1) return;
        discardingOversizedLine = false;
        enqueueFrameError(-32600, `Invalid Request: line exceeds ${maxFrameBytes} byte limit.`, false);
        buffer = buf.subarray(nl + 1);
        drainBuffer();
        return;
      }
      buffer = Buffer.concat([buffer, buf]);
      drainBuffer();
    });

    input.on('end', () => {
      if (discardingOversizedLine) {
        discardingOversizedLine = false;
        enqueueFrameError(-32600, `Invalid Request: line exceeds ${maxFrameBytes} byte limit.`, false);
      } else if (buffer.length > 0) {
        const trailing = buffer.toString('utf8');
        buffer = Buffer.alloc(0);
        enqueuePayload(trailing, false);
      }
      queue
        .finally(() => {
          if (activeStore) {
            activeStore.close();
            activeStore = null;
          }
        })
        .then(() => resolve(0), reject);
    });

    input.on('error', reject);
    if (typeof input.resume === 'function') input.resume();
  });
}
