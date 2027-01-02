// Strictly read-only cross-platform thread parsers for Claude Code, Cursor, OpenCode (v1 & v2),
// Antigravity, LM Studio, and ChatGPT / Claude conversations.json exports.
// Zero external dependencies; uses Node.js 22.5+ built-in node:sqlite.

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { isUnsafePath, scrubText, stripPlatformBoilerplate } from './scrubber.mjs';

const FILE_PATH_RE = /(?:[A-Za-z]:\\|\/)[\w.\-\\/]{3,160}\.(?:mjs|cjs|js|ts|tsx|jsx|py|ps1|cs|go|rs|java|kt|cpp|c|h|json|jsonc|yaml|yml|toml|md|html|css|ini|sql|sh|bat|txt|gguf|basalt|onnx|mp4|png)\b/gi;
const BARE_FILE_RE = /\b([a-z0-9][a-z0-9._-]{2,44}\.(?:mjs|cjs|js|ts|tsx|jsx|py|ps1|cs|go|rs|json|jsonc|yaml|yml|toml|md|html|css|ini|sql|sh|gguf|basalt))\b/gi;
const MAX_READ_FILE_BYTES = 64 * 1024 * 1024; // 64 MiB hard cap before readFileSync

function parseTimestampMs(raw) {
  if (typeof raw === 'number' && Number.isFinite(raw)) {
    return raw > 1e12 ? Math.floor(raw) : (raw > 1e9 ? Math.floor(raw * 1000) : 0);
  }
  if (typeof raw === 'string' && raw.trim()) {
    const parsed = Date.parse(raw);
    return Number.isFinite(parsed) ? parsed : 0;
  }
  return 0;
}

function assertSafeReadableFile(filePath, { enforceMaxBytes = true } = {}) {
  if (isUnsafePath(filePath)) {
    throw new Error(`Refusing unsafe path: ${filePath}`);
  }
  const lstat = fs.lstatSync(filePath);
  if (lstat.isSymbolicLink()) {
    throw new Error(`Refusing symlinked file: ${filePath}`);
  }
  if (!lstat.isFile()) {
    throw new Error(`Not a regular file: ${filePath}`);
  }
  if (enforceMaxBytes && lstat.size > MAX_READ_FILE_BYTES) {
    throw new Error(`File exceeds ${Math.round(MAX_READ_FILE_BYTES / (1024 * 1024))} MiB safety cap: ${filePath}`);
  }
  return lstat;
}

export function extractFileStems(text) {
  const stems = new Set();
  const s = String(text || '').slice(0, 65536);
  for (const m of s.matchAll(FILE_PATH_RE)) {
    const base = m[0].split(/[\\/]/).pop().toLowerCase();
    if (base && base.length >= 4 && base.length <= 64) stems.add(base);
  }
  for (const m of s.matchAll(BARE_FILE_RE)) {
    stems.add(m[1].toLowerCase());
  }
  return [...stems].slice(0, 24);
}

function normalizeTurns(rawTurns) {
  return rawTurns
    .filter((t) => (t.userText && t.userText.trim()) || (t.assistantText && t.assistantText.trim()))
    .map((t, idx) => {
      const userText = String(t.userText || '').trim();
      const assistantText = String(t.assistantText || '').trim();
      const topicText = `${userText}\n${userText}\n${assistantText.slice(0, 1400)}`;
      return {
        index: idx + 1,
        ts: Number(t.ts || 0),
        iso: t.iso || (t.ts ? new Date(t.ts).toISOString() : ''),
        userText,
        assistantText,
        topicText,
        paths: Array.isArray(t.paths) ? t.paths : [...(t.paths || [])],
      };
    });
}

function hashQuick(filePath, stat) {
  return crypto
    .createHash('sha1')
    .update(`${filePath}|${stat.size}|${Math.floor(stat.mtimeMs)}`)
    .digest('hex')
    .slice(0, 16);
}

function withReadOnlySqlite(dbPath, fn) {
  assertSafeReadableFile(dbPath, { enforceMaxBytes: false });
  try {
    const db = new DatabaseSync(dbPath, { readOnly: true });
    try {
      return fn(db);
    } finally {
      try { db.close(); } catch {}
    }
  } catch (err) {
    // Fallback for locked active IDE DBs on Windows: shadow-copy db + wal/shm into isolated temp dir
    const msg = String(err?.message || '');
    if (!/locked|busy|unable to open/i.test(msg)) throw err;
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'threaddrift-ro-'));
    const shadowDb = path.join(tmpDir, path.basename(dbPath));
    try {
      fs.copyFileSync(dbPath, shadowDb);
      for (const suffix of ['-wal', '-shm']) {
        const sidecar = dbPath + suffix;
        try {
          if (!isUnsafePath(sidecar) && fs.existsSync(sidecar)) {
            const sideStat = fs.lstatSync(sidecar);
            if (!sideStat.isSymbolicLink() && sideStat.isFile()) {
              fs.copyFileSync(sidecar, shadowDb + suffix);
            }
          }
        } catch {}
      }
      const db = new DatabaseSync(shadowDb, { readOnly: true });
      try {
        return fn(db);
      } finally {
        try { db.close(); } catch {}
      }
    } finally {
      try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch {}
    }
  }
}

function walkFiles(rootDir, predicate, maxDepth = 4, depth = 0, out = []) {
  if (depth > maxDepth || !fs.existsSync(rootDir)) return out;
  let entries;
  try { entries = fs.readdirSync(rootDir, { withFileTypes: true }); } catch { return out; }
  for (const ent of entries) {
    if (ent.isSymbolicLink()) continue;
    const full = path.join(rootDir, ent.name);
    if (ent.isDirectory()) {
      if (ent.name === 'node_modules' || ent.name === '.git') continue;
      walkFiles(full, predicate, maxDepth, depth + 1, out);
    } else if (ent.isFile() && predicate(full, ent.name)) {
      out.push(full);
    }
  }
  return out;
}

function extractTextFromContentField(content) {
  if (typeof content === 'string') return { text: content, paths: extractFileStems(content) };
  if (!Array.isArray(content)) return { text: '', paths: [] };
  const parts = [];
  const pathSet = new Set();
  for (const block of content) {
    if (!block) continue;
    if (typeof block === 'string') {
      parts.push(block);
      extractFileStems(block).forEach((p) => pathSet.add(p));
    } else if (block.type === 'text' && typeof block.text === 'string') {
      parts.push(block.text);
      extractFileStems(block.text).forEach((p) => pathSet.add(p));
    } else if (block.type === 'tool_use' && block.input) {
      let serializedInput = '';
      try {
        serializedInput = JSON.stringify(block.input).slice(0, 16384);
      } catch {}
      extractFileStems(serializedInput).forEach((p) => pathSet.add(p));
    }
  }
  return { text: parts.join('\n'), paths: [...pathSet] };
}

// 1. Claude Code (~/.claude/projects/<slug>/<session-id>.jsonl)
export function parseClaudeCodeFile(filePath, { stats = null, redactEmails = true } = {}) {
  const stat = assertSafeReadableFile(filePath);
  const raw = fs.readFileSync(filePath, 'utf8').replace(/^\uFEFF/, '').replace(/\0/g, '');
  const lines = raw.split(/\r?\n/).filter(Boolean);
  const baseId = path.basename(filePath, '.jsonl');

  let sessionId = baseId;
  let title = '';
  let cwd = '';
  const rawTurns = [];
  let current = null;

  for (const line of lines) {
    let obj;
    try { obj = JSON.parse(line); } catch { continue; }
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) continue;
    if (obj.sessionId && typeof obj.sessionId === 'string') sessionId = obj.sessionId;
    if (obj.cwd && !cwd) cwd = String(obj.cwd);
    if (obj.type === 'summary' && typeof obj.summary === 'string' && !title) {
      title = scrubText(obj.summary, { stats, redactEmails }).trim().slice(0, 120);
      continue;
    }
    if (obj.isMeta) continue;

    const role = obj.message?.role || obj.type;
    const content = obj.message?.content ?? obj.content;
    if (!content) continue;
    const extracted = extractTextFromContentField(content);
    const ts = parseTimestampMs(obj.timestamp);

    if (role === 'user') {
      const cleaned = stripPlatformBoilerplate(scrubText(extracted.text, { stats, redactEmails })).trim();
      if (!cleaned) continue;
      if (current) rawTurns.push(current);
      if (!title) title = cleaned.replace(/\s+/g, ' ').slice(0, 90);
      current = {
        ts,
        iso: ts ? new Date(ts).toISOString() : '',
        userText: cleaned,
        assistantParts: [],
        paths: new Set(extracted.paths),
      };
    } else if (role === 'assistant' && current) {
      const cleaned = scrubText(extracted.text, { stats, redactEmails }).trim();
      if (cleaned) current.assistantParts.push(cleaned.slice(0, 1400));
      for (const p of extracted.paths) current.paths.add(p);
    }
  }
  if (current) rawTurns.push(current);

  const turns = normalizeTurns(
    rawTurns.map((t) => ({
      ts: t.ts,
      iso: t.iso,
      userText: t.userText,
      assistantText: t.assistantParts.slice(-2).join('\n'),
      paths: [...t.paths],
    })),
  );
  if (turns.length === 0) return null;

  return {
    source: 'claude-code',
    sessionId,
    originalTitle: title || `Claude Code (${sessionId.slice(0, 8)})`,
    sourcePath: filePath,
    sourceHash: hashQuick(filePath, stat),
    resumeCommand: `claude --resume ${sessionId}`,
    workspaceHint: cwd,
    turns,
  };
}

// 2. Antigravity (~/.gemini/antigravity/brain/<id>/.system_generated/logs/transcript.jsonl)
export function parseAntigravityFile(filePath, { stats = null, redactEmails = true, titleHint = '' } = {}) {
  const stat = assertSafeReadableFile(filePath);
  const raw = fs.readFileSync(filePath, 'utf8').replace(/^\uFEFF/, '').replace(/\0/g, '');
  const lines = raw.split(/\r?\n/).filter(Boolean);

  const parts = filePath.split(/[\\/]/);
  const brainIdx = parts.lastIndexOf('brain');
  const sessionId = (brainIdx >= 0 && parts[brainIdx + 1]) ? parts[brainIdx + 1] : path.basename(path.dirname(filePath));

  const rawTurns = [];
  let current = null;

  for (const line of lines) {
    let obj;
    try { obj = JSON.parse(line); } catch { continue; }
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) continue;
    if (obj.source === 'USER_EXPLICIT' && obj.type === 'USER_INPUT') {
      if (current) rawTurns.push(current);
      const userRaw = typeof obj.content === 'string' ? obj.content : JSON.stringify(obj.content || '');
      const cleanUser = stripPlatformBoilerplate(scrubText(userRaw, { stats, redactEmails })).trim();
      const ts = parseTimestampMs(obj.created_at);
      current = {
        ts,
        iso: ts ? new Date(ts).toISOString() : '',
        userText: cleanUser,
        assistantParts: [],
        paths: new Set(extractFileStems(cleanUser)),
      };
    } else if (current && obj.source === 'MODEL' && obj.type === 'PLANNER_RESPONSE') {
      if (typeof obj.content === 'string' && obj.content.trim()) {
        const clean = scrubText(obj.content, { stats, redactEmails });
        current.assistantParts.push(clean.slice(0, 1400));
        for (const p of extractFileStems(clean)) current.paths.add(p);
      }
      if (Array.isArray(obj.tool_calls)) {
        for (const tc of obj.tool_calls) {
          if (!tc || typeof tc !== 'object') continue;
          const argStr = typeof tc.args === 'string' ? tc.args : JSON.stringify(tc.args || '');
          for (const p of extractFileStems(argStr)) current.paths.add(p);
        }
      }
    }
  }
  if (current) rawTurns.push(current);

  const turns = normalizeTurns(
    rawTurns.map((t) => ({
      ts: t.ts,
      iso: t.iso,
      userText: t.userText,
      assistantText: t.assistantParts.slice(-2).join('\n'),
      paths: [...t.paths],
    })),
  );
  if (turns.length === 0) return null;

  const firstPrompt = turns.find((t) => t.userText.length > 8)?.userText || '';
  return {
    source: 'antigravity',
    sessionId,
    originalTitle: titleHint || firstPrompt.replace(/\s+/g, ' ').slice(0, 90) || `Antigravity (${sessionId.slice(0, 8)})`,
    sourcePath: filePath,
    sourceHash: hashQuick(filePath, stat),
    resumeCommand: `conversation://${sessionId}`,
    workspaceHint: '',
    turns,
  };
}

// 3. OpenCode SQLite (supports BOTH OpenCode v2.5.1 session_v2/session_message/session_part AND v1 session/message/part)
export function parseOpenCodeDb(dbPath, { stats = null, redactEmails = true, onlySessionIds = null } = {}) {
  if (isUnsafePath(dbPath)) throw new Error(`Refusing unsafe database path: ${dbPath}`);
  if (!fs.existsSync(dbPath)) return [];
  const stat = assertSafeReadableFile(dbPath, { enforceMaxBytes: false });
  const walPath = dbPath + '-wal';
  const walMtime = fs.existsSync(walPath) ? Math.floor(fs.statSync(walPath).mtimeMs) : 0;
  const dbHashPrefix = crypto.createHash('sha1').update(`${dbPath}|${stat.size}|${Math.floor(stat.mtimeMs)}|${walMtime}`).digest('hex').slice(0, 10);

  return withReadOnlySqlite(dbPath, (db) => {
    const tables = new Set(db.prepare("SELECT name FROM sqlite_master WHERE type='table'").all().map((r) => r.name));
    const isV2 = tables.has('session_v2') && tables.has('session_message');
    const isV1 = !isV2 && tables.has('session') && tables.has('message');
    if (!isV2 && !isV1) return [];

    const sTbl = isV2 ? 'session_v2' : 'session';
    const mTbl = isV2 ? 'session_message' : 'message';
    const pTbl = isV2 ? 'session_part' : (tables.has('part') ? 'part' : null);

    const sessions = db.prepare(`SELECT id, title, time_created, time_updated FROM ${sTbl} ORDER BY time_updated DESC`).all();
    const out = [];

    for (const s of sessions) {
      if (onlySessionIds && !onlySessionIds.includes(s.id)) continue;
      const orderCol = isV2 ? 'seq' : 'time_created';
      const msgs = db.prepare(`SELECT * FROM ${mTbl} WHERE session_id = ? ORDER BY ${orderCol} ASC`).all(s.id);
      if (!msgs.length) continue;

      const partsByMsg = new Map();
      if (pTbl) {
        const pOrder = isV2 ? 'time_created ASC, ordinal ASC' : 'time_created ASC';
        const parts = db.prepare(`SELECT * FROM ${pTbl} WHERE session_id = ? ORDER BY ${pOrder}`).all(s.id);
        for (const p of parts) {
          if (!partsByMsg.has(p.message_id)) partsByMsg.set(p.message_id, []);
          partsByMsg.get(p.message_id).push(p);
        }
      }

      const rawTurns = [];
      let current = null;

      for (const m of msgs) {
        let md = {};
        try { md = JSON.parse(m.data || '{}'); } catch {}
        if (!md || typeof md !== 'object' || Array.isArray(md)) md = {};
        const role = m.type || md.role || '';
        const mParts = partsByMsg.get(m.id) || [];

        if (role === 'user') {
          if (current) rawTurns.push(current);
          const uChunks = [];
          if (typeof md.text === 'string' && md.text.trim()) uChunks.push(md.text);
          for (const p of mParts) {
            if (p.type === 'text') {
              try { const d = JSON.parse(p.data || '{}'); if (d.text) uChunks.push(d.text); } catch {}
            }
          }
          const cleanU = stripPlatformBoilerplate(scrubText(uChunks.join('\n'), { stats, redactEmails })).trim();
          const ts = Number(m.time_created || 0);
          current = {
            ts,
            iso: ts ? new Date(ts).toISOString() : '',
            userText: cleanU,
            assistantParts: [],
            paths: new Set(extractFileStems(cleanU)),
          };
        } else if (role === 'assistant' && current) {
          if (typeof md.content === 'string' && md.content.trim()) {
            const clean = scrubText(md.content, { stats, redactEmails });
            current.assistantParts.push(clean.slice(0, 1400));
            for (const f of extractFileStems(clean)) current.paths.add(f);
          }
          for (const p of mParts) {
            if (p.type === 'text') {
              try {
                const d = JSON.parse(p.data || '{}');
                if (d.text && d.text.trim()) {
                  const clean = scrubText(d.text, { stats, redactEmails });
                  current.assistantParts.push(clean.slice(0, 1400));
                  for (const f of extractFileStems(clean)) current.paths.add(f);
                }
              } catch {}
            } else if (p.type === 'tool') {
              for (const f of extractFileStems(p.data || '')) current.paths.add(f);
            }
          }
        }
      }
      if (current) rawTurns.push(current);

      const turns = normalizeTurns(
        rawTurns.map((t) => ({
          ts: t.ts,
          iso: t.iso,
          userText: t.userText,
          assistantText: t.assistantParts.slice(-2).join('\n'),
          paths: [...t.paths],
        })),
      );
      if (!turns.length) continue;

      out.push({
        source: 'opencode',
        sessionId: s.id,
        originalTitle: scrubText(s.title || turns[0].userText.slice(0, 90) || `OpenCode (${s.id.slice(0, 8)})`, { stats, redactEmails }).trim(),
        sourcePath: dbPath,
        sourceHash: `${dbHashPrefix}-${s.time_updated || msgs.length}`,
        resumeCommand: `opencode --session ${s.id}`,
        workspaceHint: '',
        turns,
      });
    }
    return out;
  });
}

// 4. Cursor IDE state.vscdb (cursorDiskKV composerData:* / bubbleId:*)
export function parseCursorDb(dbPath, { stats = null, redactEmails = true } = {}) {
  if (isUnsafePath(dbPath)) throw new Error(`Refusing unsafe database path: ${dbPath}`);
  if (!fs.existsSync(dbPath)) return [];
  const stat = assertSafeReadableFile(dbPath, { enforceMaxBytes: false });
  const dbHash = hashQuick(dbPath, stat);

  return withReadOnlySqlite(dbPath, (db) => {
    const tables = new Set(db.prepare("SELECT name FROM sqlite_master WHERE type='table'").all().map((r) => r.name));
    const out = [];

    if (tables.has('cursorDiskKV')) {
      const composers = db.prepare("SELECT key, value FROM cursorDiskKV WHERE key LIKE 'composerData:%'").all();
      const bubbleStmt = db.prepare("SELECT value FROM cursorDiskKV WHERE key = ?");

      for (const row of composers) {
        let comp;
        try { comp = JSON.parse(String(row.value || '{}')); } catch { continue; }
        if (!comp || typeof comp !== 'object' || Array.isArray(comp)) continue;
        const cid = comp.composerId || row.key.replace(/^composerData:/, '');
        const headers = Array.isArray(comp.fullConversationHeadersOnly) ? comp.fullConversationHeadersOnly : [];
        const inlineConv = Array.isArray(comp.conversation) ? comp.conversation : [];

        const messages = [];
        if (inlineConv.length) {
          for (const b of inlineConv) {
            if (b && typeof b === 'object' && !Array.isArray(b)) messages.push(b);
          }
        } else if (headers.length) {
          for (const h of headers) {
            if (!h || typeof h !== 'object') continue;
            const bid = h.bubbleId || h.id;
            if (!bid) continue;
            const brow = bubbleStmt.get(`bubbleId:${cid}:${bid}`);
            if (brow?.value) {
              try {
                const parsedBubble = JSON.parse(String(brow.value));
                if (parsedBubble && typeof parsedBubble === 'object' && !Array.isArray(parsedBubble)) {
                  messages.push(parsedBubble);
                }
              } catch {}
            }
          }
        }
        if (!messages.length) continue;

        const rawTurns = [];
        let current = null;
        for (const b of messages) {
          const isUser = b.type === 1 || b.role === 'user';
          const isAsst = b.type === 2 || b.role === 'assistant';
          const rawText = String(b.text || b.richText || '');
          const clean = stripPlatformBoilerplate(scrubText(rawText, { stats, redactEmails })).trim();
          const paths = extractFileStems(rawText);
          const ts = parseTimestampMs(b.createdAt ?? comp.createdAt);

          if (isUser && clean) {
            if (current) rawTurns.push(current);
            current = { ts, iso: ts ? new Date(ts).toISOString() : '', userText: clean, assistantParts: [], paths: new Set(paths) };
          } else if (isAsst && current && clean) {
            current.assistantParts.push(clean.slice(0, 1400));
            paths.forEach((p) => current.paths.add(p));
          }
        }
        if (current) rawTurns.push(current);

        const turns = normalizeTurns(
          rawTurns.map((t) => ({
            ts: t.ts,
            iso: t.iso,
            userText: t.userText,
            assistantText: t.assistantParts.slice(-2).join('\n'),
            paths: [...t.paths],
          })),
        );
        if (!turns.length) continue;

        out.push({
          source: 'cursor',
          sessionId: cid,
          originalTitle: scrubText(comp.name || turns[0].userText.slice(0, 90) || `Cursor (${cid.slice(0, 8)})`, { stats, redactEmails }).trim(),
          sourcePath: dbPath,
          sourceHash: `${dbHash}-${cid.slice(0, 8)}-${turns.length}`,
          resumeCommand: '',
          workspaceHint: '',
          turns,
        });
      }
    }
    return out;
  });
}

// 5. LM Studio (~/.lmstudio/conversations/*.json)
export function parseLmStudioFile(filePath, { stats = null, redactEmails = true } = {}) {
  const stat = assertSafeReadableFile(filePath);
  let doc;
  try { doc = JSON.parse(fs.readFileSync(filePath, 'utf8').replace(/^\uFEFF/, '')); } catch { return null; }
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) return null;

  const rawMsgs = Array.isArray(doc.messages) ? doc.messages : [];
  if (!rawMsgs.length) return null;

  const rawTurns = [];
  let current = null;
  for (const m of rawMsgs) {
    if (!m || typeof m !== 'object') continue;
    const version = Array.isArray(m.versions) ? (m.versions[m.currentlySelected || 0] || m.versions[0]) : m;
    const role = version?.role || m.role;
    let text = '';
    if (typeof version?.content === 'string') {
      text = version.content;
    } else if (Array.isArray(version?.content)) {
      text = version.content.map((c) => c?.text || '').join('\n');
    } else if (Array.isArray(version?.steps)) {
      text = version.steps.flatMap((s) => (Array.isArray(s.content) ? s.content.map((c) => c?.text || '') : [s.text || ''])).join('\n');
    }
    const clean = stripPlatformBoilerplate(scrubText(text, { stats, redactEmails })).trim();
    if (!clean) continue;
    const ts = parseTimestampMs(m.createdAt ?? doc.createdAt);

    if (role === 'user') {
      if (current) rawTurns.push(current);
      current = { ts, iso: ts ? new Date(ts).toISOString() : '', userText: clean, assistantParts: [], paths: new Set(extractFileStems(clean)) };
    } else if (role === 'assistant' && current) {
      current.assistantParts.push(clean.slice(0, 1400));
      extractFileStems(clean).forEach((p) => current.paths.add(p));
    }
  }
  if (current) rawTurns.push(current);

  const turns = normalizeTurns(
    rawTurns.map((t) => ({
      ts: t.ts,
      iso: t.iso,
      userText: t.userText,
      assistantText: t.assistantParts.slice(-2).join('\n'),
      paths: [...t.paths],
    })),
  );
  if (!turns.length) return null;

  const sessionId = path.basename(filePath, '.json');
  return {
    source: 'lmstudio',
    sessionId,
    originalTitle: scrubText(doc.name || turns[0].userText.slice(0, 90), { stats, redactEmails }).trim(),
    sourcePath: filePath,
    sourceHash: hashQuick(filePath, stat),
    resumeCommand: '',
    workspaceHint: '',
    turns,
  };
}

// 6. ChatGPT & Claude conversations.json exports (ChatGPT backward DAG walk from current_node via parent pointers!)
export function parseExportConversationsFile(filePath, { stats = null, redactEmails = true } = {}) {
  const stat = assertSafeReadableFile(filePath);
  const fileHash = hashQuick(filePath, stat);
  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(filePath, 'utf8').replace(/^\uFEFF/, ''));
  } catch (err) {
    throw new Error(`Invalid JSON in conversations export (${path.basename(filePath)}): ${err.message}`);
  }
  const list = Array.isArray(parsed) ? parsed : (Array.isArray(parsed?.conversations) ? parsed.conversations : [parsed]);
  const out = [];

  for (let idx = 0; idx < list.length; idx += 1) {
    const conv = list[idx];
    if (!conv || typeof conv !== 'object') continue;

    // A. ChatGPT DAG format: mapping + current_node
    if (conv.mapping && typeof conv.mapping === 'object') {
      const mapping = conv.mapping;
      let cursor = typeof conv.current_node === 'string' ? conv.current_node : null;
      if (!cursor || !Object.hasOwn(mapping, cursor)) {
        // Fallback: pick leaf node with latest message.create_time
        let bestId = null;
        let bestTs = -1;
        for (const [id, node] of Object.entries(mapping)) {
          const hasChildren = Array.isArray(node?.children) && node.children.length > 0;
          const ct = Number(node?.message?.create_time || 0);
          if (!hasChildren && ct >= bestTs) {
            bestTs = ct;
            bestId = id;
          }
        }
        cursor = bestId;
      }

      // Backward traversal from active leaf via parent pointers (ignores discarded branches!)
      const activeChain = [];
      const visited = new Set();
      while (cursor && Object.hasOwn(mapping, cursor) && !visited.has(cursor)) {
        visited.add(cursor);
        const node = mapping[cursor];
        activeChain.push(node);
        cursor = typeof node?.parent === 'string' ? node.parent : null;
      }
      activeChain.reverse();

      const rawTurns = [];
      let current = null;
      for (const node of activeChain) {
        const msg = node?.message;
        if (!msg) continue;
        const role = msg.author?.role;
        const parts = Array.isArray(msg.content?.parts) ? msg.content.parts : [];
        const rawText = parts.filter((p) => typeof p === 'string').join('\n');
        const clean = stripPlatformBoilerplate(scrubText(rawText, { stats, redactEmails })).trim();
        if (!clean) continue;
        const ts = msg.create_time ? Math.floor(Number(msg.create_time) * 1000) : 0;

        if (role === 'user') {
          if (current) rawTurns.push(current);
          current = { ts, iso: ts ? new Date(ts).toISOString() : '', userText: clean, assistantParts: [], paths: new Set(extractFileStems(clean)) };
        } else if (role === 'assistant' && current) {
          current.assistantParts.push(clean.slice(0, 1400));
          extractFileStems(clean).forEach((p) => current.paths.add(p));
        }
      }
      if (current) rawTurns.push(current);

      const turns = normalizeTurns(
        rawTurns.map((t) => ({
          ts: t.ts,
          iso: t.iso,
          userText: t.userText,
          assistantText: t.assistantParts.slice(-2).join('\n'),
          paths: [...t.paths],
        })),
      );
      if (!turns.length) continue;

      const cid = String(conv.id || conv.conversation_id || `chatgpt-${idx + 1}`);
      out.push({
        source: 'chatgpt-export',
        sessionId: cid,
        originalTitle: scrubText(conv.title || turns[0].userText.slice(0, 90), { stats, redactEmails }).trim(),
        sourcePath: filePath,
        sourceHash: `${fileHash}-${cid.slice(0, 10)}`,
        resumeCommand: '',
        workspaceHint: '',
        turns,
      });
      continue;
    }

    // B. Claude.ai export format: chat_messages[]
    if (Array.isArray(conv.chat_messages)) {
      const rawTurns = [];
      let current = null;
      for (const m of conv.chat_messages) {
        if (!m || typeof m !== 'object') continue;
        const sender = m.sender || m.role;
        const rawText = typeof m.text === 'string' && m.text
          ? m.text
          : (Array.isArray(m.content) ? m.content.map((c) => c?.text || '').join('\n') : '');
        const clean = stripPlatformBoilerplate(scrubText(rawText, { stats, redactEmails })).trim();
        if (!clean) continue;
        const ts = m.created_at ? Date.parse(m.created_at) : 0;

        if (sender === 'human' || sender === 'user') {
          if (current) rawTurns.push(current);
          current = { ts, iso: m.created_at || '', userText: clean, assistantParts: [], paths: new Set(extractFileStems(clean)) };
        } else if ((sender === 'assistant' || sender === 'claude') && current) {
          current.assistantParts.push(clean.slice(0, 1400));
          extractFileStems(clean).forEach((p) => current.paths.add(p));
        }
      }
      if (current) rawTurns.push(current);

      const turns = normalizeTurns(
        rawTurns.map((t) => ({
          ts: t.ts,
          iso: t.iso,
          userText: t.userText,
          assistantText: t.assistantParts.slice(-2).join('\n'),
          paths: [...t.paths],
        })),
      );
      if (!turns.length) continue;

      const cid = String(conv.uuid || conv.id || `claude-export-${idx + 1}`);
      out.push({
        source: 'claude-export',
        sessionId: cid,
        originalTitle: scrubText(conv.name || turns[0].userText.slice(0, 90), { stats, redactEmails }).trim(),
        sourcePath: filePath,
        sourceHash: `${fileHash}-${cid.slice(0, 10)}`,
        resumeCommand: '',
        workspaceHint: '',
        turns,
      });
    }
  }
  return out;
}

// Auto-discovery paths for local AI tools across Windows, macOS, and Linux
export function discoverLocalSources(options = {}) {
  const home = os.homedir();
  const appData = process.env.APPDATA || path.join(home, 'AppData', 'Roaming');
  const localAppData = process.env.LOCALAPPDATA || path.join(home, 'AppData', 'Local');
  const wanted = options.sources ? new Set(options.sources) : null;
  const allow = (name) => !wanted || wanted.has(name);

  const discovered = {
    claudeCodeFiles: [],
    antigravityFiles: [],
    openCodeDbs: [],
    cursorDbs: [],
    lmStudioFiles: [],
  };

  if (allow('claude-code')) {
    const claudeDir = options.claudeDir || path.join(home, '.claude', 'projects');
    discovered.claudeCodeFiles = walkFiles(claudeDir, (_full, name) => name.endsWith('.jsonl') && name !== 'history.jsonl', 3);
  }

  if (allow('antigravity')) {
    const agDir = options.antigravityDir || path.join(home, '.gemini', 'antigravity', 'brain');
    if (fs.existsSync(agDir)) {
      let dirs = [];
      try { dirs = fs.readdirSync(agDir, { withFileTypes: true }); } catch {}
      for (const ent of dirs) {
        if (ent.isSymbolicLink() || !ent.isDirectory()) continue;
        const candidate = path.join(agDir, ent.name, '.system_generated', 'logs', 'transcript.jsonl');
        try {
          if (fs.existsSync(candidate) && !fs.lstatSync(candidate).isSymbolicLink()) {
            discovered.antigravityFiles.push(candidate);
          }
        } catch {}
      }
    }
  }

  if (allow('opencode')) {
    const candidates = options.openCodeDb
      ? [options.openCodeDb]
      : [
          process.env.THREADDRIFT_OPENCODE_DB,
          path.join(localAppData, 'opencode', 'opencode.db'),
          path.join(home, '.local', 'share', 'opencode', 'opencode.db'),
          path.join(home, 'Library', 'Application Support', 'opencode', 'opencode.db'),
        ].filter(Boolean);
    const seen = new Set();
    for (const c of candidates) {
      const resolved = path.resolve(c);
      if (!seen.has(resolved) && fs.existsSync(resolved)) {
        seen.add(resolved);
        discovered.openCodeDbs.push(resolved);
      }
    }
  }

  if (allow('cursor')) {
    const cursorCandidates = options.cursorDb
      ? [options.cursorDb]
      : [
          path.join(appData, 'Cursor', 'User', 'globalStorage', 'state.vscdb'),
          path.join(home, 'Library', 'Application Support', 'Cursor', 'User', 'globalStorage', 'state.vscdb'),
          path.join(home, '.config', 'Cursor', 'User', 'globalStorage', 'state.vscdb'),
        ].filter(Boolean);
    const seen = new Set();
    for (const c of cursorCandidates) {
      const resolved = path.resolve(c);
      if (!seen.has(resolved) && fs.existsSync(resolved)) {
        seen.add(resolved);
        discovered.cursorDbs.push(resolved);
      }
    }
  }

  if (allow('lmstudio')) {
    const lmDirs = options.lmStudioDir
      ? [options.lmStudioDir]
      : [
          path.join(home, '.lmstudio', 'conversations'),
          path.join(home, '.cache', 'lm-studio', 'conversations'),
        ].filter(Boolean);
    for (const d of lmDirs) {
      discovered.lmStudioFiles.push(...walkFiles(d, (_full, name) => name.endsWith('.json'), 3));
    }
  }

  return discovered;
}
