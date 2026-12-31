// Zero-dependency local SQLite FTS5 thread & chapter archive using Node.js 22.5+ built-in node:sqlite.
// Never deletes archived threads when the original AI tool deletes or purges them (30-day rescue).
// Enforces secure_delete + WAL truncate + VACUUM on forget/revoke so deleted plaintext cannot linger on disk.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { DatabaseSync } from 'node:sqlite';
import { isUnsafePath } from './scrubber.mjs';

export function resolveDefaultDataDir() {
  if (process.env.THREADDRIFT_DATA_DIR) return path.resolve(process.env.THREADDRIFT_DATA_DIR);
  return path.join(os.homedir(), '.threaddrift');
}

export function getArchiveDbPath(dataDir = null) {
  const rootDir = dataDir ? path.resolve(dataDir) : resolveDefaultDataDir();
  if (isUnsafePath(rootDir)) {
    throw new Error(`Refusing unsafe data directory: ${rootDir}`);
  }
  return path.join(rootDir, 'archive.db');
}

function enforceRestrictivePerms(targetPath, isDir) {
  if (process.platform === 'win32') return;
  try {
    fs.chmodSync(targetPath, isDir ? 0o700 : 0o600);
  } catch {}
}

const ZERO_WIDTH_RE = /[\u200B-\u200D\u2060\uFEFF]/g;

export function sanitizeFtsQuery(raw) {
  if (typeof raw !== 'string') return '';
  const input = raw.replace(/\0/g, ' ').replace(ZERO_WIDTH_RE, '').trim();
  if (!input) return '';

  const rawTokens = input.split(/\s+/).filter(Boolean);
  const cleaned = [];
  for (const tok of rawTokens) {
    if (tok === 'OR' || tok === 'AND') {
      cleaned.push({ op: tok, text: tok });
      continue;
    }
    const clean = tok.replace(/["*^();{}[\]\0]/g, '').trim();
    if (!clean || !/[\p{L}\p{N}]/u.test(clean)) continue;
    cleaned.push({ op: null, text: clean });
  }

  const out = [];
  for (let i = 0; i < cleaned.length; i += 1) {
    const item = cleaned[i];
    if (item.op) {
      // Only keep AND/OR as boolean operators when sandwiched between non-operator tokens
      const prev = out[out.length - 1];
      const next = cleaned[i + 1];
      if (prev && prev !== 'OR' && prev !== 'AND' && next && !next.op) {
        out.push(item.op);
      }
      continue;
    }
    // Quote reserved FTS5 operators (NOT, NEAR) and tokens with punctuation so SQLite never throws or treats them as operators
    if (/^(?:NOT|NEAR)$/i.test(item.text) || /[-./:@+\\]/.test(item.text)) {
      out.push(`"${item.text}"`);
    } else {
      out.push(item.text);
    }
  }
  return out.join(' ');
}

function stripRedactionTagsForFts(body) {
  // Prevent FTS5 from highlighting inside [REDACTED_SECRET] markers
  return String(body || '').replace(/\[REDACTED(?:_[A-Z0-9]+)*\]/g, '[redacted]');
}

export function openArchiveStore({ dataDir = null, inMemory = false } = {}) {
  let dbPath = ':memory:';
  let rootDir = ':memory:';

  if (!inMemory) {
    rootDir = dataDir ? path.resolve(dataDir) : resolveDefaultDataDir();
    if (isUnsafePath(rootDir)) {
      throw new Error(`Refusing unsafe data directory: ${rootDir}`);
    }
    fs.mkdirSync(rootDir, { recursive: true, mode: 0o700 });
    enforceRestrictivePerms(rootDir, true);
    dbPath = path.join(rootDir, 'archive.db');
  }

  const db = new DatabaseSync(dbPath);
  db.exec('PRAGMA secure_delete = ON;');
  if (!inMemory) {
    db.exec('PRAGMA journal_mode = WAL;');
    enforceRestrictivePerms(dbPath, false);
  }
  db.exec('PRAGMA foreign_keys = ON;');

  db.exec(`
    CREATE TABLE IF NOT EXISTS meta (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS threads (
      thread_key TEXT PRIMARY KEY,
      source TEXT NOT NULL,
      session_id TEXT NOT NULL,
      original_title TEXT NOT NULL,
      source_path TEXT NOT NULL,
      source_hash TEXT NOT NULL,
      resume_command TEXT NOT NULL DEFAULT '',
      workspace_hint TEXT NOT NULL DEFAULT '',
      turn_count INTEGER NOT NULL DEFAULT 0,
      chapter_count INTEGER NOT NULL DEFAULT 0,
      source_deleted INTEGER NOT NULL DEFAULT 0,
      first_ts TEXT NOT NULL DEFAULT '',
      last_ts TEXT NOT NULL DEFAULT '',
      indexed_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS chapters (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      thread_key TEXT NOT NULL,
      chapter_num INTEGER NOT NULL,
      start_turn INTEGER NOT NULL,
      end_turn INTEGER NOT NULL,
      turn_count INTEGER NOT NULL,
      start_iso TEXT NOT NULL DEFAULT '',
      end_iso TEXT NOT NULL DEFAULT '',
      chapter_title TEXT NOT NULL,
      keywords TEXT NOT NULL DEFAULT '',
      top_paths TEXT NOT NULL DEFAULT '',
      start_prompt TEXT NOT NULL DEFAULT '',
      body TEXT NOT NULL,
      FOREIGN KEY (thread_key) REFERENCES threads(thread_key) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS turns (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      thread_key TEXT NOT NULL,
      chapter_num INTEGER NOT NULL,
      turn_index INTEGER NOT NULL,
      iso TEXT NOT NULL DEFAULT '',
      user_text TEXT NOT NULL,
      assistant_text TEXT NOT NULL,
      paths TEXT NOT NULL DEFAULT '',
      FOREIGN KEY (thread_key) REFERENCES threads(thread_key) ON DELETE CASCADE
    );

    CREATE INDEX IF NOT EXISTS idx_chapters_thread ON chapters(thread_key, chapter_num);
    CREATE INDEX IF NOT EXISTS idx_turns_thread_ch ON turns(thread_key, chapter_num, turn_index);

    CREATE VIRTUAL TABLE IF NOT EXISTS chapters_fts USING fts5(
      thread_key UNINDEXED,
      chapter_num UNINDEXED,
      source,
      original_title,
      chapter_title,
      top_paths,
      keywords,
      body,
      tokenize='porter unicode61'
    );
  `);

  const getThreadStmt = db.prepare('SELECT thread_key, source_hash, source_deleted FROM threads WHERE thread_key = ?');
  const upsertThreadStmt = db.prepare(`
    INSERT INTO threads (
      thread_key, source, session_id, original_title, source_path, source_hash,
      resume_command, workspace_hint, turn_count, chapter_count, source_deleted,
      first_ts, last_ts, indexed_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(thread_key) DO UPDATE SET
      original_title = excluded.original_title,
      source_path = excluded.source_path,
      source_hash = excluded.source_hash,
      resume_command = excluded.resume_command,
      workspace_hint = excluded.workspace_hint,
      turn_count = excluded.turn_count,
      chapter_count = excluded.chapter_count,
      source_deleted = excluded.source_deleted,
      first_ts = excluded.first_ts,
      last_ts = excluded.last_ts,
      indexed_at = excluded.indexed_at
  `);
  const deleteChaptersStmt = db.prepare('DELETE FROM chapters WHERE thread_key = ?');
  const deleteTurnsStmt = db.prepare('DELETE FROM turns WHERE thread_key = ?');
  const deleteFtsStmt = db.prepare('DELETE FROM chapters_fts WHERE thread_key = ?');
  const insertChapterStmt = db.prepare(`
    INSERT INTO chapters (
      thread_key, chapter_num, start_turn, end_turn, turn_count,
      start_iso, end_iso, chapter_title, keywords, top_paths, start_prompt, body
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  const insertTurnStmt = db.prepare(`
    INSERT INTO turns (thread_key, chapter_num, turn_index, iso, user_text, assistant_text, paths)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `);
  const insertFtsStmt = db.prepare(`
    INSERT INTO chapters_fts (thread_key, chapter_num, source, original_title, chapter_title, top_paths, keywords, body)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `);

  function makeThreadKey(source, sessionId) {
    return `${source}:${sessionId}`;
  }

  function scrubDeletedDiskPages() {
    if (inMemory) return;
    try {
      db.exec('PRAGMA wal_checkpoint(TRUNCATE);');
      db.exec('VACUUM;');
      db.exec('PRAGMA wal_checkpoint(TRUNCATE);');
      enforceRestrictivePerms(dbPath, false);
    } catch {}
  }

  function hasUnchangedThread(source, sessionId, sourceHash) {
    const row = getThreadStmt.get(makeThreadKey(source, sessionId));
    return Boolean(row && row.source_hash === sourceHash && row.source_deleted === 0);
  }

  function saveThread(thread, chapters) {
    const key = makeThreadKey(thread.source, thread.sessionId);
    const nowIso = new Date().toISOString();
    const firstTs = thread.turns[0]?.iso || '';
    const lastTs = thread.turns[thread.turns.length - 1]?.iso || '';
    const deletedFlag = thread.rescuedDeleted ? 1 : 0;

    db.exec('BEGIN IMMEDIATE');
    try {
      upsertThreadStmt.run(
        key,
        thread.source,
        thread.sessionId,
        thread.originalTitle || '',
        thread.sourcePath || '',
        thread.sourceHash || '',
        thread.resumeCommand || '',
        thread.workspaceHint || '',
        thread.turns.length,
        chapters.length,
        deletedFlag,
        firstTs,
        lastTs,
        nowIso,
      );
      deleteChaptersStmt.run(key);
      deleteTurnsStmt.run(key);
      deleteFtsStmt.run(key);

      for (const ch of chapters) {
        const kwStr = (ch.keywords || []).join(', ');
        const pathStr = (ch.topPaths || []).join(', ');
        insertChapterStmt.run(
          key,
          ch.chapterNum,
          ch.startTurn,
          ch.endTurn,
          ch.turnCount,
          ch.startIso || '',
          ch.endIso || '',
          ch.title,
          kwStr,
          pathStr,
          ch.startPrompt || '',
          ch.body || '',
        );
        insertFtsStmt.run(
          key,
          String(ch.chapterNum),
          thread.source,
          thread.originalTitle || '',
          ch.title,
          pathStr,
          kwStr,
          stripRedactionTagsForFts(ch.body || ''),
        );
        for (const t of (ch.turns || [])) {
          insertTurnStmt.run(
            key,
            ch.chapterNum,
            t.index,
            t.iso || '',
            t.userText || '',
            t.assistantText || '',
            (t.paths || []).join(', '),
          );
        }
      }
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
    return key;
  }

  function buildThreadStubWithText(row) {
    const chRows = db.prepare('SELECT body FROM chapters WHERE thread_key = ?').all(row.thread_key);
    return {
      source: row.source,
      sessionId: row.session_id,
      originalTitle: row.original_title,
      sourcePath: row.source_path,
      workspaceHint: row.workspace_hint,
      turns: [],
      storedText: chRows.map((c) => c.body || '').join('\n'),
    };
  }

  function deleteThreadRowsInternal(threadKey) {
    deleteFtsStmt.run(threadKey);
    deleteTurnsStmt.run(threadKey);
    deleteChaptersStmt.run(threadKey);
    db.prepare('DELETE FROM threads WHERE thread_key = ?').run(threadKey);
  }

  function forgetThread(sessionOrKey) {
    const thread = resolveThread(sessionOrKey);
    if (!thread) return null;
    db.exec('BEGIN IMMEDIATE');
    try {
      deleteThreadRowsInternal(thread.thread_key);
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
    // Overwrite freed pages and truncate WAL so forgotten plaintext does not linger in archive.db/-wal
    scrubDeletedDiskPages();
    return {
      threadKey: thread.thread_key,
      source: thread.source,
      sessionId: thread.session_id,
      originalTitle: thread.original_title,
    };
  }

  function purgeExcludedByPolicy(policyMatcher) {
    const rows = db.prepare('SELECT thread_key, source, session_id, original_title, source_path, workspace_hint FROM threads').all();
    const removed = [];
    db.exec('BEGIN IMMEDIATE');
    try {
      for (const r of rows) {
        const stub = buildThreadStubWithText(r);
        const verdict = policyMatcher(stub);
        if (!verdict.allowed) {
          deleteThreadRowsInternal(r.thread_key);
          removed.push({ threadKey: r.thread_key, reason: verdict.reason });
        }
      }
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
    if (removed.length > 0) {
      scrubDeletedDiskPages();
    }
    return removed;
  }

  function markMissingSourcesRescued() {
    const rows = db.prepare('SELECT thread_key, source_path, source_deleted FROM threads').all();
    const markStmt = db.prepare('UPDATE threads SET source_deleted = 1 WHERE thread_key = ?');
    let newlyRescued = 0;
    for (const r of rows) {
      if (!r.source_path || r.source_path.startsWith('(demo://')) continue;
      if (r.source_deleted === 0 && !fs.existsSync(r.source_path)) {
        markStmt.run(r.thread_key);
        newlyRescued += 1;
      }
    }
    return newlyRescued;
  }

  function recordScrubTotals(delta) {
    if (!delta || !delta.total) return;
    const prevRow = db.prepare("SELECT value FROM meta WHERE key = 'secrets_scrubbed_total'").get();
    const prev = Number(prevRow?.value || 0);
    db.prepare("INSERT INTO meta (key, value) VALUES ('secrets_scrubbed_total', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
      .run(String(prev + delta.total));
    db.prepare("INSERT INTO meta (key, value) VALUES ('last_sync_at', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
      .run(new Date().toISOString());
  }

  function searchChapters(rawQuery, { source = null, limit = 10, threadFilter = null } = {}) {
    const t0 = performance.now();
    const safeQ = sanitizeFtsQuery(rawQuery);
    const cappedLimit = Math.max(1, Math.min(50, Number(limit) || 10));
    const fetchLimit = threadFilter ? Math.min(200, cappedLimit * 5) : cappedLimit;
    if (!safeQ) {
      return { query: rawQuery, ftsQuery: '', latencyMs: 0, hits: [] };
    }

    const sql = source
      ? `
        SELECT f.thread_key, CAST(f.chapter_num AS INTEGER) AS chapter_num,
               t.source, t.session_id, t.original_title, t.source_path, t.workspace_hint, t.resume_command, t.source_deleted,
               c.chapter_title, c.start_turn, c.end_turn, c.turn_count, c.start_iso, c.top_paths, c.start_prompt,
               snippet(chapters_fts, 7, '<<', '>>', '...', 20) AS snippet
        FROM chapters_fts f
        JOIN threads t ON t.thread_key = f.thread_key
        JOIN chapters c ON c.thread_key = f.thread_key AND c.chapter_num = CAST(f.chapter_num AS INTEGER)
        WHERE chapters_fts MATCH ? AND t.source = ?
        ORDER BY bm25(chapters_fts, 0.0, 0.0, 0.2, 0.5, 3.0, 2.0, 1.8, 1.0)
        LIMIT ?
      `
      : `
        SELECT f.thread_key, CAST(f.chapter_num AS INTEGER) AS chapter_num,
               t.source, t.session_id, t.original_title, t.source_path, t.workspace_hint, t.resume_command, t.source_deleted,
               c.chapter_title, c.start_turn, c.end_turn, c.turn_count, c.start_iso, c.top_paths, c.start_prompt,
               snippet(chapters_fts, 7, '<<', '>>', '...', 20) AS snippet
        FROM chapters_fts f
        JOIN threads t ON t.thread_key = f.thread_key
        JOIN chapters c ON c.thread_key = f.thread_key AND c.chapter_num = CAST(f.chapter_num AS INTEGER)
        WHERE chapters_fts MATCH ?
        ORDER BY bm25(chapters_fts, 0.0, 0.0, 0.2, 0.5, 3.0, 2.0, 1.8, 1.0)
        LIMIT ?
      `;

    let rows;
    try {
      rows = source ? db.prepare(sql).all(safeQ, source, fetchLimit) : db.prepare(sql).all(safeQ, fetchLimit);
    } catch {
      const literalQ = String(rawQuery || '')
        .replace(/\0/g, ' ')
        .replace(ZERO_WIDTH_RE, '')
        .trim()
        .split(/\s+/)
        .filter((w) => /[\p{L}\p{N}]/u.test(w))
        .map((w) => `"${w.replace(/"/g, '')}"`)
        .join(' ');
      if (!literalQ) return { query: rawQuery, ftsQuery: '', latencyMs: Number((performance.now() - t0).toFixed(2)), hits: [] };
      try {
        rows = source ? db.prepare(sql).all(literalQ, source, fetchLimit) : db.prepare(sql).all(literalQ, fetchLimit);
      } catch {
        return { query: rawQuery, ftsQuery: '', latencyMs: Number((performance.now() - t0).toFixed(2)), hits: [] };
      }
    }

    const filtered = [];
    for (const r of rows) {
      if (threadFilter && !threadFilter(r)) continue;
      filtered.push({
        threadKey: r.thread_key,
        source: r.source,
        sessionId: r.session_id,
        originalTitle: r.original_title,
        rescuedDeleted: r.source_deleted === 1,
        resumeCommand: r.resume_command,
        chapterNum: r.chapter_num,
        chapterTitle: r.chapter_title,
        turnRange: `T${r.start_turn}-T${r.end_turn}`,
        turnCount: r.turn_count,
        date: r.start_iso ? r.start_iso.slice(0, 10) : '',
        topPaths: r.top_paths ? r.top_paths.split(', ').filter(Boolean) : [],
        startPrompt: r.start_prompt,
        snippet: String(r.snippet || '').replace(/\s+/g, ' ').trim(),
      });
      if (filtered.length >= cappedLimit) break;
    }

    return {
      query: rawQuery,
      ftsQuery: safeQ,
      latencyMs: Number((performance.now() - t0).toFixed(2)),
      hits: filtered,
    };
  }

  function resolveThread(sessionOrKey, { threadFilter = null } = {}) {
    const q = String(sessionOrKey || '').trim();
    if (!q) return null;
    const exact = db.prepare('SELECT * FROM threads WHERE thread_key = ? OR session_id = ?').all(q, q);
    if (exact.length > 0) {
      if (!threadFilter) return exact[0];
      return exact.find((r) => threadFilter(r)) || null;
    }
    const fuzzy = db.prepare('SELECT * FROM threads WHERE session_id LIKE ? OR original_title LIKE ? ORDER BY last_ts DESC LIMIT 25').all(`%${q}%`, `%${q}%`);
    if (!threadFilter) return fuzzy[0] || null;
    return fuzzy.find((r) => threadFilter(r)) || null;
  }

  function getThreadChapters(sessionOrKey, { threadFilter = null } = {}) {
    const thread = resolveThread(sessionOrKey, { threadFilter });
    if (!thread) return null;
    const chapters = db.prepare(`
      SELECT chapter_num, start_turn, end_turn, turn_count, start_iso, end_iso,
             chapter_title, keywords, top_paths, start_prompt
      FROM chapters
      WHERE thread_key = ?
      ORDER BY chapter_num ASC
    `).all(thread.thread_key);

    return {
      threadKey: thread.thread_key,
      source: thread.source,
      sessionId: thread.session_id,
      originalTitle: thread.original_title,
      sourcePath: thread.source_path,
      workspaceHint: thread.workspace_hint,
      rescuedDeleted: thread.source_deleted === 1,
      resumeCommand: thread.resume_command,
      turnCount: thread.turn_count,
      chapterCount: thread.chapter_count,
      firstTs: thread.first_ts,
      lastTs: thread.last_ts,
      chapters: chapters.map((c) => ({
        chapterNum: c.chapter_num,
        turnRange: `T${c.start_turn}-T${c.end_turn}`,
        turnCount: c.turn_count,
        date: c.start_iso ? c.start_iso.slice(0, 10) : '',
        title: c.chapter_title,
        keywords: c.keywords ? c.keywords.split(', ').filter(Boolean) : [],
        topPaths: c.top_paths ? c.top_paths.split(', ').filter(Boolean) : [],
        startPrompt: c.start_prompt,
      })),
    };
  }

  function getChapterExcerpt(sessionOrKey, chapterNum, { maxTurns = 12, maxCharsPerTurn = 1200, threadFilter = null } = {}) {
    const thread = resolveThread(sessionOrKey, { threadFilter });
    if (!thread) return null;
    const chNum = Number(chapterNum);
    if (!Number.isInteger(chNum) || chNum < 1) return null;
    const chapter = db.prepare('SELECT * FROM chapters WHERE thread_key = ? AND chapter_num = ?').get(thread.thread_key, chNum);
    if (!chapter) return null;
    const limit = Math.max(1, Math.min(40, Number(maxTurns) || 12));
    const cap = Math.max(120, Math.min(4000, Number(maxCharsPerTurn) || 1200));

    const turns = db.prepare(`
      SELECT turn_index, iso, user_text, assistant_text, paths
      FROM turns
      WHERE thread_key = ? AND chapter_num = ?
      ORDER BY turn_index ASC
      LIMIT ?
    `).all(thread.thread_key, chNum, limit);

    return {
      threadKey: thread.thread_key,
      source: thread.source,
      sessionId: thread.session_id,
      originalTitle: thread.original_title,
      sourcePath: thread.source_path,
      workspaceHint: thread.workspace_hint,
      rescuedDeleted: thread.source_deleted === 1,
      resumeCommand: thread.resume_command,
      chapterNum: chapter.chapter_num,
      chapterTitle: chapter.chapter_title,
      turnRange: `T${chapter.start_turn}-T${chapter.end_turn}`,
      topPaths: chapter.top_paths ? chapter.top_paths.split(', ').filter(Boolean) : [],
      turns: turns.map((t) => ({
        turn: t.turn_index,
        iso: t.iso,
        user: String(t.user_text || '').slice(0, cap),
        assistant: String(t.assistant_text || '').slice(0, cap),
        paths: t.paths ? t.paths.split(', ').filter(Boolean) : [],
      })),
    };
  }

  function getStatus({ threadFilter = null } = {}) {
    const allRows = db.prepare(`
      SELECT thread_key, source, session_id, original_title, source_path, workspace_hint,
             turn_count, chapter_count, source_deleted, last_ts, indexed_at
      FROM threads
      ORDER BY last_ts DESC, indexed_at DESC
    `).all();
    const visible = threadFilter ? allRows.filter((r) => threadFilter(r)) : allRows;

    const bySourceMap = new Map();
    let turnCount = 0;
    let chapterCount = 0;
    let rescuedDeletedCount = 0;

    for (const r of visible) {
      turnCount += Number(r.turn_count || 0);
      chapterCount += Number(r.chapter_count || 0);
      rescuedDeletedCount += Number(r.source_deleted || 0);
      const entry = bySourceMap.get(r.source) || { source: r.source, threads: 0, chapters: 0, turns: 0, rescued: 0 };
      entry.threads += 1;
      entry.chapters += Number(r.chapter_count || 0);
      entry.turns += Number(r.turn_count || 0);
      entry.rescued += Number(r.source_deleted || 0);
      bySourceMap.set(r.source, entry);
    }

    const bySource = [...bySourceMap.values()].sort((a, b) => b.threads - a.threads);
    const scrubbedRow = db.prepare("SELECT value FROM meta WHERE key = 'secrets_scrubbed_total'").get();
    const lastSyncRow = db.prepare("SELECT value FROM meta WHERE key = 'last_sync_at'").get();

    return {
      archivePath: dbPath,
      inMemory,
      threadCount: visible.length,
      chapterCount,
      turnCount,
      rescuedDeletedCount,
      secretsScrubbedTotal: Number(scrubbedRow?.value || 0),
      lastSyncAt: lastSyncRow?.value || '',
      bySource,
      recentThreads: visible.slice(0, 12).map((r) => ({
        threadKey: r.thread_key,
        source: r.source,
        sessionId: r.session_id,
        originalTitle: r.original_title,
        turns: r.turn_count,
        chapters: r.chapter_count,
        rescuedDeleted: r.source_deleted === 1,
        lastTs: r.last_ts,
      })),
    };
  }

  return {
    dbPath,
    rootDir,
    hasUnchangedThread,
    saveThread,
    forgetThread,
    purgeExcludedByPolicy,
    markMissingSourcesRescued,
    recordScrubTotals,
    searchChapters,
    getThreadChapters,
    getChapterExcerpt,
    getStatus,
    close() {
      try { db.close(); } catch {}
    },
  };
}
