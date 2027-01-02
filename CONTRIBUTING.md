# Contributing to BooByte ThreadDrift

Thank you for helping developers rescue lost AI coding context without ever compromising local privacy!

ThreadDrift is **zero-dependency** (`"dependencies": {}`, powered by Node.js `>=22.13.0` built-in `node:sqlite` FTS5), **strictly read-only** against every AI coding agent's storage, and enforces **default-deny explicit opt-in** plus **`OTP_LEAK_COUNT=0` pre-index scrubbing**.

---

## Quick Local Setup

```bash
git clone https://github.com/BooByteStudio/ThreadDrift.git
cd ThreadDrift
node --test ./test/threaddrift.test.mjs
node ./bin/threaddrift.mjs --demo
node ./bin/threaddrift.mjs doctor
```

No `npm install` is needed because ThreadDrift uses zero external npm dependencies.

---

## Non-Negotiable Privacy & Safety Contract

Every adapter and PR in ThreadDrift must uphold five rules:

1. **Strictly Read-Only Source Access:** Never write to, lock, or mutate an AI tool's log directory or SQLite database. For SQLite sources, always use `withReadOnlySqlite(dbPath, fn)` (`new DatabaseSync(dbPath, { readOnly: true })` with automatic temp shadow-copy fallback when an IDE holds a WAL lock).
2. **Default-Deny Explicit Opt-In:** Never scan a new source unless the user explicitly opted in via `threaddrift allow --source <name>` (or `threaddrift preview --source <name>`).
3. **Mandatory Pre-Index Scrubbing (`OTP_LEAK_COUNT=0`):** Pass every title, user prompt, and assistant response through `scrubText(raw, { stats, redactEmails })` and `stripPlatformBoilerplate(...)` BEFORE returning turns from the parser.
4. **Path & Malformed-Log Resilience:** Validate every file path with `assertSafeReadableFile(filePath)` (rejecting symlinks, UNC, NTFS ADS, DOS device names, and files > 64 MiB), strip UTF-8 BOMs, and skip truncated/corrupt JSONL lines or `null` records without crashing the sync run.
5. **Exact 4-Tool Read-Only MCP Surface:** Keep `MCP_TOOLS` in `src/mcp-server.mjs` at the exact 4 read-only tools (`threads_search`, `threads_chapters`, `threads_get_excerpt`, `threads_status`).

---

## How to Fork & Add a Coding-Agent Log Adapter

Adding a new local AI coding tool takes 4 small touches:

### Step 1: Register the Source Slug in `src/policy.mjs` & `src/mcp-server.mjs`

Add your lowercase slug (for example, `'aider'` or `'cline'`) to `VALID_SOURCES` in `src/policy.mjs` and the `source` enum in `src/mcp-server.mjs`.

### Step 2: Write a Pure Read-Only Parser in `src/parsers.mjs`

Every parser returns either `null` (if empty) or a normalized Thread object (or an array of Thread objects for multi-session databases):

```js
export function parseGoooseOrAiderFile(filePath, { stats = null, redactEmails = true } = {}) {
  const stat = assertSafeReadableFile(filePath);
  const raw = fs.readFileSync(filePath, 'utf8').replace(/^\uFEFF/, '');
  const lines = raw.split(/\r?\n/).filter(Boolean);
  const sessionId = path.basename(filePath, path.extname(filePath));

  const rawTurns = [];
  let current = null;

  for (const line of lines) {
    let obj;
    try { obj = JSON.parse(line); } catch { continue; }
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) continue;

    const ts = parseTimestampMs(obj.timestamp || obj.created_at);
    if (obj.role === 'user') {
      const clean = stripPlatformBoilerplate(scrubText(String(obj.text || ''), { stats, redactEmails })).trim();
      if (!clean) continue;
      if (current) rawTurns.push(current);
      current = {
        ts,
        iso: ts ? new Date(ts).toISOString() : '',
        userText: clean,
        assistantParts: [],
        paths: new Set(extractFileStems(clean)),
      };
    } else if (obj.role === 'assistant' && current) {
      const clean = scrubText(String(obj.text || ''), { stats, redactEmails }).trim();
      if (clean) current.assistantParts.push(clean.slice(0, 1400));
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

  return {
    source: 'goose',
    sessionId,
    originalTitle: turns[0].userText.replace(/\s+/g, ' ').slice(0, 90),
    sourcePath: filePath,
    sourceHash: hashQuick(filePath, stat),
    resumeCommand: '',
    workspaceHint: '',
    turns,
  };
}
```

### Step 3: Wire Discovery in `discoverLocalSources()` & `src/sync-engine.mjs`

Add OS-appropriate discovery paths (Windows `%APPDATA%` / `%LOCALAPPDATA%`, macOS `~/Library/Application Support`, Linux `~/.local/share` / `~/.config`) plus an explicit CLI path override flag (like `--aider-dir`) for deterministic testing.

### Step 4: Add Unit Tests in `test/threaddrift.test.mjs`

Verify:
- Read-only `mtimeMs` invariance (source file/DB timestamp never changes).
- Truncated JSONL / `null` record resilience.
- `#private` / `#nodrift` exclusion and `OTP_LEAK_COUNT=0` secret scrubbing.

---

## High-Demand Community Log Adapters Wanted (Good First Issues)

Pick any of these 7 popular coding agents and open a PR:

| Coding Agent | Typical Local Log Location | Storage Format |
| :--- | :--- | :--- |
| **Aider** | `<workspace>/.aider.chat.history.md` | Markdown `####` user/assistant blocks |
| **Cline** | `Code/User/globalStorage/saoudrizwan.claude-dev/tasks/*/ui_messages.json` | JSON message array |
| **Roo Code** | `Code/User/globalStorage/rooveterinaryinc.roo-cline/tasks/*/ui_messages.json` | JSON message array |
| **Zed Assistant** | `~/.local/share/zed/threads/threads.db` (or macOS `~/Library/Application Support/Zed`) | SQLite (`readOnly: true`) |
| **Windsurf (Cascade)** | `~/.codeium/windsurf/cascade/` | Local transcript files |
| **Goose (Block)** | `~/.local/share/goose/sessions/*.jsonl` | JSONL turns |
| **Continue.dev** | `~/.continue/sessions/*.json` | JSON session history |

---

## Pull Request Hygiene Rules

- `"dependencies": {}` in `package.json` (zero external npm packages).
- Zero raw production-shaped secret literals in tests or docs (assemble test tokens dynamically via `['sk', 'live', '...'].join('_')`).
- Zero em dashes (`U+2014`) or en dashes (`U+2013`) anywhere in code or docs.
- Keep `bin/threaddrift.mjs` on LF (`\n`) line endings with `checkNodeVersion()` + `suppressSqliteExperimentalWarning()` running before dynamic imports.
- `node --test ./test/threaddrift.test.mjs` passes 100%.
