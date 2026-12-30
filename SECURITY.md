# Security & Privacy Policy

## Default-Deny Consent & Permission Guardrails

People keep private, medical, financial, legal, and client-NDA conversations inside AI tools. BooByte ThreadDrift is engineered around **explicit opt-in consent** and **separate CLI vs. MCP permission ceilings**:

1. **Zero Silent Disk Scanning (Default-Deny):** Installing or running `threaddrift`, `threaddrift status`, `threaddrift sync`, or `threaddrift --mcp` reads **zero** chat content and creates **zero** `archive.db` until you explicitly grant per-source consent in `~/.threaddrift/policy.json` (for example: `threaddrift allow --source claude-code`).
2. **Dry-Run Preview Before Indexing (`threaddrift preview --source <name>`):** Requires an explicit `--source` (or already opted-in sources) so unconsented tools are never silently scanned, writes **zero bytes** to disk, and redacts raw titles of excluded/private threads as `[excluded by privacy rule]`.
3. **4 Layers of Private-Chat Exclusion:**
   - **Per-source opt-in / revocation:** `threaddrift allow --source <name>` and `threaddrift revoke --source <name>` (revoking immediately purges that source's threads from `archive.db` with `PRAGMA secure_delete = ON`, WAL truncation, and `VACUUM`).
   - **Project allowlist / blocklist:** `--include-project` and `--exclude-project` skip sensitive workspaces (matched against workspace cwd on Claude Code, or `sourcePath` on Cursor/OpenCode/Antigravity/LM Studio) and immediately purge newly excluded threads from `archive.db`.
   - **Built-in private tags & title blocklist:** Threads containing `#private`, `#nodrift`, `[private]`, or `[nodrift]` in **any turn** (or matching custom `--exclude-title` patterns) never enter `archive.db` and are purged immediately when added via `policy`.
   - **Hard delete + permanent blocklist (`threaddrift forget <session-id>`):** Deletes all rows across all 4 tables, overwrites freed SQLite pages (`secure_delete = ON` + `wal_checkpoint(TRUNCATE)` + `VACUUM`), and permanently adds the session ID to `ignoredSessions`.
4. **Separate MCP Agent Permission Ceiling (`mcpAccess`):**
   - `disabled`: MCP returns **zero archive data** across all 4 tools (including `threads_status`).
   - `titles-only`: MCP returns chapter titles, dates, turn ranges, and filenames only (zero snippets or chat text).
   - `snippets` **(default)**: MCP returns short scrubbed search snippets; `threads_get_excerpt` is **DENIED** until you explicitly opt in (`threaddrift policy --mcp-access excerpts`).
   - `excerpts` *(explicit opt-in)*: Allows scrubbed chapter excerpts while enforcing `allowedSources`, `ignoredSessions`, `excludeProjects`, `excludeTitlePatterns`, and `OTP_LEAK_COUNT=0` redaction on every call.
   - **`mcpAllowSync: false` by default:** AI agents over MCP cannot trigger filesystem scans unless you explicitly opt in (`threaddrift policy --allow-mcp-sync`).
5. **Mandatory Pre-Index & Pre-MCP Secret Scrubbing (`OTP_LEAK_COUNT=0`):** Strips API keys (`sk_live_`, `whsec_`, `re_`, `sk-or-v1-`, `hf_`, `ghp_`, `github_pat_`, `sk-ant-`, `sk-proj-`, `AIza`, `AKIA`, `npm_`, `xoxb-`), OAuth Bearer/Basic tokens, bare JWTs, URL `user:pass@host` credentials, `*_API_KEY` / `*_TOKEN` / `PASSWORD` env assignments, PEM private keys, magic/verify/token/code/sig URLs, `G-XXXXXX` / `OTP:` / `2FA:` / `PIN:` / `Your code is` / 4-to-8-digit OTP codes, and emails before entering SQLite FTS5 or MCP responses.
6. **File Permissions & Honest Storage Boundary:** On macOS and Linux, `~/.threaddrift/`, `policy.json`, and `archive.db` are created with `0700`/`0600` POSIX permissions. On Windows, Node.js `chmod` does not alter NTFS ACLs, so files rely on your Windows user profile directory's inherited NTFS permissions (same boundary as `~/.claude/` and `%APPDATA%\Cursor`).
7. **Strictly Read-Only Source Access & Zero Cloud Telemetry:** All source logs (`state.vscdb`, `opencode.db`, `.jsonl`) are opened read-only (`mode=ro`) with symlink rejection, path-traversal/ADS/UNC/DOS-device guards, and a `64 MiB` cap on JSON/JSONL reads. Cold startup, `--demo`, `sync`, `search`, and `--mcp` make zero outbound network requests. Optional `--llm-url` refuses non-loopback hosts, embedded URL credentials, and HTTP redirects (`redirect: 'error'`).
8. **Honest Security Boundary:** Regex secret scrubbing is defense-in-depth against accidental context leakage, not a formal guarantee against novel secret formats or indirect prompt injection from untrusted text. Never opt in sources containing highly sensitive personal or regulated data if you do not want an AI agent querying them.

## Reporting a Vulnerability

Please report security issues privately to `support@boobyte.com` rather than opening a public issue. We aim to acknowledge reports within 48 hours.
