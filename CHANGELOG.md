# Changelog

## [Unreleased]

- Added 30-case adversarial parser & redaction fuzz suite covering 45-level nested JSONL, 512 KB single-line records, interleaved binary/NUL/control bytes, double-percent-encoded tokens/JWTs/magic links, HTML-entity & soft-hyphen/bidi/6-box OTPs, and symlink/traversal/ADS/UNC/DOS-device path refusals.
- Extended `isUnsafePath()` to reject relative `..` and percent-encoded `%2e%2e` traversal segments, and added double-encoded JWT/token/verify-link plus HTML-entity & 6-box spaced OTP scrubbing in `src/scrubber.mjs`.
- Added "Why Local SQLite FTS5 BM25 Beats Re-Feeding 200k-Token Chat Logs" comparison table to `README.md` and quickstart summary to `--help`.
- Added `threaddrift doctor` / `threaddrift --doctor` (`--json` supported): zero-risk read-only diagnostic check verifying Node.js `>=22.13.0`, in-memory `node:sqlite` FTS5 BM25, `OTP_LEAK_COUNT=0` scrubber canary redaction, `policy.json` consent ceiling, `archive.db` read-only `PRAGMA quick_check` integrity, local source discovery, and 4-tool read-only MCP contract (writes `0` bytes to disk).
- Hardened malformed-JSONL, UTF-8 BOM, NUL-byte, truncated-line, and `null`/primitive JSON record resilience across `parseClaudeCodeFile`, `parseAntigravityFile`, `parseOpenCodeDb`, `parseCursorDb`, `parseLmStudioFile`, and `parseExportConversationsFile`.
- Added `CONTRIBUTING.md` (*"How to Fork & Add a Coding-Agent Log Adapter"* for Aider, Cline, Roo Code, Zed, Windsurf, Goose, and Continue.dev), `.github/ISSUE_TEMPLATE/`, and `.github/PULL_REQUEST_TEMPLATE.md`.

## [1.0.1] - 2026-12-30

- Fixed MCP `threads_search` query pre-scrub bug (`scrubText()` returns a string, not `{ text }`) so search returns ranked hits again while scrubbing secret queries before FTS5 execution.
- Added Meta Graph/Page access token (`EAA...`) scrubbing and extended URL credential/token redaction to cover `wss?://`, `rediss?://`, and `amqps?://` plus combo URLs containing userinfo, query tokens, and fragment tokens (ordered `verify_link` before `url_userinfo`).
- Fixed SQLite FTS5 `bm25()` column weight alignment (8 weights including the 2 leading `UNINDEXED` columns) so `chapter_title` outranks `original_title` and `source`.
- Aligned `policy.mjs` `evaluateThreadPermission()` with `purgeExcludedByPolicy()` so custom `--exclude-title` patterns are enforced across all turns during `preview` and `sync`, preventing index-then-purge thrashing.
- Guarded MCP `threads_status({ sync: true })` so unconsented default-deny state never creates an empty `archive.db`.
- Updated `README.md` live demo GIF to the verified raw GitHub URL so npmjs.com and GitHub both render it cleanly, and aligned private-tag documentation with any-turn enforcement.

## 1.0.0 - 2026-12-30

- Initial release of BooByte ThreadDrift (`threaddrift`), zero runtime npm dependencies (`dependencies: {}`), powered by Node.js 22.13+ built-in `node:sqlite` FTS5.
- Strictly read-only parsers for Claude Code (`.jsonl`), Cursor IDE (`state.vscdb` with WAL shadow-copy fallback), OpenCode (`v1` and `v2.5.1` `session_v2`), Antigravity (`transcript.jsonl`), LM Studio (`.json`), and ChatGPT/Claude `conversations.json` exports (with ChatGPT backward DAG traversal).
- 2-Tier topic-drift auto-chaptering engine (Tier-1 hybrid TextTiling + file-path Jaccard + session time-gap in milliseconds; optional Tier-2 localhost LLM title polish).
- Explicit default-deny consent & privacy guardrails (`policy.json`, `preview`, `allow`, `revoke`, `forget`, `#private`/`#nodrift`, `--exclude-project`, `--exclude-title`, separate `mcpAccess` ceiling, and `mcpAllowSync: false` default).
- Mandatory `OTP_LEAK_COUNT=0` pre-index and pre-MCP secret/OTP/verify-link scrubber (including `G-XXXXXX` and `3-3` split codes).
- Zero-dependency read-only stdio MCP server exposing 4 tools (`threads_search`, `threads_chapters`, `threads_get_excerpt`, `threads_status`) and Official MCP Registry `server.json` (`io.github.BooByteStudio/threaddrift`).
