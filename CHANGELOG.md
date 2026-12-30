# Changelog

## 1.0.0 - 2026-12-30

- Initial release of BooByte ThreadDrift (`threaddrift`), zero runtime npm dependencies (`dependencies: {}`), powered by Node.js 22.13+ built-in `node:sqlite` FTS5.
- Strictly read-only parsers for Claude Code (`.jsonl`), Cursor IDE (`state.vscdb` with WAL shadow-copy fallback), OpenCode (`v1` and `v2.5.1` `session_v2`), Antigravity (`transcript.jsonl`), LM Studio (`.json`), and ChatGPT/Claude `conversations.json` exports (with ChatGPT backward DAG traversal).
- 2-Tier topic-drift auto-chaptering engine (Tier-1 hybrid TextTiling + file-path Jaccard + session time-gap in milliseconds; optional Tier-2 localhost LLM title polish).
- Explicit default-deny consent & privacy guardrails (`policy.json`, `preview`, `allow`, `revoke`, `forget`, `#private`/`#nodrift`, `--exclude-project`, `--exclude-title`, separate `mcpAccess` ceiling, and `mcpAllowSync: false` default).
- Mandatory `OTP_LEAK_COUNT=0` pre-index and pre-MCP secret/OTP/verify-link scrubber (including `G-XXXXXX` and `3-3` split codes).
- Zero-dependency read-only stdio MCP server exposing 4 tools (`threads_search`, `threads_chapters`, `threads_get_excerpt`, `threads_status`) and Official MCP Registry `server.json` (`io.github.BooByteStudio/threaddrift`).
