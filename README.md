# BooByte ThreadDrift

[![CI](https://github.com/BooByteStudio/ThreadDrift/actions/workflows/ci.yml/badge.svg)](https://github.com/BooByteStudio/ThreadDrift/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-FF4F17.svg)](./LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-22E58A.svg)](./package.json)
[![MCP Security Grade A+](https://boobyte.com/badge/mcp-audit/BooByteStudio/ThreadDrift.svg)](https://boobyte.com/mcp-audit?repo=BooByteStudio%2FThreadDrift)
[![BooByte ThreadDrift MCP server - quality and maintenance score on Glama](https://glama.ai/mcp/servers/BooByteStudio/ThreadDrift/badges/score.svg)](https://glama.ai/mcp/servers/BooByteStudio/ThreadDrift)

<a href="https://boobyte.com/card">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://boobyte.com/card/BooByteStudio/ThreadDrift.svg?theme=signal-oled&npm=threaddrift">
    <source media="(prefers-color-scheme: light)" srcset="https://boobyte.com/card/BooByteStudio/ThreadDrift.svg?theme=daylight-paper&npm=threaddrift">
    <img alt="BooByte ThreadDrift Live Telemetry Card" src="https://boobyte.com/card/BooByteStudio/ThreadDrift.svg?theme=signal-oled&npm=threaddrift">
  </picture>
</a>

**Zero-dependency local AI thread archiver, topic-drift auto-chaptering engine, and privacy-first OTP-safe MCP server.**

![BooByte ThreadDrift Live Demo](https://raw.githubusercontent.com/BooByteStudio/ThreadDrift/main/docs/demo.gif)

You start a Claude Code or Cursor thread titled `"Fix login CSS"`. Forty turns later you drifted into a Cloudflare D1 migration and Stripe HMAC verification. Two weeks later you cannot find any of it, or Claude Code's 30-day auto-purge silently deleted the transcript.

ThreadDrift solves this with **zero dashboard to maintain**, **zero cloud uploads**, **zero external npm dependencies** (`dependencies: {}`, powered by Node.js 22.13+ built-in `node:sqlite` FTS5), and **strict default-deny privacy guardrails**:

- **Zero silent disk scanning (Explicit Opt-In):** Reads zero user chat directories until you explicitly run `threaddrift allow --source <name>`.
- **Dry-run preview before indexing:** Run `threaddrift preview` to inspect thread titles and block sensitive chats before writing a single byte.
- **Zero-LLM topic-drift chaptering (`< 50 ms`):** Splits long multi-topic chats into searchable chapters using hybrid TextTiling (TF-IDF cosine + touched-file Jaccard + session time gaps).
- **30-day deleted-thread rescue:** Keeps archived chapters searchable even after Claude Code or Cursor deletes or purges the original log.
- **4 layers of private-chat exclusion + MCP ceilings:** `#private` / `#nodrift` tags, `--exclude-project`, `--exclude-title`, `threaddrift forget <session-id>`, and a separate `mcpAccess` permission gate (`titles-only`, `snippets` default, `excerpts` explicit opt-in).
- **Mandatory `OTP_LEAK_COUNT=0` pre-index scrubbing:** Redacts API keys (`sk_live_`, `ghp_`, `github_pat_`, `sk-ant-`, `AIza`, `AKIA`), OAuth Bearer tokens, PEM private keys, magic/verify links, `G-XXXXXX` / 4-to-8-digit OTP codes, and emails before entering SQLite FTS5 or MCP responses.

---

## Why Local SQLite FTS5 BM25 Beats Re-Feeding 200k-Token Chat Logs

| Approach | Context Tokens Burned | Recall Latency | Cost per Lookup (Frontier API) | Survives 30-Day IDE Auto-Purge? | Secret & OTP Leak Protection |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Re-feeding raw 200k-token `.jsonl` transcript** | `~200,000` tokens (pollutes active context window) | `8,000 - 25,000 ms` | `$0.60 - $1.60` per turn | No (gone once Claude Code / IDE purges) | None (re-injects old API keys & 2FA codes) |
| **Hosted Cloud Vector / Memory SaaS** | `~1,500 - 4,000` tokens | `350 - 1,200 ms` | `$20+/mo` + cloud data egress | Vendor-dependent | Cloud third-party stores your prompts |
| **ThreadDrift (`node:sqlite` FTS5 BM25 + TextTiling)** | **`~150 - 400` tokens** (exact drifted chapter only) | **`< 5 ms` locally** | **`$0.00`** (`0` LLM calls, `0` npm deps) | **Yes** (`[RESCUED]` local archive) | **Pre-index + pre-MCP `OTP_LEAK_COUNT=0` scrub** |

---

## 2-Minute Plain-English Video Walkthrough

[![Watch BooByte ThreadDrift 2-Minute Plain-English How-To](https://i.ytimg.com/vi/l1xi_bwQU-s/maxresdefault.jpg)](https://youtu.be/l1xi_bwQU-s)

Watch on YouTube: [Never Lose an AI Coding Chat Again: BooByte ThreadDrift How-To (Rescue 30-Day Logs + 5ms MCP)](https://youtu.be/l1xi_bwQU-s)

- **Step 01:** Run `npx -y threaddrift --demo` (zero files read on your PC, zero external npm packages).
- **Step 02:** Dry-run `preview` (0 bytes written), exclude private sessions with `forget` or `#private`, opt in with `allow` + `sync`, and search drifted chapters in under 5 ms.
- **Step 03:** Automatic pre-index and pre-MCP redaction of API keys, passwords, `wss://` tokens, magic links, and 2FA OTP codes (`OTP_LEAK_COUNT=0`).
- **Step 04:** Drop 4 lines of JSON into Claude Code, Cursor, or OpenCode (`A+ 100/100` on [boobyte.com/mcp-audit](https://boobyte.com/mcp-audit), `#1` on Glama).

---

## Try Instantly in Offline Demo Mode (Zero Files Read)

Requires **Node.js 22.13+** (`0` npm packages installed):

```bash
# Instant in-memory demo (0 files read on your PC, 0 external packages)
npx -y threaddrift --demo

# Zero-risk read-only environment & FTS5 diagnostic check (0 bytes written)
npx -y threaddrift doctor
```

Demo mode builds an in-memory archive of sample drifted threads (including a simulated deleted 30-day Claude Code thread and automatic secret redaction) and runs sub-2ms FTS5 recall queries without reading a single file on your machine.

---

## Supported Local AI Tools (100% Read-Only Source Access)

| Source | Flag Name | Local Storage Read (Strictly `mode=ro`) |
| :--- | :--- | :--- |
| **Claude Code** | `claude-code` | `~/.claude/projects/**/*.jsonl` (emits `claude --resume <id>`) |
| **Cursor IDE** | `cursor` | `state.vscdb` (`cursorDiskKV` `composerData:*` + `bubbleId:*`, with WAL shadow-copy fallback) |
| **OpenCode** | `opencode` | `opencode.db` (supports both v2.5.1 `session_v2` and v1 `session`, plus `--opencode-db <path>`) |
| **Antigravity** | `antigravity` | `~/.gemini/antigravity/brain/*/.system_generated/logs/transcript.jsonl` |
| **LM Studio** | `lmstudio` | `~/.lmstudio/conversations/**/*.json` |
| **ChatGPT & Claude Exports** | `--import <file>` | `conversations.json` (true ChatGPT backward DAG walk from `current_node` + Claude `chat_messages`) |

---

## Explicit Opt-In Workflow (Privacy Guardrails First)

ThreadDrift enforces a **default-deny** policy stored in `~/.threaddrift/policy.json` (`0600` on macOS/Linux). Nothing is indexed until you grant explicit scope:

```bash
# 1. Dry-run preview: see titles and allow/skip verdicts with ZERO bytes written
npx -y threaddrift preview --source claude-code

# 2. Exclude any private projects, keywords, or specific sessions BEFORE syncing
npx -y threaddrift policy --exclude-project client-nda --exclude-title tax --exclude-title medical
npx -y threaddrift forget <session-id>

# 3. Explicitly opt in only the tool(s) you want archived
npx -y threaddrift allow --source claude-code

# 4. Run passive read-only incremental sync
npx -y threaddrift sync

# 5. Search across drifted chapters and rescued 30-day threads in < 5 ms
npx -y threaddrift search "cloudflare d1 migration"
npx -y threaddrift chapters <session-id>
npx -y threaddrift excerpt <session-id> 2
```

Revoke a source anytime (immediately purges that source's archived threads from `archive.db`):

```bash
npx -y threaddrift revoke --source claude-code
```

Any thread containing `#private`, `#nodrift`, `[private]`, or `[nodrift]` in any turn is automatically skipped at parse time.

---

## Connect as a Read-Only MCP Server (Separate Agent Permission Ceiling)

CLI search and AI-agent MCP access are governed separately in `policy.json`:

- `disabled`: MCP returns zero archive data.
- `titles-only`: MCP returns chapter titles, dates, turn ranges, and touched filenames only (zero chat text or snippets).
- `snippets` **(default)**: MCP returns short scrubbed search snippets; `threads_get_excerpt` is **DENIED** until you explicitly opt in.
- `excerpts` *(explicit opt-in)*: Allows scrubbed chapter excerpts (`npx -y threaddrift policy --mcp-access excerpts`).
- `mcpAllowSync: false` **(default)**: AI agents cannot trigger disk scans unless you explicitly run `npx -y threaddrift policy --allow-mcp-sync`.

Drop this block into **Claude Code**, **Cursor**, **OpenCode**, **Antigravity**, or **LM Studio**:

```json
{
  "mcpServers": {
    "threaddrift": {
      "command": "npx",
      "args": ["-y", "threaddrift", "--mcp"]
    }
  }
}
```

### 4 Read-Only MCP Tools

| Tool | Purpose |
| :--- | :--- |
| `threads_search` | Sub-5ms SQLite FTS5 BM25 search across opted-in archived chapters (respects `mcpAccess` and `ignoredSessions`) |
| `threads_chapters` | List auto-detected topic-drift chapters, turn ranges, dates, and touched files for a thread |
| `threads_get_excerpt` | Read scrubbed turns from one chapter (denied by default unless `mcpAccess="excerpts"`) |
| `threads_status` | Show active privacy policy, opted-in sources, thread/chapter totals, rescued deleted threads, and scrub totals |

---

## Optional Tier-2 Local LLM Chapter Title Polish

Tier-1 chaptering runs in milliseconds with zero LLM calls. If you already run Ollama, LM Studio, or another local OpenAI-compatible server on `127.0.0.1`, you can optionally polish chapter titles locally (non-loopback URLs are refused by default):

```bash
npx -y threaddrift sync --llm-url http://127.0.0.1:11434/v1 --llm-model qwen3
```

---

## Honest Trade-Offs

- Requires **Node.js 22.13+** so unflagged `node:sqlite` + `FTS5` work with zero external packages or C++ native builds.
- Local SQLite FTS5 archive (`~/.threaddrift/archive.db`) is unencrypted plaintext on disk (`0600` POSIX permissions on macOS/Linux; standard Windows user-profile NTFS permissions on Windows, same boundary as `~/.claude/` and Cursor `state.vscdb`), with sensitive tokens/OTPs scrubbed before write and `secure_delete + VACUUM` run on `forget`/`revoke`.
- Project filters (`--exclude-project` / `--include-project`) match against workspace cwd on Claude Code and against `sourcePath` on tools that do not store per-thread cwd metadata (Cursor, OpenCode, Antigravity, LM Studio).
- Regex secret scrubbing is defense-in-depth, not a formal proof against arbitrary novel secret formats or indirect prompt injection. Keep `mcpAccess` on `titles-only` or `snippets` if you connect untrusted agents.

## Contributing: Coding-Agent Log Adapters Wanted

Want ThreadDrift to rescue and auto-chapter transcripts from **Aider**, **Cline**, **Roo Code**, **Zed**, **Windsurf**, **Goose**, or **Continue.dev**?

Read [CONTRIBUTING.md](./CONTRIBUTING.md) (*"How to Fork & Add a Coding-Agent Log Adapter"*) to add a strictly read-only, `OTP_LEAK_COUNT=0` log parser in ~40 lines and run `node --test ./test/threaddrift.test.mjs` locally with zero setup.

## Support & Optional Pro Roadmap

The `threaddrift` CLI and 4-tool read-only MCP server are **MIT-licensed and free forever** (zero telemetry, zero feature-gating).

- If ThreadDrift rescued a deleted thread or saved your afternoon, you can support solo development here: [boobyte.com/donate](https://boobyte.com/donate)
- **Optional Local Pro Companion (Interest Check, Zero Subscription):** We are validating demand for a one-time native desktop companion (`$19` early-adopter / `$29` standard, zero monthly fee) adding an instant `Alt+Space` Spotlight HUD, silent background 30-day watcher, SQLCipher/DPAPI at-rest encryption, local semantic vector search, and 1-click Obsidian Markdown export. Open a GitHub Discussion/Issue or email `support@boobyte.com` if you want early access.

Built by **BOOBYTE LLC** ([boobyte.com/mcp](https://boobyte.com/mcp)) - MIT Licensed.
