## Summary
<!-- Describe the parser improvement, bug fix, or adapter added in this PR. -->

## Verification Checklist
- [ ] `node --test ./test/threaddrift.test.mjs` passes 100%
- [ ] Zero external dependencies (`"dependencies": {}`)
- [ ] Source parsers remain 100% read-only (`mtimeMs` unchanged, `{ readOnly: true }` for SQLite)
- [ ] Pre-index `scrubText()` (`OTP_LEAK_COUNT=0`) and default-deny privacy gates preserved
- [ ] Exact 4 read-only MCP tools preserved (`threads_search`, `threads_chapters`, `threads_get_excerpt`, `threads_status`)
- [ ] Zero em/en dashes (`U+2014` / `U+2013`), zero raw secret literals, and LF (`\n`) line endings on `bin/threaddrift.mjs`
