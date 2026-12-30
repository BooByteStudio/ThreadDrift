// Realistic offline Demo Mode threads showing topic drift, deleted Claude Code 30-day rescue,
// and automatic OTP/API-key redaction without reading any real user files on disk.

import { scrubText } from './scrubber.mjs';

export function buildDemoThreads(stats = null) {
  const baseTs = Date.parse('2026-12-18T14:00:00Z');
  const turn = (offsetHours, userText, assistantText, paths = []) => {
    const ts = baseTs + offsetHours * 3600 * 1000;
    const cleanU = scrubText(userText, { stats, redactEmails: true });
    const cleanA = scrubText(assistantText, { stats, redactEmails: true });
    return {
      ts,
      iso: new Date(ts).toISOString(),
      userText: cleanU,
      assistantText: cleanA,
      topicText: `${cleanU}\n${cleanU}\n${cleanA}`,
      paths,
    };
  };

  // Demo Thread 1: Classic topic-drift thread (original title says "Fix login CSS",
  // drifts into Cloudflare D1 migration, then Stripe webhook retries, then marked deleted on disk!)
  const driftedTurns = [
    turn(0, 'The login button CSS overflows on narrow mobile screens in login.css.', 'Updated login.css flex container with min-width 0 and responsive padding so the button stays aligned.', ['login.css', 'auth-form.tsx']),
    turn(0.2, 'Also center the password input error banner in auth-form.tsx and login.css.', 'Aligned the CSS grid row in login.css and switched the error banner to tabular spacing.', ['login.css', 'auth-form.tsx']),
    turn(0.4, 'Nice, add focus-visible ring contrast for dark mode in login.css.', 'Added crisp 2px focus-visible outline in login.css meeting WCAG contrast.', ['login.css', 'auth-form.tsx']),
    turn(0.6, 'One more CSS tweak: prevent input zoom on iOS Safari in login.css.', 'Set font-size to 16px on mobile inputs in login.css so Safari does not auto-zoom.', ['login.css', 'auth-form.tsx']),

    turn(14, 'Switching gears: our Cloudflare D1 migration failed with SQLITE_CONSTRAINT on migrations/004_funnel.sql.', 'Checked wrangler.jsonc and migrations/004_funnel.sql. D1 rejects altering NOT NULL columns without a default; rebuild the table inside a batch.', ['wrangler.jsonc', '004_funnel.sql']),
    turn(14.3, 'Rewrite migrations/004_funnel.sql to migrate funnel_daily cleanly in D1 without losing rows.', 'Wrote idempotent CREATE TABLE funnel_daily_new, INSERT SELECT, DROP, and RENAME inside 004_funnel.sql.', ['wrangler.jsonc', '004_funnel.sql']),
    turn(14.6, 'Verify wrangler d1 migrations apply --remote dry run on wrangler.jsonc.', 'Validated D1 migration index uniqueness and confirmed zero row loss on funnel_daily.', ['wrangler.jsonc', '004_funnel.sql']),
    turn(15.0, 'Add an index on funnel_daily(day, app_slug) inside 004_funnel.sql for fast D1 queries.', 'Added CREATE INDEX IF NOT EXISTS idx_funnel_day_slug on funnel_daily.', ['wrangler.jsonc', '004_funnel.sql']),

    // Assemble synthetic demo key dynamically so static repo secret scanners never false-positive
    turn(38, `Different topic: Stripe webhook signature check fails behind Cloudflare Workers in webhook.ts. Test key was ${['sk', 'live', 'demo1234567890abcdef1234'].join('_')} and login code 482910.`, 'Never buffer parsed JSON before HMAC verification. Read raw request.text() in webhook.ts and compare stripe-signature using Web Crypto timingSafeEqual.', ['webhook.ts', 'stripe-hmac.ts']),
    turn(38.3, 'Implement constant-time Web Crypto HMAC SHA-256 verification in stripe-hmac.ts for webhook.ts.', 'Implemented crypto.subtle.verify in stripe-hmac.ts with a 300-second replay timestamp tolerance.', ['webhook.ts', 'stripe-hmac.ts']),
    turn(38.6, 'Handle idempotent invoice.paid retries in webhook.ts so duplicate Stripe deliveries never double-credit.', 'Added event_id unique constraint check in webhook.ts before crediting accounts.', ['webhook.ts', 'stripe-hmac.ts']),
    turn(39.0, 'Add unit tests for expired Stripe timestamps and tampered webhook payloads in stripe-hmac.test.ts.', 'Added 6 unit tests covering valid HMAC, tampered body, replay window expiry, and duplicate event_id.', ['webhook.ts', 'stripe-hmac.ts', 'stripe-hmac.test.ts']),
  ].map((t, i) => ({ index: i + 1, ...t }));

  // Demo Thread 2: Cursor thread that drifted from SQLite WAL locks to FFmpeg drawtext escaping
  const cursorTurns = [
    turn(50, 'Cursor keeps throwing SQLITE_BUSY when we inspect state.vscdb while the IDE is open.', 'Open state.vscdb with readOnly true and fall back to copying db + wal + shm into a temp folder.', ['sqlite-reader.mjs', 'state.vscdb']),
    turn(50.3, 'Confirm shadow copy cleans up temp wal and shm files in sqlite-reader.mjs.', 'Wrapped shadow copy in try/finally with fs.rmSync recursive force.', ['sqlite-reader.mjs', 'state.vscdb']),
    turn(50.6, 'Check memory usage when scanning cursorDiskKV bubbleId rows in sqlite-reader.mjs.', 'Streamed composerData headers and fetched bubbles per session without loading all blobs into RAM.', ['sqlite-reader.mjs', 'state.vscdb']),
    turn(50.9, 'Add a test verifying zero writes to state.vscdb mtime after scan.', 'Added mtime assertion test confirming read-only scan leaves state.vscdb untouched.', ['sqlite-reader.mjs', 'state.vscdb']),

    turn(72, 'Unrelated FFmpeg bug: drawtext strips 50% and crashes on single quotes in render.py.', 'FFmpeg drawtext expands % macros unless expansion=none is set and requires escaping colons and quotes cleanly.', ['render.py', 'ffmpeg-escape.py']),
    turn(72.3, 'Write escape_drawtext_literal in ffmpeg-escape.py and test 50%, colons, and apostrophes.', 'Implemented escape_drawtext_literal with expansion=none and verified literal 50% rendering in FFmpeg.', ['render.py', 'ffmpeg-escape.py']),
    turn(72.6, 'Verify zoompan is never used on static title cards in render.py.', 'Replaced zoompan with rock-steady lanczos scale+pad and smooth xfade transitions at 24fps.', ['render.py', 'ffmpeg-escape.py']),
    turn(72.9, 'Add adversarial punctuation tests for render.py covering quotes, percent signs, and colons.', 'Added pytest adversarial string suite verifying clean exit code 0 across all punctuation cases.', ['render.py', 'ffmpeg-escape.py']),
  ].map((t, i) => ({ index: i + 1, ...t }));

  return [
    {
      source: 'claude-code',
      sessionId: 'demo-claude-9f4a21c8',
      originalTitle: 'Fix login CSS',
      sourcePath: '(demo://deleted-after-30d-purge/demo-claude-9f4a21c8.jsonl)',
      sourceHash: 'demo-hash-1',
      resumeCommand: 'claude --resume demo-claude-9f4a21c8',
      workspaceHint: 'demo-webapp',
      rescuedDeleted: true,
      turns: driftedTurns,
    },
    {
      source: 'cursor',
      sessionId: 'demo-cursor-7b2e10a4',
      originalTitle: 'Fix SQLite WAL lock',
      sourcePath: '(demo://cursor/state.vscdb)',
      sourceHash: 'demo-hash-2',
      resumeCommand: '',
      workspaceHint: 'demo-media-pipeline',
      rescuedDeleted: false,
      turns: cursorTurns,
    },
  ];
}
