// Explicit default-deny consent & privacy policy engine for BooByte ThreadDrift.
// Zero sources are indexed and full MCP excerpts are disabled until the user explicitly opts in.

import fs from 'node:fs';
import path from 'node:path';
import { resolveDefaultDataDir } from './archive-store.mjs';
import { isUnsafePath } from './scrubber.mjs';

export const VALID_SOURCES = Object.freeze([
  'claude-code',
  'cursor',
  'opencode',
  'antigravity',
  'lmstudio',
  'chatgpt-export',
  'claude-export',
]);

export const VALID_MCP_ACCESS_MODES = Object.freeze([
  'disabled',    // MCP returns zero archive data (including threads_status)
  'titles-only', // MCP returns chapter titles, dates, turn ranges, filenames only (zero snippets/excerpts)
  'snippets',    // Default: MCP returns scrubbed short search snippets; threads_get_excerpt DENIED unless opted in
  'excerpts',    // Explicit opt-in: allows scrubbed threads_get_excerpt (still enforces ignore/exclude/OTP scrubbing)
]);

export const DEFAULT_EXCLUDE_MARKERS = Object.freeze([
  '#private',
  '#nodrift',
  '[private]',
  '[nodrift]',
]);

export function createDefaultPolicy() {
  return {
    schemaVersion: 1,
    consentGranted: false,
    // Default-deny: user must explicitly allow each source (e.g. threaddrift allow --source claude-code)
    allowedSources: [],
    // Optional project/workspace slug allowlist (empty = all non-excluded projects within allowed sources)
    includeProjects: [],
    // Case-insensitive substring blocklist for project/workspace paths or folder slugs
    excludeProjects: [],
    // Case-insensitive substring blocklist for thread titles or content
    excludeTitlePatterns: [...DEFAULT_EXCLUDE_MARKERS],
    // Session IDs permanently forgotten/blocked from indexing and recall
    ignoredSessions: [],
    // Separate MCP exposure ceiling (strictly independent of local CLI search)
    mcpAccess: 'snippets',
    // Prevent AI agents from triggering disk scans unless explicitly allowed
    mcpAllowSync: false,
    // Redact email addresses before indexing & in MCP outputs
    redactEmails: true,
    updatedAt: '',
  };
}

function normalizeStringList(arr, { lower = false } = {}) {
  if (!Array.isArray(arr)) return [];
  const seen = new Set();
  const out = [];
  for (const item of arr) {
    const clean = String(item || '').trim();
    if (!clean) continue;
    const key = lower ? clean.toLowerCase() : clean;
    if (!seen.has(key)) {
      seen.add(key);
      out.push(lower ? key : clean);
    }
  }
  return out;
}

export function sanitizePolicy(raw) {
  const base = createDefaultPolicy();
  if (!raw || typeof raw !== 'object') return base;

  const allowedSources = normalizeStringList(raw.allowedSources, { lower: true })
    .filter((s) => VALID_SOURCES.includes(s));

  const mcpAccess = VALID_MCP_ACCESS_MODES.includes(raw.mcpAccess) ? raw.mcpAccess : base.mcpAccess;

  const excludeTitlePatterns = normalizeStringList(
    Array.isArray(raw.excludeTitlePatterns) ? raw.excludeTitlePatterns : base.excludeTitlePatterns,
    { lower: true },
  );
  for (const tag of DEFAULT_EXCLUDE_MARKERS) {
    if (!excludeTitlePatterns.includes(tag)) excludeTitlePatterns.push(tag);
  }

  return {
    schemaVersion: 1,
    consentGranted: Boolean(raw.consentGranted && allowedSources.length > 0),
    allowedSources,
    includeProjects: normalizeStringList(raw.includeProjects, { lower: true }),
    excludeProjects: normalizeStringList(raw.excludeProjects, { lower: true }),
    excludeTitlePatterns,
    ignoredSessions: normalizeStringList(raw.ignoredSessions),
    mcpAccess,
    mcpAllowSync: Boolean(raw.mcpAllowSync),
    redactEmails: raw.redactEmails !== false,
    updatedAt: typeof raw.updatedAt === 'string' ? raw.updatedAt : '',
  };
}

export function getPolicyPath(dataDir = null) {
  const root = dataDir ? path.resolve(dataDir) : resolveDefaultDataDir();
  if (isUnsafePath(root)) throw new Error(`Refusing unsafe data directory: ${root}`);
  return path.join(root, 'policy.json');
}

export function createFailClosedPolicy() {
  return {
    ...createDefaultPolicy(),
    consentGranted: false,
    allowedSources: [],
    mcpAccess: 'disabled',
    mcpAllowSync: false,
    policyCorrupt: true,
  };
}

export function loadPolicy(dataDir = null) {
  const p = getPolicyPath(dataDir);
  let st;
  try {
    st = fs.lstatSync(p);
  } catch (err) {
    if (err?.code === 'ENOENT') return createDefaultPolicy();
    throw err;
  }
  if (st.isSymbolicLink()) {
    throw new Error(`Refusing symlinked policy.json: ${p}`);
  }
  try {
    return sanitizePolicy(JSON.parse(fs.readFileSync(p, 'utf8').replace(/^\uFEFF/, '')));
  } catch (err) {
    process.stderr.write(
      `[threaddrift] Warning: failed to parse ${p} (${err?.message || 'invalid JSON'}); failing closed (mcpAccess="disabled", zero sources allowed).\n`,
    );
    return createFailClosedPolicy();
  }
}

export function savePolicy(policy, dataDir = null) {
  const p = getPolicyPath(dataDir);
  const root = path.dirname(p);
  fs.mkdirSync(root, { recursive: true, mode: 0o700 });
  try {
    const existing = fs.lstatSync(p);
    if (existing.isSymbolicLink()) {
      throw new Error(`Refusing to overwrite symlinked policy.json: ${p}`);
    }
  } catch (err) {
    if (err?.code !== 'ENOENT') throw err;
  }
  const clean = sanitizePolicy({ ...policy, updatedAt: new Date().toISOString() });
  const tmpPath = `${p}.${process.pid}.${Date.now()}.tmp`;
  const payload = `${JSON.stringify(clean, null, 2)}\n`;
  try {
    fs.writeFileSync(tmpPath, payload, { encoding: 'utf8', mode: 0o600 });
    if (process.platform !== 'win32') {
      try {
        fs.chmodSync(root, 0o700);
        fs.chmodSync(tmpPath, 0o600);
      } catch {}
    }
    fs.renameSync(tmpPath, p);
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {}
    throw err;
  }
  return clean;
}

export function evaluateThreadPermission(thread, policy, { bypassSourceConsent = false } = {}) {
  if (!thread) return { allowed: false, reason: 'empty_thread' };
  const pol = sanitizePolicy(policy);

  if (!bypassSourceConsent && !pol.allowedSources.includes(thread.source)) {
    return { allowed: false, reason: `source_not_opted_in:${thread.source}` };
  }

  const threadKey = `${thread.source}:${thread.sessionId}`;
  if (pol.ignoredSessions.includes(thread.sessionId) || pol.ignoredSessions.includes(threadKey)) {
    return { allowed: false, reason: 'ignored_session' };
  }

  const projHaystack = `${thread.workspaceHint || ''} ${thread.sourcePath || ''}`.toLowerCase();
  if (pol.includeProjects.length > 0) {
    const matched = pol.includeProjects.some((inc) => projHaystack.includes(inc));
    if (!matched) return { allowed: false, reason: 'outside_include_projects' };
  }
  for (const ex of pol.excludeProjects) {
    if (ex && projHaystack.includes(ex)) {
      return { allowed: false, reason: `excluded_project:${ex}` };
    }
  }

  // Check built-in privacy tags (#private, #nodrift, [private], [nodrift]) across ALL turns (and stored text)
  const titleLower = String(thread.originalTitle || '').toLowerCase();
  const firstPromptLower = String(thread.turns?.[0]?.userText || '').slice(0, 400).toLowerCase();
  const titlePlusOpening = `${titleLower}\n${firstPromptLower}`;

  for (const pat of pol.excludeTitlePatterns) {
    if (pat && titlePlusOpening.includes(pat)) {
      return { allowed: false, reason: `excluded_pattern:${pat}` };
    }
  }

  // Scan ALL turns (or stored fullText if passed from archive DB) for built-in privacy opt-out markers
  // and custom excludeTitlePatterns so preview, sync, and purgeExcludedByPolicy stay consistent.
  if (Array.isArray(thread.turns) && thread.turns.length > 0) {
    for (const t of thread.turns) {
      const turnLow = `${t.userText || ''}\n${t.assistantText || ''}`.toLowerCase();
      for (const pat of pol.excludeTitlePatterns) {
        if (pat && turnLow.includes(pat)) {
          return {
            allowed: false,
            reason: DEFAULT_EXCLUDE_MARKERS.includes(pat) ? `excluded_marker:${pat}` : `excluded_pattern:${pat}`,
          };
        }
      }
    }
  }
  if (typeof thread.storedText === 'string' && thread.storedText) {
    const sLow = thread.storedText.toLowerCase();
    for (const pat of pol.excludeTitlePatterns) {
      if (pat && sLow.includes(pat)) {
        return { allowed: false, reason: `excluded_pattern:${pat}` };
      }
    }
  }

  return { allowed: true, reason: 'ok' };
}
