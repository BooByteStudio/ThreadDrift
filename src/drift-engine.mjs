// Zero-dependency 2-Tier Topic-Drift Auto-Chaptering Engine.
// Tier 1 (< 10 ms/thread, 0 LLM, 0 GPU): Hybrid Hearst TextTiling (TF-IDF cosine + touched-file Jaccard + session time-gap).
// Tier 2 (optional, loopback-only by default): Short local OpenAI-compatible LLM chapter title polisher.

import { performance } from 'node:perf_hooks';
import { stripPlatformBoilerplate } from './scrubber.mjs';

const STOPWORDS = new Set([
  'the','and','for','that','this','with','from','have','your','you','are','was','were','will','would','could','should',
  'can','cant','dont','doesnt','didnt','not','but','all','any','our','out','about','into','over','after','before','then',
  'than','them','they','their','there','here','when','where','what','which','who','how','why','also','just','only','more',
  'most','some','such','very','really','actually','like','make','made','using','used','use','need','want','lets','let',
  'good','great','nice','look','looks','see','check','test','run','running','done','now','still','back','right','well',
  'yes','yeah','okay','sure','please','thanks','thank','hello','hey','file','files','line','lines','code','path','data',
  'true','false','null','undefined','const','return','function','async','await','import','export','string','number',
  'object','array','error','warning','info','output','command','script','tool','tools','step','steps','next','first',
  'second','last','new','old','current','update','updated','fix','fixed','add','added','change','changed','work','works',
  'working','issue','issues','one','two','three','get','set','put','try','trying','keep','going','start','stop','open',
  'read','write','edit','list','show','find','give','take','know','think','said','say','tell','ask','been','being','has',
  'had','did','does','doing','having','much','many','same','other','each','every','both','between','through','during',
  'without','within','across','under','above','below','around','while','since','until','because','though','although',
  'maybe','probably','pretty','thing','things','stuff','something','anything','everything','nothing','someone','anyone',
  'user','assistant','model','system','message','messages','content','status','result','results','summary','report',
  'verified','verify','pass','passed','clean','ready','live','local','default','mode','config','settings','option',
  'options','value','values','name','type','time','date','json','text','http','https','localhost','127','com','redacted',
  'redacted_email','redacted_otp','redacted_secret','redacted_bearer','redacted_auth_link',
  'switching','gears','unrelated','different','topic','topics','another','question','quick','help','problem','bug','bugs',
  'also','more','tweak','nice','button','narrow','screens','check','checked','added','updated','wrote','confirmed',
]);

export function tokenize(text) {
  const cleaned = stripPlatformBoilerplate(text)
    .replace(/\[REDACTED_[A-Z_]+\]/g, ' ')
    .replace(/```[\s\S]*?```/g, ' ')
    .replace(/https?:\/\/\S+/g, ' ')
    .replace(/[^A-Za-z0-9_\-'. ]+/g, ' ')
    .toLowerCase();

  const raw = cleaned.split(/\s+/).filter(Boolean);
  const tokens = [];
  for (const w of raw) {
    const t = w.replace(/^['\-_.]+|['\-_.]+$/g, '');
    if (t.length < 3 || t.length > 36) continue;
    if (/^\d+$/.test(t)) continue;
    if (STOPWORDS.has(t)) continue;
    tokens.push(t);
  }
  return tokens;
}

function buildTfIdf(turns) {
  const N = turns.length;
  const df = new Map();
  const termCounts = turns.map((t) => {
    const toks = tokenize(t.topicText || `${t.userText}\n${t.assistantText}`);
    const tf = new Map();
    for (const tok of toks) tf.set(tok, (tf.get(tok) || 0) + 1);
    for (const tok of tf.keys()) df.set(tok, (df.get(tok) || 0) + 1);
    return tf;
  });

  const idf = new Map();
  for (const [tok, count] of df.entries()) {
    const ratio = count / Math.max(1, N);
    if (ratio > 0.55) {
      idf.set(tok, 0.15);
    } else {
      idf.set(tok, Math.log((N + 1) / (count + 1)) + 1.0);
    }
  }
  return { termCounts, idf };
}

function sumWindowVec(termCounts, idf, start, end) {
  const vec = new Map();
  for (let i = start; i < end; i += 1) {
    for (const [tok, c] of termCounts[i].entries()) {
      const w = (1 + Math.log(c)) * (idf.get(tok) || 1);
      vec.set(tok, (vec.get(tok) || 0) + w);
    }
  }
  return vec;
}

function cosineSim(a, b) {
  let dot = 0;
  let normA = 0;
  let normB = 0;
  for (const v of a.values()) normA += v * v;
  for (const v of b.values()) normB += v * v;
  if (normA === 0 || normB === 0) return 0;
  const [small, big] = a.size <= b.size ? [a, b] : [b, a];
  for (const [k, v] of small.entries()) {
    const bv = big.get(k);
    if (bv) dot += v * bv;
  }
  return dot / (Math.sqrt(normA) * Math.sqrt(normB));
}

function jaccardPaths(turns, lStart, lEnd, rStart, rEnd) {
  const a = new Set();
  const b = new Set();
  for (let i = lStart; i < lEnd; i += 1) for (const p of (turns[i].paths || [])) a.add(p);
  for (let i = rStart; i < rEnd; i += 1) for (const p of (turns[i].paths || [])) b.add(p);
  if (a.size === 0 || b.size === 0) return null;
  let inter = 0;
  for (const x of a) if (b.has(x)) inter += 1;
  return inter / (a.size + b.size - inter);
}

function titleCasePhrase(phrase) {
  return phrase
    .split(' ')
    .map((w) => (w.length <= 3 && /^[a-z0-9]+$/.test(w) && /^(css|sql|api|mcp|jwt|ssh|dns|tls|ssl|otp|d1|r2|ui|ux|cli|ai|llm|gpu|cpu|vram|ram|url|pat|pr)$/i.test(w)
      ? w.toUpperCase()
      : w.replace(/^[a-z]/, (c) => c.toUpperCase())))
    .join(' ');
}

export function segmentThreadIntoChapters(thread, options = {}) {
  const t0 = performance.now();
  const turns = Array.isArray(thread?.turns) ? thread.turns : [];
  const N = turns.length;

  if (N === 0) {
    return { segmentMs: performance.now() - t0, chapters: [] };
  }

  const maxChapters = Number(options.maxChapters || 16);
  const { termCounts, idf } = buildTfIdf(turns);

  let cuts = [];
  if (N >= 6) {
    const W = Math.min(5, Math.max(2, Math.floor(N / 20)));
    const minChapterTurns = Math.max(3, Math.min(12, Math.floor(N / 16)));

    const rawSim = new Array(N).fill(1);
    for (let i = W; i <= N - W; i += 1) {
      const lv = sumWindowVec(termCounts, idf, i - W, i);
      const rv = sumWindowVec(termCounts, idf, i, i + W);
      const lex = cosineSim(lv, rv);
      const pSim = jaccardPaths(turns, i - W, i, i, i + W);
      let s = pSim === null ? lex : (0.72 * lex + 0.28 * pSim);
      const dtHours = (turns[i].ts && turns[i - 1].ts) ? (turns[i].ts - turns[i - 1].ts) / 3600000 : 0;
      if (dtHours >= 8 && lex < 0.22) s *= 0.65;
      rawSim[i] = s;
    }

    const sim = rawSim.slice();
    for (let i = W + 1; i < N - W; i += 1) {
      sim[i] = (rawSim[i - 1] + rawSim[i] + rawSim[i + 1]) / 3;
    }

    const depth = new Array(N).fill(0);
    const validDepths = [];
    for (let i = W; i <= N - W; i += 1) {
      let lp = sim[i];
      for (let j = i - 1; j >= W; j -= 1) {
        if (sim[j] >= lp) lp = sim[j];
        else break;
      }
      let rp = sim[i];
      for (let j = i + 1; j <= N - W; j += 1) {
        if (sim[j] >= rp) rp = sim[j];
        else break;
      }
      const d = (lp - sim[i]) + (rp - sim[i]);
      depth[i] = d;
      if (d > 0) validDepths.push(d);
    }

    const mean = validDepths.reduce((acc, x) => acc + x, 0) / Math.max(1, validDepths.length);
    const variance = validDepths.reduce((acc, x) => acc + (x - mean) ** 2, 0) / Math.max(1, validDepths.length);
    const std = Math.sqrt(variance);
    const threshold = Math.max(0.08, mean + 0.5 * std);

    const candidates = [];
    for (let i = W; i <= N - W; i += 1) {
      const leftD = i > W ? depth[i - 1] : 0;
      const rightD = i < N - W ? depth[i + 1] : 0;
      const isPeak = depth[i] >= leftD && depth[i] >= rightD;
      const dtHours = (turns[i].ts && turns[i - 1].ts) ? (turns[i].ts - turns[i - 1].ts) / 3600000 : 0;
      if ((isPeak && depth[i] >= threshold) || (dtHours >= 18 && sim[i] < 0.16) || (sim[i] < 0.08 && depth[i] >= 0.06)) {
        candidates.push({ idx: i, score: depth[i] + (dtHours >= 18 ? 0.25 : 0) + (sim[i] < 0.08 ? 0.15 : 0) });
      }
    }

    candidates.sort((a, b) => b.score - a.score);
    for (const c of candidates) {
      if (c.idx < minChapterTurns || (N - c.idx) < minChapterTurns) continue;
      if (cuts.some((x) => Math.abs(x - c.idx) < minChapterTurns)) continue;
      cuts.push(c.idx);
      if (cuts.length >= maxChapters - 1) break;
    }
    cuts.sort((a, b) => a - b);
  }

  const bounds = [0, ...cuts, N];
  const slices = [];
  for (let k = 0; k < bounds.length - 1; k += 1) {
    slices.push(turns.slice(bounds[k], bounds[k + 1]));
  }

  // Chapter-level distinctiveness for crisp auto-titles
  const chDf = new Map();
  const chStats = slices.map((slice) => {
    const tf = new Map();
    const biTf = new Map();
    for (const t of slice) {
      const toks = tokenize(t.topicText || `${t.userText}\n${t.assistantText}`);
      for (let j = 0; j < toks.length; j += 1) {
        const w = toks[j];
        tf.set(w, (tf.get(w) || 0) + 1);
        if (j + 1 < toks.length && toks[j + 1] !== w) {
          const bg = `${w} ${toks[j + 1]}`;
          biTf.set(bg, (biTf.get(bg) || 0) + 1);
        }
      }
    }
    for (const k of tf.keys()) chDf.set(k, (chDf.get(k) || 0) + 1);
    return { tf, biTf };
  });

  const numCh = slices.length;
  const chapters = slices.map((slice, idx) => {
    const { tf, biTf } = chStats[idx];

    const scoredUni = [];
    for (const [tok, count] of tf.entries()) {
      const minCount = slice.length >= 5 ? 2 : 1;
      if (count < minCount) continue;
      const cIdf = Math.log((numCh + 1) / ((chDf.get(tok) || 1) + 0.5)) + 0.4;
      const tIdf = idf.get(tok) || 1;
      scoredUni.push({ tok, score: Math.log(1 + count) * cIdf * tIdf });
    }
    scoredUni.sort((a, b) => b.score - a.score);

    const scoredBi = [];
    for (const [bg, count] of biTf.entries()) {
      const minCount = slice.length >= 5 ? 2 : 1;
      if (count < minCount) continue;
      const [a, b] = bg.split(' ');
      const cIdf = (Math.log((numCh + 1) / ((chDf.get(a) || 1) + 0.5)) + Math.log((numCh + 1) / ((chDf.get(b) || 1) + 0.5))) / 2 + 0.4;
      scoredBi.push({ bg, score: Math.log(1 + count) * cIdf * 1.35 });
    }
    scoredBi.sort((a, b) => b.score - a.score);

    const pathCounts = new Map();
    for (const t of slice) {
      for (const p of (t.paths || [])) pathCounts.set(p, (pathCounts.get(p) || 0) + 1);
    }
    const topPaths = [...pathCounts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 4).map((x) => x[0]);

    const picked = [];
    const usedWords = new Set();
    for (const item of scoredBi.slice(0, 8)) {
      const ws = item.bg.split(' ');
      if (ws.some((w) => usedWords.has(w))) continue;
      picked.push(titleCasePhrase(item.bg));
      ws.forEach((w) => usedWords.add(w));
      if (picked.length >= 2) break;
    }
    for (const item of scoredUni.slice(0, 12)) {
      if (usedWords.has(item.tok)) continue;
      picked.push(titleCasePhrase(item.tok));
      usedWords.add(item.tok);
      if (picked.length >= 3) break;
    }

    const title = picked.join(' / ') || (thread.originalTitle || 'Thread Chapter');
    const anchorTurn = slice.find((t) => t.userText.length > 8) || slice[0];
    const startPrompt = anchorTurn.userText.replace(/\s+/g, ' ').trim().slice(0, 140);

    return {
      chapterNum: idx + 1,
      startTurn: slice[0].index,
      endTurn: slice[slice.length - 1].index,
      turnCount: slice.length,
      startIso: slice[0].iso || '',
      endIso: slice[slice.length - 1].iso || '',
      title,
      keywords: scoredUni.slice(0, 6).map((x) => x.tok),
      topPaths,
      startPrompt,
      body: slice.map((t) => `U${t.index}: ${t.userText}\nA${t.index}: ${t.assistantText}`).join('\n\n'),
      turns: slice,
    };
  });

  return { segmentMs: performance.now() - t0, chapters };
}

export function isLoopbackUrl(rawUrl) {
  try {
    const u = new URL(rawUrl);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return false;
    // Reject embedded credentials (http://user:pass@127.0.0.1)
    if (u.username || u.password) return false;
    const host = u.hostname.toLowerCase();
    return host === '127.0.0.1' || host === 'localhost' || host === '[::1]' || host === '::1';
  } catch {
    return false;
  }
}

export const MAX_LLM_RESPONSE_BYTES = 64 * 1024;

async function readBoundedResponseJson(res, maxBytes, controller) {
  if (!res.body || typeof res.body.getReader !== 'function') {
    const raw = await res.text();
    if (Buffer.byteLength(raw, 'utf8') > maxBytes) {
      throw new Error('Local LLM response exceeded safety cap.');
    }
    return JSON.parse(raw);
  }
  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        total += value.byteLength;
        if (total > maxBytes) {
          controller.abort();
          throw new Error('Local LLM response exceeded safety cap.');
        }
        chunks.push(Buffer.from(value));
      }
    }
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // ignore
    }
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}

export async function polishChapterTitlesWithLocalLlm(chapters, { llmUrl, model = 'local', allowRemote = false, timeoutMs = 4000, maxResponseBytes = MAX_LLM_RESPONSE_BYTES } = {}) {
  if (!llmUrl) return chapters;
  if (!allowRemote && !isLoopbackUrl(llmUrl)) {
    throw new Error('Refusing non-loopback --llm-url by default (pass --allow-remote-llm to override).');
  }
  const endpoint = llmUrl.replace(/\/+$/, '') + '/chat/completions';

  for (const ch of chapters) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const prompt = `Summarize the topic of this coding/AI chat chapter in 3 to 6 plain words (no quotes, no punctuation, no dashes).\nKeywords: ${ch.keywords.join(', ')}\nFiles: ${ch.topPaths.join(', ')}\nFirst prompt: ${ch.startPrompt}`;
      const res = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        redirect: 'error',
        body: JSON.stringify({
          model,
          messages: [{ role: 'user', content: prompt }],
          max_tokens: 24,
          temperature: 0.2,
        }),
        signal: controller.signal,
      });
      if (res.ok) {
        const json = await readBoundedResponseJson(res, maxResponseBytes, controller);
        const text = String(json?.choices?.[0]?.message?.content || '').replace(/[\r\n"'\u2013\u2014]+/g, ' ').trim();
        if (text && text.length >= 4 && text.length <= 72) {
          ch.title = text;
        }
      }
    } catch {
      // Fall back silently to Tier-1 zero-LLM title
    } finally {
      clearTimeout(timer);
    }
  }
  return chapters;
}
