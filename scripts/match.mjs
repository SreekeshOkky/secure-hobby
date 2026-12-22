// Decides when two findings are the same issue. The rule everywhere: one finding never stands in
// for two. When it is unclear, both are kept, because a duplicate is cheaper than a lost finding.
import { fingerprint, legacyFingerprint, sevRank } from './lib.mjs';
import { redactText } from './redact.mjs';

const NEARBY = 10; // lines a finding may move when code above it changes
const cache = new Map();
function norm(s) {
  if (!s) return '';
  if (!cache.has(s)) cache.set(s, redactText(String(s)).replace(/\s+/g, ' ').trim().toLowerCase());
  return cache.get(s);
}
const place = (c) => `${c.checkId}|${c.file || ''}`;
const distance = (a, b) => ((a.line ?? null) === (b.line ?? null) ? 0 : a.line == null || b.line == null ? Infinity : Math.abs(a.line - b.line));
// A verifier may correct the check, file or line. `origin` is what the hunter or prescan reported.
const reported = (f) => ({ ...(f.origin || f), fingerprint: f.fingerprint });
const sameEvidence = (a, b) => norm(a.evidence) !== '' && norm(a.evidence) === norm(b.evidence);

function groupBy(list, key) {
  const m = new Map();
  for (const x of list) m.set(key(x), [...(m.get(key(x)) || []), x]);
  return m;
}

// Merges reports of one issue by several sources (hunters, the prescan). Two reports from the same
// source are two issues unless they are identical. Sets a unique fingerprint on each result.
export function dedupe(candidates) {
  const out = [];
  for (const group of groupBy(candidates, place).values()) {
    const clusters = [];
    for (const c of group) {
      const src = c.batch || c.source;
      const twin = clusters.find((k) => k.items.some((x) => (x.batch || x.source) === src && distance(x, c) === 0 && norm(x.title) === norm(c.title) && norm(x.evidence) === norm(c.evidence)));
      const free = clusters.filter((k) => !k.items.some((x) => (x.batch || x.source) === src));
      const same = twin
        || free.find((k) => distance(k.top, c) <= NEARBY && sameEvidence(k.top, c))
        || free.find((k) => distance(k.top, c) === 0 && (c.line != null || norm(k.top.title) === norm(c.title)));
      if (!same) { clusters.push({ top: c, items: [c] }); continue; }
      same.items.push(c);
      const rank = (x) => [x.source === 'hunter' ? 0 : 1, sevRank(x.severity)];
      const [a, b] = [rank(c), rank(same.top)];
      if (a[0] < b[0] || (a[0] === b[0] && a[1] < b[1])) same.top = c;
    }
    for (const k of clusters) {
      const worst = k.items.map((x) => x.severity).sort((a, b) => sevRank(a) - sevRank(b))[0];
      out.push({ ...k.top, severity: worst });
    }
  }
  for (const group of groupBy(out, fingerprint).values()) {
    group.forEach((c, i) => {
      c.fingerprint = group.length === 1 ? fingerprint(c) : fingerprint(c, norm(c.title));
      if (group.slice(0, i).some((x) => x.fingerprint === c.fingerprint)) c.fingerprint = fingerprint(c, `${norm(c.title)}|${norm(c.evidence)}|${i}`);
    });
  }
  return out;
}

// Pairs each old entry with at most one new entry: exact matches first, then the best score.
function pairUp(olds, news, exact, score) {
  const pairs = new Map();
  const used = new Set();
  const take = (o, n) => { if (!pairs.has(o) && !used.has(n)) { pairs.set(o, n); used.add(n); } };
  for (const o of olds) { const n = news.find((x) => !used.has(x) && exact(o, x)); if (n) take(o, n); }
  const scored = [];
  for (const o of olds) if (!pairs.has(o)) for (const n of news) if (!used.has(n)) { const s = score(o, n); if (s !== null) scored.push([s, o, n]); }
  for (const [, o, n] of scored.sort((a, b) => a[0] - b[0])) take(o, n);
  return { pairs, used };
}

// Findings the user accepted as a risk. An acceptance hides one finding, never its neighbours.
export function splitAccepted(list, records) {
  const uniqueRecords = [...new Map(records.map((r) => [r.fingerprint, r])).values()];
  const items = list.map((f) => ({ f, r: reported(f) }));
  const old = groupBy(items, (x) => legacyFingerprint(x.r));
  const { used } = pairUp(
    uniqueRecords, items,
    (a, x) => a.fingerprint === x.r.fingerprint || (a.line !== undefined && fingerprint(a) === x.r.fingerprint)
      // Recorded by an older version, which only knew the area: use it when one finding is there.
      || (a.line === undefined && a.fingerprint === legacyFingerprint(x.r) && old.get(a.fingerprint).length === 1),
    (a, x) => (a.line !== undefined && place(a) === place(x.r) && sameEvidence(a, x.r) && distance(a, x.r) <= NEARBY ? distance(a, x.r) : null),
  );
  return { kept: items.filter((x) => !used.has(x)).map((x) => x.f), accepted: used.size };
}

// Earlier findings that nothing in this run corresponds to.
export function notSeenAgain(prior, current) {
  const news = current.map(reported);
  const { pairs } = pairUp(
    prior, news,
    (p, n) => p.fingerprint === n.fingerprint,
    (p, n) => {
      const o = reported(p);
      if (place(o) !== place(n) && place(p) !== place(n)) return null;
      const d = Math.min(distance(o, n), distance(p, n));
      if (sameEvidence(o, n) || sameEvidence(p, n)) return Math.min(d, 1e6);
      return d <= NEARBY ? 1e7 + d : null;
    },
  );
  return prior.filter((p) => !pairs.has(p));
}

// The units an earlier finding belongs to: those with its file, and `own`, the one that reported it.
export function unitsFor(units, f) {
  const files = [f.file, f.origin?.file].filter(Boolean);
  const holding = units.filter((u) => files.some((x) => u.files.includes(x)));
  const kind = typeof f.unit === 'string' ? f.unit.replace(/\d+$/, '') : null;
  const own = holding.length ? holding.find((u) => kind && u.id.replace(/\d+$/, '') === kind) : units.find((u) => u.id === f.unit);
  return { holding, own: own || null };
}
