// Decides when two findings are the same issue. Matching is strict: one finding never stands in for
// two, and when it is unclear both are kept. A doubtful earlier finding goes back to a verifier
// (see merge.mjs), so a duplicate costs a little, while a wrong match would hide a real issue.
import { fingerprint, legacyFingerprint, sevRank } from './lib.mjs';
import { redactText } from './redact.mjs';

const cache = new Map();
function norm(s) {
  if (!s) return '';
  if (!cache.has(s)) cache.set(s, redactText(String(s)).replace(/\s+/g, ' ').trim().toLowerCase());
  return cache.get(s);
}
const place = (c) => `${c.checkId}|${c.file || ''}`;
const spot = (c) => `${place(c)}|${c.line ?? ''}`;
// A verifier may correct the check, file or line. `origin` is what the hunter or prescan reported.
const reported = (f) => ({ ...(f.origin || f), fingerprint: f.fingerprint });
const sameTitle = (a, b) => norm(a.title) === norm(b.title);
// Same text, or one quote inside the other. With nothing quoted, the title has to be the same.
function similar(a, b) {
  const [x, y] = [norm(a.evidence), norm(b.evidence)].sort((p, q) => p.length - q.length);
  if (!y) return sameTitle(a, b);
  return x === y || (x.length >= 8 && y.includes(x));
}
// True when the quoted code is in the file exactly once, so its line number does not matter.
export function quotedOnce(f, textOf) {
  const quote = norm(f.evidence);
  if (quote.length < 8) return false;
  const text = norm(textOf(f.file));
  const at = text.indexOf(quote);
  return at !== -1 && text.indexOf(quote, at + 1) === -1;
}

// The same, remembered per finding.
function onceIn(textOf) {
  const known = new Map();
  return (f) => { if (!known.has(f)) known.set(f, quotedOnce(f, textOf)); return known.get(f); };
}

function groupBy(list, key) {
  const m = new Map();
  for (const x of list) { const k = key(x); if (m.has(k)) m.get(k).push(x); else m.set(k, [x]); }
  return m;
}

// Merges reports of one issue by several sources (hunters, the prescan). Only reports on the same
// line are merged, and two from one source are two issues unless they are identical.
// Sets a unique fingerprint on each result.
export function dedupe(candidates) {
  const out = [];
  const source = (x) => x.batch || x.source;
  for (const group of groupBy(candidates, spot).values()) {
    const clusters = [];
    const perSource = groupBy(group, source);
    for (const c of group) {
      const twin = clusters.find((k) => k.items.some((x) => source(x) === source(c) && sameTitle(x, c) && norm(x.evidence) === norm(c.evidence)));
      const free = clusters.filter((k) => !k.items.some((x) => source(x) === source(c)));
      const alone = (k) => perSource.get(source(c)).length === 1 && k.items.every((x) => perSource.get(source(x)).length === 1);
      const same = twin || free.find((k) => sameTitle(k.top, c)) || free.find((k) => c.line != null && alone(k) && similar(k.top, c));
      if (!same) { clusters.push({ top: c, items: [c] }); continue; }
      same.items.push(c);
      const rank = (x) => (x.source === 'hunter' ? 0 : 100) + sevRank(x.severity);
      if (rank(c) < rank(same.top)) same.top = c;
    }
    for (const k of clusters) out.push({ ...k.top, severity: k.items.map((x) => x.severity).sort((a, b) => sevRank(a) - sevRank(b))[0] });
  }
  for (const group of groupBy(out, (c) => fingerprint(c)).values()) {
    group.forEach((c, i) => {
      c.fingerprint = group.length === 1 ? fingerprint(c) : fingerprint(c, norm(c.title));
      if (group.slice(0, i).some((x) => x.fingerprint === c.fingerprint)) c.fingerprint = fingerprint(c, `${norm(c.title)}|${norm(c.evidence)}|${i}`);
    });
  }
  return out;
}

// Pairs each old entry with at most one new one. Rules are tried in order, the strictest first.
// Each rule looks up new entries by key, so large projects do not compare everything with everything.
function pairUp(olds, news, rules) {
  const pairs = new Map();
  const used = new Set();
  for (const { key, keys, when } of rules) {
    const index = groupBy(news, key);
    for (const o of olds) {
      if (pairs.has(o)) continue;
      const n = keys(o).flatMap((k) => index.get(k) || []).find((x) => !used.has(x) && when(o, x));
      if (n) { pairs.set(o, n); used.add(n); }
    }
  }
  return { pairs, used };
}
const quote = (c) => `${place(c)}|${norm(c.evidence)}`;

// Findings the user accepted as a risk. An acceptance hides that one finding and nothing else: the
// line and the quoted code have to match, or the code has moved and is in the file only once
// (`unique` says the same about the time it was accepted).
export function splitAccepted(list, records, textOf = () => null) {
  const unique = [...new Map(records.map((r) => [`${r.fingerprint}|${norm(r.title)}|${norm(r.evidence)}`, r])).values()];
  const items = list.map((f) => ({ f, r: reported(f) }));
  const areas = groupBy(items, (x) => legacyFingerprint(x.r));
  // Several findings on one line are told apart by title.
  const byTitle = (a) => a.fingerprint !== fingerprint(a) && a.fingerprint !== legacyFingerprint(a);
  const once = onceIn(textOf);
  const known = (a) => a.line !== undefined;
  const print = (x) => x.r.fingerprint;
  const bySpot = { key: (x) => spot(x.r), keys: (a) => [spot(a)] };
  const { used } = pairUp(unique, items, [
    { key: print, keys: (a) => [a.fingerprint], when: (a, { r }) => known(a) && similar(a, r) },
    { ...bySpot, when: (a, { r }) => known(a) && a.line !== null && !byTitle(a) && fingerprint(r) === r.fingerprint && similar(a, r) },
    { ...bySpot, when: (a, { r }) => known(a) && byTitle(a) && sameTitle(a, r) && similar(a, r) },
    // Recorded by 0.1.2 or older, which only knew the area: use it when one finding is there.
    { key: print, keys: (a) => [a.fingerprint], when: (a) => !known(a) },
    { key: (x) => legacyFingerprint(x.r), keys: (a) => [a.fingerprint], when: (a) => !known(a) && areas.get(a.fingerprint).length === 1 },
    { key: (x) => quote(x.r), keys: (a) => [quote(a)], when: (a, { r }) => known(a) && a.unique === true && once(r) },
  ]);
  return { kept: items.filter((x) => !used.has(x)).map((x) => x.f), accepted: used.size };
}

// Earlier findings that nothing in this run corresponds to.
export function notSeenAgain(prior, current, textOf = () => null) {
  const news = current.map(reported);
  const once = onceIn(textOf);
  const both = (key) => (p) => [...new Set([key(reported(p)), key(p)])];
  const { pairs } = pairUp(prior, news, [
    { key: spot, keys: both(spot), when: (p, n) => similar(reported(p), n) || similar(p, n) },
    { key: quote, keys: both(quote), when: (p, n) => once(n) },
    { key: spot, keys: both(spot), when: (p, n) => n.line != null },
  ]);
  return prior.filter((p) => !pairs.has(p));
}

// Where an earlier finding belongs: `holding` are the units with its file, `reporter` is the unit
// whose hunter found it. After a correction by the verifier these can be in different places.
export function unitsFor(units, f) {
  const kindOf = (id) => id.replace(/\d+$/, '');
  const having = (file) => (file ? units.filter((u) => u.files.includes(file)) : []);
  const from = having(f.origin?.file || f.file);
  const kind = typeof f.unit === 'string' ? kindOf(f.unit) : null;
  const reporter = kind ? from.find((u) => kindOf(u.id) === kind) || (from.length ? null : units.find((u) => u.id === f.unit)) : null;
  return { holding: having(f.file), from, reporter: reporter || null };
}
