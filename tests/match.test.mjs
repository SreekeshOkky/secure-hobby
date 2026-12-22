// No finding is lost: neighbours stay separate, and earlier findings survive runs that did not review them again.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { FIXTURES, tempHome, node, prepare, readJSON } from './helpers.mjs';
import { dedupe, splitAccepted, notSeenAgain } from '../scripts/match.mjs';
import { legacyFingerprint } from '../scripts/lib.mjs';

const ledgerOf = (runDir) => readJSON(path.join(runDir, 'coverage-ledger.json'));
const findingsOf = (runDir) => readJSON(path.join(runDir, 'findings.json'));
const save = (runDir, id, out) => fs.writeFileSync(path.join(runDir, 'candidates', `${id}.json`), JSON.stringify(out));
const merge = (home, runDir, what) => JSON.parse(node(home, 'scripts/merge.mjs', [what, runDir]).stdout);
const cand = (line, x = {}) => ({ checkId: 'COMMON-012', title: 'open redirect', severity: 'high', file: 'app/api/a/route.ts', line, evidence: `redirect(${line})`, source: 'hunter', batch: 'h1', ...x });

function app(files) {
  const dir = path.join(tempHome(), 'app');
  for (const [f, text] of Object.entries({ 'package.json': JSON.stringify({ dependencies: { next: '15.5.9' } }), ...files })) {
    fs.mkdirSync(path.dirname(path.join(dir, f)), { recursive: true });
    fs.writeFileSync(path.join(dir, f), text);
  }
  return dir;
}
const code = Array.from({ length: 80 }, (_, i) => `export const v${i} = ${i};`).join('\n') + '\n';
// Runs an audit in which every hunter finishes and every candidate is confirmed.
function audit(home, target, candidates, { done = true, flags } = {}) {
  const runDir = prepare(home, target, flags);
  ledgerOf(runDir).batches.forEach((b, i) => save(runDir, b.id, { done: done ? b.units : [], candidates: i ? [] : candidates }));
  merge(home, runDir, 'candidates');
  const { verify } = readJSON(path.join(runDir, 'queue.json'));
  fs.mkdirSync(path.join(runDir, 'verdicts'), { recursive: true });
  fs.writeFileSync(path.join(runDir, 'verdicts', 'v1.json'), JSON.stringify(verify.map((c) => ({ fingerprint: c.fingerprint, verdict: 'confirmed', fix: { summary: 'fix it' } }))));
  merge(home, runDir, 'findings');
  node(home, 'scripts/validate-findings.mjs', [runDir]);
  return runDir;
}

test('six tables without RLS on neighbouring lines are six findings', () => {
  const sql = Array.from({ length: 6 }, (_, i) => `create table public.t${i} (id int);`).join('\n');
  const target = app({ 'supabase/migrations/1_init.sql': sql });
  const home = tempHome();
  const names = (runDir) => new Set(readJSON(path.join(runDir, 'queue.json')).verify.filter((c) => c.checkId === 'SUPA-001').map((c) => /t\d/.exec(c.title)[0]));
  const runDir = prepare(home, target, ['--offline', '--quick']);
  merge(home, runDir, 'candidates');
  assert.equal(names(runDir).size, 6, 'from leads');
  const same = dedupe(Array.from({ length: 6 }, (_, i) => cand(i + 1, { title: `t${i}` })));
  assert.equal(same.length, 6, 'from one hunter');
  const oneLine = dedupe(Array.from({ length: 6 }, (_, i) => cand(1, { title: `t${i}`, evidence: 'x' })));
  assert.equal(new Set(oneLine.map((c) => c.fingerprint)).size, 6, 'on one line');
});

test('two sources reporting one issue are merged, with the higher severity', () => {
  const [one, ...rest] = dedupe([cand(5, { severity: 'low' }), cand(7, { source: 'prescan', batch: undefined, evidence: 'redirect(5)', severity: 'critical' })]);
  assert.equal(rest.length, 0);
  assert.equal(one.source, 'hunter');
  assert.equal(one.severity, 'critical');
  assert.equal(dedupe([cand(5), cand(5, { batch: 'h2', title: 'other words', evidence: 'y' })]).length, 1);
  assert.equal(dedupe([cand(5), cand(6, { batch: 'h2' })]).length, 2, 'different evidence nearby stays separate');
});

test('accepting one risk never hides its neighbour', () => {
  const list = dedupe([cand(5), cand(6)]);
  const rec = { fingerprint: list[0].fingerprint, checkId: 'COMMON-012', file: list[0].file, line: 5, evidence: 'redirect(5)' };
  assert.deepEqual(splitAccepted(list, [rec, rec]).kept.map((c) => c.line), [6]);
  assert.deepEqual(splitAccepted(dedupe([cand(8, { evidence: 'redirect(5)' }), cand(9)]), [rec]).kept.map((c) => c.line), [9], 'still known after moving');
  assert.equal(splitAccepted(dedupe([cand(6)]), [rec]).kept.length, 1, 'the accepted one is gone, the neighbour is not');
  const old = { fingerprint: legacyFingerprint(cand(5)), checkId: 'COMMON-012', file: list[0].file };
  assert.equal(splitAccepted(dedupe([cand(5)]), [old]).accepted, 1, 'old acceptances still work');
  assert.equal(splitAccepted(list, [old]).kept.length, 2, 'unless it is unclear which one was meant');
});

test('one finding stands in for at most one earlier finding', () => {
  const [a, b] = dedupe([cand(5, { evidence: 'x' }), cand(65, { evidence: 'x' })]);
  assert.deepEqual(notSeenAgain([a, b], dedupe([cand(6, { evidence: 'x' })])).map((f) => f.line), [65]);
});

test('an unfinished review keeps the second finding of the same check in a file', () => {
  const home = tempHome();
  const target = app({ 'app/api/a/route.ts': code });
  audit(home, target, [cand(5), cand(65)]);
  fs.appendFileSync(path.join(target, 'app/api/a/route.ts'), '// changed\n');
  const f = findingsOf(audit(home, target, [cand(5)], { done: false }));
  assert.equal(f.coverage.carried, 1);
  assert.match(f.findings.find((x) => x.line === 65).needs, /Confirmed as high/);
});

test('findings and notes survive --quick after a change, and an old ledger', () => {
  for (const change of ['file', 'ledger']) {
    const home = tempHome();
    const target = app({ 'app/api/a/route.ts': code });
    const run1 = audit(home, target, [cand(5), cand(30, { severity: 'low' })]);
    if (change === 'file') fs.appendFileSync(path.join(target, 'app/api/a/route.ts'), '// changed\n');
    else { const { version, ...old } = ledgerOf(run1); fs.writeFileSync(path.join(run1, 'coverage-ledger.json'), JSON.stringify(old)); }
    const f = findingsOf(audit(home, target, [], { flags: ['--offline', '--quick'] }));
    assert.deepEqual(f.findings.map((x) => [x.line, x.verdict]), [[5, 'needs_validation']], change);
    assert.equal(f.hardening.filter((h) => h.line === 30).length, 1, change);
    assert.deepEqual(findingsOf(audit(home, target, [])).findings, [], 'gone once the code was reviewed again');
  }
});

test('low-priority code with an earlier finding is reviewed again when it changes', () => {
  const home = tempHome();
  const file = 'app/shop/page.tsx';
  const target = app({ [file]: code });
  audit(home, target, [cand(5, { file })], { flags: ['--offline', '--deep'] });
  fs.appendFileSync(path.join(target, file), '// changed\n');
  assert.ok(ledgerOf(prepare(home, target)).batches.length > 0);
});

test('unfinished low-priority code from --deep is still owed, also after --quick', () => {
  const home = tempHome();
  const target = app({ 'app/shop/page.tsx': code });
  audit(home, target, [], { done: false, flags: ['--offline', '--deep'] });
  audit(home, target, [], { flags: ['--offline', '--quick'] });
  assert.ok(ledgerOf(prepare(home, target)).batches.length > 0);
});

test('a finding filed outside the hunter\'s units is carried until its file changes', () => {
  const home = tempHome();
  const target = app({ 'app/api/a/route.ts': code, 'services/pay.ts': code });
  audit(home, target, [cand(5, { file: 'services/pay.ts', unit: 'nextjs:routes:1' })]);
  const run2 = audit(home, target, []);
  assert.equal(ledgerOf(run2).batches.length, 0);
  assert.equal(findingsOf(run2).findings[0]?.verdict, 'confirmed');
  assert.equal(findingsOf(audit(home, target, [])).findings.length, 1, 'and carried again');
  fs.appendFileSync(path.join(target, 'services/pay.ts'), '// fixed\n');
  const run4 = audit(home, target, []);
  assert.ok(ledgerOf(run4).batches.length > 0, 'its unit is reviewed again');
  assert.equal(findingsOf(run4).findings.length, 0);
});

test('a lead is settled only when every unit with its file is finished', () => {
  const home = tempHome();
  const runDir = prepare(home, path.join(FIXTURES, 'next-supabase-vuln'));
  const b = ledgerOf(runDir).batches.find((x) => x.units.includes('supabase:client:1'));
  save(runDir, b.id, { done: ['supabase:client:1'], candidates: [] });
  merge(home, runDir, 'candidates');
  assert.ok(readJSON(path.join(runDir, 'queue.json')).verify.some((c) => c.checkId === 'COMMON-001' && c.file === 'lib/supabaseAdmin.ts'));
});

test('malformed agent output does not stop the merge', () => {
  for (const out of [null, 7, { candidates: { a: 1 } }, [null, 'x', []], { done: 'all', candidates: [{ checkId: 'NEXT-001', title: 5, line: 'abc', file: 9 }] }]) {
    const home = tempHome();
    const runDir = prepare(home, path.join(FIXTURES, 'next-supabase-vuln'));
    save(runDir, 'h1', out);
    merge(home, runDir, 'candidates');
    merge(home, runDir, 'findings');
    assert.equal(findingsOf(runDir).coverage.hunted, 0);
  }
});
