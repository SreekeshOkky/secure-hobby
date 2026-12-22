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
// Runs an audit. By default every hunter finishes and every candidate is confirmed. verdict(c)
// changes a verdict; null means that the verifier did not answer.
function audit(home, target, candidates, { done = true, flags, verdict = () => ({}) } = {}) {
  const runDir = prepare(home, target, flags);
  ledgerOf(runDir).batches.forEach((b, i) => save(runDir, b.id, { done: done ? b.units : [], candidates: i ? [] : candidates }));
  merge(home, runDir, 'candidates');
  const { verify } = readJSON(path.join(runDir, 'queue.json'));
  fs.mkdirSync(path.join(runDir, 'verdicts'), { recursive: true });
  fs.writeFileSync(path.join(runDir, 'verdicts', 'v1.json'), JSON.stringify(verify.filter((c) => verdict(c)).map((c) => ({ fingerprint: c.fingerprint, verdict: 'confirmed', fix: { summary: 'fix it' }, ...verdict(c) }))));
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

const lines = (runDir) => findingsOf(runDir).findings.map((f) => f.line).sort((a, b) => a - b);
const accept = (home, runDir, line) => node(home, 'scripts/run.mjs', ['accept', runDir, findingsOf(runDir).findings.find((f) => f.line === line).id, 'ok']);
const edit = (target, file, from, to) => fs.writeFileSync(path.join(target, file), fs.readFileSync(path.join(target, file), 'utf8').replace(from, to));
const ROUTE = 'app/api/a/route.ts';
const QUICK = ['--offline', '--quick'];
const lead = (line, x) => cand(line, { source: 'prescan', batch: undefined, ...x });

test('two sources reporting one issue are merged, with the higher severity', () => {
  const [one, ...rest] = dedupe([cand(5, { severity: 'low', evidence: 'return redirect(5);' }), lead(5, { title: 'lead', evidence: 'redirect(5)', severity: 'critical' })]);
  assert.equal(rest.length, 0);
  assert.equal(one.source, 'hunter');
  assert.equal(one.severity, 'critical');
  assert.equal(dedupe([cand(5), cand(6, { batch: 'h2' })]).length, 2);
});

test('a lead is not swallowed by a finding on another line, or by another issue on the same line', () => {
  const same = { evidence: 'redirect(next)' };
  assert.deepEqual(dedupe([cand(12, same), lead(8, same), lead(12, same)]).map((c) => c.line).sort(), [12, 8]);
  const names = dedupe([cand(1, { title: 'table t1 is open', evidence: 'create table t0; create table t1' }), lead(1, { title: 't0', evidence: 'create table t0;' }), lead(1, { title: 't1', evidence: 'create table t0;' })]).map((c) => c.title);
  assert.ok(names.includes('t0') && names.includes('t1'));
});

test('accepting one risk never hides another finding', () => {
  const file = ROUTE;
  const [a, b] = dedupe([cand(5), cand(6)]);
  const rec = { fingerprint: a.fingerprint, checkId: a.checkId, file, line: 5, title: a.title, evidence: a.evidence, unique: true };
  const left = (list, records, text) => splitAccepted(dedupe(list), records, () => text).kept.map((c) => c.line);
  assert.deepEqual(left([cand(5), cand(6)], [rec, rec]), [6]);
  assert.deepEqual(left([cand(30, { evidence: a.evidence })], [rec], 'x\nredirect(5)\n'), [], 'still known after moving');
  assert.deepEqual(left([cand(30, { evidence: a.evidence })], [rec], 'redirect(5)\nredirect(5)\n'), [30], 'unless the code is there twice');
  assert.deepEqual(left([cand(30, { evidence: a.evidence })], [{ ...rec, unique: false }], 'redirect(5)'), [30], 'or was there twice');
  assert.deepEqual(left([cand(6)], [rec], 'redirect(6)'), [6]);
  assert.deepEqual(left([cand(5, { evidence: 'other code' })], [rec], 'other code'), [5], 'another issue on the same line');
  const [t0, t1] = dedupe([cand(1, { title: 't0', evidence: 'same line' }), cand(1, { title: 't1', evidence: 'same line' })]);
  const rec0 = { fingerprint: t0.fingerprint, checkId: t0.checkId, file, line: 1, title: 't0', evidence: 'same line', unique: false };
  assert.deepEqual(splitAccepted([t0, t1], [rec0]).kept.map((c) => c.title), ['t1']);
  assert.equal(left([cand(1, { title: 't1', evidence: 'same line' })], [rec0], 'same line').length, 1, 't0 is fixed, t1 is not');
  const old = { fingerprint: legacyFingerprint(a), checkId: a.checkId, file };
  assert.deepEqual(left([cand(5)], [old]), [], 'old acceptances still work');
  assert.equal(left([cand(5), cand(6)], [old]).length, 2, 'unless it is unclear which one was meant');
  assert.ok(b);
});

test('one finding stands in for at most one earlier finding', () => {
  const x = { evidence: 'redirect(next)' };
  const priors = dedupe([cand(5, x), cand(65, x)]);
  const left = (list, text) => notSeenAgain(priors, dedupe(list), () => text).map((f) => f.line);
  assert.deepEqual(left([cand(5, x)], 'redirect(next)\nredirect(next)'), [65]);
  assert.deepEqual(left([cand(9, x)], 'redirect(next)\nredirect(next)'), [5, 65], 'unclear, so both are checked again');
  assert.deepEqual(notSeenAgain([priors[0]], dedupe([cand(9, x)]), () => 'redirect(next)'), [], 'moved');
  assert.equal(left([cand(9, x)], 'redirect(next)').length, 1, 'one of the two is accounted for, not both');
  assert.deepEqual(notSeenAgain([priors[0]], dedupe([cand(9)]), () => ''), [priors[0]], 'nearby is not the same');
});

test('several runs: an accepted risk stays hidden and its twin stays visible', () => {
  const home = tempHome();
  const target = app({ [ROUTE]: code.replace(/^.*v4 .*$/m, 'redirect(next)').replace(/^.*v11 .*$/m, 'redirect(next)') });
  const x = { evidence: 'redirect(next)' };
  accept(home, audit(home, target, [cand(5, x), cand(12, x)]), 5);
  for (let i = 0; i < 3; i++) assert.deepEqual(lines(audit(home, target, [])), [12], `run ${i + 2}`);
  edit(target, ROUTE, 'v70', 'w70');
  for (let i = 0; i < 2; i++) assert.deepEqual(lines(audit(home, target, [cand(5, x), cand(12, x)])), [12], 'after an edit');
});

test('several runs: a finding the verifier moved is checked again when its real file changes', () => {
  for (const flags of [['--offline'], QUICK]) {
    const home = tempHome();
    const target = app({ [ROUTE]: code, 'lib/auth.ts': `${code}// auth\n` });
    const moved = () => ({ file: path.join(fs.realpathSync(target), 'lib/auth.ts'), line: 9 });
    const run1 = audit(home, target, [cand(5)], { verdict: moved });
    assert.equal(findingsOf(run1).findings[0].file, 'lib/auth.ts', 'absolute path is cleaned');
    const run2 = audit(home, target, [], { flags });
    assert.equal(findingsOf(run2).findings[0].source, 'carried');
    assert.equal(readJSON(path.join(run2, 'queue.json')).verify.length, 0, 'nothing changed, nothing to verify');
    edit(target, 'lib/auth.ts', 'v8', 'fixed8');
    const run3 = audit(home, target, [], { flags, verdict: (c) => (c.earlier ? { verdict: 'rejected', disproof: 'fixed' } : {}) });
    assert.equal(findingsOf(run3).rejected.length, 1);
    assert.deepEqual(lines(run3), []);
    assert.deepEqual(lines(audit(home, target, [], { flags })), [], 'and stays gone');
  }
});

test('a moved finding is not dropped because only the unit that reported it was reviewed', () => {
  const home = tempHome();
  const target = app({ [ROUTE]: code, 'lib/auth.ts': `${code}// auth\n` });
  audit(home, target, [cand(5)], { verdict: () => ({ file: 'lib/auth.ts', line: 9 }) });
  edit(target, ROUTE, 'v70', 'w70');
  edit(target, 'lib/auth.ts', 'v70', 'w70');
  const run2 = audit(home, target, []);
  assert.ok(ledgerOf(run2).batches.length > 0);
  assert.deepEqual(findingsOf(run2).findings.map((f) => f.file), ['lib/auth.ts']);
});

test('an unfinished review sends the finding that was not seen again back to a verifier', () => {
  const home = tempHome();
  const target = app({ [ROUTE]: code });
  audit(home, target, [cand(12), cand(65)]);
  edit(target, ROUTE, 'v70', 'w70');
  // A new, wrong candidate near line 12 must not take the earlier finding with it.
  const run2 = audit(home, target, [cand(16)], { done: false, verdict: (c) => (c.line === 16 ? { verdict: 'rejected' } : c.line === 65 ? null : {}) });
  const f = findingsOf(run2).findings;
  assert.deepEqual(lines(run2), [12, 65]);
  assert.equal(f.find((x) => x.line === 12).verdict, 'confirmed');
  assert.match(f.find((x) => x.line === 65).needs, /^Confirmed as high in run-1/);
});

test('a finding is not lost because a hunter left it out while its own file is the same', () => {
  const home = tempHome();
  const target = app({ [ROUTE]: code, 'app/api/b/route.ts': code });
  audit(home, target, [cand(5)]);
  edit(target, 'app/api/b/route.ts', 'v70', 'w70');
  assert.deepEqual(lines(audit(home, target, [])), [5]);
  edit(target, ROUTE, 'v4 ', 'fixed4 ');
  assert.deepEqual(lines(audit(home, target, [])), [], 'changed and reviewed again without it');
});

test('findings and notes survive --quick after a change, and an old ledger', () => {
  for (const change of ['file', 'ledger']) {
    const home = tempHome();
    const target = app({ [ROUTE]: code });
    const run1 = audit(home, target, [cand(5), cand(30, { severity: 'low' })]);
    if (change === 'file') edit(target, ROUTE, 'v70', 'w70');
    else { const { version, ...old } = ledgerOf(run1); fs.writeFileSync(path.join(run1, 'coverage-ledger.json'), JSON.stringify(old)); }
    const f = findingsOf(audit(home, target, [], { flags: QUICK, verdict: () => null }));
    assert.deepEqual(f.findings.map((x) => [x.line, x.verdict]), [[5, 'needs_validation']], change);
    assert.equal(f.hardening.filter((h) => h.line === 30).length, 1, change);
  }
});

test('candidates without a verdict are verified in the next run, without hunting again', () => {
  const home = tempHome();
  const target = app({ [ROUTE]: code });
  audit(home, target, [cand(5, { severity: 'critical' })], { verdict: () => null });
  const run2 = audit(home, target, []);
  assert.equal(ledgerOf(run2).batches.length, 0);
  assert.equal(findingsOf(run2).findings[0].verdict, 'confirmed');
  assert.equal(findingsOf(run2).findings[0].severity, 'critical');
  assert.equal(readJSON(path.join(audit(home, target, []), 'queue.json')).verify.length, 0, 'once is enough');
});

test('findings about a missing file, or no file, are kept while nothing changes', () => {
  const home = tempHome();
  const target = app({ [ROUTE]: code });
  audit(home, target, [cand(null, { file: 'middleware.ts', title: 'no middleware' }), cand(null, { file: null, title: 'no headers' })]);
  for (let i = 0; i < 2; i++) assert.deepEqual(findingsOf(audit(home, target, [])).findings.map((f) => [f.title, f.verdict]).sort(), [['no headers', 'confirmed'], ['no middleware', 'confirmed']]);
  fs.writeFileSync(path.join(target, 'services.txt'), '');
  fs.writeFileSync(path.join(target, 'middleware.ts'), code);
  const run = audit(home, target, [], { verdict: (c) => (c.earlier ? { verdict: 'rejected' } : {}) });
  assert.deepEqual(findingsOf(run).findings.map((f) => f.title), ['no headers'], 'the new file is checked');
});

test('low-priority code with an earlier finding is verified again when it changes', () => {
  const home = tempHome();
  const file = 'app/shop/page.tsx';
  const target = app({ [file]: code });
  audit(home, target, [cand(5, { file })], { flags: ['--offline', '--deep'] });
  edit(target, file, 'v70', 'w70');
  const run2 = audit(home, target, []);
  assert.deepEqual(readJSON(path.join(run2, 'queue.json')).verify.map((c) => [c.line, c.earlier.severity]), [[5, 'high']]);
});

test('unfinished low-priority code from --deep is still owed, also after --quick', () => {
  const home = tempHome();
  const target = app({ 'app/shop/page.tsx': code });
  audit(home, target, [], { done: false, flags: ['--offline', '--deep'] });
  audit(home, target, [], { flags: ['--offline', '--quick'] });
  assert.ok(ledgerOf(prepare(home, target)).batches.length > 0);
});

test('a finding outside every unit is carried, then cleared by a verifier, also when its reporter is gone', () => {
  const home = tempHome();
  const target = app({ [ROUTE]: code, 'services/pay.ts': code });
  audit(home, target, [cand(5, { file: 'services/pay.ts', unit: 'nextjs:routes:1' })]);
  for (let i = 0; i < 2; i++) assert.equal(findingsOf(audit(home, target, [])).findings[0]?.verdict, 'confirmed');
  fs.rmSync(path.join(target, 'app'), { recursive: true });
  assert.deepEqual(lines(audit(home, target, [])), [5]);
  edit(target, 'services/pay.ts', 'v4 ', 'fixed4 ');
  assert.deepEqual(lines(audit(home, target, [], { verdict: () => ({ verdict: 'rejected' }) })), []);
  assert.deepEqual(lines(audit(home, target, [])), []);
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

test('matching stays fast with thousands of findings in one file', () => {
  const many = (from) => dedupe(Array.from({ length: 3000 }, (_, i) => cand(from + i, { evidence: `redirect(${i % 50})` })));
  const [a, b] = [many(1), many(4000)];
  const text = b.map((c) => c.evidence).join('\n');
  const started = Date.now();
  assert.equal(notSeenAgain(a, b, () => text).length, 3000);
  assert.equal(splitAccepted(b, a.map((c) => ({ ...c, unique: true })), () => text).accepted, 0);
  assert.ok(Date.now() - started < 5000);
});
