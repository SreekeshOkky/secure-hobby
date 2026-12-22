// Large projects: hunting in rounds, and only counting code as reviewed once a hunter finished it.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { FIXTURES, tempHome, node, prepare, readJSON } from './helpers.mjs';
import { detect } from '../scripts/detect.mjs';

const VULN = path.join(FIXTURES, 'next-supabase-vuln');
const ledgerOf = (runDir) => readJSON(path.join(runDir, 'coverage-ledger.json'));
const next = (home, runDir) => JSON.parse(node(home, 'scripts/ledger.mjs', [runDir, '--next']).stdout);
const write = (runDir, id, out) => fs.writeFileSync(path.join(runDir, 'candidates', `${id}.json`), typeof out === 'string' ? out : JSON.stringify(out));
const finish = (runDir, b, candidates = []) => write(runDir, b.id, { done: b.units, candidates });
const report = (home, runDir) => {
  for (const [s, a] of [['merge', ['candidates', runDir]], ['merge', ['findings', runDir]], ['validate-findings', [runDir]], ['render-report', [runDir]]]) node(home, `scripts/${s}.mjs`, a);
  return fs.readFileSync(path.join(runDir, 'REPORT.md'), 'utf8');
};

function bigApp(files, kb) {
  const dir = tempHome();
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ dependencies: { next: '15.5.9' } }));
  for (let i = 0; i < files; i++) {
    const d = path.join(dir, 'app', 'api', `r${i}`);
    fs.mkdirSync(d, { recursive: true });
    fs.writeFileSync(path.join(d, 'route.ts'), `export const n = ${i};\n${'// filler line\n'.repeat(kb * 70)}`);
  }
  fs.mkdirSync(path.join(dir, 'services'));
  fs.writeFileSync(path.join(dir, 'services', 'billing.ts'), 'export const x = 1;\n');
  fs.writeFileSync(path.join(dir, 'services', 'huge.ts'), '// x\n'.repeat(110000));
  return dir;
}

test('a project too big for one round is hunted completely, over several rounds', () => {
  const home = tempHome();
  const runDir = prepare(home, bigApp(80, 25)); // about 2 MB
  let l = ledgerOf(runDir);
  assert.equal(l.batches.length, 6);
  assert.ok(l.gate.confirm && l.estimate.rounds >= 3, 'asks first, with the number of rounds');
  assert.ok(l.units.some((u) => u.status === 'pending' && !u.attempts), 'some units wait');
  let seen = 0;
  for (let i = 0; i < 20 && seen < l.batches.length; i++) {
    for (const b of l.batches.slice(seen)) { assert.ok(b.bytes <= 150 * 1024, 'no overloaded hunter'); finish(runDir, b); }
    seen = l.batches.length;
    assert.ok(next(home, runDir).hunters.length <= 6);
    l = ledgerOf(runDir);
  }
  assert.ok(l.units.every((u) => u.status === 'hunted' && u.attempts === 1));
  assert.equal(new Set(l.batches.map((b) => b.id)).size, l.batches.length, 'batch ids are unique');
  const text = report(home, runDir);
  assert.doesNotMatch(text, /not fully reviewed/);
  assert.deepEqual(l.scanOnly, ['services/billing.ts']);
  assert.deepEqual(l.notScanned, ['services/huge.ts']);
  assert.match(text, /1 source file\(s\) are outside/);
  assert.match(text, /over 512 KB/);
});

test('missing, broken and partial hunter output is hunted again', () => {
  for (const out of [null, '{"done": [', '[]', { candidates: [] }, { done: ['nextjs:routes:99'], candidates: [] }]) {
    const home = tempHome();
    const runDir = prepare(home, VULN);
    if (out) write(runDir, 'h1', out);
    const r = next(home, runDir);
    assert.equal(r.hunted, 0, JSON.stringify(out));
    assert.ok(r.hunters.length > 0 && r.hunters[0].startsWith('h2:'));
  }
  const home = tempHome();
  const runDir = prepare(home, VULN);
  const [b] = ledgerOf(runDir).batches;
  write(runDir, 'h1', { done: b.units.slice(1), candidates: [] });
  next(home, runDir);
  const l = ledgerOf(runDir);
  assert.deepEqual(l.batches[1].units, [b.units[0]], 'only the missing unit is retried');
  finish(runDir, l.batches[1]);
  assert.deepEqual(next(home, runDir).hunters, []);
  assert.ok(ledgerOf(runDir).units.every((u) => u.status !== 'unfinished' && u.status !== 'pending'));
});

test('retries end, leads survive, the report says so and the next run hunts again', () => {
  const home = tempHome();
  const runDir = prepare(home, VULN);
  let rounds = 0;
  while (next(home, runDir).hunters.length) assert.ok(++rounds < 5, 'retries must end');
  const { leads } = readJSON(path.join(runDir, 'leads.json'));
  const text = report(home, runDir);
  assert.match(text.split('## Coverage')[0], /Incomplete review/);
  assert.match(text, /picks them up again/);
  assert.ok(ledgerOf(runDir).units.every((u) => u.attempts <= 2));
  const queue = readJSON(path.join(runDir, 'queue.json'));
  const kept = new Set([...queue.verify, ...queue.hardening].map((c) => `${c.checkId}|${c.file}|${c.line}|${c.evidence}`));
  for (const l of leads) assert.ok(kept.has(`${l.id}|${l.file}|${l.line}|${l.snippet}`), `lost lead ${l.id} ${l.file}`);
  const f = readJSON(path.join(runDir, 'findings.json'));
  assert.ok(f.coverage.unfinished > 0 && f.coverage.hunted === 0);
  assert.ok(ledgerOf(prepare(home, VULN)).batches.length > 0, 'unfinished units are not "unchanged"');
});

test('a large project stops when no hunter gets anything done', () => {
  const home = tempHome();
  const runDir = prepare(home, bigApp(80, 25));
  let rounds = 1;
  while (next(home, runDir).hunters.length) assert.ok(++rounds <= 2, 'two empty rounds are enough');
  assert.ok(ledgerOf(runDir).units.every((u) => u.status === 'unfinished'));
});

test('an earlier finding in a changed file that was not finished stays as a question', () => {
  const home = tempHome();
  const target = path.join(tempHome(), 'app');
  fs.cpSync(VULN, target, { recursive: true });
  const file = 'app/auth/callback/route.ts';
  const run1 = prepare(home, target);
  for (const b of ledgerOf(run1).batches) finish(run1, b, [{ checkId: 'COMMON-012', title: 'open redirect', severity: 'medium', file, line: 7, evidence: 'x', reasoning: 'x' }]);
  report(home, run1);
  fs.appendFileSync(path.join(target, file), '\n// changed\n');
  const run2 = prepare(home, target);
  report(home, run2);
  const f = readJSON(path.join(run2, 'findings.json')).findings.filter((x) => x.checkId === 'COMMON-012' && x.file === file);
  assert.equal(f.length, 1);
  assert.equal(f[0].verdict, 'needs_validation');
});

test('ledgers from older versions are not trusted', () => {
  const home = tempHome();
  const run1 = prepare(home, VULN);
  for (const b of ledgerOf(run1).batches) finish(run1, b);
  report(home, run1);
  const { version, ...old } = ledgerOf(run1);
  fs.writeFileSync(path.join(run1, 'coverage-ledger.json'), JSON.stringify(old));
  assert.ok(ledgerOf(prepare(home, VULN)).units.every((u) => u.status !== 'unchanged'));
});

test('the guard lets the audit plan the next round', () => {
  const home = tempHome();
  const runDir = prepare(home, VULN);
  const command = `node ${path.join(FIXTURES, '..', '..', 'scripts', 'ledger.mjs')} ${runDir} --next`;
  const r = node(home, 'hooks/guard.mjs', [], JSON.stringify({ session_id: 'test', tool_name: 'Bash', tool_input: { command } }));
  assert.equal(JSON.parse(r.stdout).hookSpecificOutput.permissionDecision, 'allow');
});

test('many small files are spread out, and a retry is at most half the failed batch', () => {
  const dir = tempHome();
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ dependencies: { next: '15.5.9' } }));
  for (let i = 0; i < 600; i++) {
    fs.mkdirSync(path.join(dir, 'app', 'api', `r${i}`), { recursive: true });
    fs.writeFileSync(path.join(dir, 'app', 'api', `r${i}`, 'route.ts'), `export const n = ${i};\n`);
  }
  const home = tempHome();
  const runDir = prepare(home, dir);
  let l = ledgerOf(runDir);
  assert.ok(l.batches.every((b) => b.files <= 60));
  assert.deepEqual([l.estimate.hunters, l.estimate.rounds, l.gate.confirm], [10, 2, true]);
  const failed = new Map(l.batches.flatMap((b) => b.units.map((u) => [u, b])));
  next(home, runDir);
  l = ledgerOf(runDir);
  const retries = l.batches.filter((b) => b.round === 2);
  assert.equal(retries.length, 6);
  for (const b of retries) for (const u of b.units) assert.ok(b.files <= failed.get(u).files / 2);
  assert.ok(JSON.parse(node(home, 'scripts/merge.mjs', ['candidates', runDir]).stdout).gate, 'verify gate is printed');
});

test('a hunter cannot vouch for another hunter\'s units, and late results still count', () => {
  const home = tempHome();
  const runDir = prepare(home, bigApp(20, 25));
  const [a, b] = ledgerOf(runDir).batches;
  write(runDir, a.id, { done: [...a.units, ...b.units], candidates: [] });
  next(home, runDir);
  const status = (id) => ledgerOf(runDir).units.find((u) => u.id === id).status;
  assert.equal(status(a.units[0]), 'hunted');
  assert.equal(status(b.units[0]), 'pending');
  while (next(home, runDir).hunters.length);
  assert.equal(status(b.units[0]), 'unfinished');
  finish(runDir, b);
  report(home, runDir);
  assert.equal(status(b.units[0]), 'hunted');
});

test('the report says when a project has more files than were read', () => {
  const home = tempHome();
  const runDir = prepare(home, VULN);
  assert.equal(readJSON(path.join(runDir, 'inventory.json')).truncated, false);
  const root = tempHome();
  for (let i = 0; i < 5; i++) fs.writeFileSync(path.join(root, `${i}.ts`), '');
  assert.equal(detect(root, [], [], 5).truncated, true);
  fs.writeFileSync(path.join(runDir, 'inventory.json'), JSON.stringify({ ...readJSON(path.join(runDir, 'inventory.json')), truncated: true }));
  assert.match(report(home, runDir), /more than 50,000 files/);
});

test('every planning step keeps the guard on', () => {
  const home = tempHome();
  const runDir = prepare(home, VULN);
  const marker = path.join(home, '.active', 'test.json');
  for (const step of [['ledger', [runDir, '--next']], ['merge', ['candidates', runDir]], ['merge', ['findings', runDir]]]) {
    fs.writeFileSync(marker, JSON.stringify({ ...readJSON(marker), started: '2020-01-01T00:00:00Z' }));
    node(home, `scripts/${step[0]}.mjs`, step[1]);
    assert.ok(Date.now() - Date.parse(readJSON(marker).started) < 60000, step.join(' '));
  }
  node(home, 'scripts/run.mjs', ['end', 'test']);
  node(home, 'scripts/merge.mjs', ['findings', runDir]);
  assert.ok(!fs.existsSync(marker), 'but never turns it back on');
});

test('one unit that never finishes is dropped after two attempts, even while others progress', () => {
  const home = tempHome();
  const runDir = prepare(home, bigApp(20, 25));
  const [first, ...others] = ledgerOf(runDir).batches;
  for (const b of others) finish(runDir, b);
  write(runDir, first.id, { done: first.units.slice(1), candidates: [] });
  assert.equal(next(home, runDir).hunters.length, 1);
  assert.deepEqual(next(home, runDir).hunters, []);
  assert.equal(ledgerOf(runDir).units.find((u) => u.id === first.units[0]).status, 'unfinished');
});

test('a retry has at most half the files, also when one file holds most of the bytes', () => {
  const dir = bigApp(60, 0);
  fs.writeFileSync(path.join(dir, 'app', 'api', 'r0', 'route.ts'), '// filler line\n'.repeat(2700));
  const home = tempHome();
  const runDir = prepare(home, dir);
  assert.equal(ledgerOf(runDir).batches[0].files, 60);
  next(home, runDir);
  for (const b of ledgerOf(runDir).batches.slice(1)) assert.ok(b.files <= 30, `${b.files} files`);
});
