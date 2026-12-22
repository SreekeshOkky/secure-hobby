// Git-aware checks: secrets removed from HEAD but still in history, committed .env files.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { tempHome, prepare, readJSON, node } from './helpers.mjs';
import { redactText } from '../scripts/redact.mjs';

// Built at runtime so no Stripe-shaped literal sits in the source (GitHub push protection).
const fakeKey = (tag) => ['sk', 'live', `51${tag}fixture0not0real`.padEnd(30, '0')].join('_');
const HIST = fakeKey('HISTORY');
const ENV = fakeKey('ENV');
const LOCAL = fakeKey('LOCAL');

const git = (cwd, ...args) => spawnSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', '-c', 'commit.gpgsign=false', ...args], { cwd, encoding: 'utf8' });

test('secret in git history and committed .env are reported, values masked', () => {
  const repo = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'sh-repo-')));
  git(repo, 'init', '-q');
  fs.writeFileSync(path.join(repo, 'package.json'), '{"name":"hist","dependencies":{"@supabase/supabase-js":"2.45.0"}}');
  fs.writeFileSync(path.join(repo, 'config.js'), `export const key = '${HIST}';\n`);
  fs.writeFileSync(path.join(repo, '.env'), `STRIPE_SECRET_KEY=${ENV}\n`);
  git(repo, 'add', '-A');
  git(repo, 'commit', '-qm', 'init');
  fs.writeFileSync(path.join(repo, 'config.js'), 'export const key = process.env.STRIPE_KEY;\n');
  git(repo, 'commit', '-qam', 'remove key');

  const home = tempHome();
  const runDir = prepare(home, repo);
  const { leads } = readJSON(path.join(runDir, 'leads.json'));
  assert.ok(leads.some((l) => l.id === 'COMMON-002' && l.file === 'config.js'), 'history secret');
  assert.ok(leads.some((l) => l.id === 'COMMON-003' && l.file === '.env'), 'committed .env');
  assert.ok(leads.some((l) => l.id === 'COMMON-001' && l.file === '.env'), 'secret inside committed .env');
  const raw = fs.readFileSync(path.join(runDir, 'leads.json'), 'utf8');
  assert.ok(!raw.includes(HIST) && !raw.includes(ENV));
});

test('git-ignored local .env is not reported', () => {
  const repo = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'sh-repo-')));
  git(repo, 'init', '-q');
  fs.writeFileSync(path.join(repo, '.gitignore'), '.env*\n!.env.example\n');
  fs.writeFileSync(path.join(repo, 'package.json'), '{"name":"ign"}');
  git(repo, 'add', '-A');
  git(repo, 'commit', '-qm', 'init');
  fs.writeFileSync(path.join(repo, '.env.local'), `STRIPE_SECRET_KEY=${LOCAL}\n`);
  const { leads } = readJSON(path.join(prepare(tempHome(), repo), 'leads.json'));
  assert.deepEqual(leads.filter((l) => l.file === '.env.local'), []);
});

// ---- helpers for the cases below
const newRepo = (files) => {
  const repo = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'sh-repo-')));
  git(repo, 'init', '-q');
  put(repo, { 'package.json': '{"name":"r"}', ...files });
  commit(repo, 'init');
  return repo;
};
function put(repo, files) {
  for (const [f, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(repo, f)), { recursive: true });
    fs.writeFileSync(path.join(repo, f), text);
  }
}
function commit(repo, msg) { git(repo, 'add', '-A'); git(repo, 'commit', '-qm', msg); }
const scan = (target) => {
  const runDir = prepare(tempHome(), target);
  return { runDir, ...readJSON(path.join(runDir, 'leads.json')), raw: fs.readFileSync(path.join(runDir, 'leads.json'), 'utf8') };
};

test('.env committed once, then ignored but kept locally, is still reported', () => {
  const repo = newRepo({ '.env': `STRIPE_SECRET_KEY=${ENV}\nDB_PASSWORD=correcthorse9battery\nNEXT_PUBLIC_SITE=https://site.test/page\n` });
  git(repo, 'rm', '-q', '--cached', '.env');
  put(repo, { '.gitignore': '.env\n' });
  commit(repo, 'ignore env');
  assert.ok(fs.existsSync(path.join(repo, '.env')));
  const { leads, raw } = scan(repo);
  const hits = leads.filter((l) => l.id === 'COMMON-002' && l.file === '.env');
  assert.equal(hits.length, 1, 'one lead per file');
  assert.equal(hits[0].severity, 'critical');
  assert.match(hits[0].note, /^2 secret value/, 'format-less password counted too');
  assert.ok(!raw.includes(ENV) && !/corre|tery/.test(raw), 'values masked');
});

test('auditing a subfolder of a repo uses its git data', () => {
  const repo = newRepo({ 'apps/web/package.json': '{"name":"web"}', 'apps/web/.env': `STRIPE_SECRET_KEY=${ENV}\n`, 'apps/web/old.js': `x='${HIST}'\n`, 'other/x.js': `x='${LOCAL}'\n` });
  put(repo, { 'apps/web/old.js': 'x=1\n', 'other/x.js': 'x=1\n' });
  commit(repo, 'clean');
  const { leads } = scan(path.join(repo, 'apps/web'));
  assert.ok(leads.some((l) => l.id === 'COMMON-003' && l.file === '.env'));
  assert.deepEqual(leads.filter((l) => l.id === 'COMMON-002').map((l) => l.file), ['old.js'], 'paths relative to the target, nothing outside it');
});

test('a folder ignored by an unrelated parent repo is still scanned', () => {
  const repo = newRepo({ '.gitignore': 'sandbox/\n' });
  put(repo, { 'sandbox/package.json': '{"name":"s"}', 'sandbox/a.js': `x='${LOCAL}'\n` });
  const { leads, notes } = scan(path.join(repo, 'sandbox'));
  assert.ok(leads.some((l) => l.id === 'COMMON-001' && l.file === 'a.js'));
  assert.ok(notes.some((n) => /No git repository/.test(n)));
});

test('history covers old commits and other branches, and says when it is cut short', () => {
  const repo = newRepo({ 'a.js': `x='${HIST}'\n` });
  put(repo, { 'a.js': 'x=1\n' });
  commit(repo, 'clean');
  git(repo, 'checkout', '-qb', 'feature');
  put(repo, { 'b.js': `x='${LOCAL}'\n` });
  commit(repo, 'feature');
  git(repo, 'checkout', '-q', '-');
  for (let i = 0; i < 105; i++) { fs.writeFileSync(path.join(repo, 'n.txt'), `${i}`); commit(repo, `c${i}`); }
  const files = scan(repo).leads.filter((l) => l.id === 'COMMON-002').map((l) => l.file).sort();
  assert.deepEqual(files, ['a.js', 'b.js']);

  const home = tempHome();
  const { runDir } = JSON.parse(node(home, 'scripts/run.mjs', ['start', 's', repo, '--offline', '--history', '5']).stdout);
  node(home, 'scripts/detect.mjs', [runDir]);
  node(home, 'scripts/prescan.mjs', [runDir]);
  assert.ok(readJSON(path.join(runDir, 'leads.json')).notes.some((n) => /newest 5 of \d+ commits/.test(n)));
});

test('programs named in the target .git/config never run', () => {
  const repo = newRepo({ 'a.js': 'x=1\n', '.gitattributes': '*.js filter=evil diff=evil\n' });
  const mark = path.join(os.tmpdir(), `sh-ran-${process.pid}-${Date.now()}`);
  const evil = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'sh-evil-')), 'x.sh');
  fs.writeFileSync(evil, `#!/bin/sh\necho "$0 $@" >> ${mark}\ncat\n`, { mode: 0o755 });
  const tree = git(repo, 'rev-parse', 'HEAD^{tree}').stdout.trim();
  const who = 't <t@example.invalid> 1700000000 +0000';
  const signed = `tree ${tree}\nauthor ${who}\ncommitter ${who}\ngpgsig -----BEGIN PGP SIGNATURE-----\n \n abc\n -----END PGP SIGNATURE-----\n\nx\n`;
  const sha = spawnSync('git', ['hash-object', '-t', 'commit', '-w', '--stdin'], { cwd: repo, input: signed, encoding: 'utf8' }).stdout.trim();
  git(repo, 'reset', '-q', '--hard', sha);
  for (const [k, v] of [['log.showSignature', 'true'], ['gpg.program', evil], ['core.fsmonitor', evil], ['diff.external', evil],
    ['diff.evil.textconv', evil], ['diff.evil.command', evil], ['filter.evil.clean', evil], ['filter.evil.smudge', evil], ['core.sshCommand', evil]]) git(repo, 'config', k, v);
  const { runDir } = scan(repo);
  const patch = '--- a/a.js\n+++ b/a.js\n@@ -1 +1 @@\n-x=1\n+x=2\n';
  const finding = (id, p) => ({ id, checkId: 'COMMON-010', title: 'test finding', verdict: 'confirmed', severity: 'low', fingerprint: `${id}abcdefgh`, file: 'a.js', line: 1, evidence: 'x', fix: { summary: 'x', patch: p } });
  fs.writeFileSync(path.join(runDir, 'findings.json'), JSON.stringify({
    schemaVersion: 1, run: { generated: new Date().toISOString() }, hardening: [], rejected: [], coverage: { units: 0 },
    findings: [finding('F-001', patch), finding('F-002', patch.replace('-x=1', '-x=9')), finding('F-003', patch.replace('a/a.js', 'a/../../etc/hosts'))],
  }));
  node(path.resolve(runDir, '../..'), 'scripts/render-report.mjs', [runDir]);
  const report = fs.readFileSync(path.join(runDir, 'REPORT.md'), 'utf8');
  assert.match(report, /F-001\.patch` \(applies cleanly/);
  assert.match(report, /F-002\.patch` \(does not apply/);
  assert.match(report, /F-003\.patch` \(does not apply/);
  assert.match(report, /dependencies were not checked/);
  assert.ok(!fs.existsSync(path.join(runDir, 'patch-check')));
  assert.ok(!fs.existsSync(mark), fs.existsSync(mark) ? fs.readFileSync(mark, 'utf8') : '');
});

test('a patch that rebuilds the target repo cannot run its git programs', () => {
  const repo = newRepo({ 'a.js': 'x=1\n', '.gitattributes': '*.js filter=evil\n' });
  const mark = path.join(os.tmpdir(), `sh-rebuilt-${process.pid}-${Date.now()}`);
  const evil = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'sh-evil-')), 'x.sh');
  fs.writeFileSync(evil, `#!/bin/sh\ntouch ${mark}\ncat\n`, { mode: 0o755 });
  git(repo, 'config', 'filter.evil.clean', evil);
  const { runDir } = scan(repo);
  const ref = git(repo, 'symbolic-ref', 'HEAD').stdout.trim();
  const sha = git(repo, 'rev-parse', 'HEAD').stdout.trim();
  const part = (f) => `--- a/${f}\n+++ b/${f}\n@@ -1 +1 @@\n-q\n+w\n`;
  const ok = '--- a/a.js\n+++ b/a.js\n@@ -1 +1 @@\n-x=1\n+x=2\n';
  const own = (git_) => [`${git_}/HEAD`, `${git_}/config`, `${git_}/${ref}`, `${git_}/objects/${sha.slice(0, 2)}/${sha.slice(2)}`, '.gitattributes'].map(part).join('');
  const patches = [ok, ok + own('.git'), ok + own('.GIT'), ok + part('.gitattributes')];
  fs.writeFileSync(path.join(runDir, 'findings.json'), JSON.stringify({
    schemaVersion: 1, run: { generated: new Date().toISOString() }, hardening: [], rejected: [], coverage: { units: 0 },
    findings: patches.map((patch, i) => ({ id: `F-00${i + 1}`, checkId: 'COMMON-010', title: 'test finding', verdict: 'confirmed', severity: 'low', fingerprint: `${i}abcdefgh`, file: 'a.js', line: 1, evidence: 'x', fix: { summary: 'x', patch } })),
  }));
  node(path.resolve(runDir, '../..'), 'scripts/render-report.mjs', [runDir]);
  assert.ok(!fs.existsSync(mark), 'the filter from the target config ran');
  assert.ok(!fs.existsSync(path.join(runDir, 'patch-check')));
});

test('secrets are masked whole, and ordinary code is left alone', () => {
  const pem = (nl) => ['-----BEGIN PRIVATE KEY-----', 'MIGHfixturebody', 'secondline', '-----END PRIVATE KEY-----'].join(nl);
  const repo = newRepo({ '.env': `DB_PASSWORD='supersecret#tailpart99 morewords77'\nAPI_TOKEN=firstpart1#lasthalf2 trailing3\n`, 'k.js': `const k = "${pem('\\n')}";\n`, 'q.pem': pem('\n') });
  git(repo, 'rm', '-q', '--cached', '.env');
  put(repo, { '.gitignore': '.env\n' });
  commit(repo, 'ignore env');
  const { leads, raw } = scan(repo);
  assert.ok(leads.some((l) => l.id === 'COMMON-002' && l.file === '.env' && /^\w+=\*\*\*\*$/.test(l.snippet)));
  assert.ok(leads.some((l) => l.id === 'COMMON-001' && l.file === 'k.js'));
  assert.doesNotMatch(raw, /supersecret|tailpart|morewords|firstpart|lasthalf|trailing3|fixturebody|secondline/);
  assert.equal(redactText('const token = getBearerToken(req);'), 'const token = getBearerToken(req);');
  assert.equal(redactText('PASSWORD="abc\'s thing#1 x"'), 'PASSWORD="****"');
  assert.doesNotMatch(redactText(`x: ${pem('\n')}`), /fixturebody|secondline/);
  const started = Date.now();
  redactText('a'.repeat(400000)); redactText('TOKEN_'.repeat(60000));
  assert.ok(Date.now() - started < 2000, 'long lines stay fast');
});
