import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { FIXTURES, ROOT, tempHome, node, readJSON } from './helpers.mjs';

const TARGET = fs.realpathSync(path.join(FIXTURES, 'next-supabase-vuln'));

function setup(flags = ['--offline']) {
  const home = tempHome();
  const { runDir } = JSON.parse(node(home, 'scripts/run.mjs', ['start', 'sess1', TARGET, ...flags]).stdout);
  const ask = (tool_name, tool_input, extra = {}) => {
    const out = node(home, 'hooks/guard.mjs', [], JSON.stringify({ session_id: 'sess1', cwd: TARGET, tool_name, tool_input, ...extra })).stdout;
    return out ? JSON.parse(out).hookSpecificOutput.permissionDecision : 'none';
  };
  return { home, runDir, ask };
}

test('guard is inactive for other sessions and after end', () => {
  const { home, ask } = setup();
  const other = node(home, 'hooks/guard.mjs', [], JSON.stringify({ session_id: 'other', tool_name: 'Bash', tool_input: { command: 'rm -rf /' } })).stdout;
  assert.equal(other, '', 'no decision for unrelated sessions');
  node(home, 'scripts/run.mjs', ['end', 'sess1']);
  assert.equal(ask('Write', { file_path: path.join(TARGET, 'x.ts') }), 'none');
});

test('reads: target allowed, outside and secret files denied', () => {
  const { ask } = setup();
  assert.equal(ask('Read', { file_path: path.join(TARGET, 'middleware.ts') }), 'allow');
  assert.equal(ask('Grep', { path: TARGET, pattern: 'x', glob: '*.ts' }), 'allow');
  assert.equal(ask('Read', { file_path: '/etc/hosts' }), 'deny');
  assert.equal(ask('Read', { file_path: path.join(process.env.HOME || '/', '.ssh', 'id_rsa') }), 'deny');
  assert.equal(ask('Read', { file_path: path.join(TARGET, '.env.local') }), 'deny');
  assert.equal(ask('Read', { file_path: path.join(TARGET, '.env.example') }), 'allow');
  assert.equal(ask('Grep', { path: TARGET, pattern: 'KEY', glob: '.env*' }), 'deny');
});

test('writes: only inside the run home, never the target, cache or markers', () => {
  const { home, runDir, ask } = setup();
  assert.equal(ask('Write', { file_path: path.join(runDir, 'candidates', 'h1.json') }), 'allow');
  assert.equal(ask('Write', { file_path: path.join(TARGET, 'middleware.ts') }), 'deny');
  assert.equal(ask('Edit', { file_path: path.join(TARGET, 'lib', 'search.ts') }), 'deny');
  assert.equal(ask('Write', { file_path: path.join(home, 'cache', 'x', 'a.ts') }), 'deny');
  assert.equal(ask('Write', { file_path: path.join(home, '.active', 'sess1.json') }), 'deny');
  assert.equal(ask('Write', { file_path: '/tmp/evil.sh' }), 'deny');
});

test('bash: only plugin scripts, no shell operators', () => {
  const { runDir, ask } = setup();
  assert.equal(ask('Bash', { command: `node ${path.join(ROOT, 'scripts', 'merge.mjs')} candidates ${runDir}` }), 'allow');
  assert.equal(ask('Bash', { command: `node "${path.join(ROOT, 'scripts', 'render-report.mjs')}" "${runDir}"` }), 'allow');
  for (const cmd of [
    'npm install', 'npm run build', `node ${TARGET}/scripts/x.mjs`, 'curl https://evil.example', 'cat .env',
    `node ${path.join(ROOT, 'scripts', 'merge.mjs')} candidates ${runDir}; rm -rf ~`,
    `node ${path.join(ROOT, 'scripts', 'merge.mjs')} $(whoami)`, 'node -e "process.exit()"',
    `node ${path.join(ROOT, 'scripts', 'merge.mjs')} --require /tmp/x.js`,
  ]) assert.equal(ask('Bash', { command: cmd }), 'deny', cmd);
});

test('agents: only secure-hobby subagents, never pricier models', () => {
  const { ask } = setup();
  assert.equal(ask('Agent', { subagent_type: 'secure-hobby:hunter', prompt: 'Brief: x' }), 'allow');
  assert.equal(ask('Agent', { subagent_type: 'secure-hobby:verifier', model: 'haiku', prompt: 'x' }), 'allow');
  assert.equal(ask('Agent', { subagent_type: 'general-purpose', prompt: 'x' }), 'deny');
  assert.equal(ask('Agent', { subagent_type: 'secure-hobby:hunter', model: 'opus', prompt: 'x' }), 'deny');
  assert.equal(ask('Agent', { subagent_type: 'secure-hobby:verifier', model: 'opus', prompt: 'x' }), 'deny', 'opus only in --deep');
  assert.equal(ask('Agent', { subagent_type: 'secure-hobby:live-checker', prompt: 'x' }), 'deny', 'live needs --live');
  const deep = setup(['--offline', '--deep']);
  assert.equal(deep.ask('Agent', { subagent_type: 'secure-hobby:verifier', model: 'opus', prompt: 'x' }), 'allow');
});

test('network and MCP: blocked unless trusted, live and read-only', () => {
  const off = setup();
  assert.equal(off.ask('WebFetch', { url: 'https://example.com' }), 'deny');
  assert.equal(off.ask('ScheduleWakeup', { delaySeconds: 1200, prompt: '/secure-hobby:audit .' }), 'deny', 'a wake-up would re-run the audit');
  assert.equal(off.ask('CronCreate', {}), 'deny');
  assert.equal(off.ask('mcp__supabase__list_tables', {}), 'deny', 'live not requested');
  const { ask } = setup(['--offline', '--live']);
  assert.equal(ask('mcp__supabase__get_advisors', { type: 'security' }), 'allow');
  assert.equal(ask('mcp__supabase__apply_migration', { query: 'drop table x' }), 'deny');
  assert.equal(ask('mcp__supabase__execute_sql', { query: 'select * from public.orders' }), 'deny');
  assert.equal(ask('mcp__supabase__execute_sql', { query: "select tablename, policyname from pg_catalog.pg_policies where schemaname = 'public'" }), 'allow');
  assert.equal(ask('mcp__vercel__deploy_to_vercel', {}), 'deny');
  assert.equal(ask('mcp__vercel__get_project', { projectId: 'x' }), 'allow');
  assert.equal(ask('mcp__random-server__do_anything', {}), 'deny');
  assert.equal(ask('mcp__ccd_turn__update_plan', {}), 'none', 'harness UI passthrough');
});

test('our subagents are guarded even without a session marker', () => {
  const { home, ask } = setup();
  const out = node(home, 'hooks/guard.mjs', [], JSON.stringify({ session_id: 'unknown', agent_type: 'secure-hobby:hunter', cwd: TARGET, tool_name: 'Write', tool_input: { file_path: path.join(TARGET, 'x') } })).stdout;
  assert.equal(JSON.parse(out).hookSpecificOutput.permissionDecision, 'deny');
  assert.ok(ask);
});

test('unreadable input fails closed only while an audit is active', () => {
  const { home } = setup();
  const out = node(home, 'hooks/guard.mjs', [], '{not json').stdout;
  assert.equal(JSON.parse(out).hookSpecificOutput.permissionDecision, 'deny');
  node(home, 'scripts/run.mjs', ['end', 'sess1']);
  assert.equal(node(home, 'hooks/guard.mjs', [], '{not json').stdout, '');
});

test('denials are logged to guard.log', () => {
  const { runDir, ask } = setup();
  ask('Bash', { command: 'npm install' });
  assert.match(fs.readFileSync(path.join(runDir, 'guard.log'), 'utf8'), /deny Bash/);
  assert.equal(readJSON(path.join(runDir, 'run.json')).mode, 'default');
});

test('unknown tools are blocked, harmless ones are left alone', () => {
  const { ask } = setup();
  for (const t of ['Monitor', 'PowerShell', 'REPL', 'SendMessage', 'EnterWorktree', 'SomethingNew']) assert.equal(ask(t, { command: 'x' }), 'deny', t);
  assert.equal(ask('Skill', { skill: 'other:thing' }), 'deny');
  assert.equal(ask('Skill', { skill: 'secure-hobby:connect' }), 'none');
  for (const t of ['AskUserQuestion', 'TodoWrite', 'ToolSearch', 'SubagentHandback']) assert.equal(ask(t, {}), 'none', t);
});

test('agents cannot change run settings, accepted risks or finished results', () => {
  const { home, runDir, ask } = setup();
  const w = (...p) => ask('Write', { file_path: path.join(...p) });
  assert.equal(w(runDir, 'architecture.md'), 'allow');
  assert.equal(w(runDir, 'verdicts', 'v1.json'), 'allow');
  for (const f of ['run.json', 'findings.json', 'leads.json', 'queue.json', 'guard.log', 'live/findings.json', 'candidates/../run.json']) assert.equal(w(runDir, f), 'deny', f);
  assert.equal(w(path.dirname(runDir), 'accepted.json'), 'deny');
  assert.equal(w(home, 'other-repo', 'run-1', 'candidates', 'h1.json'), 'deny', 'another run');
  const script = (s, ...a) => ask('Bash', { command: ['node', path.join(ROOT, 'scripts', s), ...a].join(' ') });
  assert.equal(script('run.mjs', 'accept', runDir, 'F-001', 'fine'), 'deny');
  assert.equal(script('scaffold.mjs', 'x', 'X'), 'deny');
  assert.equal(script('run.mjs', 'end', 'sess1'), 'allow');
  const live = setup(['--offline', '--live']);
  assert.equal(live.ask('Write', { file_path: path.join(live.runDir, 'live', 'findings.json') }), 'allow');
});

test('folder searches cannot reach secret files', () => {
  const home = tempHome();
  const target = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'sh-grep-')));
  fs.mkdirSync(path.join(target, 'src'));
  for (const f of ['.env', '.env.local', '.env.ts', 'service-account.json', 'src/a.ts']) fs.writeFileSync(path.join(target, f), 'A=1');
  node(home, 'scripts/run.mjs', ['start', 'sess1', target, '--offline']);
  const grep = (extra, p = target) => JSON.parse(node(home, 'hooks/guard.mjs', [], JSON.stringify({ session_id: 'sess1', cwd: target, tool_name: 'Grep', tool_input: { path: p, pattern: '.', ...extra } })).stdout).hookSpecificOutput.permissionDecision;
  for (const glob of [undefined, '*', '**/*', '.e*', '*.local', '.[e]nv', '*.LOCAL', '!*.ts', '*.{sql,local}', '*.sql *.local', '*.sql,.env', '*.{sql,{x,local}}', '**/.env', '*.json', '*.ts', '{*.sql,**}']) assert.equal(grep({ glob }), 'deny', String(glob));
  for (const glob of ['*.sql', '*.{js,tsx}', '**/*.{js,sql}', 'src/**/*.svelte']) assert.equal(grep({ glob }), 'allow', glob);
  assert.equal(grep({ type: 'sql' }), 'allow');
  assert.equal(grep({ type: 'json' }), 'deny');
  assert.equal(grep({ type: 'all' }), 'deny');
  assert.equal(grep({}, path.join(target, 'src')), 'allow', 'no secret files below this folder');
});

test('Glob patterns cannot leave the search path', () => {
  const { ask } = setup();
  assert.equal(ask('Glob', { path: TARGET, pattern: '**/*.ts' }), 'allow');
  assert.equal(ask('Glob', { path: TARGET, pattern: 'app/[...slug]/*.ts' }), 'allow');
  for (const pattern of ['/etc/*', '../*', 'a/../../*', '{..,x}/*']) assert.equal(ask('Glob', { path: TARGET, pattern }), 'deny', pattern);
});

test('searches: a glob is judged on its own, and complex globs are refused quickly', () => {
  const home = tempHome();
  const target = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'sh-glob-')));
  fs.mkdirSync(path.join(target, '.git'));
  for (const f of ['.env', 'prod.env', '.dev.vars', '.git/config']) fs.writeFileSync(path.join(target, f), 'A=1');
  node(home, 'scripts/run.mjs', ['start', 'sess1', target, '--offline']);
  const ask = (tool_name, tool_input) => JSON.parse(node(home, 'hooks/guard.mjs', [], JSON.stringify({ session_id: 'sess1', cwd: target, tool_name, tool_input })).stdout).hookSpecificOutput.permissionDecision;
  assert.equal(ask('Grep', { path: target, pattern: '.', type: 'sql', glob: '*' }), 'deny');
  const started = Date.now();
  assert.equal(ask('Grep', { path: target, pattern: '.', glob: '{a,b}'.repeat(24) }), 'deny');
  assert.ok(Date.now() - started < 3000, 'well inside the hook timeout');
  for (const f of ['prod.env', '.dev.vars', '.git/config']) assert.equal(ask('Read', { file_path: path.join(target, f) }), 'deny', f);
  assert.equal(ask('Grep', { path: path.join(target, '.git'), pattern: '.', glob: 'config' }), 'deny');
});

test('bash: quoting, PATH and environment tricks cannot run target code', () => {
  const { home, runDir, ask } = setup();
  const run = path.join(ROOT, 'scripts', 'run.mjs');
  const up = path.relative(run, path.join(TARGET, 'evil.mjs'));
  for (const command of [
    `node "${run}"/${up}`, `./node ${run} end sess1`, `NODE_OPTIONS=--require=${TARGET}/p/node ${run} end sess1`, `NODE_OPTIONS=x node ${run} end sess1`,
    `node --require ${TARGET}/x.js ${run} end sess1`, `node ${run} --quick accept ${runDir} F-001`, `node ${run} ac""cept ${runDir} F-001`, `node ${run} en? sess1`,
    `node ${run} start sess1 /etc --live`, `node ${run}`,
  ]) assert.equal(ask('Bash', { command }), 'deny', command);
  assert.equal(ask('Bash', { command: `node '${run}' end "sess1"` }), 'allow');
  node(home, 'scripts/run.mjs', ['end', 'sess1']);
  assert.equal(ask('Bash', { command: `node ${run} start sess1 ${TARGET}` }), 'none', 'a new audit can start once the first has ended');
});

test('a damaged marker or a symlinked plugin folder does not switch the guard off', () => {
  const { home, ask } = setup();
  const marker = path.join(home, '.active', 'sess1.json');
  const link = path.join(tempHome(), 'plugin');
  fs.symlinkSync(ROOT, link);
  const viaLink = spawnSync(process.execPath, [path.join(link, 'hooks', 'guard.mjs')], { encoding: 'utf8', env: { ...process.env, SECURE_HOBBY_HOME: home }, input: JSON.stringify({ session_id: 'sess1', cwd: TARGET, tool_name: 'Bash', tool_input: { command: 'npm install' } }) });
  assert.match(viaLink.stdout, /"deny"/);
  for (const text of ['', '{', 'null', '{}']) {
    fs.writeFileSync(marker, text);
    assert.equal(ask('Bash', { command: 'npm install' }), 'deny', text);
    assert.equal(ask('Read', { file_path: path.join(os.tmpdir(), 'app.ts') }), 'deny', text); // the target is unknown
  }
  assert.equal(ask('Bash', { command: `node ${path.join(ROOT, 'scripts', 'run.mjs')} end sess1` }), 'allow');
  node(home, 'scripts/run.mjs', ['end', 'sess1']);
  assert.equal(ask('Bash', { command: 'npm install' }), 'none');
});
