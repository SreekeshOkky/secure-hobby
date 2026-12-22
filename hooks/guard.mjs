#!/usr/bin/env node
// PreToolUse guard. Enforces the read-only contract while an audit is running.
// It is active only when ~/.secure-hobby/.active/<session>.json exists (written by
// run.mjs start) or when the caller is one of this plugin's subagents, so normal
// Claude Code use is untouched.
//
//   Read/Grep/Glob   only inside the target, ~/.secure-hobby or the plugin; never secret files
//   Write/Edit       only the agents' own output files in the current run directory
//   Bash             only the audit pipeline's `node <plugin>/scripts/<x>.mjs ...`, no shell operators
//   Agent/Task       only secure-hobby subagents, never a pricier model than the agent's default
//   mcp__*           only servers/tools in trusted-mcp.json, only with --live, SQL catalog-only
//   WebFetch/Search  blocked
//   ScheduleWakeup/CronCreate/RemoteTrigger  blocked (a wake-up would re-run the audit)
//   anything else    blocked, except a short list of tools that cannot touch files, shells or the network
// Fails closed: any guard error while active denies the call.
import fs from 'node:fs';
import path from 'node:path';
import { HOME, ACTIVE, PLUGIN_ROOT, readJSON, insideDir, realpathOrResolve, isMain } from '../scripts/lib.mjs';
import { catalogOnlyViolation } from '../scripts/sql.mjs';

// Counted from the last pipeline step (see refreshMarker). Long enough to answer a question the next morning.
const STALE_MS = 24 * 3600 * 1000;
const SECRET_FILE = /(^|\/)(\.envrc|\.dev\.vars|[\w-]*\.env(\.(?!(?:example|sample|template|dist|defaults|d\.ts)$)[\w.-]+)?|\.git\/config|\.npmrc|\.netrc|\.pgpass|\.git-credentials|id_(?:rsa|ed25519|ecdsa|dsa)|credentials(?:\.json)?|service[-_]?account[\w.-]*\.json|[\w.-]+\.(?:pem|key|p12|pfx|keystore|jks))$/i;
const READ_TOOLS = { Read: 'file_path', Grep: 'path', Glob: 'path', LS: 'path' };
const WRITE_TOOLS = { Write: 'file_path', Edit: 'file_path', MultiEdit: 'file_path', NotebookEdit: 'notebook_path' };
const NETWORK_TOOLS = new Set(['WebFetch', 'WebSearch']);
// Scheduling a wake-up with the audit command re-runs the whole audit (seen in evals).
const SCHEDULING_TOOLS = new Set(['ScheduleWakeup', 'CronCreate', 'RemoteTrigger']);
// No file, shell or network access: leave these to the normal permission flow.
const HARMLESS_TOOLS = new Set([
  'AskUserQuestion', 'TodoWrite', 'TodoRead', 'TaskCreate', 'TaskUpdate', 'TaskList', 'TaskGet', 'TaskOutput', 'TaskStop',
  'ToolSearch', 'StructuredOutput', 'SubagentHandback', 'EnterPlanMode', 'ExitPlanMode',
]);
const PIPELINE_SCRIPTS = new Set(['run', 'detect', 'prescan', 'ledger', 'merge', 'validate-findings', 'render-report', 'redact']);
const TYPE_EXT = {
  js: ['.js', '.jsx', '.mjs', '.cjs', '.vue'], ts: ['.ts', '.tsx', '.mts', '.cts'], sql: ['.sql'], svelte: ['.svelte'], vue: ['.vue'],
  css: ['.css'], html: ['.html', '.htm'], md: ['.md', '.mdx'], json: ['.json'], toml: ['.toml'], yaml: ['.yaml', '.yml'],
};
const AGENT_DEFAULT_MODEL = { recon: 'haiku', hunter: 'sonnet', verifier: 'sonnet', 'live-checker': 'haiku' };
const MODEL_COST = { haiku: 1, sonnet: 2, opus: 3 };

const allow = (reason) => ({ decision: 'allow', reason });
const deny = (reason) => ({ decision: 'deny', reason: `secure-hobby guard: ${reason}` });

// A marker that exists but cannot be read still means an audit is running: with no known target,
// everything except ending the audit is denied.
function readMarker(file) {
  let text;
  try { text = fs.readFileSync(file, 'utf8'); } catch (e) { return e.code === 'ENOENT' ? null : { runDir: null, target: null }; }
  try {
    const m = JSON.parse(text);
    if (!m || typeof m.runDir !== 'string' || typeof m.target !== 'string') return { runDir: null, target: null };
    if (Date.now() - Date.parse(m.started) > STALE_MS) { fs.rmSync(file, { force: true }); return null; }
    return m;
  } catch { return { runDir: null, target: null }; }
}
function newestMarker() {
  try {
    return fs.readdirSync(ACTIVE).map((f) => readMarker(path.join(ACTIVE, f))).filter(Boolean)
      .sort((a, b) => (Date.parse(b.started) || 0) - (Date.parse(a.started) || 0))[0] || null;
  } catch { return null; }
}

export function loadContext(input) {
  const sid = String(input.session_id || '').replace(/[^\w-]/g, '');
  let marker = (sid && readMarker(path.join(ACTIVE, `${sid}.json`))) || readMarker(path.join(ACTIVE, '_global.json'));
  const ours = /^secure-hobby:/.test(String(input.agent_type || ''));
  if (!marker && ours) marker = newestMarker() || { runDir: null, target: null };
  if (!marker) return null;
  return {
    marker, ours,
    run: marker.runDir ? readJSON(path.join(marker.runDir, 'run.json'), {}) : {},
    target: marker.target ? realpathOrResolve(marker.target) : null,
    home: realpathOrResolve(HOME),
    plugin: realpathOrResolve(PLUGIN_ROOT),
    cwd: input.cwd || process.cwd(),
  };
}

// Names of secret files a recursive search of dir could reach, or null if the tree is too big to tell.
function secretNamesUnder(dir) {
  const names = new Set();
  const stack = [dir];
  let seen = 0;
  while (stack.length) {
    const d = stack.pop();
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      if (++seen > 100000) return null;
      if (e.isDirectory()) { if (e.name !== 'node_modules' && e.name !== '.git') stack.push(path.join(d, e.name)); }
      else if (SECRET_FILE.test(e.name)) names.add(e.name.toLowerCase());
    }
  }
  return names;
}
// True only when the glob or type cannot match any of the secret names. A file can match a glob
// only if its name ends with the literal text after the glob's last wildcard, so compare that.
function searchAvoids(names, { glob, type }) {
  const avoids = (suffixes) => suffixes.length > 0 && suffixes.every((s) => s && ![...names].some((n) => n.endsWith(s)));
  // In ripgrep a glob overrides the type, so a glob has to be safe on its own.
  if (!glob) return !!type && avoids(TYPE_EXT[type] || []);
  const expand = (g) => {
    const m = /\{([^{}]*)\}/.exec(g);
    return m ? m[1].split(',').flatMap((x) => expand(g.slice(0, m.index) + x + g.slice(m.index + m[0].length))) : [g];
  };
  const parts = String(glob).split(/\s+/).flatMap(expand).flatMap((g) => g.split(',')).filter((g) => g && !g.startsWith('!'));
  return avoids(parts.map((g) => g.split(/[*?[\]{}\\/]/).pop().toLowerCase()));
}

// Splits `node <script> <args>` the way a shell would, or returns null for anything where the shell
// could see something different: quotes inside a word, globs, braces, ~ or VAR=x in front.
function tokenize(cmd) {
  const word = `(?:"[^"]*"|'[^']*'|[^\\s"'*?\\[\\]{}()~!^#=][^\\s"'*?\\[\\]{}()~!^#]*)`;
  if (!new RegExp(`^node(?:[ \\t]+${word})+$`).test(cmd)) return null;
  return cmd.match(new RegExp(word, 'g')).map((w) => w.replace(/^(["'])(.*)\1$/, '$2'));
}

export function decide(tool, ti, ctx) {
  if (READ_TOOLS[tool]) {
    const abs = realpathOrResolve(path.resolve(ctx.cwd, ti[READ_TOOLS[tool]] || '.'));
    const inScope = [ctx.target, ctx.home, ctx.plugin].some((root) => root && insideDir(abs, root));
    if (!inScope) return deny(`${tool} outside the audit target (${abs}). Pass an explicit path inside ${ctx.target || 'the target'}.`);
    const isDir = fs.existsSync(abs) && fs.statSync(abs).isDirectory();
    if (tool === 'Grep' && /(^|\/)\.git(\/|$)/.test(abs)) return deny('searching inside .git is blocked; its config can hold a token');
    if (tool !== 'Glob' && !isDir && SECRET_FILE.test(abs)) return deny('secret files are only read by prescan.mjs, which masks their values. Use leads.json.');
    if (tool === 'Glob' && (path.isAbsolute(String(ti.pattern || '')) || /(^|[/{,])\.\.([/},]|$)/.test(String(ti.pattern || '')))) return deny('Glob patterns must be relative and stay inside path');
    if (tool === 'Grep') {
      // Brace groups multiply: a long glob could stall this hook past its timeout.
      if (String(ti.glob || '').length > 200 || (String(ti.glob || '').match(/\{/g) || []).length > 4) return deny('this glob is too complex to check; use a simple one such as "*.{ts,tsx}"');
      if (SECRET_FILE.test(String(ti.glob || '').replace(/[*{}]/g, ''))) return deny('grepping secret files is blocked; use leads.json');
      if (isDir) {
        const names = secretNamesUnder(abs);
        if (!names) return deny('this folder is too large to search safely; pass a narrower path');
        if (names.size && !searchAvoids(names, ti)) return deny('this search could read secret files such as .env. Pass a glob that only matches source files, for example "*.{ts,tsx}".');
      }
    }
    return allow('read inside audit scope');
  }
  if (WRITE_TOOLS[tool]) {
    const abs = realpathOrResolve(path.resolve(ctx.cwd, ti[WRITE_TOOLS[tool]] || ''));
    if (!insideDir(abs, ctx.home)) return deny(`writes are limited to ${HOME}; the audited project is never modified (${abs})`);
    if (insideDir(abs, path.join(ctx.home, 'cache'))) return deny('the cloned target in the cache is read-only');
    if (insideDir(abs, path.join(ctx.home, '.active'))) return deny('guard markers cannot be edited');
    if (ctx.target && insideDir(abs, ctx.target)) return deny('the audited project is never modified');
    const rel = ctx.marker.runDir ? path.relative(realpathOrResolve(ctx.marker.runDir), abs).split(path.sep).join('/') : '';
    const ok = rel === 'architecture.md' || /^(candidates|verdicts)\/[\w.-]+\.json$/.test(rel) || (ctx.run.live && /^live\/[\w.-]+\.json$/.test(rel));
    if (!ok) return deny('agents may only write their own output: architecture.md, candidates/*.json, verdicts/*.json or live/*.json in the current run directory');
    return allow('agent output file');
  }
  if (tool === 'Bash') {
    const cmd = String(ti.command || '').trim();
    if (/[;&|<>`$\\\n\r]/.test(cmd)) return deny('shell operators, substitutions and redirects are blocked during an audit');
    const [, script, ...rest] = tokenize(cmd) || [];
    const scripts = path.join(ctx.plugin, 'scripts');
    const scriptAbs = script ? realpathOrResolve(path.resolve(ctx.cwd, script)) : '';
    const name = path.basename(scriptAbs, '.mjs');
    if (scriptAbs && scriptAbs === path.join(scripts, `${name}.mjs`) && rest.every((a) => !/^--(require|import|eval|loader)/.test(a))) {
      if (!PIPELINE_SCRIPTS.has(name)) return deny(`${name}.mjs is not part of the audit pipeline`);
      // start would move the audit to another target or turn on --live; accept would hide findings.
      if (name === 'run' && rest[0] !== 'end') return deny('an audit is already running. End it first with `run.mjs end`, then start another one or accept risks');
      return allow('plugin script');
    }
    return deny(`only \`node "${path.join(PLUGIN_ROOT, 'scripts')}/<script>.mjs" ...\` may run during an audit. Target code is never executed.`);
  }
  if (tool === 'Agent' || tool === 'Task') {
    const type = String(ti.subagent_type || '');
    const m = /^secure-hobby:(recon|hunter|verifier|live-checker)$/.exec(type);
    if (!m) return deny('during an audit only secure-hobby subagents (recon, hunter, verifier, live-checker) may be launched');
    if (m[1] === 'live-checker' && !ctx.run.live) return deny('live checks were not requested (start the run with --live)');
    if (ti.model) {
      const want = MODEL_COST[ti.model];
      const base = MODEL_COST[AGENT_DEFAULT_MODEL[m[1]]];
      const deepOpus = ti.model === 'opus' && m[1] === 'verifier' && ctx.run.mode === 'deep';
      if (!want || (want > base && !deepOpus)) return deny(`model "${ti.model}" is more expensive than ${type}'s default; only --deep verifiers may use opus`);
    }
    return allow('secure-hobby subagent');
  }
  if (NETWORK_TOOLS.has(tool)) return deny('network tools are blocked during an audit; the code is the source of truth');
  if (SCHEDULING_TOOLS.has(tool)) return deny('scheduling is blocked during an audit; wait for the agents to report instead (subagent results return automatically)');
  if (tool.startsWith('mcp__')) {
    const trusted = readJSON(path.join(PLUGIN_ROOT, 'trusted-mcp.json'));
    if ((trusted.passthroughPrefixes || []).some((p) => tool.startsWith(p))) return {};
    const [, server, ...rest] = tool.split('__');
    const name = rest.join('__');
    const entry = Object.entries(trusted.servers).find(([id, s]) => (s.names || [id]).includes(server));
    if (!entry) return deny(`MCP server "${server}" is not in trusted-mcp.json`);
    if (!ctx.run.live) return deny('live checks were not requested (start the run with --live)');
    if (new RegExp(trusted.alwaysDeny).test(name)) return deny(`"${name}" can change your project, so it is always blocked`);
    const [, conf] = entry;
    if (!conf.allow.includes(name)) return deny(`"${name}" is not on the ${entry[0]} allowlist in trusted-mcp.json`);
    if (conf.sqlGuard && name === conf.sqlGuard.tool) {
      const why = catalogOnlyViolation(ti[conf.sqlGuard.arg || 'query']);
      if (why) return deny(`${name} blocked: ${why}`);
    }
    return allow('trusted read-only MCP tool');
  }
  if (HARMLESS_TOOLS.has(tool) || (tool === 'Skill' && /^secure-hobby:/.test(String(ti.skill || '')))) return {};
  return deny(`"${tool}" is not needed for an audit, so it is blocked until the audit ends`);
}

function log(ctx, tool, res) {
  if (!ctx.marker.runDir || !res.decision || (res.decision === 'allow' && tool !== 'Bash' && !tool.startsWith('mcp__'))) return;
  try { fs.appendFileSync(path.join(ctx.marker.runDir, 'guard.log'), `${new Date().toISOString()} ${res.decision} ${tool} ${res.reason}\n`, { mode: 0o600 }); } catch {}
}

async function main() {
  let raw = '';
  for await (const chunk of process.stdin) raw += chunk;
  let input;
  try { input = JSON.parse(raw || '{}'); } catch { input = null; }
  // Unparseable input: no session id to match, so deny if any audit is active.
  if (!input) {
    if (newestMarker()) write(deny('unreadable hook input during an audit; failing closed'));
    process.exit(0);
  }
  let ctx;
  try { ctx = loadContext(input); } catch (e) {
    write(deny(`guard error (${e.message}); failing closed`));
    process.exit(0);
  }
  if (!ctx) process.exit(0);
  let res;
  try { res = decide(String(input.tool_name || ''), input.tool_input || {}, ctx); } catch (e) { res = deny(`guard error (${e.message}); failing closed`); }
  log(ctx, String(input.tool_name || ''), res);
  if (res.decision) write(res);
  process.exit(0);
}

function write(res) {
  process.stdout.write(JSON.stringify({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: res.decision, permissionDecisionReason: res.reason } }));
}

if (isMain(import.meta.url)) main();
