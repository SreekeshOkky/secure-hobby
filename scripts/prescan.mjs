#!/usr/bin/env node
// Phase 1b: deterministic lead generation. No model tokens.
//   prescan.mjs <runDir>
// Runs each detected pack's prescan.json rules and analyzers.mjs, plus the core
// builtins (secrets, git history, env files, dependency versions). Secret values
// are masked before anything is written. Writes leads.json and leads.md.
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  loadRun, readJSON, readText, writeJSON, writeFile, matchAny, matchGlob, matchRooted, lineIndex, lineAt, git, gitInfo,
  isTextCandidate, sevRank, cmpVersion, die, isMain, PLUGIN_ROOT,
} from './lib.mjs';
import { findSecrets, isPlaceholder, mask, redactText } from './redact.mjs';
import * as sql from './sql.mjs';
import { scanDeps } from './deps.mjs';

const ENV_FILE = /(^|\/)\.env(\.[\w.-]+)?$/;
const ENV_EXAMPLE = /\.(example|sample|template|dist|defaults)$/;
const HISTORY_SKIP = ['package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lock', '*.min.js', '*.map', 'node_modules/**']
  .map((g) => `:(exclude,glob)**/${g}`);

// Returns the value of a secret-looking KEY=value line, or null.
function envSecret(line) {
  const m = /^\s*(?:export\s+)?([A-Za-z_]\w*)\s*=\s*["']?([^"'\s#]{8,})/.exec(line);
  if (!m || !/SECRET|TOKEN|PASSW|PRIVATE|SERVICE_ROLE|API_?KEY|ACCESS_KEY/i.test(m[1])) return null;
  if (/PUBLIC|ANON|PUBLISHABLE/i.test(m[1].replace(/^(NEXT_PUBLIC|PUBLIC)_(?=.*(SECRET|SERVICE_ROLE|PRIVATE))/i, '')) || isPlaceholder(m[2])) return null;
  return m[2];
}

export async function prescan(runDir) {
  const run = loadRun(runDir);
  const inv = readJSON(path.join(runDir, 'inventory.json'));
  const target = run.target;
  const cache = new Map();
  const read = (rel) => {
    if (!cache.has(rel)) cache.set(rel, readText(path.join(target, rel)));
    return cache.get(rel);
  };
  const { tracked, ignored } = gitInfo(target);
  const leads = [];
  const seen = new Set();
  const lead = (l) => {
    const key = `${l.id}|${l.file}|${l.line}|${l.snippet || ''}`;
    if (seen.has(key)) return;
    seen.add(key);
    leads.push({ provider: l.provider || 'common', line: null, note: '', ...l, snippet: l.snippet ? redactText(l.snippet).slice(0, 200) : '' });
  };
  const textFiles = inv.files.filter((f) => isTextCandidate(f.path, f.size));
  const notes = [];

  const builtins = {
    secrets(rule) {
      for (const f of textFiles) {
        const isEnv = ENV_FILE.test(f.path) && !ENV_EXAMPLE.test(f.path);
        const local = tracked ? !tracked.has(f.path) && ignored(f.path) : false;
        if (isEnv && (local || !tracked)) continue; // local, git-ignored env files are expected
        if (local) continue;
        const text = read(f.path);
        if (!text) continue;
        const lineOf = lineIndex(text);
        for (const s of findSecrets(text)) {
          const line = lineOf(s.index);
          lead({
            id: rule.id, title: s.title, severity: s.severity, file: f.path, line, snippet: lineAt(text, line),
            note: `${tracked ? (tracked.has(f.path) ? 'Committed to git.' : 'Untracked: will be committed unless ignored.') : 'No git metadata: confirm whether this file is published.'} Rotate the key; deleting it is not enough.`,
            value: mask(s.value),
          });
        }
      }
    },
    'git-history'(rule) {
      if (!tracked) return notes.push('No git repository found, so git history was not checked for leaked secrets.');
      if (!run.history) return notes.push('Git history was not checked for leaked secrets (--history 0).');
      // Only values in files committed today are already reported by COMMON-001. A value that
      // also sits in a local, ignored .env is still leaked if an old commit contains it.
      const current = new Set();
      for (const f of textFiles) if (tracked.has(f.path)) for (const s of findSecrets(read(f.path) || '')) current.add(s.value);
      const refs = ['--exclude=refs/stash', '--all'];
      const r = git(target, ['-c', 'core.quotePath=false', 'log', ...refs, '-p', '--relative', '--no-color', '--no-show-signature', '--no-ext-diff', '--no-textconv', '-U0',
        '--src-prefix=a/', '--dst-prefix=b/', '-n', String(run.history), '--format=@@commit %h', '--', '.', ...HISTORY_SKIP]);
      if (r.status !== 0 && !r.stdout) return notes.push('The git history scan failed, so old commits were not checked for leaked secrets.');
      if (r.status !== 0) notes.push('The git history scan stopped early (history too large or too slow), so some old commits were not checked.');
      const total = Number(git(target, ['rev-list', '--count', ...refs, '--', '.']).stdout) || 0;
      if (total > run.history) notes.push(`Git history: checked the newest ${run.history} of ${total} commits. Use --history ${total} to check them all.`);
      if (git(target, ['rev-parse', '--is-shallow-repository']).stdout?.trim() === 'true') notes.push('Git history: this is a shallow clone, so older commits were not checked.');

      const byFile = new Map(); // one lead per file, so several keys in one file are not merged away later
      let commit = '';
      let file = '';
      let inHeader = false;
      for (const ln of r.stdout.split('\n')) {
        if (ln.startsWith('@@commit ')) { commit = ln.slice(9); continue; }
        if (ln.startsWith('diff --git ')) { inHeader = true; continue; }
        if (ln.startsWith('@@ ')) { inHeader = false; continue; }
        if (inHeader) { if (ln.startsWith('+++ ')) file = ln.slice(4).replace(/^"?b\//, '').replace(/["\t]+$/, ''); continue; }
        if (!ln.startsWith('+')) continue;
        const text = ln.slice(1);
        const hits = [...findSecrets(text)].filter((s) => !current.has(s.value));
        // Env files often hold passwords with no recognizable format, so go by the variable name.
        if (!hits.length && ENV_FILE.test(file) && !ENV_EXAMPLE.test(file) && !tracked.has(file)) {
          const value = envSecret(text);
          if (value) hits.push({ value, severity: 'high', title: 'Secret value from an environment file', hide: true });
        }
        for (const s of hits) {
          if (!byFile.has(file)) byFile.set(file, new Map());
          if (!byFile.get(file).has(s.value)) byFile.get(file).set(s.value, { ...s, commit, text: text.trim() });
        }
      }
      // A key's prefix helps to identify it; part of a password only helps to guess it.
      const masked = (s) => (s.hide ? '****' : mask(s.value));
      for (const [f, found] of byFile) {
        const list = [...found.values()].sort((a, b) => sevRank(a.severity) - sevRank(b.severity));
        lead({
          id: rule.id, title: `${[...new Set(list.map((s) => s.title))].join(', ')} in git history`, severity: list[0].severity, file: f, line: null,
          // From an env file, keep only the name: the value may go on past what was recognized.
          snippet: ENV_FILE.test(f) ? `${/^\s*(?:export\s+)?(\w*)/.exec(list[0].text)[1]}=${masked(list[0])}` : list[0].text.split(list[0].value).join(masked(list[0])),
          note: `${list.length} secret value(s) still in old commits (${[...new Set(list.map((s) => s.commit))].slice(0, 5).join(', ')}). Anyone with the repo can read them: rotate every one.`,
          value: list.map(masked).join(', '),
        });
      }
    },
    'env-files'(rule) {
      for (const f of inv.files.filter((x) => ENV_FILE.test(x.path) && !ENV_EXAMPLE.test(x.path))) {
        if (tracked?.has(f.path)) {
          lead({ id: rule.id, title: 'Environment file committed to git', severity: 'high', file: f.path, line: null, note: 'Add it to .gitignore, remove it with `git rm --cached`, and rotate every value in it.' });
        }
      }
    },
    'dep-version'(rule, provider) {
      for (const { root, deps } of inv.packages) {
        const v = deps[rule.package];
        if (!v || (rule.requiresFile && !inv.files.some((f) => matchRooted(f.path, rule.requiresFile, [root])))) continue;
        const ver = String(v).replace(/^[^\d]*/, '');
        if (!/^\d/.test(ver)) continue;
        const hit = rule.ranges.find(([lo, hi]) => cmpVersion(ver, lo) >= 0 && cmpVersion(ver, hi) < 0);
        if (hit) lead({ id: rule.id, provider, title: rule.title, severity: rule.severity, file: `${root}package.json`, snippet: `${rule.package}@${v}`, note: `${rule.note || ''} Fixed in ${hit[1]}.`.trim() });
      }
    },
  };

  const runRegex = (rule, provider, files, roots) => {
    const flags = rule.flags || '';
    const contains = rule.contains ? new RegExp(rule.contains, `m${flags}`) : null;
    const absent = rule.absent ? new RegExp(rule.absent, `m${flags}`) : null;
    const pattern = rule.pattern ? new RegExp(rule.pattern, `gm${flags}`) : null;
    for (const rel of files) {
      if (matchRooted(rel, rule.exclude, roots)) continue;
      const text = read(rel);
      if (!text || (contains && !contains.test(text)) || (absent && absent.test(text))) continue;
      const lineOf = lineIndex(text);
      if (!pattern) { lead({ id: rule.id, provider, title: rule.title, severity: rule.severity, file: rel, line: 1, snippet: lineAt(text, 1), note: rule.note }); continue; }
      let m;
      let count = 0;
      while ((m = pattern.exec(text)) && count < (rule.scope === 'file' ? 1 : 5)) {
        if (m[0] === '') { pattern.lastIndex++; continue; }
        const line = lineOf(m.index);
        lead({ id: rule.id, provider, title: rule.title, severity: rule.severity, file: rel, line, snippet: lineAt(text, line), note: rule.note });
        count++;
      }
    }
  };

  for (const p of inv.providers) {
    const dir = path.join(PLUGIN_ROOT, 'providers', p.id);
    const conf = readJSON(path.join(dir, 'provider.json'));
    const rules = conf.prescan ? readJSON(path.join(dir, conf.prescan), { rules: [] }).rules : [];
    for (const rule of rules) {
      const type = rule.type || 'regex';
      if (type === 'regex') {
        const files = rule.surface
          ? (p.surfaces[rule.surface]?.files || [])
          : textFiles.filter((f) => matchRooted(f.path, rule.files, p.roots)).map((f) => f.path);
        runRegex(rule, p.id, files, p.roots);
      } else if (builtins[type]) builtins[type](rule, p.id);
      else notes.push(`unknown rule type ${type} in ${p.id}`);
    }
    for (const mod of conf.analyzers || []) {
      const { default: analyze } = await import(pathToFileURL(path.join(dir, mod)).href);
      await analyze({
        target, run, inventory: inv, provider: p, files: textFiles, read, tracked, ignored, sql, matchAny, matchGlob, lineIndex, lineAt,
        lead: (l) => lead({ provider: p.id, ...l }),
      });
    }
  }

  if (!run.offline) {
    const d = scanDeps(target, runDir);
    d.leads.forEach((l) => lead(l));
    notes.push(...d.notes);
  }

  leads.sort((a, b) => sevRank(a.severity) - sevRank(b.severity) || a.file.localeCompare(b.file) || (a.line || 0) - (b.line || 0));
  leads.forEach((l, i) => { l.leadId = `L-${String(i + 1).padStart(3, '0')}`; });
  return { leads, notes };
}

if (isMain(import.meta.url)) {
  const runDir = process.argv[2] || die('usage: prescan.mjs <runDir>');
  const { leads, notes } = await prescan(runDir);
  writeJSON(path.join(runDir, 'leads.json'), { leads, notes });
  const md = ['# Prescan leads', '', '| lead | check | sev | location | title |', '|---|---|---|---|---|',
    ...leads.slice(0, 120).map((l) => `| ${l.leadId} | ${l.id} | ${l.severity} | ${l.file}${l.line ? `:${l.line}` : ''} | ${l.title} |`)];
  if (leads.length > 120) md.push('', `(${leads.length - 120} more in leads.json)`);
  if (notes.length) md.push('', '## Notes', ...notes.map((n) => `- ${n}`));
  writeFile(path.join(runDir, 'leads.md'), md.join('\n') + '\n');
  const counts = leads.reduce((a, l) => ({ ...a, [l.severity]: (a[l.severity] || 0) + 1 }), {});
  console.log(`leads: ${leads.length} ${JSON.stringify(counts)}${notes.length ? ` | ${notes.join('; ')}` : ''}`);
}
