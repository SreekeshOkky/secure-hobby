#!/usr/bin/env node
// Phase 1a: inventory + provider detection. No model tokens.
//   detect.mjs <runDir> [--with vercel,supabase]
// Writes inventory.json (for scripts) and summary.md (short, for the recon agent).
import fs from 'node:fs';
import path from 'node:path';
import { walk, matchRooted, matchGlob, loadProviders, loadRun, readJSON, readText, writeJSON, writeFile, parseArgs, die, isTextCandidate, isMain, SOURCE_EXT, MAX_FILES } from './lib.mjs';

const CONFIG_FILE = /^(.*\/)?(?:vercel\.json|(?:next|svelte|vite)\.config\.(?:js|mjs|ts))$/;

// One entry per package.json: { root, deps }. Exact versions come from the package's own
// lockfile or the workspace lockfile at the repo root when present.
export function collectPackages(target, files) {
  const versions = (root) => readJSON(path.join(target, root, 'package-lock.json'), {}).packages || {};
  const top = versions('');
  return files.filter((f) => path.posix.basename(f.path) === 'package.json').map((f) => {
    const root = f.path.slice(0, -'package.json'.length);
    const pkg = readJSON(path.join(target, f.path), {});
    const deps = { ...pkg.peerDependencies, ...pkg.devDependencies, ...pkg.dependencies };
    const own = root ? versions(root) : top;
    for (const d of Object.keys(deps)) {
      const v = own[`node_modules/${d}`] || top[`${root}node_modules/${d}`] || top[`node_modules/${d}`];
      if (v?.version) deps[d] = v.version;
    }
    return { root, deps };
  });
}

// Folders that framework paths such as app/** or supabase/** can be relative to.
function appRoots(files, packages) {
  const roots = new Set(['', ...packages.map((p) => p.root)]);
  for (const f of files) {
    const m = CONFIG_FILE.exec(f.path) || /^(.*\/)?supabase\/(?:config\.toml$|migrations\/)/.exec(f.path);
    if (m) roots.add(m[1] || '');
  }
  return [...roots].sort();
}

export function detect(target, providers, forced = [], maxFiles = MAX_FILES) {
  const files = walk(target, { maxFiles });
  const packages = collectPackages(target, files);
  const roots = appRoots(files, packages);
  const deps = Object.assign({}, ...packages.map((p) => p.deps).reverse()); // the root package wins
  const textCache = new Map();
  const read = (rel) => {
    if (!textCache.has(rel)) textCache.set(rel, readText(path.join(target, rel)));
    return textCache.get(rel);
  };
  const detected = [];
  for (const p of providers) {
    const d = p.detect || {};
    const reasons = [];
    const own = []; // roots where this pack itself was found
    if (d.always) reasons.push('always on');
    for (const root of roots) {
      const local = packages.find((x) => x.root === root)?.deps || {};
      if ((d.unlessDeps || []).some((x) => x in local)) continue;
      const inRoot = files.filter((f) => f.path.startsWith(root)).map((f) => f.path.slice(root.length));
      const at = root ? ` in ${root.slice(0, -1)}` : '';
      const found = [
        ...(d.files || []).filter((g) => inRoot.some((f) => matchGlob(f, g) && (g.includes('/') || !f.includes('/')))).map((g) => `file ${g}${at}`),
        ...(d.globs || []).filter((g) => inRoot.some((f) => matchGlob(f, g))).map((g) => `files ${g}${at}`),
        ...(d.deps || []).filter((x) => x in local).map((x) => `dependency ${x}${at}`),
      ];
      if (found.length) { own.push(root); reasons.push(...found); }
    }
    if (forced.includes(p.id)) reasons.push('forced with --with');
    // A pack that excludes other frameworks (a Vite SPA beside a Next.js app) stays in its own folders.
    if (reasons.length) detected.push({ p, reasons, roots: d.unlessDeps && !forced.includes(p.id) ? own : roots });
  }
  const hasFramework = detected.some(({ p }) => p.kind === 'framework');
  const out = [];
  for (const { p, reasons, roots: pRoots } of detected) {
    const surfaces = {};
    for (const [name, s] of Object.entries(p.surfaces || {})) {
      if (s.fallbackOnly && hasFramework) continue;
      const contains = s.contains ? new RegExp(s.contains, 'm') : null;
      const list = files.filter((f) => matchRooted(f.path, s.files, pRoots) && !matchRooted(f.path, s.exclude, pRoots) && isTextCandidate(f.path, f.size)
        && (!contains || contains.test(read(f.path) || '')));
      if (list.length) surfaces[name] = { priority: s.priority || 'high', files: list.map((f) => f.path), bytes: list.reduce((a, f) => a + f.size, 0) };
    }
    out.push({ id: p.id, kind: p.kind, version: p.version || '1', reasons, roots: pRoots, surfaces });
  }
  return {
    target, generated: new Date().toISOString(),
    fileCount: files.length,
    truncated: files.length >= maxFiles,
    sourceFileCount: files.filter((f) => SOURCE_EXT.test(f.path)).length,
    files, deps, packages, roots, providers: out,
  };
}

function summary(inv) {
  const lines = [`# Inventory: ${path.basename(inv.target)}`, '', `Files: ${inv.fileCount} (source: ${inv.sourceFileCount})`, ''];
  lines.push('## Detected packs');
  for (const p of inv.providers) {
    lines.push(`- **${p.id}** (${p.kind}): ${p.reasons.join(', ')}`);
    for (const [s, v] of Object.entries(p.surfaces)) lines.push(`  - ${s} [${v.priority}]: ${v.files.length} files, ${Math.round(v.bytes / 1024)} KB`);
  }
  const interesting = Object.keys(inv.deps).filter((d) => /supabase|next|svelte|vite|react|vue|auth|clerk|stripe|openai|anthropic|ai$|prisma|drizzle|firebase|resend|upstash/.test(d));
  lines.push('', '## Notable dependencies', interesting.map((d) => `${d}@${inv.deps[d]}`).join(', ') || '(none)');
  const top = [...new Set(inv.files.map((f) => f.path.split('/')[0]))].slice(0, 40);
  lines.push('', '## Top-level entries', top.join(', '));
  return lines.join('\n') + '\n';
}

if (isMain(import.meta.url)) {
  const { positional, flags } = parseArgs(process.argv.slice(2));
  const runDir = positional[0] || die('usage: detect.mjs <runDir> [--with a,b]');
  const run = loadRun(runDir);
  if (!fs.existsSync(run.target)) die(`target missing: ${run.target}`);
  const forced = typeof flags.with === 'string' ? flags.with.split(',') : [];
  const inv = detect(run.target, loadProviders(), forced);
  writeJSON(path.join(runDir, 'inventory.json'), inv);
  writeFile(path.join(runDir, 'summary.md'), summary(inv));
  const packs = inv.providers.map((p) => `${p.id}(${Object.values(p.surfaces).reduce((a, s) => a + s.files.length, 0)})`).join(' ');
  console.log(`detected: ${packs} | files ${inv.fileCount}, source ${inv.sourceFileCount}`);
}
