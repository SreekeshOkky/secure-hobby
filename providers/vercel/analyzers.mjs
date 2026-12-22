// Vercel analyzer: cron routes declared in vercel.json without a CRON_SECRET
// check, missing security headers, open proxy rewrites, committed .vercel/.

const CRON_GUARD = /CRON_SECRET|authorization|verifySignature|x-vercel-signature/i;

// Checks each app folder on its own, so a monorepo's apps/web is not missed.
export default function analyze(ctx) {
  const has = (root, re) => ctx.files.some((f) => f.path.startsWith(root) && re.test(f.path.slice(root.length)));
  const deps = (root) => ctx.inventory.packages.find((p) => p.root === root)?.deps || {};
  const apps = ctx.inventory.roots.filter((r) => has(r, /^(vercel\.json|(next|svelte|vite)\.config\.(js|mjs|ts))$/) || 'next' in deps(r) || '@sveltejs/kit' in deps(r));
  for (const root of apps.length ? apps : ['']) analyzeApp(ctx, root, ctx.inventory.roots.filter((r) => r !== root && r.startsWith(root)));
}

function analyzeApp(ctx, root, nested) {
  const raw = ctx.read(`${root}vercel.json`);
  let conf = {};
  try { conf = raw ? JSON.parse(raw) : {}; } catch { /* invalid JSON is not our finding */ }

  for (const c of conf.crons || []) {
    const route = String(c.path || '').split('?')[0].replace(/^\/+|\/+$/g, '');
    if (!route) continue;
    const candidates = [
      `app/${route}/route.ts`, `app/${route}/route.js`, `src/app/${route}/route.ts`, `src/app/${route}/route.js`,
      `pages/${route}.ts`, `pages/${route}.js`, `src/pages/${route}.ts`, `${route}.ts`, `${route}.js`,
      `src/routes/${route}/+server.ts`, `src/routes/${route}/+server.js`,
    ];
    const file = candidates.map((f) => root + f).find((f) => ctx.read(f) !== null);
    const coveredByRule = ctx.provider.surfaces.cron?.files.includes(file);
    if (file && !coveredByRule && !CRON_GUARD.test(ctx.read(file))) {
      ctx.lead({ id: 'VERCEL-001', title: `Cron route /${route} does not check CRON_SECRET`, severity: 'high', file, line: 1, note: 'Cron paths are public URLs, so anyone can trigger the job.' });
    }
  }

  const configFile = ['next.config.js', 'next.config.mjs', 'next.config.ts'].map((f) => root + f).find((f) => ctx.read(f));
  const nextConfig = configFile ? ctx.read(configFile) : '';
  const hasHeaders = (conf.headers || []).length || /async\s+headers\s*\(|headers\s*:\s*async/.test(nextConfig) || ctx.files.some((f) => f.path.startsWith(root) && !nested.some((n) => f.path.startsWith(n)) && /(^|\/)(middleware|proxy|hooks\.server)\.(ts|js)$/.test(f.path) && /Content-Security-Policy|Strict-Transport-Security|X-Frame-Options/i.test(ctx.read(f.path) || ''));
  if (!hasHeaders) {
    ctx.lead({ id: 'VERCEL-002', title: 'No security headers configured (CSP, X-Frame-Options, Referrer-Policy)', severity: 'low', file: raw ? `${root}vercel.json` : configFile || `${root}package.json`, line: null });
  }

  for (const r of conf.rewrites || []) {
    if (/^https?:\/\//.test(r.destination || '') && /:[\w]+\*?|\$\d/.test(r.destination.replace(/^https?:\/\//, ''))) {
      ctx.lead({ id: 'VERCEL-006', title: `Rewrite proxies request-controlled paths to ${r.destination.split('/').slice(0, 3).join('/')}`, severity: 'medium', file: `${root}vercel.json`, line: null, snippet: JSON.stringify(r) });
    }
  }

  if (ctx.tracked && [...ctx.tracked].some((f) => f.startsWith(`${root}.vercel/`))) {
    ctx.lead({ id: 'VERCEL-003', title: '.vercel/ directory committed', severity: 'low', file: `${root}.vercel/project.json`, line: null, note: 'It holds project and org IDs and sometimes env files pulled with `vercel env pull`.' });
  }
}
