// Monorepo and proxy.ts coverage, and the migration analyzer's "what is still true at the end" logic.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { tempHome, prepare, readJSON } from './helpers.mjs';

function scan(files) {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'sh-cov-')));
  for (const [f, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, f)), { recursive: true });
    fs.writeFileSync(path.join(dir, f), text);
  }
  const runDir = prepare(tempHome(), dir);
  const inv = readJSON(path.join(runDir, 'inventory.json'));
  const { leads } = readJSON(path.join(runDir, 'leads.json'));
  return {
    leads, packs: inv.providers.map((p) => p.id),
    surface: (pack, name) => inv.providers.find((p) => p.id === pack)?.surfaces[name]?.files || [],
    has: (id, file) => leads.some((l) => l.id === id && (!file || l.file === file)),
  };
}
const next = (v, extra = {}) => JSON.stringify({ name: 'app', dependencies: { next: v, '@supabase/ssr': '0.5.0', ...extra } });
const sql = (...migrations) => {
  const r = scan({ 'package.json': '{"name":"db"}', ...Object.fromEntries(migrations.map((m, i) => [`supabase/migrations/${i + 1}.sql`, m])) });
  return r.leads.filter((l) => l.id.startsWith('SUPA')).map((l) => l.id).sort();
};
const PROFILES = `create table public.profiles (id uuid primary key references auth.users, display_name text, is_admin boolean default false);
alter table public.profiles enable row level security;
create policy "own" on public.profiles for update to authenticated using ((select auth.uid()) = id);`;

test('monorepo: apps in subfolders are detected and checked', () => {
  const r = scan({
    'package.json': '{"name":"root","devDependencies":{"turbo":"2.0.0"}}',
    'apps/web/package.json': next('14.2.10'),
    'apps/web/app/api/admin/route.ts': 'export async function GET() { return Response.json(await admin.auth.admin.listUsers()); }',
    'apps/web/app/actions.ts': "'use server';\nexport async function wipe() { await db.delete(); }",
    'apps/web/app/api/cron/clean/route.ts': 'export async function GET() { return new Response("ok"); }',
    'apps/web/middleware.ts': 'export async function middleware() { await s.auth.getSession(); }',
    'apps/web/vercel.json': '{"crons":[{"path":"/api/jobs/nightly","schedule":"0 0 * * *"}]}',
    'apps/web/app/api/jobs/nightly/route.ts': 'export async function GET() { return new Response("ok"); }',
    'apps/admin/package.json': '{"name":"admin","devDependencies":{"vite":"5.4.0"},"dependencies":{"@supabase/supabase-js":"2.45.0"}}',
    'apps/admin/vite.config.ts': 'export default { build: { sourcemap: true } }',
    'apps/admin/src/supabase.ts': 'createClient(url, import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY)',
    'packages/db/supabase/config.toml': '[functions.mail]\nverify_jwt = false\n',
    'packages/db/supabase/migrations/1.sql': 'create table public.orders (id int);',
  });
  assert.deepEqual([...r.packs].sort(), ['common', 'nextjs', 'supabase', 'vercel', 'vite-spa']);
  assert.ok(r.surface('nextjs', 'routes').includes('apps/web/app/api/admin/route.ts'));
  for (const [id, file] of [
    ['NEXT-002', 'apps/web/app/api/admin/route.ts'], ['NEXT-003', 'apps/web/app/actions.ts'], ['NEXT-004', 'apps/web/package.json'],
    ['VERCEL-001', 'apps/web/app/api/cron/clean/route.ts'], ['VERCEL-001', 'apps/web/app/api/jobs/nightly/route.ts'], ['VERCEL-002', 'apps/web/vercel.json'],
    ['SUPA-101', 'apps/web/middleware.ts'], ['SUPA-001', 'packages/db/supabase/migrations/1.sql'], ['SUPA-010', 'packages/db/supabase/config.toml'],
    ['VITE-002', 'apps/admin/src/supabase.ts'], ['VITE-005', 'apps/admin/vite.config.ts'],
  ]) assert.ok(r.has(id, file), `${id} ${file}`);
  assert.ok(!r.surface('vite-spa', 'src').some((f) => f.startsWith('apps/web/')), 'the SPA checklist stays out of the Next.js app');
});

test('each app is checked against its own framework version', () => {
  const r = scan({ 'package.json': '{"name":"root"}', 'apps/old/package.json': next('15.1.0'), 'apps/new/package.json': next('15.5.9'), 'apps/thirteen/package.json': next('13.5.9'), 'apps/thirteen/middleware.ts': 'x' });
  assert.deepEqual(r.leads.filter((l) => /^NEXT-0(04|10)$/.test(l.id)).map((l) => `${l.id} ${l.file}`), ['NEXT-010 apps/old/package.json']);
});

test('Next.js 16 proxy.ts is treated like middleware', () => {
  const r = scan({ 'package.json': next('16.1.0'), 'src/proxy.ts': 'export async function proxy() { await s.auth.getSession(); }' });
  assert.deepEqual(r.surface('nextjs', 'middleware'), ['src/proxy.ts']);
  assert.ok(r.has('SUPA-101', 'src/proxy.ts'));
});

test('users editing their own privileged columns', () => {
  assert.deepEqual(sql(PROFILES), ['SUPA-012'], 'and no note about a missing WITH CHECK');
  assert.deepEqual(sql(PROFILES, 'revoke update (is_admin) on public.profiles from authenticated;'), ['SUPA-012'], 'column revoke alone does nothing');
  assert.deepEqual(sql(PROFILES, 'revoke update on public.profiles from anon, authenticated; grant update (display_name) on public.profiles to authenticated;'), []);
  assert.deepEqual(sql(PROFILES, 'revoke update on public.profiles from authenticated; grant update (display_name, is_admin) on public.profiles to authenticated;'), ['SUPA-012']);
  assert.deepEqual(sql(PROFILES, 'alter table public.profiles drop column is_admin;'), []);
  assert.deepEqual(sql(PROFILES.replace(', is_admin boolean default false', '')), []);
  assert.deepEqual(sql(PROFILES.replace(', is_admin boolean default false', ''), 'alter table profiles add column if not exists "role" text;'), ['SUPA-012']);
  assert.deepEqual(sql(PROFILES.replaceAll('profiles', 'chat_messages').replace('is_admin boolean', 'role text')), [], 'user/assistant role');
  assert.deepEqual(sql(PROFILES.replace('for update', 'for select')), []);
});

test('problems fixed by a later migration are not reported', () => {
  const cases = [
    ['create table public.t (id int);', 'drop table if exists public.t cascade;', 'SUPA-001'],
    ['create table public.t (id int); alter table public.t disable row level security;', 'alter table public.t enable row level security;', 'SUPA-002'],
    ['create table public.t (id int); alter table public.t enable row level security; create policy "all of it" on public.t for insert with check (true);', 'drop policy "all of it" on public.t;', 'SUPA-003'],
    ['create table public.t (id int); alter table public.t enable row level security; create policy p on public.t for delete using (true);', 'alter policy p on public.t using ((select auth.uid()) = id);', 'SUPA-003'],
    ['create view public.v as select 1;', 'alter view public.v set (security_invoker = on);', 'SUPA-008'],
    ['create view public.v as select 1;', 'drop view public.v;', 'SUPA-008'],
    ['create function private.f(a int) returns void language sql security definer as $$ select 1 $$;', "alter function private.f(int) set search_path = '';", 'SUPA-007'],
    ["create function public.f(a int, b text) returns void language sql security definer set search_path = '' as $$ select 1 $$;", 'revoke execute on function public.f(int, text) from public, anon, authenticated;', 'SUPA-105'],
    ["insert into storage.buckets (id, name, public) values ('docs', 'docs', true);", "update storage.buckets set public = false where id = 'docs';", 'SUPA-009'],
  ];
  for (const [bad, fix, id] of cases) {
    assert.deepEqual(sql(bad), [id], `reported: ${bad}`);
    assert.deepEqual(sql(bad, fix), [], `fixed by: ${fix}`);
  }
});

test('partial or unrelated fixes do not hide a problem', () => {
  const F = "create function public.f(a int) returns void language sql security definer set search_path = '' as $$ select 1 $$;";
  assert.deepEqual(sql(F, 'revoke execute on function public.f(int) from anon;'), ['SUPA-105'], 'still open through PUBLIC');
  assert.deepEqual(sql(F, 'revoke execute on function public.f(int) from public, anon, authenticated; grant execute on function public.f(int) to anon;'), ['SUPA-105', 'SUPA-105']);
  assert.deepEqual(sql('create table public.t (id int);', 'drop table public.t; create table public.t (id int);'), ['SUPA-001']);
  assert.deepEqual(sql('create view public.v as select 1;', 'alter view public.v set (security_invoker = true); create or replace view public.v as select 2;'), ['SUPA-008']);
  assert.deepEqual(sql('create view public.v as select 1;', 'alter view public.v set (security_invoker = false);'), ['SUPA-008']);
  assert.deepEqual(sql("insert into storage.buckets (id, name, public) values ('a', 'a', true), ('b', 'b', true);", "update storage.buckets set public = false where id = 'a';"), ['SUPA-009']);
  assert.deepEqual(sql('create function private.f(a int) returns void language sql security definer as $$ select 1 $$; create function private.f(a text) returns void language sql security definer as $$ select 1 $$;', "alter function private.f(int) set search_path = '';"), ['SUPA-007'], 'only the matching overload is fixed');
  assert.deepEqual(sql('CREATE OR REPLACE FUNCTION "public"."f"() RETURNS "trigger" LANGUAGE "plpgsql" SECURITY DEFINER SET "search_path" TO \'\' AS $$ begin return new; end $$;'), [], 'pg_dump style trigger function');
  assert.deepEqual(sql('CREATE VIEW "public"."v" WITH ("security_invoker"=\'true\') AS SELECT 1;'), [], 'pg_dump style view');
});

test('weak redirect and cron checks are raised', () => {
  const route = (body) => ({ 'package.json': next('15.5.9'), 'app/auth/callback/route.ts': `const next = searchParams.get('next');\n${body}` });
  assert.ok(scan(route("if (next.startsWith('/') && !next.startsWith('//')) redirect(next);")).has('COMMON-012'));
  assert.ok(scan(route('return NextResponse.redirect(`${origin}${next}`);')).has('COMMON-012'), 'next=.evil.com changes the host');
  assert.ok(!scan(route("const safe = next.startsWith('/') ? next : '/'; return NextResponse.redirect(`${origin}${safe}`);")).has('COMMON-012'));
  assert.ok(!scan(route('const u = new URL(next, origin); redirect(u.origin === origin ? u : "/");')).has('COMMON-012'));
  const cron = (body) => scan({ 'package.json': next('15.5.9'), 'app/api/cron/x/route.ts': `export async function GET(req) { ${body} }` }).leads.filter((l) => l.id === 'VERCEL-001').map((l) => l.severity);
  assert.deepEqual(cron('run();'), ['high']);
  assert.deepEqual(cron("if (req.headers.get('authorization') !== `Bearer ${process.env.CRON_SECRET}`) return no();"), ['low']);
  assert.deepEqual(cron('if (!process.env.CRON_SECRET || h !== `Bearer ${process.env.CRON_SECRET}`) return no();'), []);
});

const db = (files) => scan({ 'package.json': '{"name":"db"}', ...files }).leads.filter((l) => l.id.startsWith('SUPA')).map((l) => l.id).sort();

test('only applied migrations can clear a problem', () => {
  const m = 'supabase/migrations/1.sql';
  const T = 'create table public.orders (id int);';
  for (const [f, text] of [
    ['supabase/rollbacks/1_down.sql', 'drop table public.orders;'], ['supabase/migrations/2_x.down.sql', 'drop table public.orders;'],
    ['supabase/tests/rls.test.sql', 'begin; alter table public.orders enable row level security; rollback;'], ['supabase/seed.sql', 'alter table public.orders enable row level security;'],
    ['supabase/migrations/2.sql', 'begin; drop table public.orders; rollback;'],
  ]) assert.deepEqual(db({ [m]: T, [f]: text }), ['SUPA-001'], f);
  assert.deepEqual(db({ [m]: `${T} alter table public.orders enable row level security;`, 'supabase/schemas/orders.sql': T }), [], 'a schema copy of a fixed table is not a second finding');
  assert.deepEqual(db({ [m]: 'select 1;', 'supabase/snippets/x.sql': T }), ['SUPA-001'], 'other files still add leads');
  assert.deepEqual(db({ 'supabase/schemas/a.sql': T, 'supabase/schemas/b.sql': 'alter table public.orders enable row level security;' }), [], 'no migrations: schema files are used');
});

test('a different function overload does not clear a dangerous one', () => {
  const f = (args) => `create or replace function public.f(${args}) returns void language sql security definer as $$ select 1 $$;`;
  const both = ['SUPA-007', 'SUPA-105'];
  for (const other of ['drop function if exists public.f(text);', 'revoke execute on function public.f(text) from public, anon, authenticated;', "alter function public.f(text) set search_path = '';",
    "create or replace function public.f(b text) returns void language sql security invoker as $$ select 1 $$;"]) assert.deepEqual(sql(f('a int'), other), both, other);
  for (const [args, drop] of [['a int', 'integer'], ['a integer default 1', 'x int4'], ['a varchar(20)', 'character varying'], ['a timestamptz', 'timestamp with time zone'], ['int[]', 'a integer[]'], ['a numeric(10,2), b text', 'numeric, text'], ['', '']]) {
    assert.deepEqual(sql(f(args), `drop function public.f(${drop});`), [], `${args} / ${drop}`);
  }
});

test('privileged columns: app_metadata only counts when it is required', () => {
  const p = (using) => PROFILES.replace('(select auth.uid()) = id', using);
  const admin = "(auth.jwt() -> 'app_metadata' ->> 'role') = 'admin'";
  assert.deepEqual(sql(p(`auth.uid() = id or ${admin}`)), ['SUPA-012']);
  assert.deepEqual(sql(p(admin)), []);
  assert.deepEqual(sql(PROFILES, 'revoke update on public.profiles from authenticated; grant update on public.profiles to public;'), ['SUPA-012']);
  assert.deepEqual(sql(PROFILES, 'revoke grant option for update on public.profiles from authenticated;'), ['SUPA-012']);
  assert.deepEqual(sql(PROFILES.replace(', is_admin boolean default false', ''), 'alter table profiles add role text;'), ['SUPA-012'], 'add without COLUMN');
  const all = PROFILES.replace('for update', 'for all');
  const noUpdate = 'revoke update on public.profiles from anon, authenticated; grant update (display_name) on public.profiles to authenticated;';
  assert.deepEqual(sql(all, noUpdate), ['SUPA-012'], 'delete and re-insert as admin');
  assert.deepEqual(sql(all, noUpdate, 'revoke insert on public.profiles from anon, authenticated; grant insert (id, display_name) on public.profiles to authenticated;'), []);
});

test('SQL that used to confuse the replay', () => {
  assert.deepEqual(sql("comment on table x is E'it\\'s'; create table public.t (id int);"), ['SUPA-001'], 'escaped quote');
  assert.deepEqual(sql('create table public.t (id int); alter table public.t enable row level security;', 'alter table public.t rename to old; create table public.t (id int);'), ['SUPA-001'], 'renamed, then recreated');
  assert.deepEqual(sql("insert into storage.buckets (id, name, public) values ('a', 'a', false);", 'update storage.buckets set public = true where public = false;'), ['SUPA-009']);
  const T = 'create table public.t (id int); alter table public.t enable row level security;';
  assert.deepEqual(sql(T, 'create policy "All" on public.t for insert with check (true); create policy "all" on public.t for insert with check (auth.uid() = id);'), ['SUPA-003'], 'names that differ by case');
});
