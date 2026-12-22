// Supabase migration analyzer: RLS coverage, permissive policies, users editing their own
// privileged columns, security definer functions, views that bypass RLS, public buckets,
// grants to anon. It replays each project's SQL files in filename order and reports only
// what is still true at the end, so a later migration that enables RLS, drops a table or
// fixes a view clears the earlier problem. Only files that Supabase really applies
// (supabase/migrations/*.sql) can clear anything: tests, seeds and rollback scripts can add
// leads but never remove them. When unsure whether a fix applies, it keeps the lead.

const EXPOSED_DEFAULT = new Set(['public', 'graphql_public']);
const PRIVILEGED = /^(?:(?:is_)?(?:(?:super_?)?admin|superuser|staff|moderator)|(?:user_)?roles?|plan|tier|credits?|balance|is_(?:premium|pro|paid|verified)|subscription_(?:status|tier|plan))$/;
const CHAT_TABLE = /message|chat|conversation/; // "role" there means user/assistant
const UNDO_FILE = /(^|[/._-])(down|rollbacks?|revert|undo)([/._-]|$)/i;
const NAME = '((?:"[^"]+"|\\w+)(?:\\.(?:"[^"]+"|\\w+))?)';
const re = (s) => new RegExp(s.replaceAll('NAME', NAME));

export default function analyze(ctx) {
  const projects = new Map();
  for (const f of ctx.provider.surfaces.migrations?.files || []) {
    const root = (/^((?:.*\/)?)supabase\//.exec(f) || [, ''])[1];
    projects.set(root, [...(projects.get(root) || []), f]);
  }
  for (const [root, files] of projects) analyzeProject(ctx, files, exposedSchemas(ctx.read(`${root}supabase/config.toml`) || ''));
}

function analyzeProject(ctx, files, exposed) {
  const undone = (f) => ctx.sql.splitStatements(ctx.read(f) || '').some((st) => /^rollback\b/.test(ctx.sql.normalize(st.text)));
  const safe = (f) => !UNDO_FILE.test(f.replace(/^.*supabase\//, '')) && !undone(f);
  let applied = files.filter((f) => /(^|\/)supabase\/migrations\/[^/]+$/.test(f) && safe(f));
  // Without migrations, the declarative schema files are the best description there is.
  if (!applied.length) applied = files.filter((f) => !/(^|\/)tests?\//.test(f) && safe(f));
  const main = replay(ctx, applied, exposed);
  main.leads.forEach((l) => ctx.lead(l.lead));
  // Each other file stands alone. Objects the migrations define are judged by the migrations.
  for (const f of files.filter((x) => !applied.includes(x))) {
    for (const l of replay(ctx, [f], exposed).leads) if (!l.known || !l.known(main)) ctx.lead(l.lead);
  }
}

function replay(ctx, files, exposed) {
  const out = [];
  const emit = (lead, known) => out.push({ lead, known });
  const nameOf = ctx.sql.tableName;
  const isExposed = (n) => exposed.has(n.split('.')[0]);
  const tables = new Map(); // name -> { at, columns, insert, update } (see privileges)
  const rlsOn = new Set();
  const rlsOff = new Map();
  let policies = []; // { table, name, ... }
  const functions = new Map(); // name -> overloads
  const views = new Map();
  let buckets = [];
  const realtime = new Set();

  const named = (table, name) => policies.filter((p) => p.table === table && p.name === name);
  const overloads = (raw, args) => {
    const all = functions.get(nameOf(raw)) || [];
    const hit = args === null ? all : all.filter((f) => sameSignature(f.args, signature(args)));
    return hit.length === 1 ? hit : []; // ambiguous: keep the lead
  };

  const run = (s, at, original) => {
    let m;
    if ((m = re('^create (?:unlogged )?table (?:if not exists )?NAME').exec(s))) {
      const t = nameOf(m[1]);
      if (!tables.has(t)) tables.set(t, { at, columns: columnNames(parens(s, m[0].length)), insert: new Set(['authenticated']), update: new Set(['authenticated']) });
    } else if ((m = /^drop table (?:if exists )?(.+?)(?: cascade| restrict)?$/.exec(s))) {
      for (const t of m[1].split(',').map((x) => nameOf(x.trim()))) {
        tables.delete(t); rlsOn.delete(t); rlsOff.delete(t); realtime.delete(t);
        policies = policies.filter((p) => p.table !== t);
      }
    } else if ((m = re('^alter table (?:if exists )?(?:only )?NAME (.*)$').exec(s))) {
      const t = nameOf(m[1]);
      const rls = /\b(enable|disable) row level security/.exec(m[2]);
      if (rls?.[1] === 'enable') { rlsOn.add(t); rlsOff.delete(t); }
      if (rls?.[1] === 'disable') { rlsOn.delete(t); rlsOff.set(t, at); }
      for (const c of m[2].matchAll(/\badd (?:column )?(?:if not exists )?"?(\w+)/g)) if (!TABLE_CONSTRAINT.has(c[1])) tables.get(t)?.columns.add(c[1]);
      const to = /^rename to "?(\w+)/.exec(m[2]);
      if (to) {
        const renamed = `${t.split('.')[0]}.${to[1]}`;
        if (tables.has(t)) { tables.set(renamed, tables.get(t)); tables.delete(t); }
        if (rlsOn.delete(t)) rlsOn.add(renamed);
        if (rlsOff.has(t)) { rlsOff.set(renamed, rlsOff.get(t)); rlsOff.delete(t); }
        policies.filter((p) => p.table === t).forEach((p) => { p.table = renamed; });
      }
      for (const c of m[2].matchAll(/\bdrop column (?:if exists )?"?(\w+)/g)) tables.get(t)?.columns.delete(c[1]);
    } else if ((m = re('^(create|alter) policy ("[^"]+"|\\w+) on NAME(.*)$').exec(s))) {
      const table = nameOf(m[3]);
      const name = m[2].replace(/"/g, '');
      const rest = m[4];
      // Names are compared in lower case, so two policies can look alike: then keep both.
      const old = m[1] === 'alter' && named(table, name).length === 1 ? named(table, name)[0] : null;
      const rename = old && /^ rename to ("[^"]+"|\w+)/.exec(rest);
      if (rename) { old.name = rename[1].replace(/"/g, ''); return; }
      const outer = blankParens(rest);
      if (old) policies = policies.filter((p) => p !== old);
      policies.push({
        table, name, at,
        cmd: old?.cmd || (/ for (all|select|insert|update|delete)\b/.exec(outer) || [, 'all'])[1],
        roles: (/ to ([\w", ]+?)(?= using| with check|\s*\(|$)/.exec(outer) || [, old?.roles || 'public'])[1].trim(),
        using: clause(rest, / using\s*(?=\()/) ?? old?.using ?? null,
        check: clause(rest, / with check\s*(?=\()/) ?? old?.check ?? null,
      });
    } else if ((m = re('^drop policy (?:if exists )?("[^"]+"|\\w+) on NAME').exec(s))) {
      const hit = named(nameOf(m[2]), m[1].replace(/"/g, ''));
      if (hit.length === 1) policies = policies.filter((p) => p !== hit[0]);
    } else if ((m = re('^create (or replace )?function NAME').exec(s))) {
      const name = nameOf(m[2]);
      const head = s.replace(/\$(\w*)\$[\s\S]*?\$\1\$/g, ' ');
      const args = signature(parens(s, m[0].length));
      const f = {
        at, args, definer: /security definer/.test(head), path: /\bset "?search_path/.test(head),
        trigger: /returns "?(?:event_)?trigger\b/.test(head), revoked: new Set(),
      };
      const same = (functions.get(name) || []).filter((x) => sameSignature(x.args, args));
      if (m[1] && same.length === 1) Object.assign(same[0], { ...f, revoked: same[0].revoked });
      else functions.set(name, [...(functions.get(name) || []), f]);
    } else if ((m = re('^(alter|drop) function (?:if exists )?NAME').exec(s))) {
      const rest = s.slice(m[0].length);
      const args = /^\s*\(/.test(rest) ? parens(s, m[0].length) : null;
      for (const f of overloads(m[2], args)) {
        if (m[1] === 'drop') functions.set(nameOf(m[2]), functions.get(nameOf(m[2])).filter((x) => x !== f));
        if (/ set "?search_path/.test(rest)) f.path = true;
        if (/ reset (?:search_path|all)\b/.test(rest)) f.path = false;
        if (/ security invoker/.test(rest)) f.definer = false;
        if (/ security definer/.test(rest)) { f.definer = true; f.at = at; }
      }
    } else if ((m = re('^create (?:or replace )?(?:temp(?:orary)? )?(materialized )?view (?:if not exists )?NAME').exec(s))) {
      const invoker = /\bwith \([^)]*security_invoker"?(?:\s*=\s*'?(\w+)'?)?/.exec(blankBodies(s));
      views.set(nameOf(m[2]), { at, invoker: !!invoker && !/^(false|off|0)$/.test(invoker[1] || 'true') });
    } else if ((m = re('^(alter|drop) (?:materialized )?view (?:if exists )?NAME(.*)$').exec(s))) {
      const v = nameOf(m[2]);
      if (m[1] === 'drop') m[0].replace(/^drop (?:materialized )?view (?:if exists )?/, '').replace(/ (cascade|restrict)$/, '').split(',').forEach((x) => views.delete(nameOf(x.trim())));
      else if (views.has(v)) {
        const set = / set \([^)]*security_invoker"?(?:\s*=\s*'?(\w+)'?)?/.exec(m[3]);
        if (set) views.get(v).invoker = !/^(false|off|0)$/.test(set[1] || 'true');
        if (/ reset \([^)]*security_invoker/.test(m[3])) views.get(v).invoker = false;
      }
    } else if (/^(insert|update|delete)\b/.test(s) && /storage\.buckets/.test(s)) {
      const ids = new Set([...original.matchAll(/'([^']+)'/g)].map((x) => x[1]));
      if (/^delete/.test(s) || /\bpublic\s*=\s*false\b/.test(s.split(' where ')[0])) {
        const one = /\bwhere (?:id|name)\s*=\s*'([^']+)'\s*$/i.exec(original.replace(/\s+/g, ' ').trim());
        if (one) buckets.forEach((b) => b.ids.delete(one[1]));
        buckets = buckets.filter((b) => b.ids.size);
      } else if (/\bpublic\b/.test(s) && /\btrue\b/.test(s)) buckets.push({ at, ids: ids.size ? ids : new Set(['?']) });
    } else if ((m = /^(grant|revoke) (.+?) on (.+?) (?:to|from) (.+)$/.exec(s))) {
      privileges(m, at);
    } else if ((m = /^alter publication supabase_realtime add table ([\w"., ]+)/.exec(s))) {
      m[1].split(',').forEach((t) => realtime.add(nameOf(t.trim())));
    }
  };

  const privileges = ([, verb, privs, object, rolesText], at) => {
    if (/^(grant|admin) option for /.test(privs)) return; // takes away re-granting, not the privilege
    const roles = new Set(rolesText.replace(/"/g, '').split(/[\s,]+/));
    if (verb === 'grant' && roles.has('anon') && !/^schema /.test(object)) emit({ id: 'SUPA-105', title: 'Explicit grant to anon', severity: 'low', ...at });
    let m;
    if ((m = /^(?:all functions in schema (\w+)|function (.+))$/.exec(object))) {
      if (!/\b(execute|all)\b/.test(privs)) return;
      const hit = m[1]
        ? [...functions].filter(([n]) => n.startsWith(`${m[1]}.`)).flatMap(([, l]) => l)
        : splitTop(m[2]).flatMap((sig) => { const x = re('^NAME').exec(sig.trim()); return x ? overloads(x[1], /\(/.test(sig) ? parens(sig, sig.indexOf('(')) : null) : []; });
      for (const f of hit) for (const r of roles) if (verb === 'revoke') f.revoked.add(r); else f.revoked.delete(r);
      return;
    }
    m = /^all tables in schema (\w+)$/.exec(object);
    const names = m ? [...tables.keys()].filter((t) => t.startsWith(`${m[1]}.`)) : object.replace(/^table /, '').split(',').map((x) => nameOf(x.trim()));
    // t.insert / t.update hold who may write: "role" for the whole table, "role|column" for one
    // column. Revoking a column changes nothing while the table-level grant exists.
    for (const op of ['insert', 'update']) {
      const cols = new RegExp(`\\b${op}\\s*\\(([^)]*)\\)`).exec(privs);
      if (!cols && !new RegExp(`\\b(${op}|all)\\b`).test(privs)) continue;
      const list = cols && cols[1].replace(/"/g, '').split(',').map((x) => x.trim());
      for (const t of names.map((n) => tables.get(n)).filter(Boolean)) {
        for (const r of ['authenticated', 'public'].filter((x) => roles.has(x))) {
          const keys = list ? list.map((c) => `${r}|${c}`) : [r];
          if (verb === 'grant') keys.forEach((k) => t[op].add(k));
          else [...t[op]].filter((k) => keys.includes(k) || (!list && k.startsWith(`${r}|`))).forEach((k) => t[op].delete(k));
        }
      }
    }
  };

  for (const file of [...files].sort()) {
    const text = ctx.read(file);
    if (!text) continue;
    const lineOf = ctx.lineIndex(text);
    for (const st of ctx.sql.splitStatements(text)) {
      run(ctx.sql.normalize(st.text), { file, line: lineOf(st.start), snippet: st.text.split('\n')[0].trim() }, st.text);
    }
  }

  // ---- what is still true after every migration
  for (const [t, at] of rlsOff) emit({ id: 'SUPA-002', title: `RLS explicitly disabled on ${t}`, severity: 'high', ...at });
  for (const [t, { at }] of tables) {
    if (!isExposed(t) || rlsOn.has(t) || rlsOff.has(t)) continue;
    emit({
      id: 'SUPA-001', title: `Table ${t} has no Row Level Security`, severity: 'high', ...at,
      note: `Anyone with the public anon key can read and write every row.${realtime.has(t) ? ' It is also broadcast over Realtime.' : ''}`,
    }, (o) => o.tables.has(t));
  }
  const flagged = new Set();
  for (const p of policies) {
    const known = (o) => o.policies.some((x) => x.table === p.table && x.name === p.name);
    const open = p.using === 'true' || p.check === 'true';
    if (open) {
      emit({
        id: 'SUPA-003', title: `Policy allows every row (${p.cmd} to ${p.roles})`, severity: p.cmd === 'select' ? 'info' : 'medium', ...p.at,
        note: p.cmd === 'select' ? 'Fine for genuinely public data. Confirm nothing private is in this table.' : 'Anyone matching the role can write any row.',
      }, known);
    }
    const expr = `${p.using || ''} ${p.check || ''}`;
    if (/user_metadata|raw_user_meta_data/.test(expr)) {
      emit({ id: 'SUPA-005', title: 'Policy trusts user_metadata, which users can edit themselves', severity: 'high', ...p.at }, known);
    }
    const t = tables.get(p.table);
    const ops = { insert: ['insert'], update: ['update'], all: ['insert', 'update'] }[p.cmd];
    // Only admins pass this policy: app_metadata is required, with no other way in.
    const using = p.using || p.check || '';
    const adminOnly = /app_metadata/.test(using) && !/\b(or|not|null|case|coalesce)\b|<>|!=/.test(using);
    if (!t || !ops || open || adminOnly || flagged.has(p.table) || !/\b(public|authenticated|anon)\b/.test(p.roles) || !isExposed(p.table) || !rlsOn.has(p.table)) continue;
    const cols = [...t.columns].filter((c) => PRIVILEGED.test(c) && ops.some((op) => ['authenticated', 'public'].some((r) => t[op].has(r) || t[op].has(`${r}|${c}`))) && !(/^roles?$/.test(c) && CHAT_TABLE.test(p.table)));
    if (!cols.length) continue;
    flagged.add(p.table);
    emit({
      id: 'SUPA-012', title: `Users may be able to set ${cols.join(', ')} on their own ${p.table} row`, severity: 'high', ...p.at,
      note: 'RLS limits rows, not columns. Confirm the column controls access or billing, and that no trigger or WITH CHECK protects it.',
    }, known);
  }
  for (const [name, list] of functions) {
    for (const f of list.filter((x) => x.definer)) {
      if (!f.path) emit({ id: 'SUPA-007', title: `SECURITY DEFINER function ${name} without a fixed search_path`, severity: 'medium', ...f.at }, (o) => (o.functions.get(name) || []).some((x) => sameSignature(x.args, f.args)));
      const closed = ['public', 'anon', 'authenticated'].every((r) => f.revoked.has(r));
      if (isExposed(name) && !f.trigger && !closed) {
        emit({ id: 'SUPA-105', title: `SECURITY DEFINER function ${name} in an exposed schema (callable via /rpc)`, severity: 'medium', ...f.at, note: 'Runs with owner rights and bypasses RLS. Confirm it checks auth.uid() and is revoked from anon if not needed.' }, (o) => (o.functions.get(name) || []).some((x) => sameSignature(x.args, f.args)));
      }
    }
  }
  for (const [v, { at, invoker }] of views) {
    if (isExposed(v) && !invoker) emit({ id: 'SUPA-008', title: `View ${v} runs with owner rights and bypasses RLS`, severity: 'medium', ...at }, (o) => o.views.has(v));
  }
  for (const b of buckets) emit({ id: 'SUPA-009', title: 'Public storage bucket', severity: 'medium', ...b.at, note: 'Every file is downloadable by URL without auth. Fine for avatars, not for invoices or IDs.' });
  return { leads: out, tables, policies, functions, views };
}

// Text inside the first parenthesis at or after `from`, or null.
function parens(s, from) {
  const start = s.indexOf('(', from);
  if (start === -1 || s.slice(from, start).trim()) return null;
  let depth = 0;
  for (let i = start; i < s.length; i++) {
    if (s[i] === "'") { i = s.indexOf("'", i + 1); if (i === -1) return null; continue; }
    if (s[i] === '(') depth++;
    if (s[i] === ')' && --depth === 0) return s.slice(start + 1, i);
  }
  return null;
}
const blankBodies = (s) => s.replace(/\$(\w*)\$[\s\S]*?\$\1\$/g, ' ');
function blankParens(s) {
  let depth = 0;
  return s.split('').map((c) => { if (c === '(') return depth++ ? ' ' : c; if (c === ')') return --depth ? ' ' : c; return depth ? ' ' : c; }).join('');
}
function clause(s, start) {
  // Blanking keeps offsets, so a match in the outer text points at the real expression.
  const m = start.exec(blankParens(s));
  if (!m) return undefined;
  let e = parens(s, m.index + m[0].length)?.trim();
  for (let inner; e?.startsWith('(') && (inner = parens(e, 0)) !== null && inner.length === e.length - 2;) e = inner.trim();
  return e;
}
function splitTop(s) {
  const out = [''];
  let depth = 0;
  for (const c of s) {
    if (c === '(') depth++;
    if (c === ')') depth--;
    if (c === ',' && !depth) out.push(''); else out[out.length - 1] += c;
  }
  return out;
}
// Argument types of a function, for telling overloads apart. "a int" and "int" must match, and
// "text" could be a name or a type, so each argument is the set of types it could mean.
const TYPE_ALIAS = {
  int: 'integer', int4: 'integer', int8: 'bigint', int2: 'smallint', bool: 'boolean', varchar: 'character varying', char: 'character', bpchar: 'character',
  float8: 'double precision', float: 'double precision', float4: 'real', decimal: 'numeric', timestamptz: 'timestamp with time zone', 'timestamp without time zone': 'timestamp',
  timetz: 'time with time zone', 'time without time zone': 'time', varbit: 'bit varying',
};
function signature(args) {
  if (!args?.trim()) return [];
  return splitTop(args).map((a) => a.replace(/"/g, '').replace(/\([^)]*\)/g, '').replace(/\s+default\s.*$|\s*:?=.*$/, '').replace(/\s+/g, ' ').trim())
    .filter((a) => !/^out /.test(a)).map((a) => {
      const whole = a.replace(/^(in|inout|variadic) /, '');
      const array = (t) => { const m = /^(.*?)((?:\s*\[\d*\])*)$/.exec(t); const base = m[1].trim().replace(/^(pg_catalog|public)\./, ''); return (TYPE_ALIAS[base] || base) + (m[2] ? '[]' : ''); };
      return new Set([whole, whole.replace(/^\S+ /, '')].map(array));
    });
}
const sameSignature = (a, b) => a.length === b.length && a.every((types, i) => [...types].some((t) => b[i].has(t)));
const TABLE_CONSTRAINT = new Set(['constraint', 'primary', 'foreign', 'unique', 'check', 'exclude', 'like']);
const columnNames = (body) => new Set(splitTop(body || '').map((c) => c.trim().split(/\s/)[0].replace(/"/g, ''))
  .filter((c) => c && !TABLE_CONSTRAINT.has(c)));

function exposedSchemas(toml) {
  const m = /\[api\][^[]*?schemas\s*=\s*\[([^\]]*)\]/s.exec(toml);
  if (!m) return EXPOSED_DEFAULT;
  return new Set(m[1].split(',').map((x) => x.trim().replace(/["']/g, '')).filter(Boolean));
}
