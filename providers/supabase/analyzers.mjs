// Supabase migration analyzer: RLS coverage, permissive policies, users editing their own
// privileged columns, security definer functions, views that bypass RLS, public buckets,
// grants to anon. It replays each project's SQL files in filename order and reports only
// what is still true at the end, so a later migration that enables RLS, drops a table or
// fixes a view clears the earlier problem. When unsure whether a fix applies, it keeps the lead.

const EXPOSED_DEFAULT = new Set(['public', 'graphql_public']);
const PRIVILEGED = /^(?:(?:is_)?(?:(?:super_?)?admin|superuser|staff|moderator)|(?:user_)?roles?|plan|tier|credits?|balance|is_(?:premium|pro|paid|verified)|subscription_(?:status|tier|plan))$/;
const CHAT_TABLE = /message|chat|conversation/; // "role" there means user/assistant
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
  const nameOf = ctx.sql.tableName;
  const isExposed = (n) => exposed.has(n.split('.')[0]);
  const tables = new Map(); // name -> { at, columns, update: table-level UPDATE allowed, updateColumns }
  const rlsOn = new Set();
  const rlsOff = new Map();
  const policies = new Map();
  const functions = new Map(); // name -> overloads
  const views = new Map();
  let buckets = [];
  const realtime = new Set();

  const overloads = (raw, args) => {
    const all = functions.get(nameOf(raw)) || [];
    const hit = args === null ? all : all.filter((f) => f.argCount === countArgs(args));
    return hit.length === 1 ? hit : []; // ambiguous: keep the lead
  };

  const run = (s, at, original) => {
    let m;
    if ((m = re('^create (?:unlogged )?table (?:if not exists )?NAME').exec(s))) {
      const t = nameOf(m[1]);
      if (!tables.has(t)) tables.set(t, { at, columns: columnNames(parens(s, m[0].length)), update: true, updateColumns: new Set() });
    } else if ((m = /^drop table (?:if exists )?(.+?)(?: cascade| restrict)?$/.exec(s))) {
      for (const t of m[1].split(',').map((x) => nameOf(x.trim()))) {
        tables.delete(t); rlsOn.delete(t); rlsOff.delete(t); realtime.delete(t);
        for (const [k, p] of policies) if (p.table === t) policies.delete(k);
      }
    } else if ((m = re('^alter table (?:if exists )?(?:only )?NAME (.*)$').exec(s))) {
      const t = nameOf(m[1]);
      const rls = /\b(enable|disable) row level security/.exec(m[2]);
      if (rls?.[1] === 'enable') { rlsOn.add(t); rlsOff.delete(t); }
      if (rls?.[1] === 'disable') { rlsOn.delete(t); rlsOff.set(t, at); }
      for (const c of m[2].matchAll(/\badd column (?:if not exists )?"?(\w+)/g)) tables.get(t)?.columns.add(c[1]);
      for (const c of m[2].matchAll(/\bdrop column (?:if exists )?"?(\w+)/g)) tables.get(t)?.columns.delete(c[1]);
    } else if ((m = re('^(create|alter) policy ("[^"]+"|\\w+) on NAME(.*)$').exec(s))) {
      const table = nameOf(m[3]);
      const key = `${table}|${m[2].replace(/"/g, '')}`;
      const rest = m[4];
      const old = m[1] === 'alter' ? policies.get(key) : null;
      const rename = old && /^ rename to ("[^"]+"|\w+)/.exec(rest);
      if (rename) { policies.delete(key); policies.set(`${table}|${rename[1].replace(/"/g, '')}`, old); return; }
      const outer = blankParens(rest);
      policies.set(key, {
        table, at,
        cmd: old?.cmd || (/ for (all|select|insert|update|delete)\b/.exec(outer) || [, 'all'])[1],
        roles: (/ to ([\w", ]+?)(?= using| with check|\s*\(|$)/.exec(outer) || [, old?.roles || 'public'])[1].trim(),
        using: clause(rest, / using\s*(?=\()/) ?? old?.using ?? null,
        check: clause(rest, / with check\s*(?=\()/) ?? old?.check ?? null,
      });
    } else if ((m = re('^drop policy (?:if exists )?("[^"]+"|\\w+) on NAME').exec(s))) {
      policies.delete(`${nameOf(m[2])}|${m[1].replace(/"/g, '')}`);
    } else if ((m = re('^create (or replace )?function NAME').exec(s))) {
      const name = nameOf(m[2]);
      const head = s.replace(/\$(\w*)\$[\s\S]*?\$\1\$/g, ' ');
      const argCount = countArgs(parens(s, m[0].length));
      const f = {
        at, argCount, definer: /security definer/.test(head), path: /\bset "?search_path/.test(head),
        trigger: /returns "?(?:event_)?trigger\b/.test(head), revoked: new Set(),
      };
      const same = (functions.get(name) || []).filter((x) => x.argCount === argCount);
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
      if (/^delete/.test(s) || /\bpublic\s*=\s*false\b/.test(s)) {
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
    const roles = new Set(rolesText.replace(/"/g, '').split(/[\s,]+/));
    if (verb === 'grant' && roles.has('anon') && !/^schema /.test(object)) ctx.lead({ id: 'SUPA-105', title: 'Explicit grant to anon', severity: 'low', ...at });
    let m;
    if ((m = /^(?:all functions in schema (\w+)|function (.+))$/.exec(object))) {
      if (!/\b(execute|all)\b/.test(privs)) return;
      const hit = m[1]
        ? [...functions].filter(([n]) => n.startsWith(`${m[1]}.`)).flatMap(([, l]) => l)
        : splitTop(m[2]).flatMap((sig) => { const x = re('^NAME').exec(sig.trim()); return x ? overloads(x[1], /\(/.test(sig) ? parens(sig, sig.indexOf('(')) : null) : []; });
      for (const f of hit) for (const r of roles) if (verb === 'revoke') f.revoked.add(r); else f.revoked.delete(r);
      return;
    }
    if (!roles.has('authenticated') || !/\b(update|all)\b/.test(privs)) return;
    m = /^all tables in schema (\w+)$/.exec(object);
    const names = m ? [...tables.keys()].filter((t) => t.startsWith(`${m[1]}.`)) : object.replace(/^table /, '').split(',').map((x) => nameOf(x.trim()));
    const cols = /\bupdate\s*\(([^)]*)\)/.exec(privs);
    for (const t of names.map((n) => tables.get(n)).filter(Boolean)) {
      if (cols) {
        // Revoking single columns changes nothing while the table-level grant exists.
        for (const c of cols[1].replace(/"/g, '').split(',').map((x) => x.trim())) if (verb === 'grant') t.updateColumns.add(c); else t.updateColumns.delete(c);
      } else { t.update = verb === 'grant'; if (verb === 'revoke') t.updateColumns.clear(); }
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
  for (const [t, at] of rlsOff) ctx.lead({ id: 'SUPA-002', title: `RLS explicitly disabled on ${t}`, severity: 'high', ...at });
  for (const [t, { at }] of tables) {
    if (!isExposed(t) || rlsOn.has(t) || rlsOff.has(t)) continue;
    ctx.lead({
      id: 'SUPA-001', title: `Table ${t} has no Row Level Security`, severity: 'high', ...at,
      note: `Anyone with the public anon key can read and write every row.${realtime.has(t) ? ' It is also broadcast over Realtime.' : ''}`,
    });
  }
  const flagged = new Set();
  for (const p of policies.values()) {
    const open = p.using === 'true' || p.check === 'true';
    if (open) {
      ctx.lead({
        id: 'SUPA-003', title: `Policy allows every row (${p.cmd} to ${p.roles})`, severity: p.cmd === 'select' ? 'info' : 'medium', ...p.at,
        note: p.cmd === 'select' ? 'Fine for genuinely public data. Confirm nothing private is in this table.' : 'Anyone matching the role can write any row.',
      });
    }
    const expr = `${p.using || ''} ${p.check || ''}`;
    if (/user_metadata|raw_user_meta_data/.test(expr)) {
      ctx.lead({ id: 'SUPA-005', title: 'Policy trusts user_metadata, which users can edit themselves', severity: 'high', ...p.at });
    }
    const t = tables.get(p.table);
    if (!t || open || flagged.has(p.table) || !['update', 'all'].includes(p.cmd) || !/\b(public|authenticated|anon)\b/.test(p.roles) || /app_metadata/.test(expr) || !isExposed(p.table) || !rlsOn.has(p.table)) continue;
    const cols = [...t.columns].filter((c) => PRIVILEGED.test(c) && (t.update || t.updateColumns.has(c)) && !(/^roles?$/.test(c) && CHAT_TABLE.test(p.table)));
    if (!cols.length) continue;
    flagged.add(p.table);
    ctx.lead({
      id: 'SUPA-012', title: `Users may be able to edit ${cols.join(', ')} on their own ${p.table} row`, severity: 'high', ...p.at,
      note: 'RLS limits rows, not columns. Confirm the column controls access or billing, and that no trigger or WITH CHECK protects it.',
    });
  }
  for (const [name, list] of functions) {
    for (const f of list.filter((x) => x.definer)) {
      if (!f.path) ctx.lead({ id: 'SUPA-007', title: `SECURITY DEFINER function ${name} without a fixed search_path`, severity: 'medium', ...f.at });
      const closed = ['public', 'anon', 'authenticated'].every((r) => f.revoked.has(r));
      if (isExposed(name) && !f.trigger && !closed) {
        ctx.lead({ id: 'SUPA-105', title: `SECURITY DEFINER function ${name} in an exposed schema (callable via /rpc)`, severity: 'medium', ...f.at, note: 'Runs with owner rights and bypasses RLS. Confirm it checks auth.uid() and is revoked from anon if not needed.' });
      }
    }
  }
  for (const [v, { at, invoker }] of views) {
    if (isExposed(v) && !invoker) ctx.lead({ id: 'SUPA-008', title: `View ${v} runs with owner rights and bypasses RLS`, severity: 'medium', ...at });
  }
  for (const b of buckets) ctx.lead({ id: 'SUPA-009', title: 'Public storage bucket', severity: 'medium', ...b.at, note: 'Every file is downloadable by URL without auth. Fine for avatars, not for invoices or IDs.' });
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
const countArgs = (args) => (args?.trim() ? splitTop(args).length : 0);
const columnNames = (body) => new Set(splitTop(body || '').map((c) => c.trim().split(/\s/)[0].replace(/"/g, ''))
  .filter((c) => c && !['constraint', 'primary', 'foreign', 'unique', 'check', 'exclude', 'like'].includes(c)));

function exposedSchemas(toml) {
  const m = /\[api\][^[]*?schemas\s*=\s*\[([^\]]*)\]/s.exec(toml);
  if (!m) return EXPOSED_DEFAULT;
  return new Set(m[1].split(',').map((x) => x.trim().replace(/["']/g, '')).filter(Boolean));
}
