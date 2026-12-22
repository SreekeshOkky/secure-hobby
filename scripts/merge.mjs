#!/usr/bin/env node
// Phases 4–5 glue. No model tokens.
//   merge.mjs candidates <runDir>   dedupe hunter candidates + un-hunted leads, drop accepted
//                                   risks, split into verifier batches and hardening notes
//   merge.mjs findings <runDir>     combine verdicts, live results and carried findings
//                                   into findings.json (redacted)
import fs from 'node:fs';
import path from 'node:path';
import {
  loadRun, readJSON, writeJSON, fingerprint, targetHash, refreshMarker, sevRank, VERIFY_SEVERITIES, die, isMain, PLUGIN_ROOT, SEVERITIES, loadProviders,
} from './lib.mjs';
import { closeLedger } from './ledger.mjs';
import { dedupe, splitAccepted, notSeenAgain, unitsFor } from './match.mjs';
import { redactDeep } from './redact.mjs';

const VERIFY_BATCH = 8;
const VERIFY_GATE = 12; // more verifier batches than this: ask first
const readDir = (dir) => (fs.existsSync(dir) ? fs.readdirSync(dir).filter((f) => f.endsWith('.json')).sort().map((f) => path.join(dir, f)) : []);
function readArray(file) {
  const data = readJSON(file, []);
  const list = [data, data?.candidates, data?.verdicts, data?.findings].find(Array.isArray) || [];
  return list.filter((x) => x && typeof x === 'object' && !Array.isArray(x));
}

// Agent output with odd types must not stop the merge.
function clean(c, target) {
  const text = (x) => (typeof x === 'string' ? x : x == null ? '' : JSON.stringify(x));
  const line = Number.parseInt(c.line, 10);
  let file = typeof c.file === 'string' && c.file ? c.file.replace(/^\.\//, '') : null;
  if (file?.startsWith(`${target}/`)) file = file.slice(target.length + 1);
  return {
    ...c, checkId: text(c.checkId), title: text(c.title), evidence: text(c.evidence), reasoning: text(c.reasoning), exploit: text(c.exploit),
    file, line: line > 0 ? line : null, severity: SEVERITIES.includes(c.severity) ? c.severity : 'medium',
  };
}
// The unit a candidate came from, so it can be carried forward even when it is filed in another file.
function unitOf(c, batch, ledger) {
  if (!batch) return null;
  if (batch.units.includes(c.unit)) return c.unit;
  return batch.units.find((id) => ledger.units.find((u) => u.id === id)?.files.includes(c.file)) || batch.units[0] || null;
}

export function mergeCandidates(runDir) {
  const run = loadRun(runDir);
  const ledger = closeLedger(runDir);
  const { leads } = readJSON(path.join(runDir, 'leads.json'), { leads: [] });
  // A file can be in several units, each with its own checklists. Its leads are settled only when all are done.
  const settled = new Map();
  for (const u of ledger.units) for (const f of u.files) settled.set(f, (settled.get(f) ?? true) && ['hunted', 'unchanged'].includes(u.status));

  const all = [];
  for (const file of readDir(path.join(runDir, 'candidates'))) {
    const batch = ledger.batches.find((b) => b.id === path.basename(file, '.json'));
    for (const c of readArray(file)) all.push({ ...clean(c, run.target), unit: unitOf(c, batch, ledger), source: 'hunter', batch: path.basename(file, '.json') });
  }
  // Leads in files no hunter finished would otherwise be lost: promote them.
  for (const l of leads) {
    if (settled.get(l.file)) continue;
    all.push({
      checkId: l.id, title: l.title, severity: l.severity, file: l.file, line: l.line, evidence: l.snippet,
      reasoning: `Prescan rule ${l.id}. ${l.note || ''}`.trim(), confidence: 'medium', source: 'prescan', leadId: l.leadId,
    });
  }

  const { kept, accepted: acceptedCount } = splitAccepted(dedupe(all), readJSON(path.join(run.repoDir, 'accepted.json'), []));
  const unique = kept.sort((a, b) => sevRank(a.severity) - sevRank(b.severity));
  const verify = unique.filter((c) => VERIFY_SEVERITIES.has(c.severity));
  const hardening = unique.filter((c) => !VERIFY_SEVERITIES.has(c.severity));

  const batches = [];
  const push = (list, model) => {
    for (let i = 0; i < list.length; i += VERIFY_BATCH) batches.push({ id: `v${batches.length + 1}`, model, candidates: list.slice(i, i + VERIFY_BATCH) });
  };
  if (run.mode === 'deep') {
    push(verify.filter((c) => c.severity === 'critical'), 'opus');
    push(verify.filter((c) => c.severity !== 'critical'), 'sonnet');
  } else push(verify, run.mode === 'quick' ? 'haiku' : 'sonnet');

  writeJSON(path.join(runDir, 'queue.json'), { verify, hardening, accepted: acceptedCount, batches: batches.map((b) => ({ id: b.id, model: b.model, n: b.candidates.length })) });
  for (const b of batches) {
    writeJSON(path.join(runDir, 'briefs', `${b.id}.json`), {
      role: 'verifier', batch: b.id, target: run.target, model: b.model,
      architecture: path.join(runDir, 'architecture.md'),
      severityGuide: path.join(PLUGIN_ROOT, 'skills', 'audit', 'references', 'SEVERITY.md'),
      checklists: [...new Set(b.candidates.map((c) => (c.checkId || '').split('-')[0]))].map(packFor).filter(Boolean),
      guidance: Object.fromEntries([...new Set(b.candidates.map((c) => c.checkId))].map((id) => [id, checkSection(id)]).filter(([, text]) => text)),
      candidates: b.candidates,
      output: path.join(runDir, 'verdicts', `${b.id}.json`),
    });
  }
  refreshMarker(runDir);
  const gate = batches.length > VERIFY_GATE
    ? { confirm: true, reasons: [`${verify.length} candidates to verify in ${batches.length} batches, most severe first`] } : { confirm: false };
  return { total: all.length, gate, unique: unique.length, accepted: acceptedCount, hardening: hardening.length, batches };
}

// Maps a check ID prefix (SUPA, NEXT, ...) to its pack's checklist via provider.json checkPrefix.
function packFor(prefix) {
  const p = loadProviders().find((x) => x.checkPrefix === prefix);
  return p ? path.join(p.dir, p.checks || 'checks.md') : null;
}

// The checklist section for one check ID. It goes into the brief itself, because verifiers
// that only got the file path tended to write fixes from memory.
export function checkSection(id) {
  const file = packFor(String(id || '').split('-')[0]);
  if (!file) return null;
  return fs.readFileSync(file, 'utf8').split(/^(?=### )/m).find((s) => s.startsWith(`### ${id} `))?.trim() || null;
}

// What later runs need to recognize this finding: what was first reported, and the code it was about.
const trace = (c, run) => ({
  unit: c.unit || null, fileHash: targetHash(run.target, c.file),
  origin: { checkId: c.checkId, file: c.file ?? null, line: c.line ?? null, evidence: c.evidence || '', source: c.source },
});

// An earlier finding that was not reported this time is
//   same  nothing changed, so the verdict still holds
//   gone  the code was reviewed again, or the file or the prescan lead is gone
//   open  its code changed or has to be reviewed again, but no hunter finished it
function stateOf(f, ledger, run) {
  const { holding, own } = unitsFor(ledger.units, f);
  const hash = targetHash(run.target, f.file);
  const sameFile = !!hash && hash === f.fileHash;
  const relevant = own ? [own] : holding;
  if (relevant.length && relevant.every((u) => u.status === 'unchanged') && (holding.length || sameFile)) return 'same';
  if (f.file && !hash) return 'gone';
  // The prescan runs every time and its leads in unreviewed files are always kept, so this one no longer matches.
  if ((f.origin?.source || f.source) === 'prescan') return 'gone';
  if (relevant.length && relevant.every((u) => ['hunted', 'unchanged'].includes(u.status)) && relevant.some((u) => u.status === 'hunted')) return 'gone';
  return !relevant.length && sameFile ? 'same' : 'open';
}

export function mergeFindings(runDir) {
  const run = loadRun(runDir);
  const queue = readJSON(path.join(runDir, 'queue.json'), { verify: [], hardening: [] });
  const ledger = readJSON(path.join(runDir, 'coverage-ledger.json'));
  const verdicts = new Map();
  for (const file of readDir(path.join(runDir, 'verdicts'))) for (const v of readArray(file)) if (v.fingerprint) verdicts.set(v.fingerprint, v);

  const findings = [];
  const rejected = [];
  for (const c of queue.verify) {
    const v = verdicts.get(c.fingerprint);
    if (!v) {
      findings.push({ ...base(c), ...trace(c, run), verdict: 'needs_validation', severity: null, needs: 'The verifier returned no verdict for this candidate; check it by hand.' });
      continue;
    }
    if (v.verdict === 'rejected') { rejected.push({ fingerprint: c.fingerprint, checkId: c.checkId, file: c.file, line: c.line, title: c.title, disproof: v.disproof || v.reasoning || '' }); continue; }
    const f = { ...base(c), ...pick(v), ...trace(c, run), verdict: v.verdict === 'confirmed' ? 'confirmed' : 'needs_validation' };
    if (f.verdict === 'needs_validation') { f.severity = null; f.needs = v.needs || 'Unresolved fact not stated by verifier.'; }
    findings.push(f);
  }
  for (const file of readDir(path.join(runDir, 'live'))) {
    for (const l of readArray(file)) {
      const f = { ...base({ ...l, source: 'live' }), ...pick(l), verdict: l.verdict === 'confirmed' ? 'confirmed' : 'needs_validation' };
      if (f.verdict === 'needs_validation') { f.severity = null; f.needs = l.needs || 'Confirm in the provider dashboard.'; }
      findings.push(f);
    }
  }
  // Carry verdicts for units whose code has not changed since the prior run.
  let carried = 0;
  const hardening = queue.hardening.map((c) => ({ fingerprint: c.fingerprint, checkId: c.checkId, title: c.title, severity: c.severity, file: c.file, line: c.line ?? null, note: c.reasoning || c.fixHint || '', ...trace(c, run) }));
  if (run.prior) {
    const prior = readJSON(path.join(run.prior, 'findings.json'), { findings: [], hardening: [] });
    const records = readJSON(path.join(run.repoDir, 'accepted.json'), []);
    const notes = new Set(prior.hardening || []);
    const all = [...prior.findings.filter((f) => f.source !== 'live'), ...notes];
    for (const f of notSeenAgain(splitAccepted(all, records).kept, [...queue.verify, ...queue.hardening])) {
      const state = stateOf(f, ledger, run);
      if (state === 'gone') continue;
      if (notes.has(f)) { hardening.push(f); continue; }
      const from = { ...f, source: 'carried', carriedFrom: path.basename(run.prior), fileHash: targetHash(run.target, f.file) };
      if (state === 'open' && f.verdict === 'confirmed') {
        Object.assign(from, { verdict: 'needs_validation', severity: null, needs: `Confirmed as ${f.severity} in an earlier run. This code was not reviewed again this time, so check whether it is fixed.` });
      }
      findings.push(from);
      carried++;
    }
  }

  const order = (f) => (f.verdict === 'confirmed' ? sevRank(f.severity) : 10);
  findings.sort((a, b) => order(a) - order(b) || String(a.file).localeCompare(String(b.file)));
  findings.forEach((f, i) => { f.id = `F-${String(i + 1).padStart(3, '0')}`; });

  const count = (s) => ledger.units.filter((u) => u.status.startsWith(s)).length;
  const out = redactDeep({
    schemaVersion: 1,
    run: { target: run.source, mode: run.mode, live: run.live, runDir, generated: new Date().toISOString(), prior: run.prior },
    findings,
    hardening,
    rejected,
    coverage: { units: ledger.units.length, hunted: count('hunted'), unchanged: count('unchanged'), skipped: count('skipped'), unfinished: count('unfinished'), carried, accepted: queue.accepted || 0 },
  });
  writeJSON(path.join(runDir, 'findings.json'), out);
  refreshMarker(runDir);
  return out;
}

const base = (c) => ({
  fingerprint: c.fingerprint || fingerprint(c), checkId: c.checkId, title: c.title, severity: c.severity, file: c.file ?? null, line: c.line ?? null,
  evidence: c.evidence || '', reasoning: c.reasoning || '', exploit: c.exploit || '', source: c.source || 'hunter',
});
const pick = (v) => Object.fromEntries(Object.entries({
  checkId: v.checkId, title: v.title, severity: v.severity, file: v.file, line: v.line, evidence: v.evidence, reasoning: v.reasoning,
  exploit: v.exploit, impact: v.impact, fix: v.fix, needs: v.needs,
}).filter(([, x]) => x !== undefined && x !== null && x !== ''));

if (isMain(import.meta.url)) {
  const [cmd, runDir] = process.argv.slice(2);
  if (!runDir) die('usage: merge.mjs candidates|findings <runDir>');
  if (cmd === 'candidates') {
    const r = mergeCandidates(runDir);
    console.log(JSON.stringify({ ...r, batches: r.batches.map((b) => `${b.id} model=${b.model} n=${b.candidates.length}: ${path.join(runDir, 'briefs', `${b.id}.json`)}`) }));
  } else if (cmd === 'findings') {
    const r = mergeFindings(runDir);
    const c = (v) => r.findings.filter((f) => f.verdict === v).length;
    console.log(JSON.stringify({ confirmed: c('confirmed'), needs_validation: c('needs_validation'), rejected: r.rejected.length, hardening: r.hardening.length, coverage: r.coverage }));
  } else die('usage: merge.mjs candidates|findings <runDir>');
}
