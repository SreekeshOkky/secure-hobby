#!/usr/bin/env node
// Phase 1c: coverage ledger, hunter batching, cost gate and agent briefs. No model tokens.
//   ledger.mjs <runDir> [--max-hunters 6]   plan the run and write the first round of hunter briefs
//   ledger.mjs <runDir> --next              after a round: record what was finished, plan the next round
// A unit is "hunted" only once its hunter lists it under "done". Units that did not fit in this
// round, or that a hunter did not finish, go to the next one.
// Units are (pack, surface, chunk). A unit whose content hash matches the prior
// run keeps its old verdicts and is not hunted again (incremental re-runs).
// Every agent gets a small JSON brief file; the orchestrator only passes its path.
import fs from 'node:fs';
import path from 'node:path';
import { loadRun, readJSON, writeJSON, matchAny, isTextCandidate, SOURCE_EXT, fileHash, sha256, targetHash, refreshMarker, parseArgs, die, isMain, PLUGIN_ROOT } from './lib.mjs';
import { unitsFor } from './match.mjs';

const UNIT_MAX_FILES = 15;
const UNIT_MAX_BYTES = 60 * 1024;
const HUNTER_TARGET_BYTES = 120 * 1024;
const HUNTER_MAX_FILES = 60; // a hunter has 40 turns, however small the files are
const MAX_ATTEMPTS = 2; // per unit
const MAX_STALLED_ROUNDS = 2; // rounds in a row in which no hunter finished anything
// Ledgers without this version marked units as hunted before anyone had looked at them.
const LEDGER_VERSION = 2;
const GATE_SOURCE_FILES = 2000;
const GATE_BYTES = 1.5 * 1024 * 1024;

const NOT_REVIEWED_ON_PURPOSE = ['**/*.{test,spec}.*', '**/*.d.ts', '**/__tests__/**', '**/*.config.*', '**/*.min.js'];

const checklist = (id) => path.join(PLUGIN_ROOT, 'providers', id, 'checks.md');

export function buildLedger(runDir, maxHunters = 6) {
  const run = loadRun(runDir);
  const inv = readJSON(path.join(runDir, 'inventory.json'));
  const { leads } = readJSON(path.join(runDir, 'leads.json'), { leads: [] });
  const sizes = new Map(inv.files.map((f) => [f.path, f.size]));
  const priorLedger = run.prior ? readJSON(path.join(run.prior, 'coverage-ledger.json'), null) : null;
  const priorUnits = new Map((priorLedger?.version === LEDGER_VERSION ? priorLedger.units : []).map((u) => [u.id, u]));

  const units = [];
  for (const p of inv.providers) {
    for (const [surface, s] of Object.entries(p.surfaces)) {
      let chunk = [];
      let bytes = 0;
      const flush = () => {
        if (!chunk.length) return;
        const id = `${p.id}:${surface}:${units.filter((u) => u.provider === p.id && u.surface === surface).length + 1}`;
        const hash = sha256(`${p.version}|` + chunk.map((f) => `${f}:${fileHash(path.join(run.target, f))}`).join('|'));
        const unitLeads = leads.filter((l) => chunk.includes(l.file)).map((l) => l.leadId);
        units.push({ id, provider: p.id, surface, priority: s.priority, files: chunk, bytes, hash, leads: unitLeads, attempts: 0, status: 'pending' });
        chunk = [];
        bytes = 0;
      };
      for (const f of s.files) {
        const size = sizes.get(f) || 0;
        if (chunk.length && (chunk.length >= UNIT_MAX_FILES || bytes + size > UNIT_MAX_BYTES)) flush();
        chunk.push(f);
        bytes += size;
      }
      flush();
    }
  }

  // Earlier findings need another look when their code changed, even in low-priority units, and
  // also when a unit's hunter filed the finding in a file outside the unit.
  const recheck = new Set();
  const moved = new Set();
  const priorDoc = run.prior ? readJSON(path.join(run.prior, 'findings.json'), {}) : {};
  for (const f of [...(priorDoc.findings || []), ...(priorDoc.hardening || [])]) {
    if (f.source === 'live') continue;
    const { holding, own } = unitsFor(units, f);
    for (const u of own ? [own] : holding) recheck.add(u.id);
    if (own && !holding.length && f.fileHash !== targetHash(run.target, f.file)) moved.add(own.id);
  }
  for (const u of units) {
    const prev = priorUnits.get(u.id);
    // Still to be reviewed from an earlier run. Kept through --quick runs, which hunt nothing.
    const owed = !!prev && (prev.status === 'unfinished' || !!prev.owed);
    if (prev && !moved.has(u.id) && prev.hash === u.hash && ['hunted', 'unchanged'].includes(prev.status)) u.status = 'unchanged';
    else if (run.mode === 'quick') { u.status = 'skipped:quick-mode'; if (owed) u.owed = true; }
    else if (run.mode === 'default' && u.priority === 'low' && !u.leads.length && !owed && !recheck.has(u.id)) u.status = 'skipped:low-priority-no-leads';
  }

  const pendingBytes = units.filter((u) => u.status === 'pending').reduce((a, u) => a + u.bytes, 0);
  const gateReasons = [];
  if (inv.sourceFileCount > GATE_SOURCE_FILES) gateReasons.push(`${inv.sourceFileCount} source files (> ${GATE_SOURCE_FILES})`);
  if (pendingBytes > GATE_BYTES) gateReasons.push(`${Math.round(pendingBytes / 1024)} KB to hunt (> ${GATE_BYTES / 1024} KB)`);
  const ledger = { version: LEDGER_VERSION, generated: new Date().toISOString(), mode: run.mode, maxHunters, round: 0, stalled: 0, units, batches: [] };
  // Plan everything on a copy, as if every hunter finished, to know the real number of rounds.
  const plan = structuredClone(ledger);
  while (planRound(plan).length) for (const u of plan.units) if (u.attempts) u.status = 'hunted';
  const { round: rounds, batches: { length: hunters } } = plan;
  const first = planRound(ledger);
  if (rounds > 1) gateReasons.push(`needs about ${hunters} hunters, in ${rounds} or more rounds of up to ${maxHunters}`);
  ledger.estimate = { hunters, rounds, huntTokens: Math.round(pendingBytes / 3.5 * 1.4 + hunters * 15000), model: 'sonnet' };
  ledger.gate = gateReasons.length ? { confirm: true, reasons: gateReasons } : { confirm: false };

  // Source files that no agent is asked to review, so the report can say so.
  const inUnit = new Set(units.flatMap((u) => u.files));
  const rest = inv.files.filter((f) => SOURCE_EXT.test(f.path) && !inUnit.has(f.path) && !matchAny(f.path, NOT_REVIEWED_ON_PURPOSE));
  ledger.scanOnly = rest.filter((f) => isTextCandidate(f.path, f.size)).map((f) => f.path);
  ledger.notScanned = rest.filter((f) => !isTextCandidate(f.path, f.size)).map((f) => f.path);

  writeJSON(path.join(runDir, 'coverage-ledger.json'), ledger);
  writeSharedBriefs(runDir, run, inv);
  writeHunterBriefs(runDir, run, leads, ledger, first);
  refreshMarker(runDir);
  return ledger;
}

// Greedy bin packing of pending units into at most maxHunters batches, keeping a pack's units
// together where possible so each hunter loads few checklists. What does not fit waits for the
// next round. Units that were not finished before go first, in batches at most half the size of the
// one that failed. (A unit that was alone in its batch is simply tried again.)
function planRound(ledger) {
  const pending = ledger.units.filter((u) => u.status === 'pending')
    .sort((a, b) => b.attempts - a.attempts || a.provider.localeCompare(b.provider) || b.bytes - a.bytes);
  if (!pending.length) return [];
  ledger.round++;
  const limit = (u) => {
    const failed = u.attempts ? ledger.batches.findLast((b) => b.units.includes(u.id)) : null;
    if (!failed) return { bytes: HUNTER_TARGET_BYTES * 1.25, files: HUNTER_MAX_FILES };
    return { bytes: Math.min(HUNTER_TARGET_BYTES * 0.625, failed.bytes / 2), files: Math.min(HUNTER_MAX_FILES, failed.files) / 2 };
  };
  const batches = [];
  const open = () => { batches.push({ id: '', round: ledger.round, units: [], providers: new Set(), bytes: 0, files: 0, limit: null }); return batches.at(-1); };
  const wanted = Math.max(
    Math.ceil(pending.reduce((a, u) => a + u.bytes, 0) / HUNTER_TARGET_BYTES),
    Math.ceil(pending.reduce((a, u) => a + u.files.length, 0) / HUNTER_MAX_FILES),
  );
  for (let i = 0; i < Math.min(ledger.maxHunters, Math.max(1, wanted)); i++) open();
  for (const u of pending) {
    const l = limit(u);
    const fits = (b) => !b.units.length
      || (b.bytes + u.bytes <= Math.min(b.limit.bytes, l.bytes) && b.files + u.files.length <= Math.min(b.limit.files, l.files));
    const fit = batches.filter(fits);
    if (!fit.length && batches.length < ledger.maxHunters) fit.push(open());
    if (!fit.length) continue;
    const same = fit.filter((b) => b.providers.has(u.provider));
    const b = (same.length ? same : fit).sort((x, y) => x.bytes - y.bytes)[0];
    b.limit = b.limit ? { bytes: Math.min(b.limit.bytes, l.bytes), files: Math.min(b.limit.files, l.files) } : l;
    b.units.push(u.id);
    b.providers.add(u.provider);
    b.bytes += u.bytes;
    b.files += u.files.length;
  }
  const used = batches.filter((b) => b.units.length).map(({ limit, ...b }, i) => ({ ...b, id: `h${ledger.batches.length + i + 1}`, providers: [...b.providers] }));
  const assigned = new Set(used.flatMap((b) => b.units));
  for (const u of ledger.units) if (assigned.has(u.id)) u.attempts++;
  ledger.batches.push(...used);
  return used;
}

// Marks the units that hunters report as done, and returns how many are new. A hunter can only
// vouch for units in its own brief. Missing, unreadable or incomplete output counts as not done.
function recordDone(runDir, ledger) {
  const done = new Set();
  for (const b of ledger.batches) {
    const out = readJSON(path.join(runDir, 'candidates', `${b.id}.json`), null);
    if (!Array.isArray(out?.done) || !Array.isArray(out.candidates)) continue;
    for (const id of out.done) if (b.units.includes(id)) done.add(id);
  }
  let added = 0;
  for (const u of ledger.units) {
    if (done.has(u.id) && ['pending', 'unfinished'].includes(u.status)) { u.status = 'hunted'; added++; }
  }
  return added;
}

export function nextRound(runDir) {
  const file = path.join(runDir, 'coverage-ledger.json');
  const ledger = readJSON(file);
  const { leads } = readJSON(path.join(runDir, 'leads.json'), { leads: [] });
  ledger.stalled = recordDone(runDir, ledger) ? 0 : ledger.stalled + 1;
  const stop = ledger.stalled >= MAX_STALLED_ROUNDS;
  for (const u of ledger.units) if (u.status === 'pending' && (stop || u.attempts >= MAX_ATTEMPTS)) u.status = 'unfinished';
  const batches = planRound(ledger);
  writeJSON(file, ledger);
  writeHunterBriefs(runDir, loadRun(runDir), leads, ledger, batches);
  refreshMarker(runDir);
  return { ledger, batches };
}

// Called when hunting is over: whatever is not done by now is reported as unfinished.
export function closeLedger(runDir) {
  const file = path.join(runDir, 'coverage-ledger.json');
  const ledger = readJSON(file);
  recordDone(runDir, ledger);
  for (const u of ledger.units) if (u.status === 'pending') u.status = 'unfinished';
  writeJSON(file, ledger);
  return ledger;
}

const archFile = (runDir) => path.join(runDir, 'architecture.md');

function writeHunterBriefs(runDir, run, leads, ledger, batches) {
  const byId = new Map(ledger.units.map((u) => [u.id, u]));
  const leadsById = new Map(leads.map((l) => [l.leadId, l]));
  for (const b of batches) {
    const units = b.units.map((id) => byId.get(id));
    writeJSON(path.join(runDir, 'briefs', `${b.id}.json`), {
      role: 'hunter', batch: b.id, target: run.target, architecture: archFile(runDir),
      checklists: [...new Set(['common', ...b.providers])].map(checklist),
      units: units.map((u) => ({ id: u.id, pack: u.provider, surface: u.surface, files: u.files })),
      leads: [...new Set(units.flatMap((u) => u.leads))].map((id) => leadsById.get(id)),
      output: path.join(runDir, 'candidates', `${b.id}.json`),
    });
  }
}

function writeSharedBriefs(runDir, run, inv) {
  writeJSON(path.join(runDir, 'briefs', 'recon.json'), {
    role: 'recon', target: run.target, read: [path.join(runDir, 'summary.md'), path.join(runDir, 'leads.md')],
    packs: inv.providers.map((p) => p.id), output: archFile(runDir),
  });
  if (run.live) {
    const live = inv.providers.map((p) => readJSON(path.join(PLUGIN_ROOT, 'providers', p.id, 'provider.json'))).filter((p) => p.live);
    writeJSON(path.join(runDir, 'briefs', 'live.json'), {
      role: 'live', target: run.target,
      providers: live.map((p) => ({ id: p.id, mcp: p.live.mcp, checks: path.join(PLUGIN_ROOT, 'providers', p.id, p.live.checks) })),
      output: path.join(runDir, 'live', 'findings.json'),
    });
  }
  fs.mkdirSync(path.join(runDir, 'candidates'), { recursive: true, mode: 0o700 });
}

if (isMain(import.meta.url)) {
  const { positional, flags } = parseArgs(process.argv.slice(2), ['next']);
  const runDir = positional[0] || die('usage: ledger.mjs <runDir> [--max-hunters N] | <runDir> --next');
  const paths = (batches) => batches.map((b) => `${b.id}: ${path.join(runDir, 'briefs', `${b.id}.json`)}`);
  const count = (l, s) => l.units.filter((u) => u.status.startsWith(s)).length;
  if (flags.next) {
    const { ledger: l, batches } = nextRound(runDir);
    console.log(JSON.stringify({ round: batches.length ? l.round : null, hunted: count(l, 'hunted'), pending: count(l, 'pending'), unfinished: count(l, 'unfinished'), hunters: paths(batches) }));
  } else {
    const l = buildLedger(runDir, Number(flags['max-hunters']) || 6);
    console.log(JSON.stringify({
      units: l.units.length, hunt: count(l, 'pending'), unchanged: count(l, 'unchanged'), skipped: count(l, 'skipped'),
      hunters: paths(l.batches), estimate: l.estimate, gate: l.gate,
    }));
  }
}
