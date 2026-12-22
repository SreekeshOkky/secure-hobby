# secure-hobby

A Claude Code plugin that checks whether your hobby or POC app on free tiers is safe to share: **Vercel + Supabase** today, with Next.js, Vite SPAs and SvelteKit, and more platforms through drop-in provider packs.

It reads your code and **never changes it**. A hook enforces this, not just prompts.

```
/secure-hobby:audit ./my-app                 # default
/secure-hobby:audit https://github.com/me/app --quick
/secure-hobby:audit ./my-app --deep --live   # + read-only checks of the live Supabase/Vercel config
```

The output lands in `~/.secure-hobby/<repo>/run-N/REPORT.md`, with ready-to-review `fixes/*.sql` and `fixes/*.patch`. Nothing is applied for you.

## Install

```bash
claude plugin marketplace add SreekeshOkky/secure-hobby
```
```bash
claude plugin install secure-hobby@secure-hobby
```
For local development, use `claude --plugin-dir /path/to/secure-hobby`. It needs Node 18 or newer and has no npm dependencies.

## What it finds (examples)

| Area | Checks |
|---|---|
| Supabase | tables without RLS, `using (true)` write policies, `user_metadata`-based admin, users editing their own `is_admin`/`role`/`plan` column, service_role key in the browser, SECURITY DEFINER without `search_path` / exposed via RPC, views bypassing RLS, public buckets, `verify_jwt = false`, `getSession()` trusted on the server, wildcard redirect URLs |
| Vercel | cron routes without `CRON_SECRET`, preview deployments on prod data, public previews (live), storage tokens behind `NEXT_PUBLIC_`, missing headers |
| Next.js / SvelteKit / Vite | routes, server actions and form actions without auth, secrets behind `NEXT_PUBLIC_`/`PUBLIC_`/`VITE_`, middleware bypass (CVE-2025-29927), client-only admin gates, source maps |
| Everywhere | committed secrets and secrets in **git history** (masked, with "rotate it"), `.env` committed, XSS, SSRF, open redirect, PostgREST `.or()` filter injection, **denial-of-wallet** (open LLM endpoints, AI keys in the client), GitHub Actions `pull_request_target` / script injection, vulnerable dependencies |

The Supabase anon key and the Firebase web config are treated as **public by design**. The report focuses on what the backend lets those keys do.

## Proof of concept: measured results

The audit ran headlessly (`claude -p`) against [`evals/fixtures/next-supabase-vuln`](evals/fixtures/next-supabase-vuln): a small Next.js 14 + Supabase + Vercel app (18 files) with **24 planted issues**. They include a hard-coded service_role key imported by a client component, a table without RLS, policies trusting `user_metadata`, an unauthenticated admin API and server action, an open cron route, an LLM endpoint with no auth, SSRF, an open redirect, PostgREST filter injection, a public bucket, a vulnerable Next.js version, and a `pull_request_target` workflow.

| Mode | Session model | Agents used | Recall | Precision | Confirmed | Tokens (in / out) | Cost* | Model time |
|---|---|---|---|---|---|---|---|---|
| `--quick` | Opus 5.5 | 4 haiku verifiers | 71–75% | 94–95% | 18–19 (4 critical) | 1.13M / 79k | $0.58 | 7.0 min |
| default | Opus 5.5 | 1 haiku recon, 1 sonnet hunter, 3 sonnet verifiers | 79–92% | 90–96% | 21–23 (6–7 critical) | ~0.93M / 31k | $0.77–0.80 | 4.7 min |
| **default (v0.1.1)** | **Sonnet 5.5** | same | **88%** | **100%** | 21 (5 critical) | 0.84M / 33k | **$0.59** | 3.8 min |

\*API list price as reported by Claude Code. On a Claude subscription, this comes out of your plan's usage instead. Model time is API time summed across the orchestrator and all subagents, not wall-clock time; parallel agents finish sooner.

What this shows:
- **Under $0.60 per full audit** of a small app on a sonnet session (`claude --model sonnet`). An Opus session costs about 30% more for the same detection, because the orchestrator only dispatches work.
- **The zero-token prescan does most of the finding.** It produced 36 leads in under a second. Hunters add the cross-file issues regexes miss, such as the service key reaching the browser via an import chain, or the PR-title-injection-to-token-theft chain in CI.
- **High precision.** Independent verifiers rejected or downgraded weak leads. In the latest run, every confirmed finding was a planted issue.
- **About 87–90% of input tokens were prompt-cache reads.**
- **Read-only held.** The guard blocked one chained shell command per run, and nothing touched the fixture. Each run also wrote 15–19 ready-to-review `fixes/*.sql` / `*.patch` files.
- **The evals caught real bugs, which were fixed in v0.1.1:**
  - a check-ID mislabel (SUPA-006 vs SUPA-110)
  - the orchestrator scheduling a wake-up that re-ran the whole audit (now blocked by the guard)
  - hardening notes being dropped on incremental runs

Caveats: this is one small synthetic fixture, not a benchmark of real-world apps. Default-mode recall ranged from 79% to 92% across five runs on the same input (Opus and Sonnet sessions, plugin 0.1.0 and 0.1.1), so expect variance. Per-run details, misses and scoring notes are in [`evals/RESULTS.md`](evals/RESULTS.md). To reproduce:
```bash
claude --model sonnet -p --plugin-dir . --allowedTools "Bash(node *)" Read Write Agent Grep Glob "/secure-hobby:audit $PWD/evals/fixtures/next-supabase-vuln --offline"
```
```bash
node scripts/eval.mjs ~/.secure-hobby/next-supabase-vuln/run-1
```

## How it works

```
 run.mjs start ─► detect.mjs ─► prescan.mjs ─► ledger.mjs        (scripts: 0 model tokens)
                                    │              │
                                    ▼              ▼
                              leads.json     coverage-ledger + briefs
                                                   │
          recon (haiku) ─► hunters ×≤6 per round (sonnet) ─► [live-checker (haiku, --live)]
                                                   │
                     merge.mjs candidates ─► verifiers (sonnet; opus for criticals in --deep)
                                                   │
              merge.mjs findings ─► validate ─► render-report.mjs   (scripts: 0 model tokens)
```

**Token and cost controls**
- Deterministic first: inventory, provider detection, regex and SQL analysis, secrets, git history and dependency audit all run as scripts. Models only see the **leads** and the **units** that matter.
- Monorepos: apps in subfolders such as `apps/web` are detected and checked like a root app.
- Only detected packs load. A Next + Supabase repo never reads the SvelteKit checklist.
- Surfaces have priorities. `low` surfaces (all pages, all client components) are hunted only if a lead points there, or with `--deep`.
- Thin orchestrator: each agent gets a brief **file path**, not pasted code, and returns a one-line `DONE`.
- Independent verification runs only for medium+ candidates. Low and info go straight to hardening notes.
- Incremental: unchanged units (by content hash) are not re-hunted, and their verdicts carry over. Accepted risks are never re-verified; an acceptance covers one finding, not its neighbours.
- Big projects: up to 6 hunters run at a time, with about 120 KB of code and at most 60 files each. What does not fit, or what a hunter did not finish, goes to another round. Code counts as reviewed only when a hunter reports it finished.
- Cost gate: on big repos (more than 2k source files, or more than one round of hunters, about 720 KB or 360 files) it shows an estimate and asks first. It asks again if there are more than 12 batches of candidates to verify.
- The guard rejects attempts to run a subagent on a pricier model than its default. Only `--deep` verifiers may use opus.

| Mode | Agents | Typical use |
|---|---|---|
| `--quick` | haiku verifiers on prescan leads only | before every deploy |
| default | 1 haiku recon + 1–6 sonnet hunters per round + sonnet verifiers | first audit, after big changes |
| `--deep` | as default, plus all low-priority surfaces, plus opus for criticals | before launch / going public |

## Guardrails

`hooks/guard.mjs` runs on every tool call, but is active **only while an audit runs** in that session (or when the caller is one of this plugin's subagents):

| Tool | Allowed during an audit |
|---|---|
| Read / Grep / Glob | target, run dir and plugin only. `.env*`, keys, `.npmrc` and credentials are denied (prescan reads them and masks values), and so are folder searches that could match one. |
| Write / Edit | the agents' own output files in the current run directory only. Never the target, the run settings or the accepted risks. |
| Bash | the audit pipeline's `node <plugin>/scripts/*.mjs` only. No `;`, `|`, `&&`, `$()` or redirects. Target code is never executed. |
| Agent | `secure-hobby:*` subagents only, at or below their default model |
| MCP | servers and tools listed in `trusted-mcp.json` only, only with `--live`. Mutating tools are always denied, and `execute_sql` is limited to catalog queries. |
| Everything else | denied, including WebFetch, WebSearch and any tool the guard doesn't know. A few harmless ones, such as asking you a question or keeping a task list, follow your normal permissions. |

The scripts are equally careful. git runs with hooks, fsmonitor, textconv, signature programs, remote access and LFS disabled, patches are checked on copies outside the target's repo, and cloning uses `--depth` with no submodules. `npm audit` runs on a copied lockfile with the target's `.npmrc` ignored. Every findings file is redacted before it is written. The run dir is `0700` and its files `0600`. Denials go to `guard.log`.

## Live checks (optional)

`/secure-hobby:connect` prints the commands to add the **official** Supabase MCP (hosted, `read_only=true`, scoped to one project) and the **official** Vercel MCP. You run them; nothing is installed automatically. With `--live`, a haiku agent runs Supabase's own security advisors, lists RLS status, buckets and policies (catalog SQL only), and checks Vercel preview protection. Differences from the code are reported as **drift**.

## Adding a platform (Firebase, Netlify, Cloudflare Pages, …)

```
/secure-hobby:new-provider firebase FIRE --kind platform
```
A pack is a folder in `providers/` with `provider.json` (detect + surfaces), `checks.md`, `prescan.json`, an optional `analyzers.mjs` and an optional `live.md`. The core discovers it with no other edits. See `providers/_template/README.md`.

## Accepting a risk

```bash
node <plugin>/scripts/run.mjs accept ~/.secure-hobby/<repo>/run-N F-003 "bucket is intentionally public"
```

## Development

```bash
npm test
```
`npm test` covers the guard, prescan recall on the fixtures, catalog-only SQL, the full pipeline with simulated agents, the incremental re-run, and git history. To score a real run against `evals/expected.json`:
```bash
node scripts/eval.mjs ~/.secure-hobby/next-supabase-vuln/run-1 --append
```

## Limits

The git history scan covers the newest 2,000 commits across all branches. Use `--history N` to change that, or `--history 0` to turn it off. The report's Coverage section says when commits or dependencies were not checked.

Files over 512 KB are not checked, and a project is read up to 50,000 files. Source files outside the areas a provider pack knows (for example a `services/` folder in a Next.js app) get the pattern scan but no agent review. The Coverage section says when any of this applies, and lists files the agents did not finish.

This is automated review. It cannot see dashboard-only settings without `--live`, it does not run your app, and it can miss logic bugs. Treat a clean report as a floor, not a guarantee. Credit: the phase structure and "the agent that found it never verifies it" rule are inspired by [cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill).
