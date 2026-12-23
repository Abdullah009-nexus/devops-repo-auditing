# devops-audit

**Checks repositories for DevOps mistakes and hidden malware, and does not trust a finding until code has checked it against the files.** It never runs the code it checks.

| Use it as | How it starts | Needs an API key | What it does |
|---|---|---|---|
| **[Local scan](#local-scan)** | `devops-audit scan .` | No | Reports CI, security, dependency and configuration problems in a folder or branch |
| **[Automatic guard](#automatic-guard)** | By itself | No | Stops known malware patterns on clone, pull and push, fails pull requests that add them, and checks your GitHub repositories every day |
| **[Assistant skill](#use-it-with-an-ai-assistant)** | "Audit this repo" | No, uses your assistant | Your assistant investigates; this tool checks its claims |
| **[AI agent](#the-ai-agent)** | `python agent.py --repo URL …` | Yes | A model audits a public GitHub repository and writes a JSON report |

**Good to know:** it finds known patterns only, so a clean result is not proof that code is safe. On public repositories it had not seen before, 46% to 80% of its verified findings were correct; see [accuracy](#accuracy-on-real-repositories).

---

## Contents
- [Quick start](#quick-start)
- [Local scan](#local-scan)
- [Automatic guard](#automatic-guard)
- [Use it with an AI assistant](#use-it-with-an-ai-assistant)
- [Use it in a team](#use-it-in-a-team)
- [What it checks](#what-it-checks)
- [Accuracy on real repositories](#accuracy-on-real-repositories)
- [Verification](#verification)
- [The AI agent](#the-ai-agent)
- [Architecture](#architecture)
- [Avoiding false positives](#avoiding-false-positives)
- [Configuration](#configuration)
- [Safety](#safety)
- [Testing and evaluation](#testing-and-evaluation)
- [Project structure](#project-structure)
- [Troubleshooting](#troubleshooting)
- [Course assignment map](#course-assignment-map)

---

## Quick start

You need Python 3.11 or newer and `git`, on macOS, Linux or Windows. There are no third-party Python packages. On Windows, install the [Claude Code plugin](#use-it-with-an-ai-assistant) instead of following the commands below, which are for macOS and Linux. The [guard](#automatic-guard) does not support Windows yet.

```bash
python3 -m venv ~/.devops-audit/venv
~/.devops-audit/venv/bin/pip install "git+https://github.com/Abdullah009-nexus/devops-repo-auditing@v0.2.0"
export PATH="$HOME/.devops-audit/venv/bin:$PATH"   # add this line to your shell profile to keep it
devops-audit --version
```

Check a project, without a model or an API key:

```bash
cd your-project
devops-audit scan .
```

Turn on the guard for all your repositories:

```bash
devops-audit guard install
```

**Remove everything:**

```bash
devops-audit guard uninstall     # first, so git stops calling the hooks
rm -rf ~/.devops-audit
```

---

## Local scan

The local commands need **no model and no API key**, work on private code and never run it.

```bash
devops-audit scan .                          # current branch, including uncommitted work
devops-audit scan . --branch some-branch     # another branch, without checking it out
devops-audit scan . --changed-from main      # only problems added since you left main
devops-audit scan . --all-branches           # malware and secret rules on every branch
devops-audit scan . --format sarif --output audit.sarif
devops-audit verify findings.json --path .   # check findings proposed by an assistant
devops-audit rules                           # the rule catalog
```

A scan reads one branch at one commit. It follows `.gitignore`, except for editor task and settings files, which can run even when ignored. It does not look at git history or ignored folders such as `node_modules`. The report has three parts:

- **Verified**: the evidence passed the rule's check.
- **Unverified**: worth a look, but no check can decide it.
- **Coverage**: what was not checked, including every rule that needs judgement.

---

## Automatic guard

The guard looks for injected malware **without being asked**. It needs no model and no API key, and it reads git objects, so nothing it checks is run or written to your folder.

```bash
devops-audit guard install      # turn it on for every repository of your user
devops-audit guard status       # what is on, and the last daily report
devops-audit guard watch        # run the daily watch now
devops-audit guard uninstall    # turn it all off
```

| When | What happens to an infected change |
|---|---|
| `git clone`, `git pull`, `git fetch` | Stopped **before any file is created or changed** |
| `git push` | Refused, nothing leaves your machine |
| Branch switch, or a pull by address (`git pull <url>`) | Warning only: the files are already written |
| Pull request | The check fails (see below) |
| Every day | All branches of every repository you own on GitHub are checked, and force-pushes to a main branch are reported |

Critical findings block. An editor task that runs on folder open only warns, because honest projects use one too. Only what a change *adds* counts, so a problem you already know about does not stop every later pull.

`guard install` sets git's global `core.hooksPath` and, on macOS, a daily launchd job. It then tries a harmless imitation to prove that your version of git really stops a clone, a pull and a push. A repository's own `.git/hooks` keep working. The daily watch uses the login of the [GitHub CLI](https://cli.github.com) and stores no token.

**False alarm?** Look at the named file, then repeat the command with `DEVOPS_AUDIT_GUARD=off` in front of it.

**Block merges on GitHub.** Add `.github/workflows/guard.yml`, then make **Malware guard** a required status check in the branch ruleset:

```yaml
on: { pull_request: , push: { branches: [main] } }
permissions: { contents: read }
jobs:
  guard:
    name: Malware guard
    runs-on: ubuntu-latest
    steps:
      - uses: Abdullah009-nexus/devops-repo-auditing@740eb2b99c8fc47df6017f7362ee6d36dc0bf465 # v0.2.0
```

**Limits**

- It knows patterns, so a new disguise can pass. A quiet guard is not proof that code is safe.
- It checks the newest commit of each branch, not every commit in between.
- A repository that sets its own `core.hooksPath` (Husky does) switches the local guard off there; `guard status` says so when run inside it.
- If the checker cannot run, git continues and prints `NOT CHECKED`.
- Someone who can change a repository's workflows can remove the merge check. The daily watch is independent of them.
- Tried on macOS and Linux. The daily job is automatic on macOS only; on Linux the installer prints a `cron` line. Windows is not supported yet.

---

## Use it with an AI assistant

As a skill, your assistant does the reasoning and this tool checks its claims, so a wrong "you have no tests" is rejected with the name of the test file. It uses the assistant you already have; no separate API key is needed.

**Claude Code** (2.1.275 or later): one command installs the skill and the tool. You need Python 3.11+ and `git`.

```text
/plugin install devops-audit --marketplace Abdullah009-nexus/devops-repo-auditing
```

On an older version, use two:

```text
/plugin marketplace add Abdullah009-nexus/devops-repo-auditing
/plugin install devops-audit@devops-repo-auditing
```

On Windows, first install:

- [Python](https://www.python.org/downloads/windows/) 3.11 or newer. Tick **Add python.exe to PATH** in the installer.
- [Git for Windows](https://git-scm.com/download/win).

Open a new terminal afterwards, so that both are found. The tool's tests run on Windows for every change; a whole audit inside Claude Code has been tried on macOS only.

Then open your project and ask it to "audit this repo". The plugin does not turn on the [guard](#automatic-guard), which is a separate choice. To remove it: `/plugin uninstall devops-audit@devops-repo-auditing`.

**Other assistants:** install the tool as in the [quick start](#quick-start), then copy the skill to where your assistant looks for skills. For example, for Cursor:

```bash
git clone --depth 1 --branch v0.2.0 https://github.com/Abdullah009-nexus/devops-repo-auditing.git ~/devops-audit-src
mkdir -p ~/.cursor/skills
cp -R ~/devops-audit-src/skills/devops-audit ~/.cursor/skills/
```

| Assistant | Folder (in a project, or under your home directory) |
|---|---|
| Claude Code, without the plugin | `.claude/skills/` |
| Cursor | `.cursor/skills/` |
| Codex | `.agents/skills/` |

Your assistant sees the files it reads, under its own data policy.

The skill has been tried in Claude Code only; the Cursor and Codex folders come from their documentation.

---

## Use it in a team

**Accept a finding.** Put it in `.devops-audit.toml` with a reason. It stays in the report under "Ignored", so nothing is hidden silently. Malware rules cannot be accepted.

```toml
[[ignore]]
rule = "CI-008"
file = ".github/workflows/release.yml"   # optional, a path or pattern
reason = "The action is our own repository"
```

For an older project, `devops-audit baseline . --reason "Known on 1 May, being fixed" > .devops-audit.toml` accepts today's findings, so only new ones show up.

**Comment on pull requests.** This action lists only the problems a pull request adds, in one comment that it keeps up to date. It never fails the build. Accepted findings are read from the target branch, so a change cannot excuse itself.

```yaml
on: pull_request
permissions: { contents: read, pull-requests: write }
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: Abdullah009-nexus/devops-repo-auditing/review@740eb2b99c8fc47df6017f7362ee6d36dc0bf465 # v0.2.0
```

Pull requests from forks get a read-only token, so there the report appears in the job summary instead.

---

## What it checks

The catalog has **48 rules** (39 specific plus a generic `-099` rule per category) across the nine assignment areas. Each rule has a default severity, an actionable recommendation and a list of acceptable alternatives.

| Area | Rule ids | Examples |
|---|---|---|
| Repository hygiene | HYG-001…005 | Missing README or `.gitignore`, `.gitignore` gaps, tracked build output/caches, large binaries |
| Dependency management | DEP-001…004 | Unpinned deps without a lockfile, missing lockfile (npm/yarn/pnpm/cargo/go/bundler/composer), conflicting specs, undeclared imports |
| Code quality | QUA-001…002 | No lint/format setup anywhere, bare `except`, committed `breakpoint()` |
| Testing | TST-001…003 | No tests, tests never run in CI, disabled test suites |
| GitHub Actions / CI | CI-001…009 | `permissions: write-all`, PR code run under `pull_request_target`, no CI, gates that can't fail, wrong triggers, skipped validation, script injection, branch-pinned actions, leaked secrets |
| Security | SEC-001…004 | Hard-coded credentials, private keys and token formats, committed secret files, TLS verification off / debug in production |
| Configuration | CFG-001…003 | Machine-specific paths, committed personal settings, hard-coded production DB hosts |
| Collaboration | COL-001…002 | Unsafe PR auto-merge or auto-approve, no review guidance in multi-contributor repos |
| Build and release | BLD-001…003 | Artefacts never built in CI, risky release/deploy triggers, `FROM :latest` / `curl \| sh` in Dockerfiles |
| Injected malware | MAL-001…004 | Editor tasks that run on folder open, scripts disguised as fonts or images, code hidden behind long spaces, package scripts that run a payload |

**Deterministic detectors** (15): MAL-001, MAL-002, MAL-003, MAL-004, SEC-001, SEC-002, SEC-003, CI-001, CI-002, CI-004, CI-007, CI-008, HYG-004, CFG-001, BLD-003. The other rules are judged by the model from what it has read.

---

## Accuracy on real repositories

The model-free `scan` was run on public repositories and each **verified** finding was judged by reading the cited line. After each round the mistakes were fixed, and the next round used repositories not seen before.

| Round | Repositories | Verified findings | Correct |
|---|---|---|---|
| 1, new to the tool | 20 | 43 | 58% |
| 2, new to the tool | 24 | 19 | 74% |
| 3, new to the tool | 23 | 61 | 46% |
| 4, new to the tool | 24 | 40 | 80% |

The score depends heavily on the repositories: in round 3 one project caused 12 of the 33 mistakes. The goal of 90% is **not reached yet**. "Correct" means that the line really breaks the rule; a maintainer may still have good reasons for it. Problems the scan missed were not counted, and the judgements were not checked independently. Please report wrong findings with the *False or missed finding* issue form.

---

## Verification

A real quote is not proof that a claim is true, so every finding is also checked against the repository:

| Claim | Check |
|---|---|
| Something is missing (tests, CI, README, `.gitignore`, lockfile, linter, contribution guide) | Searched for in the whole file listing and, where needed, in file contents |
| A line breaks a rule | The rule's detector and `[support.*]` patterns are run on the cited line |
| Evidence text | Must be at the cited line; otherwise it is replaced with the real line |

The result is **verified**, **unverified** (no check can decide it) or **rejected**.

- **Report version 1** (default) lists verified findings only and prints how many were left out. Rules with no check yet, such as `DEP-001` (unpinned dependencies), therefore do not appear in it.
- **`--report-version 2`** also lists unverified findings, with `status`, `reason`, `evidence_refs` and `commit_sha`.

"Verified" means the evidence passed the rule's check, not that the finding is guaranteed correct. A finding's description and recommendation are still the model's words.

```bash
python -m eval.claims   # labelled true and false claims against the validator; no LLM needed
```

On the current set of 66 claims no false claim is verified and no true one is rejected. The claims were written alongside the checks, so this is a regression test, not a measure of accuracy on unseen repositories.

---

## The AI agent

The original mode: a model investigates a **public GitHub repository** on its own and writes a JSON report. This is the only mode that needs an API key.

### Why an agent?

A static scanner runs the same checks everywhere and can't tell *"no ruff config"* from *"uses flake8 through pre-commit"*. This project runs a loop instead:

**Observe → Reason → Select tool → Execute tool → Interpret result → … → Report**

The LLM decides what to look at next: it reads the workflow it just found, follows a suspicious line, and checks for an equivalent tool before calling something "missing". Python owns everything else: which tools exist, argument validation, budgets, redaction and finding validation. **No agent framework** is used (no LangChain, LangGraph, n8n or similar); the loop is plain Python with the standard library only.

### Set up

**Requirements:** Python 3.11+, `git` on the PATH (recommended; the agent falls back to the GitHub API without it), internet access, and an API key for any **OpenAI-compatible** endpoint that supports tool calling. There are **no third-party Python dependencies**.

```bash
git clone https://github.com/Abdullah009-nexus/devops-repo-auditing.git
cd devops-repo-auditing
python -m venv .venv
# Windows: .venv\Scripts\activate      macOS/Linux: source .venv/bin/activate
pip install -e .        # optional: installs the `devops-audit` command; nothing else to install
```

Configure the provider. The easiest way is a `.env` file in the folder you run from:

```bash
cp .env.example .env        # Windows: copy .env.example .env
# edit .env: OPENAI_API_KEY, OPENAI_MODEL, OPENAI_BASE_URL (and optionally GITHUB_TOKEN)
```

Real environment variables always take precedence over `.env`. Run an audit:

```bash
python agent.py --repo https://github.com/owner/repository --output report.json
```

`.env` is git-ignored. Keys are never written to logs, traces or reports.

### Choosing a free LLM

Any OpenAI-compatible endpoint with tool calling works; the model choice doesn't change how the agent works.

| Provider | `OPENAI_BASE_URL` | Notes |
|---|---|---|
| **Google Gemini** (recommended free option) | `https://generativelanguage.googleapis.com/v1beta/openai/` | Free key from Google AI Studio; use a current **Flash** model; large context window |
| **Groq** (backup) | `https://api.groq.com/openai/v1` | Free tier, fast, smaller tokens-per-minute limits |
| **OpenAI** (paid) | `https://api.openai.com/v1` (default) | A tool-capable model that accepts sampling parameters, e.g. `gpt-4.1-mini` |

Some newer models reject the `temperature` setting; the agent detects that, retries once without it and remembers. Free tiers change their models and limits often; check the provider console. Rate-limit (429) and server (5xx) errors are retried automatically with backoff.

Optional: set `GITHUB_TOKEN` (any read-only token) to raise the GitHub API rate limit. It's only sent to `api.github.com` and to the clone, never in URLs or command lines.

### Usage, output and exit codes

```
python agent.py --repo <github_repository_url> --output <report.json> [--config FILE] [--trace FILE] [--report-version 1|2] [--verbose]
```

| Argument | Required | Meaning |
|---|---|---|
| `--repo` | yes | `https://github.com/<owner>/<repo>` (a trailing `.git` is fine) |
| `--output` | yes | Where to write the JSON report (checked for writability before the audit starts) |
| `--config` | no | A TOML file overriding default settings (see [Configuration](#configuration)) |
| `--trace` | no | Where to write the JSONL run trace (default: `logs/<owner>-<repo>-<timestamp>.jsonl`) |
| `--report-version` | no | `1` (default) or `2`; see [Verification](#verification) |
| `--verbose` | no | Log progress (turns, tool calls) to stderr |

**Report format**, version 1 (exactly these keys; see [Verification](#verification) for version 2):

```json
{
  "repository": "https://github.com/example/demo-project",
  "violations": [
    {
      "rule_id": "SEC-001",
      "category": "security",
      "severity": "critical",
      "file": "config.py",
      "line": 17,
      "description": "A credential is assigned as a literal value in source code",
      "evidence": "API_KEY = [REDACTED]",
      "recommendation": "Load the credential from an environment variable or a secrets manager and rotate the exposed value"
    }
  ]
}
```

- `severity` is one of `critical`, `high`, `medium`, `low`.
- `file`/`line` are `null` when they don't apply: `line` alone for file-level findings (a committed `.env`), and both for absence findings ("no CI configured").
- A clean repository gives `"violations": []`. Secret values are always redacted.

| Exit code | Meaning |
|---|---|
| `0` | Inspection completed and the report was written (also when there are no violations) |
| `1` | Runtime failure: repository unreachable, LLM provider failing after retries, output not writable. No report is written |
| `2` | Bad input or configuration: invalid URL, missing `OPENAI_API_KEY`/`OPENAI_MODEL`, invalid `--config`/`AUDITOR_*` value, malformed `.env` |
| `130` | Stopped with Ctrl+C. Nothing is written and the temporary clone is deleted |

Every fatal error prints a one-line `Error: …` message on stderr.

A run takes roughly 30–90 seconds: each model turn can take several seconds, and rate-limit retries add waits. Use `--verbose` to see "asking the model …", the reply time and any retry, so a slow turn doesn't look like a hang.

### How the agent works

1. **Validate** the URL (GitHub owner/name rules) and the output path.
2. **Open the repository read-only.** A hardened shallow `git clone --no-checkout` is the default: files are listed with `git ls-tree` and read with `git cat-file`, so nothing is ever checked out or executed. If git is missing or the clone fails, it falls back to the GitHub API.
3. **Start the loop.** The system prompt gives the scope, an investigation order, the evidence rules, a "do not report" list, the severity rubric and the **48-rule catalog**. Repository content is framed as untrusted data.
4. **The LLM calls tools.** Each call is validated, executed, size-capped and **secret-redacted**, and the result goes back to the model. Old tool results are compacted so long audits fit the context window.
5. **Deterministic checks are a tool too.** `audit_inspected_files` runs 15 conservative detectors on the files already read and returns candidate findings with exact evidence. The model decides which to confirm.
6. **Findings are reported one by one** with `report_finding`. Each is checked immediately and rejected with a reason if it fails:
   - the rule id must be in the catalog, with a matching category and a severity within one level of the default
   - the cited file and line must have been read, and a quoted line must really be there
   - detector-backed rules must match the detector's evidence
   - false-positive guards apply
   - root-cause duplicates are dropped

   A rejection is never fatal: the model can correct the finding or drop it.
7. **Budgets** (turns, tool calls, wall time) end with a short *finalize* step, so a large repository still produces a valid report.
8. The report is checked against the contract and written atomically. A redacted JSONL **trace** records every decision and tool call.

### Example output

[`sample_report.json`](sample_report.json) is the unedited result of running the agent on `https://github.com/gotcha/ipdb` with a tool-calling model: 6 model turns, 15 tool calls, 2 low-severity findings (an incomplete `.gitignore` and bare `except:` clauses). A repeatable local check on labelled repositories is `python -m eval.run --live`; in one live run on 8 of the 18 evaluation cases the agent found every labelled defect with no false positives on the four healthy repositories. That is a small synthetic sample, not a measure of accuracy on unseen repositories.

---

## Architecture

Every mode shares the same rules, detectors and read-only access to the repository:

```
   AI agent             Scan and skill              Guard
 agent.py, loop.py     cli.py, scan.py      git hooks, GitHub Action,
       │                     │                   daily watch
       └──────────┬──────────┘                        │
                  ▼                                   │
     Finding checks: findings.py,                     │
     absence.py, support.py, verdict.py               │
                  │                                   │
                  └─────────────────┬─────────────────┘
                                    ▼
               Rules and detectors: rules.toml, checks.py
                                    │
                                    ▼
          Read-only repository access: repository.py, local.py
```

The AI agent in detail:

```
agent.py              CLI: arguments, settings, early checks, exit codes
│
├── auditor/loop.py        AuditAgent: the observe → reason → act loop, budgets, finalize
│   ├── llm_client.py      OpenAI-compatible client (stdlib HTTP), retries with backoff, no redirects
│   ├── prompts.py         system/finalize prompts loaded from auditor/prompts/*.txt
│   ├── context.py         compaction of old tool results
│   ├── findings.py        FindingStore: catalog, severity, grounding, guards, dedup
│   └── trace.py           redacted JSONL trace
│
├── tools.py               the inspection tools the model sees, their JSON schemas, strict argument checks
│                           (the report_finding / finish_audit schemas are in auditor/findings.py)
│   ├── auditor/repository.py   read-only sources: hardened clone, GitHub API fallback, local dir
│   ├── auditor/redaction.py    one secret matcher for every output
│   └── auditor/checks.py       15 data-driven detectors (audit_inspected_files)
│
├── auditor/rules.py       48-rule catalog loader and prompt rendering
├── auditor/report.py      contract check and atomic write;  auditor/schema.py  contract constants
├── auditor/settings.py    typed settings: defaults.toml < --config < AUDITOR_* env; .env loader
└── auditor/config/        defaults.toml (tunables), rules.toml (catalog, detectors, guards, redaction)
```

**Tools available to the model**

| Tool | Purpose |
|---|---|
| `list_files(path_prefix?, glob?)` | Tracked files on the default branch (reports truncation) |
| `read_file(path, start_line?, end_line?)` | A text file or a line range, numbered, secrets redacted |
| `search_code(pattern, regex?, path_glob?)` | Literal or regex search over redacted text, bounded; unsafe regexes refused |
| `git_log(max_commits?, path?)` | Recent commits: sha, date, message, changed files, author count (no emails) |
| `get_repo_metadata()` | Default branch, archived/fork/visibility, licence, size |
| `list_workflows()` | GitHub Actions files with their triggers, permissions and jobs located by line |
| `audit_inspected_files(rule_ids?)` | Deterministic detectors over the files already read |
| `report_finding(...)`, `finish_audit(summary)` | Submit one finding; end the audit |

---

## Avoiding false positives

Precision matters as much as recall, so the agent is built not to over-report:

- **Acceptable alternatives:** flake8 instead of ruff, `yarn.lock` instead of `package-lock.json`, tag- or SHA-pinned actions, `.env.example` placeholders, and so on. They are listed per rule and shown to the model.
- **Never inferred:** branch protection, required reviews or any remote setting. Claims about these are rejected.
- **Guarded paths:** test fixtures, vendored code, documentation snippets and template files are guarded for secret and config rules.
- **Healthy-repo traps are tested:** CI service passwords (`POSTGRES_PASSWORD: postgres`), safe `${{ github.event.pull_request.number }}` expressions, public `.env.production` values, i18n strings like `"password": "Password"`, Go `build/` source folders and devcontainer paths all produce zero findings in the evaluation set.
- **Grounding:** every located finding must quote a line the agent actually read.

---

## Configuration

All limits, timeouts and URLs live in [`auditor/config/defaults.toml`](auditor/config/defaults.toml); nothing is hard-coded. Override any value without editing that file:

| Method | Example |
|---|---|
| Environment variable `AUDITOR_<SECTION>_<KEY>` | `AUDITOR_AGENT_MAX_TOOL_CALLS=120`, `AUDITOR_REPOSITORY_BACKEND=api` |
| TOML file passed with `--config` | `[agent]` `max_turns = 40` |

Precedence: environment variable > `--config` file > defaults. Every value is type- and range-checked at startup; a misspelt key or `AUDITOR_*` variable stops the run with exit code 2.

| Section | Controls |
|---|---|
| `[github]` | API/raw/clone URLs, owner and name validation, timeouts, response limits |
| `[repository]` | Backend (`clone`/`api`), clone depth/timeout/size budgets, file and range read limits, git environment allowlist |
| `[search]` | Files scanned, matches, pattern and line caps, regex safety guards, searchable file types |
| `[git_log]` | Default and maximum commits, message length, files per commit |
| `[workflows]` | Workflow directory and scan caps |
| `[agent]` | Turns, tool calls, wall-clock and finalize budgets, tool-output size, finding limits |
| `[context]` | How many recent tool results stay in full, total context budget |
| `[trace]` | Trace on/off, directory, string cap |
| `[llm]` | Default base URL, timeout, temperature, retries and backoff |
| `[guard]` | What blocks, size limits, notifications, time of the daily watch |
| `[eval]` | Line tolerance for the evaluation harness |

The rule catalog, detector patterns, false-positive guards and redaction rules live in [`auditor/config/rules.toml`](auditor/config/rules.toml). They are deliberately **not** overridable by `--config`, so a user file can't weaken secret redaction.

---

## Safety

| Risk | Control |
|---|---|
| Changing the target | Read-only access; the clone lives in a private temp directory and is always deleted; nothing is written to GitHub |
| Running untrusted code | No checkout at all (`--no-checkout` + `cat-file`); hooks disabled, symlinks off, submodules and LFS skipped, HTTPS-only protocol, NTFS/HFS path protection, no credential helpers or prompts, argument lists only (no shell) |
| Resource exhaustion | Repository size, file-count and total-size budgets before reading; timeouts; caps on every read, search and tool output; turn, call and wall-time budgets |
| Path tricks | Repository-relative paths only; `..`, absolute paths, symlinks and junctions refused |
| Secret leakage | One redaction pass on every tool output, finding and trace line (assignments, connection strings, private keys, JWTs, provider token formats); API keys never logged; `GITHUB_TOKEN` only as a header; git gets an allowlisted environment, so the LLM key never reaches it; LLM requests never follow redirects |
| Prompt injection | Repository content is framed as data; tools only read; budgets and the tool set live in code; every finding is validated against what was actually read |
| Regex denial of service | Pattern and line caps; nested or alternating repetition is refused in regex search; all built-in patterns are linear-time |

---

## Testing and evaluation

```bash
python -m unittest discover -s tests -v     # 500+ unit/integration tests; no network, no API key needed
python -m eval.run                          # offline detector baseline over the labelled eval cases
python -m eval.run --live                   # the real agent on every eval case (uses your LLM quota)
```

- **Unit and integration tests** cover settings, redaction, the hardened clone (including a real-git check that the `file://` transport is refused), every tool, the LLM client's retry and redirect behaviour, the loop's budgets and finalize, finding validation, guards, dedup, the trace, the exit-code matrix, and an end-to-end CLI run on a fixture repository with a scripted model. **Guard tests** fail the build on any agent-framework import, numeric tunables in code, unsafe subprocess use, secrets in any output, or fixture names leaking into prompts or config.
- **Evaluation harness** (`eval/`): 18 labelled synthetic repositories, matching how the assignment is graded:
  - **A (obvious defects), 5 cases:** hard-coded DB password, `write-all`, no tests and no CI, tracked artefacts, committed `.env`.
  - **B (subtle CI/security/config defects), 7 cases:** `pull_request_target` checkouts, `continue-on-error` test gates, script injection, branch-pinned actions, `FROM :latest`, machine paths.
  - **C (healthy repositories with traps), 6 cases.**

  It reports precision, recall and F1 per case. The offline mode measures the deterministic detector layer alone: currently 13 of 15 labelled violations found with **0 false positives**. The 2 misses are absence findings (no tests, no CI) that only the model makes. These synthetic numbers are not a measure of accuracy on unseen repositories.

---

## Project structure

```
agent.py                    CLI entry point
tools.py                    inspection tools, schemas, dispatcher
auditor/                    agent package (loop, LLM client, findings, rules, checks, repository, redaction, settings, trace, report)
auditor/config/             defaults.toml, rules.toml
auditor/guard*.py, watch.py  automatic guard, its installer and the daily watch; auditor/hooks/
action.yml, review/, ci/    GitHub Actions: the guard, and comments on pull requests
.claude-plugin/, bin/       Claude Code plugin: its description and the launcher the skill runs
CHANGELOG.md                what changed in each version
auditor/prompts/            system, finalize, start and nudge prompts
eval/                       evaluation harness and labelled cases (A/B/C)
tests/                      unit, integration and guard tests; fixtures/
pyproject.toml              project metadata (no dependencies); requirements.txt kept for tooling
.env.example                provider settings template
```

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| `OPENAI_API_KEY is required` / `OPENAI_MODEL is required` (exit 2) | Put both in `.env` in the folder you run from, or export them |
| `LLM provider request failed with HTTP 429` (exit 1) | Free-tier rate limit after all retries; wait and rerun, or switch provider |
| `LLM provider redirected the request…` | Check `OPENAI_BASE_URL`; use the exact OpenAI-compatible URL from the table above |
| `GitHub denied the request…` | API rate limit; set `GITHUB_TOKEN`, or make sure `git` is installed so the clone path is used |
| `Repository is about N MiB, above repository.max_repo_size_mb` (exit 1) | Very large repository; raise `AUDITOR_REPOSITORY_MAX_REPO_SIZE_MB` or use `AUDITOR_REPOSITORY_BACKEND=api`. (Exceeding the file-count or total-size budget switches to the API automatically; `list_files` reports `fallback_reason`.) |
| `Unknown setting in environment: AUDITOR_…` (exit 2) | A misspelt `AUDITOR_*` variable; fix or unset it |
| The report has fewer findings than expected | See the trace (`logs/…jsonl`): rejected findings are listed with the reason |
| `Python 3.11 or newer is required` | Create the virtual environment with a newer Python, e.g. `python3.13 -m venv …` |
| `devops-audit: command not found` | Run the `export PATH=…` line from the [quick start](#quick-start) in this terminal |
| `needs Python 3.11 or newer, and none was found` on Windows | Install Python from python.org with **Add python.exe to PATH** ticked, then open a new terminal |
| The guard blocked something harmless | Look at the named file, then repeat the command with `DEVOPS_AUDIT_GUARD=off` in front of it, and please report it |
| The guard does nothing in one repository | Run `devops-audit guard status` inside it: a repository with its own `core.hooksPath` switches the guard off |

---

## Course assignment map

This began as a course project (*MLOps & Production AI Engineering, Assignment 2*). The assignment covers the AI agent; ML training, datasets and experiment tracking are out of scope.

| Requirement | Where |
|---|---|
| `python agent.py --repo … --output …`, unattended | `agent.py` |
| LLM-directed tool selection with follow-ups; no fixed checklist | `auditor/loop.py`, `auditor/prompts/system.txt` |
| Own loop, no agent frameworks | `auditor/loop.py` (stdlib only; guard test) |
| `list_files`, `read_file`, `search_code`, `git_log` (+ optional tools) | `tools.py`, `auditor/repository.py` |
| Nine inspection areas, evidence, severity, recommendations | `auditor/config/rules.toml`, `auditor/checks.py`, `auditor/findings.py` |
| Acceptable alternatives; no remote-setting inference | `rules.toml` alternatives and `[guards]`, `auditor/findings.py` |
| Exact JSON contract, empty array when clean, `null` file/line | `auditor/report.py`, `auditor/schema.py` |
| Non-zero exit with a useful message on fatal errors | `agent.py` (exit codes 1/2) |
| Target unchanged, no code execution, no secret exposure | `auditor/repository.py`, `auditor/redaction.py`, safety tests |
| Graceful handling of missing files, API errors, invalid input, timeouts | `auditor/repository.py`, `auditor/llm_client.py`, `tools.py` |
| `requirements.txt` / `pyproject.toml`, `.env.example`, `tests/` | repository root |
| Authentic `sample_report.json` | `sample_report.json`: unedited output of a real run on `github.com/gotcha/ipdb` |
