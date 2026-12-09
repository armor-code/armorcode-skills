# Changelog

## 1.3.0 — 2026-12-09

Use the CLI on its own as an `armorcode` command, and an approval hook that no longer depends on the file name `ac.py`.

- **The approval hook no longer depends on the file name `ac.py`.** It asks before `apply` whatever the CLI is called (renamed, copied, symlinked or installed as a command) when `apply` is followed by a plan id or `--confirm`, and before creating a read-write profile when `profile`, `add` and `read-write` (or `--mode=read-write`) appear in one command. Other tools' `apply` (`git apply`, `kubectl apply`, `terraform apply`) stays silent.
- **An `armorcode` command for use without an agent.** `pipx install git+https://github.com/armor-code/armorcode-skills` installs `ac.py` as `armorcode`, from a new `pyproject.toml` whose version comes from `ac.py`. Help, `--version` and the commands it suggests (a plan's Apply line, setup hints) use the name it was run as. The plugin doesn't use it and keeps running its own copy. Based on an outside proposal ([#2](https://github.com/armor-code/armorcode-skills/pull/2)).
- **`apply` refuses a plan built by a different version.** The plugin and an installed `armorcode` share `~/.armorcode`, so without this one could apply a plan the other wrote.
- **The skill runs its own bundled `ac.py`,** not an `armorcode` command on the PATH, which may be another version.
- **`findings aql-check` counts within `--org` and `--filters`,** like `findings count`, including in its per-condition breakdown of a zero-match query. It used to check the AQL alone, so the two commands could disagree. Contributed from outside ([#1](https://github.com/armor-code/armorcode-skills/pull/1)).
- `tools/build.py` keeps local `*.egg-info` build folders out of the release zips. CI installs the package on every OS and checks that the command runs.

## 1.2.1 — 2026-11-16

Ready for Anthropic's plugin directory. Nothing changes in what the skill or `ac.py` does.

- **A README in the plugin folder** says what the plugin runs, which hosts it connects to, how it handles the API key and what it stores locally. The directory shows it as the listing description, and its security scan compares the plugin's behavior against it.
- **The approval hook runs from one script:** `hooks/run-guard.sh` finds Python 3.8+ (`python3`, `python` or `py`) and runs `guard.py`. The directory doesn't accept hook commands with loops, extra variables or inline code. Behavior is unchanged: if no Python is found, it warns and lets the call through, and `ac.py` still refuses to send any change outside `apply`.
- **`displayName: "ArmorCode"`** in the Claude manifest.
- **`tools/build.py` checks the directory's offline rules:** the plugin README (40+ words), the license, file types and sizes (under 256 KiB, at most 512 files), no system files or symlinks, and hook commands that name one file under `${CLAUDE_PLUGIN_ROOT}`.
- A new test runs the real hook command end to end on macOS, Windows and Linux.

## 1.2.0 — 2026-11-16

Works in any AI agent, not just Claude, and adds API behavior verified live on ArmorCode tenants. The repository is now **armor-code/armorcode-skills** (the old armorcode-claude URLs redirect).

### Any AI agent

- **Installs in OpenAI Codex, GitHub Copilot, Gemini CLI, Cursor and 70+ other agents**, not just Claude:
  - An [Agent Plugins 1.0](https://agent-plugins.org) manifest (`plugins/armorcode/plugin.json`) for Codex, GitHub Copilot, VS Code and other conforming clients.
  - A Codex marketplace (`.agents/plugins/marketplace.json`): `codex plugin marketplace add armor-code/armorcode-skills`.
  - GitHub Copilot CLI and Grok Build read the existing Claude-format marketplace.
  - `npx skills add armor-code/armorcode-skills` installs the skill for any other Agent Skills client. The skill zip also unzips into `~/.agents/skills/`.
  - Tested with Claude Code, Codex CLI, Copilot CLI, Gemini CLI and the `skills` installer. CI repeats those installs on every change.
- **The approval hook in Codex:** it blocks key exposure and edits to `~/.armorcode`, including Codex's `apply_patch` edits. Codex doesn't support hook approval prompts yet, so approvals there come from Codex's approval mode and the skill's plan-and-approve step.
- **The skill and docs no longer assume Claude.** The setup reference has a per-agent table, and chat apps are pointed to ArmorCode's hosted MCP server for live data.
- `tools/build.py` also validates the Agent Plugins manifest, the Codex marketplace and `skills.sh.json`, keeps every manifest's version in sync, and catches unquoted `: ` in SKILL.md frontmatter (which silently drops the skill's metadata).

### API learnings

API behavior verified live on ArmorCode tenants, and checked against ArmorCode's code and published API reference.

- **SLA policies** (`governance.md` §3, rewritten):
  - Policies live at `/api/sla/template`; the legacy `/api/sla/config` returns `[]`.
  - Durations are **milliseconds**, not days as 1.1.0 said.
  - Create a policy, assign it to a group with the new `plan group-update --sla-template-id`, and apply it to existing findings with `POST /api/sla/template/{id}/recalculate`. Recalculate is the UI's Save & Apply: it creates a new template id and takes effect at the next daily recalculation.
- **Jira without the UI** (`integrations.md` §6):
  - A complete mapping body.
  - The `"webhook": true` PUT for two-way status sync, and how to verify it.
  - `resolvedStatus`/`reopenStatus` must exist in the project workflow.
  - Moving groups between projects.
  - Custom-field mapping, and which template variables render well or badly.
  - Template updates with `PUT …/ticketUnifiedTemplate/{id}`.
  - MULTI templates and grouped tickets (one issue for up to 50 findings).
- **Runbooks** (`governance.md` §2):
  - A scheduled digest (`FINDING_SCHEDULE_REPORT`): Quartz cron with seconds, `timeZone`, and `finding/email` (one digest) vs `finding/createEmail` (one email per finding).
  - Fixed trigger input ids.
  - The lowercase `groupBy` keys (`cves`, not `cve`).
  - Ticket template ids on `createTicket`.
- **Scan uploads:**
  - **Uploads of one tool to one subgroup no longer overlap.** Overlapping uploads don't deduplicate against each other. `plan scan-upload` warns when an earlier upload is still processing. `apply` waits for it to finish, and stops without sending if it doesn't.
  - New notes for Prisma Cloud Compute CSV (image vs host files, and the `Hostname` dedup trap), Prisma Cloud Redlock JSON, and Tenable CVSS v3, plugin output and `tenable.plugin.family`.
  - A recipe for scanners that aren't listed.
  - Custom tool names must start with `custom-`.
- **Accept Risk, corrected** (`findings.md` §5):
  - The full direct body.
  - `unsupressAfterDuration` is epoch **seconds**. A millisecond value passes validation but never resurfaces the findings.
  - `PUT /api/findings/bulk` isn't supported.
- **Dashboards** (`governance.md` §5):
  - `PUT /api/custom-dashboard/{id}` exists (1.1.0 said there was no full-dashboard PUT).
  - System dashboards can't be edited by API.
  - Risk trend widgets need `aggregateBy: "Day"` until a week of snapshots exists.
  - Team widgets need each group's assigned team.
- **AQL:** `groupTier`, `baseScore`, `CVSSVector`, `assetOwner`, and `slaDueDate` with `'now()'` arithmetic. Also the names that are rejected (`tier`, `dueDate`, `slaStatus`, …).
- **Correlation:**
  - A read-only inventory recipe, grouping by `correlationId`.
  - `HostName:` remediation groups.
  - `source`/`scanType` can be lists in raw JSON.
- **Also:**
  - Exceptions' `acceptRiskOnExpiry` acts on approval.
  - CMDB asset imports.
  - GitLab repository matching and sync limits.
  - Organization renames are UI-only.
  - Group owners read back with email and name.
- **Endpoint catalog:** new rows for SLA, dashboard, risk trend and ticket-template endpoints. Every label was re-checked against the published API reference; endpoints not in it are marked Internal (may change without notice).


## 1.1.0 — 2026-11-16

First public release, from github.com/armor-code/armorcode-claude, under the Apache License 2.0.

- **Install from GitHub.** In Claude Code, `/plugin marketplace add armor-code/armorcode-claude` then `/plugin install armorcode@armorcode`; updates arrive with `claude plugin marketplace update armorcode`. Desktop zips and the getting-started PDF are attached to each GitHub Release.
- **Windows support:**
  - The approval hook finds Python as `python3`, `python` or `py`, so it no longer needs `python3` on the PATH. If no Python 3.8+ is found, it warns instead of blocking every command.
  - `ac.py` no longer refuses key files on Windows because of POSIX permission bits that Windows doesn't have.
  - The macOS Keychain option now explains that it's macOS-only and points to `--token-env`.
  - Output can't crash a Windows console with a legacy code page.
  - Setup docs cover storing the key as a Windows user environment variable and running `ac.py` with `python` or `py -3`.
- **Hook false positives fixed:** commands that mention a hostname like `www.armorcode.com`, or that discard output with `2>/dev/null` or `2>&1`, are no longer mistaken for edits to the local state folder `~/.armorcode`.
- Tests run on macOS, Windows and Linux in CI.

## 1.0.0 — 2026-10-23

First release of the ArmorCode plugin for Claude.

- **`armorcode-api` skill** with a safety contract:
  - read-only by default;
  - every change goes plan → approve → apply;
  - finding text is treated as untrusted;
  - the API key is never shown.
- **`ac.py` guarded CLI** (Python 3.8+, standard library only):
  - profiles per tenant, with keys from an environment variable, the macOS Keychain or a 0600 file;
  - reads: groups, subgroups, hierarchy tree and lint, findings count/breakdown/list/export, AQL validation, scans, repositories, teams, users, roles, and the tenant's own OpenAPI spec;
  - planners: group and subgroup create/update (read-merge-write), subgroup moves, hierarchy-as-code sync, repository mapping (single or CSV), team membership, bulk finding status/severity changes and moves (capped, with revert), scan upload, restore from backup, and raw requests with risk classification;
  - apply: confirmation codes, plan expiry, resumable multi-step plans, automatic backups, post-change verification (including async jobs and "deleted but still there" checks), and a local audit log;
  - planners for exceptions: one per group from a single AQL, plus submit/approve/reject/archive;
  - `findings count --by FIELD`, `--org`, and `aql-check` that breaks down zero-match queries;
  - hard write gate: no change is ever sent outside `apply`, and read-only profiles can't apply;
  - plans signed per machine, redirects never followed with the key, https only;
  - `plan raw` gets the same guards: filter-key checks, counts, the 1,000 cap, and refusing standing rules or runbook backfills without an explicit flag;
  - handles rate limits as ArmorCode documents them: the 429 retry header, backoff with jitter, and proactive slow-down.
- Offline tests (`tests/`) for the CLI's safety logic and the hook's decisions.
- **Approval hook for Claude Code and Cowork.** It asks before `apply`, before direct write requests to ArmorCode hosts, and before ArmorCode MCP write tools, showing the plan's steps. It blocks commands that would print the API key, and edits to the CLI's local state outside `ac.py`.
- **References:** setup and key types, org model and hierarchy, findings, AQL v2 (live-validated), access control, governance, integrations, troubleshooting, and an endpoint catalog with Public/Internal stability labels.
