<div align="center">

<h1 align="center">Storage Guardian</h1>

<p align="center"><a href="README.md">简体中文</a> · <strong>English</strong></p>

**Local disk inspection and cleanup review for Windows developers and AI coding agents**

Windows 11 · NTFS · Python 3.13+ x64 · SQLite · Git for Windows

[Quick start](#quick-start) · [Common commands](#common-commands) · [Agent integration](#agent-integration) · [Safety and approval](#safety-and-approval) · [Project documentation](#project-documentation)

</div>

When free space on your C: drive suddenly drops, Storage Guardian compares two disk snapshots to pinpoint changes in directories and files. It also identifies fast-growing caches, checks the merge status of Git worktrees, and looks for models that might still be referenced by ComfyUI workflows.

Inspection results remain local and can be viewed through the Chinese CLI or exported as Markdown review reports and JSON manifests for agents.

> [!IMPORTANT]
> **Inspection never automatically cleans up files.** Reviewing candidates, creating plans, and approving execution are separate steps. Deletion, quarantine renaming, and worktree removal all require the user to verify the exact scope locally and type the complete confirmation phrase. Windows Hello is not required.

## Core capabilities

| Scenario | What can be checked |
| --- | --- |
| Sudden decrease in disk space | Compare historical snapshots of the same scope, sort by allocated-space changes, and locate added, enlarged, reduced, or missing files. |
| File totals differ from volume usage | Distinguish logical from allocated size, deduplicate hard links by file identity, and list access gaps. Additional NTFS diagnostics can help reconcile system-reserved space. |
| Growing caches and incomplete downloads | Identify development caches, rendering directories, build artifacts, and incomplete downloads, with evidence, potential impact, and recovery conditions. |
| Organizing AI models and assets | Search specified JSON workflows for matching resource names and combine them with path clues from process command lines to flag resources potentially still in use. |
| Accumulating Git worktrees | Compare against the main worktree's current HEAD to check merge relationships, exclusive commits, local changes, untracked files, and lock state. |
| Old directories retain data after cache migration | Compare environment variables, resolved paths, junctions, and size budgets; inspect both stored and active paging-file settings. |

## Quick start

Install **64-bit Python 3.13 or later**, **Git for Windows**, and PowerShell. The CLI uses only the Python standard library and Windows system interfaces; no third-party Python packages are required.

### 1. Check the environment

Open PowerShell at the repository root. The Skill is not required when using the CLI alone.

```powershell
.\install.ps1 -CheckOnly
python -B guardian.py --help
```

Before running for the first time, review the [default configuration](config.example.json). The example stores data on D: and projects on E:. On other computers, edit the extracted example configuration, including the fixed root of the policy database, to match your drives before first use. Do not arbitrarily change the policy database path after recording begins; back up snapshots and the allowlist before migration. Standard user privileges are sufficient for ordinary inspections; unreadable paths are recorded as scan gaps.

### 2. Establish a baseline and view reports

```powershell
python -B guardian.py status
python -B guardian.py scan C:\
python -B guardian.py largest --type file --top 15
python -B guardian.py report
```

The first snapshot records current usage. You can inspect large files and review candidates, but cannot yet determine earlier growth. The terminal displays the local path to the full report.

### 3. Identify subsequent changes

Scan the same scope again later. The following commands show the largest changes and the items with the greatest usage growth.

```powershell
python -B guardian.py scan C:\
python -B guardian.py diff --top 20
python -B guardian.py largest --type growth --top 20
```

Scans of the same scope attempt to reuse unchanged directory entries through the **NTFS USN Journal** by default. If the journal is overwritten, the volume identity changes, or hard-link relationships need rechecking, the relevant volume's scan scope is enumerated again. See `modes` and `counts.reused` in the JSON output for the actual scan method.

## Common commands

Run these commands at the repository root. Add `--json` to query and inspection commands for consumption by scripts or agents.

| Goal | PowerShell command |
| --- | --- |
| Inspect important directories once and generate a report | `python -B guardian.py daily` |
| Scan only a specified directory | `python -B guardian.py scan "D:\Codex"` |
| View existing snapshots and their scan scopes | `python -B guardian.py history` |
| Compare changes over the past 7 days | `python -B guardian.py diff --days 7` |
| Compare drive trends for the previous complete calendar week | `python -B guardian.py weekly` |
| Compare rolling 7-day trends from the latest snapshot | `python -B guardian.py weekly --rolling` |
| Compare drive trends for the previous complete calendar month | `python -B guardian.py monthly` |
| View large directories in the current snapshot | `python -B guardian.py largest --type dir` |
| Check worktree status and exclusive disk usage | `python -B guardian.py worktrees` |
| Check storage configuration and paging files | `python -B guardian.py compliance` |
| Check application reference-index coverage | `python -B guardian.py references` |
| Check whether the current terminal supports interactive confirmation | `python -B guardian.py auth-status` |
| View historical execution records | `python -B guardian.py history audit` |

Weekly and monthly reports read completed historical volume snapshots directly, showing each drive's total, used and free space, net growth, percentage changes, and evidence coverage. They help uncover the cumulative impact of small increases. Missing boundary observations are disclosed with the actual observation interval; replaced volumes and changed capacity are shown separately. Directory-level evidence comes only from existing comparable-scope observations. Reports do not scan, modify the database or allowlist, or request cleanup. Add `--json` for the stable report ID and Markdown text.

Day-based comparisons require a snapshot of the same scope at or before the target time. See [CLI and storage model](docs/cli.md) for full parameters, time ranges, exit codes, and JSON fields.

## Configuration and data

Copy [config.example.json](config.example.json) to a local `config.json`, adjust paths, and load it explicitly with `--config`. Do not commit configurations containing private paths, databases, or reports.

```powershell
python -B guardian.py daily --config .\config.json --json
```

| Setting | Purpose |
| --- | --- |
| `data` | Root directory for operational databases and reports; defaults to `D:\AIStudio\StorageGuardian` |
| `quick`, `repos` | Key directories for daily scans and Git repository search scopes |
| `referenceRoots` | JSON workflow and configuration directories permitted for reading |
| `expected`, `budgetGiB` | Expected storage locations and directory size budgets |
| `growthGiB`, `freeGiB`, `freeRatio` | Warning thresholds for interval growth, free volume capacity, and free-space ratio |

The allowlist database is stored separately under the default data root. Changing the operational data directory does not change protection rules. Before using a custom configuration, ensure that the default protection database location remains available.

## Agent integration

### Install the storage-guardian Skill

```powershell
.\install.ps1
```

The default installation path is `%USERPROFILE%\.agents\skills\storage-guardian`. Use `-SkillRoot` to specify another Skill discovery directory. The installer records the repository's absolute path without overwriting existing installations. Retain the repository and restart the client to load the Skill.

After installation, initiate inspections and queries using natural language.

> Compare the last two C: drive scans, list the fastest-growing directories, and explain any disk usage that remains unaccounted for.
>
> Check merged Codex worktrees and flag any with uncommitted content or active processes.
>
> Review candidate 3 in this report, explain its purpose, evidence, and cleanup impact, and retain it for now.

### Configure daily inspection with Dots

Each `daily` execution runs a single inspection, including key directory scans, historical comparisons, worktree checks, and report export. Installing the Skill does not create a scheduled task.

Cloud scheduling requires an available local Windows execution connection. If the device is offline or the connection unavailable, explicitly report that the scan did not run. See [Dots deployment instructions and reusable prompts](skill/storage-guardian/references/daily.md).

## Safety and approval

Every report has its own digest; candidate numbers are valid only for the corresponding report. Before reviewing, check full paths, allocated size, risk, and reference evidence.

1. **Review candidates.** Directories and individual descendants may both appear; do not simply sum them. Estimated reclaimable space is the upper bound of allocated space meeting plan conditions. Actual results depend on execution audits and subsequent scans.
2. **Retain or protect.** Temporarily retaining items reduces repeated alerts. The allowlist protects objects by path and recorded file identity; protected data is still included in space statistics.
3. **Create a plan.** Bind only specifically selected targets and operations. Plans expire after 10 minutes; quarantine renaming invalidates the original path and is estimated to reclaim zero space.
4. **Personal approval.** The user reviews the full plan in a trusted local terminal and manually types the operation and complete digest, without Windows Hello. Agents must not enter confirmation phrases on the user's behalf. Before execution, validate the entire batch, then recheck each item's identity, allowlist status, application references, and file usage.

> [!WARNING]
> Currently only eligible download fragments, old Python bytecode, [individually previewed Gradle or AE cache directories](docs/security.md#整目录缓存), and verified additional worktrees may proceed to execution. Absence of detected references does not establish that a file is unused. The current version no longer depends on Windows Hello; the user must still confirm interactively, and non-interactive execution, incorrect confirmations, outdated-policy plans, and candidates failing safety rechecks are rejected.
>
> Directory tests delete independently generated synthetic samples and simulate personal confirmation. Cleanup of real user data, quarantine renaming, and worktree removal have not yet completed real-machine acceptance. Read the [safety design and approval boundaries](docs/security.md) before operating.

## Project documentation

| Usage and integration | Design and verification |
| --- | --- |
| [CLI, JSON contract, and data storage](docs/cli.md) | [Product requirements and acceptance objectives](docs/PRD.md) |
| [Safety mechanisms and approval workflow](docs/security.md) | [System architecture and technology selection](docs/architecture.md) |
| [Agent Skill instructions](skill/storage-guardian/SKILL.md) | [Initial Windows real-machine acceptance](docs/acceptance.md) |
| [Dots daily inspection deployment](skill/storage-guardian/references/daily.md) | [Space reconciliation and USN incremental verification](docs/incremental.md) |

<details>
<summary><strong>Development verification and deactivation</strong></summary>

Run tests on Windows. Cache directory tests use `D:\Codex\StorageGuardian-cache-tests`. Other tests create and retain isolated samples in `.test-runs` under the source directory and require write access to those directories. Ruff is used only for development checks.

```powershell
python -B -m unittest -q
ruff check --no-cache
ruff format --check --no-cache .
```

Storage Guardian does not install a persistent service. To stop using it, disable configured scheduled tasks and the Skill. The installer does not automatically clean up the repository, historical snapshots, test samples, or allowlist database. Back up these contents and confirm each item before removing them.

</details>

## License

Original software and documentation are licensed under the [MIT License](LICENSE). See [NOTICE.md](NOTICE.md) for license boundaries for third-party materials, dependencies, and marks.
