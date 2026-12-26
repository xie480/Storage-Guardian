"""只读 Git 拓扑、占用与 Windows 生效配置诊断。"""

import json
import os
import subprocess as sp
from pathlib import Path
from disk import DIRECTORY, REPARSE, chain, entries, local, opened, volumes


def powershell(script):
    """执行固定的 CIM 查询，无法访问时保留失败原因。"""
    cmd = (
        "[Console]::OutputEncoding=[Text.Encoding]::UTF8;$ErrorActionPreference='Stop';"
        + script
    )
    result = sp.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", cmd],
        capture_output=True,
        encoding="utf8",
        errors="replace",
        timeout=45,
    )
    if result.returncode:
        return {"error": result.stderr[:400]}
    return json.loads(result.stdout or "[]")


def compliance(cfg):
    """对比当前进程、保存环境、联接最终路径与分页配置，不更改设置。"""
    cim = powershell(r"""
    @{
      usage=@(Get-CimInstance Win32_PageFileUsage | Select-Object Name,AllocatedBaseSize,CurrentUsage)
      settings=@(Get-CimInstance Win32_PageFileSetting | Select-Object Name,InitialSize,MaximumSize)
      auto=(Get-CimInstance Win32_ComputerSystem).AutomaticManagedPagefile
      saved=@{}
    } | ForEach-Object {
      foreach($scope in 'User','Machine'){
        $_.saved[$scope]=@{}
        foreach($entry in [Environment]::GetEnvironmentVariables($scope).GetEnumerator()){
          if($entry.Key -match '^(TEMP|TMP|HF_HOME|OLLAMA_MODELS|PIP_CACHE_DIR|npm_config_cache|GRADLE_USER_HOME|UV_CACHE_DIR|PLAYWRIGHT_BROWSERS_PATH|CODEX_HOME)$'){
            $_.saved[$scope][$entry.Key]=$entry.Value
          }
        }
      }
      $_
    } | ConvertTo-Json -Depth 5 -Compress""")
    rows = []
    for name, target in cfg["expected"].items():
        value = os.getenv(name)
        desired = local(target)
        row = dict(
            name=name,
            expected=str(desired),
            process=value,
            status="未设置，应用默认位置待核实",
        )
        if value:
            try:
                actual = local(value).resolve(strict=True)
                row.update(
                    actual=str(actual),
                    status="符合"
                    if actual.is_relative_to(desired.resolve())
                    else "偏离",
                )
            except (OSError, ValueError) as err:
                row.update(status=str(err))
        rows.append(row)
    locations = []
    for raw in cfg["locations"] + cfg["quick"]:
        p = local(raw)
        locations.append(
            dict(
                path=str(p),
                resolved=str(p.resolve()),
                exists=p.exists(),
                junction=p.is_junction(),
                broken=os.path.lexists(p) and not p.exists(),
            )
        )
    for setting in cim.get("settings", []):
        used = next(
            (u for u in cim["usage"] if u["Name"].lower() == setting["Name"].lower()),
            None,
        )
        setting["runtime"] = used
        maximum = setting["MaximumSize"]
        setting["check"] = (
            "配置与运行不一致，核对重启状态"
            if not used or (maximum and used["AllocatedBaseSize"] > maximum)
            else "未见超上限"
        )
    return dict(
        environment=rows,
        system=cim,
        paths=locations,
        volumes=volumes(),
        advice="先核对应用实际写入处及目标余量，停用应用后另行审批迁移，保留原配置与原数据以便回退",
    )


def git(path, *args):
    """在受信本地仓库调用 Git，禁用可选写锁、文件监视器及延迟抓取。"""
    result = sp.run(
        [
            "git",
            "--no-optional-locks",
            "--no-lazy-fetch",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=NUL",
            "-C",
            str(path),
            *args,
        ],
        capture_output=True,
        timeout=90,
        encoding="utf8",
        errors="strict",
    )
    if result.returncode:
        raise ValueError(result.stderr[:500] or "Git 无法确认状态")
    return result.stdout.rstrip("\n")


def measure(p, seen):
    """计算工作树独立分配，排除顶层共享管理库，标出链接。"""
    total = 0
    links = 0
    with opened(p) as handle:
        for name, attrs, fid, _, size, *_ in entries(handle, p.stat().st_dev):
            if name == ".git":
                continue
            if attrs & REPARSE:
                links += 1
            elif attrs & DIRECTORY:
                amount, skipped = measure(p / name, seen)
                total += amount
                links += skipped
            elif fid not in seen:
                seen.add(fid)
                total += size
    return total, links


def inspect_tree(main, path, locked, processes, seen):
    """以主树当前 HEAD 为比较点，核对登记树的提交、本地文件和进程证据。"""
    head = git(path, "rev-parse", "--verify", "HEAD")
    target = git(main, "rev-parse", "--verify", "HEAD")
    branch = git(path, "branch", "--show-current")
    dirty = git(
        path,
        "status",
        "--porcelain=v1",
        "-z",
        "--untracked-files=all",
        "--ignored=matching",
        "--ignore-submodules=none",
    )
    exclusive = int(git(main, "rev-list", "--count", target + ".." + head))
    merged = git(main, "merge-base", head, target) == head
    allocated, links = measure(path, seen)
    active = [
        p["ProcessId"]
        for p in processes
        if p["ProcessId"] != os.getpid()
        if str(path).lower() in str(p.get("CommandLine")).lower().replace("/", "\\")
    ]
    state = "已合并，需人工确认活动"
    if main == path:
        state = "主树保护"
    elif active or locked or Path.cwd().is_relative_to(path):
        state = "锁定或正在使用"
    elif dirty or links:
        state = "有本地内容或链接"
    elif exclusive or not merged:
        state = "未合并"
    return dict(
        path=str(path),
        main=str(main),
        head=head,
        target=target,
        branch=branch,
        exclusive=exclusive,
        merged=merged,
        locked=locked,
        pids=active,
        state=state,
        allocated=allocated,
        links=links,
        changes=dirty.split("\0") if dirty else [],
        commitTime=int(git(path, "log", "-1", "--format=%ct")),
        activity="进程命令行仅供参考，Codex 会话和 IDE 占用需本人确认",
    )


def worktrees(cfg, linked_only=False):
    """搜索配置根的仓库并按 Git 登记枚举外部树，逐项保留失败。"""
    processes = powershell(
        "ConvertTo-Json -InputObject @(Get-CimInstance Win32_Process | Select-Object ProcessId,CommandLine) -Compress"
    )
    seen = set()
    found = set()
    results = []
    if isinstance(processes, dict):
        results.append(processes)
        processes = []
    pending = list(map(local, cfg["repos"]))
    while pending:
        repo = pending.pop()
        try:
            with chain(repo):
                if not (repo / ".git").exists():
                    pending.extend(
                        p
                        for p in repo.iterdir()
                        if not p.is_symlink() and not p.is_junction() and p.is_dir()
                    )
                    continue
                listing = git(repo, "worktree", "list", "--porcelain", "-z")
            groups = listing.strip("\0").split("\0\0")
            main = local(groups[0].split("\0")[0][9:])
            if main in found:
                continue
            found.add(main)
            for group in groups[1:] if linked_only else groups:
                fields = group.split("\0")
                path = local(fields[0][9:])
                try:
                    with chain(main), chain(path):
                        locked = any(s.startswith("locked") for s in fields)
                        results.append(
                            inspect_tree(main, path, locked, processes, seen)
                        )
                except (ValueError, OSError, sp.SubprocessError) as err:
                    results.append(dict(path=str(path), state="未知", error=str(err)))
        except (ValueError, OSError, sp.SubprocessError) as err:
            results.append(dict(path=str(repo), state="未知", error=str(err)))
    return results
