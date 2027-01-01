"""Storage Guardian 中文终端及 Agent JSON 入口。"""

import argparse
import heapq
import json
import sqlite3
import subprocess
import sys
import time
from contextlib import closing
from datetime import datetime
from pathlib import Path

from actions import (
    APPROVAL_POLICY,
    apply,
    consent,
    interactive_available,
    plan,
    selected,
)
from cache_tree import preview
from allocation import reconcile, restricted
from references import inspect, References
from analysis_core import baseline, classify, records
from disk import key, local, volumes
from environment import compliance, worktrees
from protection import Protection, add
from periodic import read_database, report as period_report
from review import duplicate_groups, export, fetch, readable_size, review
from store import CONFIG, connect, event, events, scan, snapshot

COMMANDS = (
    "preview-cache status scan daily weekly monthly diff largest diagnose candidates report detail keep plan apply "
    "whitelist worktrees compliance history check backup reconcile references auth-status"
).split()


def parse(argv):
    """解析命令及显式范围，不接受缩写或强制标志。"""
    parser = argparse.ArgumentParser(
        allow_abbrev=False, description="存储管家 · 默认仅查看"
    )
    parser.add_argument("command", choices=COMMANDS)
    parser.add_argument("args", nargs="*")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--config", type=Path)
    parser.add_argument("--all", action="store_true")
    parser.add_argument("--quick", action="store_true")
    parser.add_argument("--with-git", action="store_true")
    parser.add_argument("--timeout", type=float, default=0)
    parser.add_argument("--scan", type=int)
    parser.add_argument("--old", type=int)
    parser.add_argument("--days", type=int)
    parser.add_argument(
        "--rolling", action="store_true", help="weekly 使用最近快照向前滚动7日"
    )
    parser.add_argument("--since", type=datetime.fromisoformat)
    parser.add_argument("--until", type=datetime.fromisoformat)
    parser.add_argument("--top", type=int, default=20)
    parser.add_argument("--under")
    parser.add_argument("--type", choices=["file", "dir", "growth"])
    parser.add_argument(
        "--scope", choices=["exact", "tree", "pattern"], default="exact"
    )
    parser.add_argument("--reason")
    parser.add_argument("--report")
    parser.add_argument("--action", choices=["delete", "isolate", "git-remove"])
    parser.add_argument("--compare", nargs="+")
    return parser.parse_intermixed_args(argv)


def summary(s):
    """压缩覆盖信息，完整遗漏仍可从 history 查询。"""
    return s | {"issues": len(s["issues"])}


def whitelist(policy, a):
    """管理逻辑保护，撤销需单独的本机交互确认。"""
    op, *args = a.args
    with policy:
        policy.execute("begin immediate")
        protection = Protection(policy)
        if op == "add" and a.reason and len(args) == 1:
            return {"rule": add(policy, args[0], a.scope, a.reason)}
        if op in ("list", "export"):
            return protection.rules
        if op == "query":
            p = local(args[0])
            return {"protected": protection.matches(str(p), key(p))}
        if op == "remove" and len(args) == 1:
            if a.json:
                raise PermissionError("撤销白名单只允许本人本机交互确认")
            number = int(args[0])
            consent("unprotect", dict(rule=number, details=protection.rules[number]))
            event(policy, "unprotect", number)
            return {"revoked": number}
    raise ValueError(
        "请指定 add 路径 --reason 原因、list、query 路径、remove 编号或 export"
    )


def ranking(db, cfg, a, old, current):
    """限制结果堆大小，可按文件、目录或正增长排序。"""
    growth = a.type == "growth" or a.command == "diff"
    if a.command == "diff" and not old:
        return dict(baseline=True, scan=current["id"], items=[])
    stream = records(db, old, current, local(a.under) if a.under else None, growth)
    if a.command == "diff":
        stream = (r for r in stream if r["change"] != "持平")
    elif growth:
        stream = (r for r in stream if (r["delta"] or 0) > 0)
    else:
        stream = (
            r
            for r in stream
            if r["exists"] and (not a.type or ("count" in r) == (a.type == "dir"))
        )

    def score(row):
        """以变化绝对值或实际分配字节排序。"""
        return abs(row["delta"] or 0) if growth else row["allocated"]

    rows = heapq.nlargest(a.top, stream, key=score)
    for row in rows:
        row["category"], row["impact"] = classify(row["path"], cfg)
    return dict(
        scan=current["id"],
        previous=old and old["id"],
        items=rows,
        volumeDelta={
            p: v["used"] - old["volumes"][p]["used"]
            for p, v in current["volumes"].items()
            if old and "used" in v and "used" in old["volumes"].get(p, {})
        },
    )


def run(a):
    """按操作分派，保护库路径独立于用户替换的扫描配置。"""
    defaults = json.loads(CONFIG.read_text(encoding="utf8"))
    cfg = defaults | (
        json.loads(a.config.read_text(encoding="utf-8-sig")) if a.config else {}
    )
    if a.command in ("apply", "plan", "preview-cache"):
        for field in ("referenceRoots", "reviewExclude"):
            cfg[field] = list(dict.fromkeys(defaults[field] + cfg[field]))
    home = local(cfg["data"])
    cmd = a.command
    if cmd in ("weekly", "monthly"):
        if (
            a.args
            or a.scan
            or a.old
            or a.days
            or a.since
            or a.all
            or a.quick
            or a.with_git
            or a.under
            or a.type
            or a.action
            or a.report
            or a.compare
            or (cmd == "monthly" and a.rolling)
        ):
            raise ValueError(
                "周/月报告仅接受 --until、--config、--json；weekly 可选 --rolling"
            )
        with closing(read_database(home / "guardian.db")) as db:
            return period_report(
                db,
                "rolling7" if a.rolling else "week" if cmd == "weekly" else "month",
                a.until,
            )
    if a.rolling:
        raise ValueError("--rolling 仅用于 weekly")
    anchor = local(defaults["data"])
    if cmd == "auth-status":
        interactive = interactive_available()
        return dict(
            method=APPROVAL_POLICY,
            interactive=interactive,
            available=interactive,
            windowsHelloRequired=False,
        )
    if cmd == "references":
        return inspect(cfg, a.args)
    if cmd == "compliance":
        return compliance(cfg)
    if cmd == "worktrees":
        return worktrees(cfg)
    for p in (anchor, home):
        p.mkdir(parents=True, exist_ok=True)
    if (home / "guardian.db").exists() and not (anchor / "policy.db").is_file():
        raise PermissionError("已有数据但策略库缺失，先恢复白名单备份")
    db = connect(home / "guardian.db")
    policy = connect(anchor / "policy.db")
    if cmd == "preview-cache":
        if len(a.args) != 1 or a.action or a.report:
            raise ValueError("缓存预览只接受一个准确的绝对目录路径")
        with policy, db:
            policy.execute("begin immediate")
            protection = Protection(policy)
            protection.refresh(policy)
            return preview(db, cfg, protection, a.args[0])
    if cmd == "whitelist":
        return whitelist(policy, a)
    if cmd == "status":
        latest = db.execute("select max(id) from scans").fetchone()[0]
        return dict(
            volumes=volumes(),
            latest=summary(snapshot(db)) if latest else None,
            databaseBytes=(home / "guardian.db").stat().st_size,
        )
    if cmd == "history":
        if a.scan:
            return snapshot(db, a.scan)
        if a.args:
            return list(events(db, a.args[0]))
        return [
            dict(x)
            for x in db.execute("select id,stamp,scope from scans order by id desc")
        ]
    if cmd == "reconcile":
        snap = snapshot(db, a.scan)
        report = reconcile(snap, local(a.args[0]))
        return (
            restricted(db, snap, report, local(a.args[1]))
            if len(a.args) == 2
            else report
        )
    if cmd == "check":
        return [
            conn.execute("pragma integrity_check").fetchone()[0]
            for conn in (db, policy)
        ]
    if cmd == "backup":
        dest = home / ("backup-" + str(time.time_ns()))
        dest.mkdir()
        for name, source in [("guardian.db", db), ("policy.db", policy)]:
            copy = connect(dest / name)
            source.backup(copy)
            copy.close()
        return str(dest)
    if cmd in ("scan", "daily"):
        if cmd == "daily" and (a.args or a.all or a.compare or a.scan):
            raise ValueError("每日入口仅使用配置范围")
        if sum(map(bool, (a.args, a.all, a.quick))) > 1:
            raise ValueError("扫描范围有歧义")
        paths = list(volumes()) if a.all else a.args or cfg["quick"]
        current = scan(db, cfg, paths, a.timeout)
        if cmd == "scan":
            return summary(current)
    elif cmd == "apply":
        if len(a.args) != 1 or a.json:
            raise PermissionError("apply 只允许本机交互式输入单个计划摘要")
        return apply(db, policy, cfg, a.args[0])
    elif cmd in ("plan", "keep", "detail"):
        if cmd == "plan":
            with policy, db:
                policy.execute("begin immediate")
                protection = Protection(policy)
                protection.refresh(policy)
                if a.action == "git-remove" and len(a.args) == 1 and not a.report:
                    return plan(db, cfg, protection, a.action, path=a.args[0])
                return plan(
                    db, cfg, protection, a.action, a.report, list(map(int, a.args))
                )
        rows = selected(fetch(db, "review", a.report), list(map(int, a.args)))
        if cmd == "keep":
            with db:
                for row in rows:
                    event(db, "keep", row["token"])
        return rows
    else:
        number = a.scan
        if a.until:
            number = db.execute(
                "select max(id) from scans where stamp<=?", (a.until.timestamp(),)
            ).fetchone()[0]
            if not number:
                raise ValueError("截止日期前无快照")
        current = snapshot(db, number)
    old = baseline(db, current, a.old, a.days, a.since.timestamp() if a.since else None)
    if cmd in ("diff", "largest"):
        return ranking(db, cfg, a, old, current)
    trees = worktrees(cfg, linked_only=True) if cmd == "daily" or a.with_git else []
    with policy, db:
        policy.execute("begin immediate")
        protection = Protection(policy)
        protection.refresh(policy)
        report = review(
            db,
            cfg,
            protection,
            current,
            old,
            duplicate_groups(a.compare or []),
            trees,
            References(cfg),
        )
        if cmd in ("report", "daily"):
            path = export(home, report)
            top = heapq.nlargest(
                a.top,
                (r for r in report["items"] if not r["kept"]),
                key=lambda row: row["allocated"],
            )
            return report | dict(items=top, markdown=path, coverage=summary(current))
        return report


def present(command, data):
    """为交互用户显示卷容量与候选重点，其他命令保留完整字段。"""
    if command == "status":
        for root, volume in data["volumes"].items():
            if "error" in volume:
                print(root, volume["error"])
                continue
            print(
                f"{root}  可用 {readable_size(volume['free'])}  已用 {readable_size(volume['used'])}  总计 {readable_size(volume['total'])}"
            )
        latest = data["latest"]
        if latest:
            print(
                f"最近快照 #{latest['id']}  {datetime.fromtimestamp(latest['stamp'])}  缺口 {latest['issues']} 条"
            )
    elif command in ("weekly", "monthly"):
        print(data["markdownText"])
    elif command in ("daily", "report"):
        print(
            f"报告 {data['report']}\n共 {data['count']} 项，保留 {data['retained']} 项。可申请上限 {readable_size(data['estimate'])}"
        )
        for entry in data["items"]:
            print(
                f"\n#{entry['id']} {entry['category']} · {readable_size(entry['allocated'])} · 风险{entry['risk']}"
            )
            print(entry["path"])
            print(entry["impact"])
        print("\n完整报告", data["markdown"])
    else:
        print(json.dumps(data, ensure_ascii=False, indent=2))


def main(argv):
    """输出版本化结果，失败时保留异常类型，拒绝伪造成功。"""
    machine = "--json" in argv
    try:
        args = parse(argv)
        result = run(args)
        failed = args.command == "apply" and any("error" in x for x in result)
        payload = dict(version=1, ok=not failed, data=result)
        code = 4 if failed else 0
    except (
        ValueError,
        OSError,
        sqlite3.Error,
        KeyError,
        IndexError,
        subprocess.SubprocessError,
        KeyboardInterrupt,
        SystemExit,
    ) as error:
        if isinstance(error, SystemExit) and not error.code:
            return 0
        code = (
            130
            if isinstance(error, KeyboardInterrupt)
            else 3
            if isinstance(error, PermissionError)
            else 2
        )
        payload = dict(
            version=1,
            ok=False,
            error=dict(type=type(error).__name__, message=str(error)),
        )
    if machine:
        print(json.dumps(payload, ensure_ascii=True))
    else:
        print("存储管家 · " + ("完成" if not code else "未完成"))
        present(
            args.command if not code else "error",
            payload.get("data", payload.get("error")),
        )
    return code


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf8", errors="backslashreplace")
    sys.exit(main(sys.argv[1:]))
