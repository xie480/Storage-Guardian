"""本机即时审批，单次消费及按句柄执行。"""

import ctypes as c
import json
import os
import shutil
import subprocess as sp
import sys
import time
from contextlib import contextmanager
from pathlib import Path

from analysis_core import BLOCK, PART, classify
from disk import DELETE, K, READ_ATTR, chain, key, local, opened
from environment import git, worktrees
from protection import Protection, inventory
from review import fetch, fingerprint
from references import References
from store import event, events

TTL = 600
DISPOSITION, RENAME = 4, 3
RECYCLE = "git-remove"


def consent(action, details):
    """展示完整范围并要求本机交互确认及 Windows Hello，当场失败即拒绝。"""
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise PermissionError("仅限本人在交互终端审批")
    status = hello()
    if status != "Available":
        raise PermissionError("Windows Hello 不可用 " + status)
    digest = fingerprint(details)
    print(json.dumps(details, indent=2, ensure_ascii=False))
    phrase = action + " " + digest
    print("核对全部路径、引用和备份。永久删除和工作树移除不可撤销。")
    if input("确认已停用且无引用，请完整输入 " + phrase + "\n") != phrase:
        raise PermissionError("未确认范围")
    if hello(phrase) != "Verified":
        raise PermissionError("Windows Hello 未验证，禁止执行")


def hello(phrase="CheckAvailability"):
    """从固定系统路径调用 WinRT，默认仅检查可用性，不触发审批。"""
    system = c.create_unicode_buffer(32768)
    if not K.GetSystemDirectoryW(system, len(system)):
        raise c.WinError(c.get_last_error())
    exe = Path(system.value) / "WindowsPowerShell/v1.0/powershell.exe"
    result = sp.run(
        [
            str(exe),
            "-NoProfile",
            "-File",
            str(Path(__file__).with_name("consent.ps1")),
            phrase,
        ],
        capture_output=True,
        timeout=120,
    )
    if result.returncode:
        raise PermissionError("Windows Hello 接口失败")
    return result.stdout.strip().decode("ascii")


def selected(report, ids):
    """按当前报告精确选择，拒绝空、重复及越界编号。"""
    if (
        not ids
        or len(ids) != len(set(ids))
        or any(i < 1 or i > len(report["items"]) for i in ids)
    ):
        raise ValueError("需要明确、唯一的候选编号")
    return [report["items"][i - 1] for i in ids]


def guard_file(p, row, protection, cfg):
    """验证普通文件的身份、状态和字节码源文件，返回精确时间戳。"""
    stat = p.lstat()
    fid = key(p)
    if protection.matches(str(p), fid) or fid != row["identity"]:
        raise PermissionError("白名单保护或文件身份改变")
    if (
        not row["eligible"]
        or row["kept"]
        or "count" in row
        or stat.st_nlink != 1
        or stat.st_file_attributes & (7 | 16 | 1024 | 4096)
        or classify(str(p), cfg)[0] == BLOCK
        or stat.st_size != row["logical"]
        or int(stat.st_mtime) != row["mtime"]
        or stat.st_file_attributes != row["attrs"]
    ):
        raise PermissionError("非独立普通候选、已保留或元数据变化")
    if not p.name.lower().endswith(PART):
        source = p.parent.parent / (p.name.split(".")[0] + ".py")
        if p.parent.name != "__pycache__" or p.suffix != ".pyc" or not source.is_file():
            raise PermissionError("无法证实字节码源文件")
    return stat.st_mtime_ns


@contextmanager
def verified(row, protection, cfg):
    """固定路径及独占文件句柄，拒绝路径别名、共享和占用。"""
    p = local(row["path"])
    with chain(p.parent), opened(p, DELETE | READ_ATTR, 0) as handle:
        buf = c.create_unicode_buffer(32768)
        n = K.GetFinalPathNameByHandleW(handle, buf, len(buf), 0)
        if not n or n >= len(buf) or buf.value != "\\\\?\\" + str(p):
            raise PermissionError("最终路径不一致")
        # FileIdInfo 直接从独占句柄取卷号和 128 位身份，避免仅靠路径校验。
        identity = c.create_string_buffer(24)
        if not K.GetFileInformationByHandleEx(handle, 18, identity, len(identity)):
            raise c.WinError(c.get_last_error())
        volume = int.from_bytes(identity.raw[:8], "little")
        inode = int.from_bytes(identity.raw[8:], "little")
        if f"{volume}:{inode}" != row["identity"]:
            raise PermissionError("句柄身份变化")
        # 有额外数据流时，原审批范围不足以涵盖所有内容。
        streams = c.create_string_buffer(65536)
        if not K.GetFileInformationByHandleEx(handle, 7, streams, len(streams)):
            raise c.WinError(c.get_last_error())
        if (
            int.from_bytes(streams.raw[:4], "little")
            or c.wstring_at(c.addressof(streams) + 24, 7) != "::$DATA"
        ):
            raise PermissionError("存在未审批的附加数据流")
        stamp = guard_file(p, row, protection, cfg)
        if row.get("mtime_ns", stamp) != stamp:
            raise PermissionError("计划后文件被修改")
        yield handle, stamp


def operate(handle, row, action):
    """只对已锁定对象设置删除标志或同目录隔离改名，禁止覆盖。"""
    if action == "delete":
        value = c.c_int(1)
        ok = K.SetFileInformationByHandle(
            handle, DISPOSITION, c.byref(value), c.sizeof(value)
        )
    elif action == "isolate":
        raw = row["destination"].encode("utf-16-le")
        # 64 位 FILE_RENAME_INFO 的文件名从第 20 字节开始。
        data = c.create_string_buffer(20 + len(raw))
        c.c_ulong.from_buffer(data, 16).value = len(raw)
        data[20:] = raw
        ok = K.SetFileInformationByHandle(handle, RENAME, data, len(data))
    else:
        raise ValueError("未知操作")
    if not ok:
        raise c.WinError(c.get_last_error())


def tree_details(cfg, protection, path):
    """只接收登记、干净、已合并的附加树，绑定工作目录与管理目录清单。"""
    p = local(path)
    trees = worktrees(cfg, linked_only=True)
    if any("error" in t and "path" not in t for t in trees):
        raise PermissionError("无法查询活动进程")
    tree = next((t for t in trees if t.get("path") == str(p)), None)
    if not tree or tree["state"] != "已合并，需人工确认活动":
        raise PermissionError("工作树受保护、状态不明或仍在使用")
    main = local(tree["main"])
    with chain(p), chain(main):
        admin = local(git(p, "rev-parse", "--absolute-git-dir"))
        if admin.parent != main / ".git" / "worktrees" or not (p / ".git").is_file():
            raise PermissionError("管理目录不符合标准布局")
        manifest = []
        with chain(admin):
            for root in (p, admin):
                for name, fid in inventory(root):
                    st = os.lstat(name)
                    if protection.matches(name, fid) or (
                        not os.path.isdir(name) and st.st_nlink > 1
                    ):
                        raise PermissionError("树内存在保护项或硬链接")
                    manifest.append((name, fid, st.st_size, st.st_mtime_ns))
        return tree | dict(
            manifest=sorted(manifest),
            risk="高，删除工作区与管理元数据，历史会话路径失效",
            estimate=tree["allocated"],
        )


def plan(db, cfg, protection, action, report=None, ids=None, path=None):
    """绑定审核版本、动作、目标及期限，生成只读计划。"""
    if action == RECYCLE:
        if ids or report or not path:
            raise ValueError("工作树计划仅接受明确路径")
        rows = [tree_details(cfg, protection, path)]
    else:
        if action not in ("delete", "isolate") or path:
            raise ValueError("只接受报告编号和文件编号")
        rows = selected(fetch(db, "review", report), ids)
        for row in rows:
            with verified(row, protection, cfg) as (_, stamp):
                row["mtime_ns"] = stamp
                if action == "isolate":
                    row["destination"] = row["path"] + ".sg-held-" + row["token"][:12]
                    row["estimate"] = 0
    References(cfg).require_clear(targets(rows))
    obj = dict(
        action=action,
        report=report,
        items=rows,
        expires=time.time() + TTL,
        config=fingerprint(cfg),
    )
    obj["plan"] = fingerprint(obj)
    event(db, "plan", obj)
    return obj


def targets(rows):
    """展开全部审批目标，工作树同时核对内部文件。"""
    for row in rows:
        yield row["path"]
        for name, *_ in row.get("manifest", []):
            yield name


def available(db, obj):
    """核对期限、保留决定和单次消费记录。"""
    if time.time() >= obj["expires"]:
        raise PermissionError("已过期")
    if any(e["data"]["plan"] == obj["plan"] for e in events(db, "approved")):
        raise PermissionError("已消费，禁止重放")
    kept = {row["data"] for row in events(db, "keep")}
    if any(r.get("token") in kept for r in obj["items"]):
        raise PermissionError("已保留")


def execute_one(row, action, cfg, protection, expires):
    """复核后执行单项，只有 Git 可以移除登记的工作树。"""
    if action == RECYCLE:
        fresh = tree_details(cfg, protection, row["path"])
        if fingerprint(fresh) != fingerprint(row):
            raise PermissionError("Git 或路径清单变化")
        with chain(Path(row["path"]).parent), chain(Path(row["main"])):
            if time.time() >= expires:
                raise PermissionError("工作树复核期间计划过期")
            git(row["main"], "worktree", "remove", "--", row["path"])
    else:
        with verified(row, protection, cfg) as (handle, _):
            if action == "isolate" and protection.matches(
                row["destination"], row["identity"]
            ):
                raise PermissionError("隔离目标受保护")
            if time.time() >= expires:
                raise PermissionError("文件复核期间计划过期")
            operate(handle, row, action)


def preflight(obj, protection, cfg):
    """先复核整批授权范围，防止后续项目已失效却先处理前项。"""
    rows = obj["items"]
    References(cfg).require_clear(targets(rows))
    for row in rows:
        if obj["action"] == RECYCLE:
            if len(rows) != 1 or fingerprint(
                tree_details(cfg, protection, row["path"])
            ) != fingerprint(row):
                raise PermissionError("工作树清单已变")
            continue
        if obj["action"] == "isolate":
            target = row["path"] + ".sg-held-" + row["token"][:12]
            if (
                row["destination"] != target
                or os.path.lexists(target)
                or protection.matches(target, row["identity"])
            ):
                raise PermissionError("隔离位置已占用、受保护或超出范围")
        with verified(row, protection, cfg):
            if time.time() >= obj["expires"]:
                raise PermissionError("批次预检期间计划过期")


def apply(db, policy, cfg, digest):
    """交互审批后串行锁定保护策略，先持久化消费记录再执行，失败停止。"""
    obj = fetch(db, "plan", digest)
    available(db, obj)
    if obj.get("config") != fingerprint(cfg):
        raise PermissionError("配置已变，请重建计划")
    try:
        consent(obj["action"], obj)
    except (OSError, EOFError, sp.SubprocessError) as error:
        with db:
            event(db, "denied", dict(plan=digest, reason=type(error).__name__))
        raise PermissionError(f"本人认证没有通过：{error}") from error
    results = []
    with policy:
        policy.execute("begin immediate")
        protection = Protection(policy)
        protection.refresh(policy)
        with db:
            db.execute("begin immediate")
            available(db, obj)
            event(db, "approved", dict(plan=digest, method="Windows Hello"))
        try:
            preflight(obj, protection, cfg)
        except (OSError, ValueError, sp.SubprocessError) as error:
            with db:
                for row in obj["items"]:
                    entry = dict(
                        plan=digest,
                        path=row["path"],
                        status="批次预检未通过，跳过",
                        error=str(error),
                    )
                    event(db, "audit", entry)
                    results.append(entry)
            return results
        failed = False
        for row in obj["items"]:
            entry = dict(plan=digest, path=row["path"], status="前项失败，跳过")
            if not failed:
                try:
                    if time.time() >= obj["expires"]:
                        raise PermissionError("已过期")
                    References(cfg).require_clear(targets([row]))
                    if time.time() >= obj["expires"]:
                        raise PermissionError("复核期间计划过期")
                    before = shutil.disk_usage(row["path"]).free
                    execute_one(row, obj["action"], cfg, protection, obj["expires"])
                    entry["status"] = "操作已返回"
                    entry["freeDelta"] = (
                        shutil.disk_usage(Path(row["path"]).anchor).free - before
                    )
                except (OSError, ValueError, sp.SubprocessError) as exc:
                    entry.update(error=str(exc), status="失败或结果待核对")
                    failed = True
            with db:
                event(db, "audit", entry)
            results.append(entry)
    return results
