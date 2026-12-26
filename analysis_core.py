"""快照流式差分和基于路径、元数据的保守分类。"""

import fnmatch
import os
from pathlib import Path
from store import GIB, directories, unpack, snapshot

MIB = GIB // 1024
DAY = 86400
RULES = [
    (
        (
            "pagefile.sys",
            "hiberfil.sys",
            "swapfile.sys",
            "windows",
            "$recycle.bin",
            "system volume information",
            "memories",
            "memories_v2",
            ".git",
            ".ssh",
            ".gnupg",
            ".codex",
            "program files",
            "program files (x86)",
            "programs",
            "package cache",
        ),
        "系统或受保护数据",
        "禁止处理",
    ),
    (
        (
            "comfyui",
            "models",
            "loras",
            "huggingface",
            ".ollama",
            "checkpoints",
            "input",
            "output",
        ),
        "模型或创作资源",
        "可能导致工作流失效或作品丢失，核对引用与原始来源",
    ),
    (
        ("disk cache", "media cache", "media cache files", "after effects", "blender"),
        "渲染相关",
        "可能需要重新预览或重算，先排除工程和素材",
    ),
    (("docker", "wsl"), "虚拟环境", "可能丢失容器或发行版数据，使用应用管理"),
    (("worktrees",), "工作树", "须另查 Git 拓扑和未提交文件"),
    (
        (
            "node_modules",
            ".gradle",
            "pip",
            "pnpm",
            "pnpm-store",
            ".pnpm-store",
            "npm-cache",
            "uv",
            "ms-playwright",
            "__pycache__",
            ".pytest_cache",
            "cache",
            "caches",
            "gpucache",
            "dxcache",
            "code cache",
            "htmlcache",
            "sharedclientcache",
            ".cache",
        ),
        "依赖或缓存",
        "可能需要重新下载或构建，先确认来源和版本可用",
    ),
    (
        (
            "build",
            "target",
            "dist",
            "coverage",
            "logs",
            "log",
            "temp",
            "tmp",
            "codex",
            ".codex",
        ),
        "构建或临时目录",
        "可能包含未归档产物、会话或日志，核对所属任务",
    ),
    (("downloads", "updates", "installer"), "下载或安装资源", "可能失去安装或回滚介质"),
]
PART = (".part", ".crdownload", ".partial", ".incomplete", ".download")
VALUABLE = (
    ".env",
    ".pem",
    ".key",
    ".kdbx",
    ".docx",
    ".pdf",
    ".psd",
    ".blend",
    ".aep",
    ".safetensors",
    ".ckpt",
    ".gguf",
    ".png",
    ".jpg",
    ".py",
    ".ts",
    ".java",
    ".js",
)
BLOCK = "系统或受保护数据"


def baseline(db, current, number=None, days=None, since=None):
    """选择同范围的显式旧快照或截止时间之前最近一次实测。"""
    if days or since is not None:
        cutoff = since if since is not None else current["stamp"] - days * DAY
        number = db.execute(
            "select max(id) from scans where scope=? and stamp<=? and id<?",
            (current["scope"], cutoff, current["id"]),
        ).fetchone()[0]
        if not number:
            raise ValueError("该时间之前没有同范围基线")
    number = number or current["previous"]
    if number:
        old = snapshot(db, number)
        if old["scope"] != current["scope"] or number >= current["id"]:
            raise ValueError("需要更早且范围一致的快照")
        return old


def pairs(db, old, current):
    """归并有序目录流，只保留两侧当前行。"""
    left = iter(directories(db, old)) if old else iter(())
    right = iter(directories(db, current))
    a, b = next(left, None), next(right, None)
    while a or b:
        if not b or (a and a["path"] < b["path"]):
            yield a, None
            a = next(left, None)
        elif not a or b["path"] < a["path"]:
            yield None, b
            b = next(right, None)
        else:
            yield a, b
            a, b = next(left, None), next(right, None)


def records(db, old, current, prefix=None, changed=False):
    """返回目录及文件，保留未知差额，不把基线误算为新增。"""
    gaps = {Path(p) for s in (old, current) if s for p, _ in s["issues"]}
    for a, b in pairs(db, old, current):
        if changed and a and b and a["first"] == b["first"]:
            continue
        path = (a or b)["path"]
        if prefix and not Path(path).is_relative_to(prefix):
            continue
        valid = old is not None
        if valid and gaps and (not a or not b):
            p = Path(path)
            valid = not gaps.intersection([p, *p.parents])
        x, y = unpack(a), unpack(b)
        row = b or a
        yield item(
            path,
            row["identity"],
            row["logical"],
            row["allocated"],
            row["mtime"],
            a and a["allocated"],
            b and b["allocated"],
            valid,
            count=row["files"],
        )
        for name in y.keys() | x.keys():
            before, after = x.get(name), y.get(name)
            if changed and before == after:
                continue
            _, attrs, fid, size, alloc, modified, access, born = after or before
            yield item(
                os.path.join(path, name),
                fid,
                size,
                alloc,
                modified,
                before and before[4],
                after and after[4],
                valid,
                logicalDelta=((after[3] if after else 0) - (before[3] if before else 0))
                if valid
                else None,
                sameFile=bool(before and after and before[2] == after[2]),
                attrs=attrs,
                access=access,
                born=born,
            )


def item(path, fid, logical, allocated, modified, before, after, valid, **extra):
    """按分配量和存在性标记变化，零字节文件也保留事件。"""
    delta = (after or 0) - (before or 0) if valid else None
    change = "未知"
    if valid:
        if before is None:
            change = "新增"
        elif after is None:
            change = "消失"
        else:
            direction = delta or extra.get("logicalDelta", 0)
            change = "增大" if direction > 0 else "缩小" if direction < 0 else "持平"
            if extra.get("sameFile") is False:
                change = "替换"
    return dict(
        path=path,
        identity=fid,
        logical=logical,
        allocated=allocated,
        mtime=modified,
        delta=delta,
        change=change,
        exists=after is not None,
        **extra,
    )


def classify(path, cfg):
    """按路径分段优先保护，再识别下载后缀、软件目录和自定义通配符。"""
    lower = path.lower()
    if any(Path(path).is_relative_to(root) for root in cfg.get("reviewExclude", [])):
        return RULES[0][1:]
    parts = set(lower.split("\\"))
    if parts.intersection(RULES[0][0]) or lower.endswith(
        (".key", ".pem", ".env", ".kdbx")
    ):
        return RULES[0][1:]
    if lower.endswith(PART):
        return "未完成下载", "可能需要重新下载，核对下载器任务"
    if lower.endswith((".vhdx", ".vhd")):
        return RULES[3][1:]
    for pattern, label in cfg["rules"].items():
        if fnmatch.fnmatch(path, os.path.expandvars(pattern)):
            return label, "用户规则命中，需自行核对用途和恢复来源"
    for names, category, impact in RULES[1:]:
        if parts.intersection(names):
            return category, impact
    if lower.endswith((".msi", ".msix", ".exe", ".cab", ".zip")):
        return "安装或归档文件", "可能是唯一副本，先核对来源"
    return "未知", "用途和可恢复性未知，建议保留"


def alerts(cfg, snap, old):
    """按卷快照与时间间隔判断低余量及增长阈值。"""
    for drive, v in snap["volumes"].items():
        if "free" not in v:
            yield v
            continue
        if (
            v["free"] < cfg["freeGiB"] * GIB
            or v["free"] < cfg["freeRatio"] * v["total"]
        ):
            yield dict(path=drive, reason="可用空间不足", **v)
        if old and "used" in old["volumes"].get(drive, {}):
            delta = v["used"] - old["volumes"][drive]["used"]
            interval = snap["stamp"] - old["stamp"]
            if delta > cfg["growthGiB"] * GIB:
                yield dict(
                    path=drive, reason="区间增长超限", seconds=interval, delta=delta
                )
