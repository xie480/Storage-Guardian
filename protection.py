"""独立的追加式白名单与文件身份保护。"""

import fnmatch
import os
from pathlib import Path

from disk import REPARSE, chain, entries, key, local, opened
from store import event, events


def inventory(root):
    """不跟随链接地枚举全部子对象，任一无法核对时中止。"""
    yield str(root), key(root)
    if root.is_dir():
        with opened(root) as handle:
            for name, attrs, fid, *_ in entries(handle, root.stat().st_dev):
                p = root / name
                if attrs & REPARSE:
                    raise ValueError(f"请单独登记链接的真实目标 {p}")
                if attrs & 16:
                    yield from inventory(p)
                else:
                    yield str(p), fid


def add(policy, path, scope, reason):
    """保存规范路径和现有身份，匹配模式限制在明确的本地根下。"""
    if not reason.strip():
        raise ValueError("缺少保护原因")
    p = local(path)
    base = p.parent if scope == "pattern" else p
    with chain(base):
        if scope == "exact":
            ids = [key(p)]
        elif scope == "pattern":
            ids = [
                fid for name, fid in inventory(base) if fnmatch.fnmatch(name, str(p))
            ]
        else:
            ids = [fid for _, fid in inventory(p)]
        return event(
            policy,
            "protect",
            dict(
                path=str(p), scope=scope, reason=reason, root=key(base), identities=ids
            ),
        )


class Protection:
    """白名单模块，合并有效规则、历史身份及路径边界。"""

    def __init__(self, policy):
        """从独立策略库加载当前有效规则和历史跟踪身份。"""
        self.rules = {}
        self.ids = set()
        for row in events(policy):
            data = row["data"]
            if row["kind"] == "protect":
                self.rules[row["id"]] = data | dict(added=row["stamp"])
            elif row["kind"] == "unprotect":
                self.rules.pop(data)
            elif row["kind"] == "observe" and data["id"] in self.rules:
                self.rules[data["id"]]["identities"].extend(data["ids"])
        for data in self.rules.values():
            self.ids.update(data["identities"])

    def matches(self, path, fid):
        """按卷身份、精确路径、递归范围或通配符判断保护。"""
        if fid in self.ids:
            return True
        return any(match(path, rule) for rule in self.rules.values())

    def refresh(self, policy):
        """捕获保护区内新增对象，原根变化时阻止生成或执行计划。"""
        for number, rule in self.rules.items():
            p = Path(rule["path"])
            kind = rule["scope"]
            root = p.parent if kind == "pattern" else p
            if kind == "exact" and not os.path.lexists(p):
                continue
            with chain(root):
                if kind != "exact" and key(root) != rule["root"]:
                    raise ValueError(f"保护根身份变化，请审核 {root}")
                ids = (
                    {key(root)}
                    if kind == "exact"
                    else {fid for name, fid in inventory(root) if match(name, rule)}
                )
                extra = sorted(ids.difference(rule["identities"]))
                if extra:
                    event(policy, "observe", dict(id=number, ids=extra))
                    self.ids.update(extra)


def match(path, rule):
    """路径比较遵循 Windows 大小写及目录分隔边界。"""
    if rule["scope"] == "pattern":
        return fnmatch.fnmatch(path, rule["path"])
    p, root = Path(path), Path(rule["path"])
    return p == root or (rule["scope"] == "tree" and root in p.parents)
