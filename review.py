"""候选筛选、历史保留、报告导出与证据摘要。"""

import hashlib
import json
import os
from datetime import datetime
from pathlib import Path

from analysis_core import BLOCK, DAY, MIB, PART, VALUABLE, alerts, classify, records
from disk import chain, key, local
from store import GIB, encode, event, events


def fingerprint(value):
    """返回不可混用的报告或计划内容摘要。"""
    return hashlib.sha256(encode(value).encode()).hexdigest()


def duplicate_groups(paths):
    """仅对用户明确指定的普通文件比对内容，跳过同身份别名。"""
    groups = {}
    for raw in paths:
        p = local(raw)
        with chain(p):
            before = p.stat()
            with p.open("rb") as stream:
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
            if before.st_mtime_ns != p.stat().st_mtime_ns:
                raise ValueError("校验时文件发生变化")
            groups.setdefault(digest, {})[key(p)] = str(p)
    return [list(group.values()) for group in groups.values() if len(group) > 1]


def review(db, cfg, policy, snap, old, duplicates=(), trees=(), refs=None):
    """从同范围实测生成完整报告，排除保护对象及包含它们的目录。"""
    kept = {row["data"] for row in events(db, "keep")}
    findings = list(alerts(cfg, snap, old))
    budget = {str(local(p)).lower(): n * GIB for p, n in cfg["budgetGiB"].items()}
    excluded = set()
    rows = []
    large = cfg["largeMiB"] * MIB
    stale = snap["stamp"] - cfg["staleDays"] * DAY
    duplicate = {p for group in duplicates for p in group}
    for r in records(db, old, snap):
        if not r["exists"]:
            continue
        path = r["path"]
        size = r["allocated"]
        folder = "count" in r
        if folder and path.lower() in budget and size > budget[path.lower()]:
            findings.append(dict(path=path, allocated=size, reason="超预算"))
        if (r["delta"] or 0) > cfg["growthGiB"] * GIB:
            findings.append(dict(path=path, delta=r["delta"], reason="区间异常增长"))
        if policy.matches(path, r["identity"]):
            excluded.update(Path(path).parents)
            continue
        partial = path.lower().endswith(PART)
        aged = r["mtime"] < stale
        bytecode = "\\__pycache__\\" in path.lower() and path.endswith(".pyc") and aged
        if (
            size < min(32 * MIB, large)
            and not partial
            and not bytecode
            and path not in duplicate
        ):
            continue
        category, impact = classify(path, cfg)
        if category == BLOCK:
            if size >= large and not folder:
                findings.append(
                    dict(path=path, allocated=size, reason="保护项，仅统计")
                )
            continue
        if folder and category in ("未知", "模型或创作资源", "虚拟环境", "工作树"):
            continue
        if size < large and not (aged or partial or path in duplicate or folder):
            continue
        reason = ["路径分类 " + category, "目录汇总" if folder else "文件元数据"]
        if aged:
            reason.append("长期未修改，访问时间不可靠，不能认定闲置")
        if path in duplicate:
            reason.append("与不同身份文件 SHA-256 相同")
        if (
            partial
            and old
            and r["delta"] == 0
            and r.get("sameFile")
            and r.get("logicalDelta") == 0
            and r["mtime"] <= old["stamp"]
            and (snap["stamp"] - old["stamp"] >= cfg["stallDays"] * DAY)
        ):
            reason.append("两次观测分配相同且修改时间早于基线，疑似停滞")
        risk = "需确认"
        if category in (
            "模型或创作资源",
            "未知",
            "虚拟环境",
            "渲染相关",
            "构建或临时目录",
        ) or path.lower().endswith(VALUABLE):
            risk = "高"
        elif "\\__pycache__\\" in path.lower() and path.endswith(".pyc"):
            risk = "低，源文件存在时可重新编译"
        # 仅允许下载片段及旧字节码申请操作，目录永远只供下钻。
        eligible = (
            not folder and (partial or bytecode) and size > 0 and not r["attrs"] & 7
        )
        references = refs.find(path) if refs else {}
        if any(references.values()):
            excluded.update(Path(path).parents)
            findings.append(
                dict(
                    path=path,
                    reason="应用引用，仅统计",
                    references=references,
                    allocated=size,
                )
            )
            continue
        if refs and refs.errors:
            eligible = False
            reason.append("引用索引不完整，只供审核")
        token = fingerprint(
            [path, r["identity"], r["logical"], size, r["mtime"], category, risk]
        )
        rows.append(
            r
            | dict(
                name=os.path.basename(path),
                category=category,
                impact=impact,
                risk=risk,
                evidence=reason,
                recovery="未证实，请先核对备份或下载来源",
                eligible=eligible,
                estimate=size if eligible else 0,
                token=token,
                kept=token in kept,
            )
        )
    rows = [r for r in rows if "count" not in r or Path(r["path"]) not in excluded]
    rows.sort(key=lambda r: (r["category"], r["risk"], -r["allocated"], r["path"]))
    for i, row in enumerate(rows, 1):
        row["id"] = i
    report = dict(
        scan=snap["id"],
        referenceCoverage=dict(jsonFiles=refs.count, errors=refs.errors)
        if refs
        else None,
        stamp=snap["stamp"],
        interval=old and snap["stamp"] - old["stamp"],
        volumeDelta={
            p: v["used"] - old["volumes"][p]["used"]
            for p, v in snap["volumes"].items()
            if old and "used" in v and "used" in old["volumes"].get(p, {})
        },
        worktrees=[
            {k: v for k, v in tree.items() if k != "changes"}
            | {"localEntries": len(tree.get("changes", []))}
            for tree in trees
        ],
        previous=old and old["id"],
        alerts=findings,
        items=rows,
        duplicates=duplicates,
        count=len(rows),
        retained=sum(r["kept"] for r in rows),
        estimate=sum(r["estimate"] for r in rows if not r["kept"]),
        gap=snap["gap"],
        issues=len(snap["issues"]),
    )
    report["report"] = fingerprint(report)
    if not db.execute(
        "select 1 from events where kind='review' and json_extract(data,'$.report')=?",
        (report["report"],),
    ).fetchone():
        event(db, "review", report)
    return report


def fetch(db, kind, digest):
    """按完整摘要定位持久化对象，篡改或未知时拒绝。"""
    for row in events(db, kind):
        data = row["data"]
        if data.get(kind if kind != "review" else "report") == digest:
            field = "report" if kind == "review" else kind
            if fingerprint({k: v for k, v in data.items() if k != field}) != digest:
                raise ValueError("摘要不匹配")
            return data
    raise ValueError("不存在该编号")


def readable_size(value):
    """Display bytes in KB, MB, or GB without changing raw data."""
    if value is None:
        return "未知"
    sign = "-" if value < 0 else ""
    absolute = abs(value)
    for unit, divisor in (("GB", 2**30), ("MB", 2**20), ("KB", 2**10)):
        if absolute >= divisor or unit == "KB":
            if 0 < absolute / divisor < 0.005:
                return f"{sign}<0.01 {unit}"
            return f"{sign}{absolute / divisor:,.2f} {unit}"


def display_sizes(row):
    """Format known byte fields; leave counts and IDs unchanged."""
    fields = {"allocated", "logical", "estimate", "delta", "free", "used", "total"}
    return {key: readable_size(value) if key in fields and isinstance(value, (int, type(None))) else value
            for key, value in row.items()}


def markdown(report):
    """生成全量中文审核文本，保留数字编号及修改时间。"""
    lines = [
        "# 存储审核 " + report["report"],
        "1 KB = 1024 bytes; 1 MB = 1024 KB; 1 GB = 1024 MB.",
        "",
        f"快照 {report['scan']} · 共 {report['count']} 项 · 历史保留 {report['retained']} 项",
        f"可申请永久删除的分配上限 {readable_size(report['estimate'])}，隔离预计释放 0.00 KB。目录不重复计入。",
        f"扫描缺口 {report['issues']} 条，未解释容量 { {k: readable_size(v) for k, v in report['gap'].items()} }",
        "最后访问时间不可靠。用途按路径推测，未核查私人内容。",
    ]
    if not report["count"]:
        lines.append("本次可见范围没有候选。")
    lines.append(
        f"与快照 {report['previous']} 相隔 {report['interval']} 秒，卷已用变化 { {k: readable_size(v) for k, v in report['volumeDelta'].items()} }"
        if report["previous"]
        else "首次基线，无历史变化。"
    )
    for tree in report["worktrees"]:
        lines.append("    " + json.dumps(display_sizes(tree), ensure_ascii=False))
    for alert in report["alerts"]:
        lines.append("- " + json.dumps(display_sizes(alert), ensure_ascii=False))
    for row in report["items"]:
        stamp = datetime.fromtimestamp(row["mtime"]).isoformat()
        status = "历史保留" if row["kept"] else "待审核"
        lines.extend(
            [
                "",
                f"## {row['id']} · {row['category']} · {status} · 风险{row['risk']}",
                "    " + row["path"],
                "",
                f"分配 {readable_size(row['allocated'])} · 修改 {stamp} · 估计上限 {readable_size(row['estimate'])}",
                f"类型 {row.get('count', '单')} 个文件。{'，'.join(row['evidence'])}。",
                f"变化 {row['change']} · {readable_size(row['delta'])} · {'可申请计划' if row['eligible'] else '仅供审核'}",
                f"影响与建议：{row['impact']}。恢复能力{row['recovery']}。",
            ]
        )
    return "\n\n".join(lines)


def export(home, report):
    """以报告摘要命名，只新建缺失的导出文件。"""
    root = home / "reports"
    root.mkdir(exist_ok=True)
    for suffix, body in [
        (".md", markdown(report)),
        (".json", encode(report)),
        (".items.json", encode(report["items"])),
    ]:
        p = root / (report["report"] + suffix)
        if not p.exists():
            with p.open("x", encoding="utf8") as stream:
                stream.write(body)
    return str(root / (report["report"] + ".md"))
