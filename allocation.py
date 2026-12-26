"""把管理员导出的 NTFS 分配报告与历史快照对账，不把逻辑长度当作分配量。"""

import re
from pathlib import Path
import json
import struct
from collections import Counter
from store import directories, unpack


def restricted(db, snap, report, source):
    """剔除基线已见硬链接与单列的系统卷信息后，拆分受限文件差额。"""
    info = json.loads(source.with_suffix(".json").read_text(encoding="utf8"))
    roots = [p for p, e in snap["issues"] if e.startswith("[WinError 5]")]
    if info["paths"] != roots or snap["id"] != 1:
        raise ValueError("受限清单与原始快照不符")
    by_id = {}
    for index, number, size in struct.iter_unpack("<IQQ", source.read_bytes()):
        p = roots[index]
        if p.lower() != r"c:\system volume information":
            by_id.setdefault(number, (p, size))
    for row in directories(db, snap):
        for f in unpack(row).values():
            by_id.pop(int(f[2].split(":")[1]), None)
    totals = Counter()
    for p, size in by_id.values():
        totals[p] += size
    report["restricted"] = dict(totals.most_common())
    report["errors"] = info["errors"]
    report["restrictedBytes"] = sum(totals.values())
    report["residual"] = report["components"]["defaultStreamDifference"] - sum(
        totals.values()
    )
    return report


def number(text):
    """提取带千位分隔符的非负整数。"""
    return int(text.replace(",", ""))


def reconcile(snap, folder):
    """解析中文 Windows 的只读证据，显式保留时间漂移和未知项。"""
    if "C:\\" not in snap["gap"]:
        raise ValueError("请指定带 C 盘整卷基线的快照")
    folder = Path(folder)
    if not (folder / "done.txt").is_file():
        raise ValueError("诊断未完成")
    text = (folder / "allocation.txt").read_text(encoding="utf-8-sig")

    def value(pattern):
        """匹配指定统计行的字节字段，格式不支持时拒绝推测。"""
        match = re.search(pattern, text, re.M)
        if not match:
            raise ValueError("无法识别卷统计行 " + pattern)
        return number(match.group(1))

    allocated = value(r"^分配的簇数.*?\(\s*([\d,]+)")
    reserved = value(r"^保留的簇数.*?\(\s*([\d,]+)")
    system = value(r"^系统文件\s+.*?已分配:\s*([\d,]+)")
    svi = value(r"^System Volume Information\s+.*?已分配:\s*([\d,]+)")
    dirs = value(r"^用户文件夹\s+.*?已分配:\s*([\d,]+)")
    files = value(r"^用户文件\s+.*?已分配:\s*([\d,]+)")
    primary = value(
        r"^用户文件\s+.*\n\s*默认流.*\n\s*具有分配.*\n\s*已分配的空间\s*:\s*([\d,]+)"
    )
    gap = snap["gap"]["C:\\"]
    parts = dict(
        reserved=reserved,
        system=system,
        systemVolumeInformation=svi,
        directoryAllocation=dirs,
        otherStreams=files - primary,
        unclassifiedAllocation=allocated - system - svi - dirs - files,
        defaultStreamDifference=primary - snap["roots"]["C:\\"][1],
        observationDrift=snap["volumes"]["C:\\"]["used"] - allocated - reserved,
    )
    clues = {}
    for file in folder.glob("*.txt"):
        match = re.search(
            r"^\s*字节:\s*(\d+)", file.read_text(encoding="utf-8-sig"), re.M
        )
        if match:
            clues[file.stem] = number(match.group(1))
    return dict(
        scan=snap["id"],
        gap=gap,
        components=parts,
        check=gap - sum(parts.values()),
        logicalOnly=clues,
        evidence=folder.name,
        sourceTime=(folder / "allocation.txt").stat().st_mtime,
        limit="默认流差额仍包含不可见文件、遍历口径差异与跨时点变化。目录逻辑量不可相加。",
    )
