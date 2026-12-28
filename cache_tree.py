"""明确指定的可再生成缓存目录，逐项取证并保留独占句柄。"""

import ctypes as c
import hashlib
import os
import re
from contextlib import ExitStack, contextmanager
from pathlib import Path

from analysis_core import BLOCK, RULES, classify
from disk import (
    DELETE,
    DIRECTORY,
    K,
    LIST,
    READ_ATTR,
    chain,
    entries,
    key,
    local,
    opened,
    verify_handle,
)
from references import References
from review import fingerprint, readable_size
from store import event, events

GRADLE = "Gradle 本地构建缓存"
AE = "After Effects 磁盘缓存"
OWNERS = {
    GRADLE: {"java.exe", "javaw.exe", "gradle.exe", "studio64.exe", "idea64.exe"},
    AE: {
        "afterfx.exe",
        "aerender.exe",
        "aerendercore.exe",
        "adobe media encoder.exe",
        "premiere pro.exe",
        "adobe premiere pro.exe",
    },
}
IMPACT = {
    GRADLE: "后续构建需要重新执行任务，可能耗时更长。请先确认源码、依赖与工具链可用。",
    AE: "预览帧失效，需要使用原工程和素材重新渲染。请先确认工程和素材有备份。",
}
BUFFER_SIZE = 1024 * 1024
UNSAFE_ATTRIBUTES = 0x1 | 0x2 | 0x4 | 0x400 | 0x1000 | 0x4000
MAX_DEPTH = 8
# AE 26.5 的真实命名：UUID、缓存类型、版本标识与定长编码键；
# 保守匹配已验证的 ICV/LCV 两种格式，不放宽为任意 .aecache 文件。
ADBE_CACHE_NAME = re.compile(
    r"(?P<uuid>[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})"
    r"\.ADBE (?:ICV\.[0-9a-fA-F]{7}\.[A-Za-z0-9+_-]{12}"
    r"|LCV\.[0-9a-fA-F]{7}\.[A-Za-z0-9+_-]{92})\.aecache"
)
EXCLUDED_PARTS = {
    part
    for parts, label, _ in RULES
    if label in {BLOCK, "模型或创作资源", "虚拟环境", "工作树"}
    for part in parts
}


def family(root):
    """按固定产品路径识别根目录，拒绝仅有通用缓存名的路径。"""
    home = root.parent.parent
    configured = os.environ.get("GRADLE_USER_HOME")
    if root.parts[-2:] == ("caches", "build-cache-1") and (
        home.name in (".gradle", "Gradle", "gradle")
        or (configured and home == Path(configured))
    ):
        return GRADLE
    if re.fullmatch(r"Disk Cache(?: - [\w.-]+)?", root.name):
        parent = root.parent
        if re.fullmatch(r"\d+(?:\.\d+)*", parent.name):
            parent = parent.parent
        if parent.parts[-2:] == ("Adobe", "After Effects"):
            return AE
    raise PermissionError("仅支持明确识别的 Gradle 构建缓存或 AE 磁盘缓存根")


def valid_child(kind, p, directory):
    """按产品限制每个下级名称，未知格式和工程文件一律拒绝。"""
    if kind == GRADLE:
        return not directory and re.fullmatch("[0-9a-f]{32}", p.name)
    if directory:
        return re.fullmatch("[0-9a-fA-F]{1,64}", p.name)
    if re.fullmatch(r"[0-9a-fA-F-]{16,128}\.aecache", p.name):
        return True
    match = ADBE_CACHE_NAME.fullmatch(p.name)
    # 新格式的文件必须位于 UUID 前两位对应的十六进制分片中。
    return bool(match and p.parent.name.lower() == match["uuid"][:2].lower())


def content(handle, kind, size):
    """分块读取独占句柄并返回 SHA-256，拒绝空文件、短读和非 gzip 构建缓存。"""
    digest = hashlib.sha256()
    buffer = c.create_string_buffer(BUFFER_SIZE)
    read = c.c_ulong()
    total = 0
    while True:
        if not K.ReadFile(handle, buffer, len(buffer), c.byref(read), None):
            raise c.WinError(c.get_last_error())
        if not read.value:
            break
        block = buffer[: read.value]
        if not total and kind == GRADLE and not block.startswith(b"\x1f\x8b\x08"):
            raise PermissionError("Gradle 构建缓存格式不符")
        total += len(block)
        digest.update(block)
    if not total or total != size:
        raise PermissionError("缓存为空或读取长度变化")
    return digest.hexdigest()


def children(handle, volume, restart=False):
    """按名称和身份返回目录成员，供锁定后重新比对。"""
    return sorted((name, fid) for name, _, fid, *_ in entries(handle, volume, restart))


def check_node(p, item, handle, protection, cfg):
    """复核指定节点的独占身份、保护范围、元数据、链接数及数据流。"""
    fid = item["identity"]
    verify_handle(handle, p, fid, item["directory"])
    if protection.matches(str(p), fid) or classify(str(p), cfg)[0] == BLOCK:
        raise PermissionError(f"白名单或受保护项 {p}")
    st = p.lstat()
    if (
        st.st_file_attributes & UNSAFE_ATTRIBUTES
        or st.st_nlink != 1
        or st.st_file_attributes != item["attrs"]
        or st.st_mtime_ns != item["mtime_ns"]
        or st.st_size != item["logical"]
        or key(p) != fid
    ):
        raise PermissionError(f"特殊属性、链接或元数据变化 {p}")


@contextmanager
def locked(path, protection, cfg):
    """固定根及全部后代，返回可序列化证据和按路径保留的句柄，任何缺口均中止。"""
    root = local(path)
    if str(root) != path or any(part.lower() in EXCLUDED_PARTS for part in root.parts):
        raise PermissionError("请提供规范绝对路径，禁止模型、虚拟环境或工作树")
    kind = family(root)
    nodes = []
    handles = {}
    listings = {}
    with chain(root.parent), ExitStack() as stack:
        pending = [(root, key(root))]
        while pending:
            p, fid = pending.pop()
            if local(str(p)) != p or len(p.parts) - len(root.parts) > MAX_DEPTH:
                raise PermissionError("路径别名或目录过深")
            lifetime = stack.enter_context(ExitStack())
            handle = lifetime.enter_context(opened(p, LIST | READ_ATTR | DELETE, 0))
            handles[str(p)] = handle, lifetime
            st = p.lstat()
            directory = bool(st.st_file_attributes & DIRECTORY)
            if not (directory if p == root else valid_child(kind, p, directory)):
                raise PermissionError(f"非已识别缓存项 {p}")
            item = dict(
                path=str(p),
                identity=fid,
                attrs=st.st_file_attributes,
                directory=directory,
                logical=st.st_size,
                mtime_ns=st.st_mtime_ns,
            )
            check_node(p, item, handle, protection, cfg)
            if directory:
                listing = children(handle, st.st_dev)
                if not listing:
                    raise PermissionError(f"不接受空缓存目录 {p}")
                listings[p] = listing
                pending.extend(
                    (p / name, child_id) for name, child_id in reversed(listing)
                )
                item["allocated"] = 0
            else:
                # FileStandardInfo 从同一文件句柄读取实际分配量，包含驻留文件的零分配。
                info = c.create_string_buffer(24)
                if not K.GetFileInformationByHandleEx(handle, 1, info, len(info)):
                    raise c.WinError(c.get_last_error())
                item["allocated"] = int.from_bytes(info.raw[:8], "little")
                item["sha256"] = content(handle, kind, st.st_size)
            item["size"] = readable_size(item["allocated"])
            item["logicalSize"] = readable_size(item["logical"])
            nodes.append(item)

        refs = References(cfg)
        if not refs.process_names or "" in refs.process_names:
            raise PermissionError("无法完整获取进程名")
        if refs.process_names & OWNERS[kind]:
            raise PermissionError("相关应用或构建进程仍在运行")
        refs.require_clear(node["path"] for node in nodes)
        # 独占目录句柄不禁止创建新文件，必须重新枚举；后续绝不按新清单扩展删除范围。
        for item in nodes:
            p = Path(item["path"])
            handle, _ = handles[str(p)]
            check_node(p, item, handle, protection, cfg)
            if (
                p in listings
                and children(handle, p.lstat().st_dev, True) != listings[p]
            ):
                raise PermissionError("缓存目录成员变化")
        allocated = sum(item["allocated"] for item in nodes)
        logical = sum(item["logical"] for item in nodes)
        yield (
            dict(
                path=path,
                identity=nodes[0]["identity"],
                category=kind,
                impact=IMPACT[kind],
                risk="高，整目录永久删除",
                recovery="无法撤销，仅可重新生成",
                count=sum(not item["directory"] for item in nodes),
                cacheTree=nodes,
                token=fingerprint(nodes),
                allocated=allocated,
                logical=logical,
                estimate=allocated,
                size=readable_size(allocated),
                logicalSize=readable_size(logical),
            ),
            handles,
        )


def preview(db, cfg, protection, path):
    """生成单目录完整报告，复用详情、保留和计划的摘要索引。"""
    with locked(path, protection, cfg) as (row, _):
        kept = any(e["data"] == row["token"] for e in events(db, "keep"))
        row.update(id=1, kept=kept, eligible=not kept)
        report = dict(items=[row], count=1, estimate=0 if kept else row["estimate"])
        report["report"] = fingerprint(report)
        event(db, "review", report)
        return report
