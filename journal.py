"""NTFS 非特权日志。记录只用于标记重读范围，不用于推断删除授权。"""

import ctypes as c
import os
import struct
from pathlib import Path
from disk import K, opened

QUERY = 0x900F4
READ = 0x903AB
HARD_LINK = 0x10000
SECURITY = 0x800
REPARSE_CHANGE = 0x100000
MASK = 0xFFFFFFFF


def ioctl(handle, code, request=None):
    """返回系统实际写入的字节，任何读取失败都交由采集层处理。"""
    data = c.create_string_buffer(262144)
    used = c.c_ulong()
    if not K.DeviceIoControl(
        handle, code, request, len(request or b""), data, len(data), c.byref(used), None
    ):
        raise c.WinError(c.get_last_error())
    return data.raw[: used.value]


def decode(data, volume, changed):
    """校验 V2 日志边界并收集父目录与对象引用，返回下一游标。"""
    if len(data) < 8:
        raise ValueError("USN 响应截断")
    offset = 8
    while offset < len(data):
        if len(data) - offset < 60:
            raise ValueError("USN 记录截断")
        length, major, _, fid, parent, _, _, reason = struct.unpack_from(
            "<IHHQQqqI", data, offset
        )
        if major != 2 or length < 60 or length % 8 or length > len(data) - offset:
            raise ValueError("USN 记录版本或长度异常")
        if reason & HARD_LINK:
            raise ValueError("硬链接集合变化")
        changed.update((f"{volume}:{parent}", f"{volume}:{fid}"))
        offset += length
    return struct.unpack_from("<q", data)[0]


def changes(root, previous, check):
    """读取从旧检查点至扫描开始的记录，游标丢失则要求重新建立基线。"""
    volume = os.stat(root).st_dev
    with opened(root) as handle:
        journal, first, end = struct.unpack_from("<Qqq", ioctl(handle, QUERY))
        cursor = dict(journal=journal, volume=volume, next=end)
        if (
            not previous
            or previous.get("journal") != journal
            or previous.get("volume") != volume
        ):
            return cursor, None, "首次记录或卷日志已更换"
        pos = previous["next"]
        if not first <= pos <= end:
            return cursor, None, "日志覆盖或回退"
        changed = set()
        while pos < end:
            check()
            request = struct.pack("<qIIQQQ", pos, MASK, 0, 0, 0, journal)
            try:
                following = decode(ioctl(handle, READ, request), volume, changed)
            except ValueError as error:
                return cursor, None, str(error)
            if following <= pos:
                return cursor, None, "游标未推进"
            pos = following
        return cursor, changed, "USN"


def prepare(roots, prior, check):
    """每卷独立选取增量或完整遍历，保留无法增量的原因。"""
    cursors, dirty, modes = {}, {}, {}
    for drive in sorted({p.anchor for p in roots}):
        try:
            cursor, delta, mode = changes(
                Path(drive), prior.get("journal", {}).get(drive), check
            )
            cursors[drive] = cursor
            dirty[drive] = delta
            modes[drive] = mode
        except OSError as error:
            if isinstance(error, TimeoutError):
                raise
            modes[drive] = str(error)
    return cursors, dirty, modes
