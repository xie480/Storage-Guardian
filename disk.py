"""Windows 本地卷枚举和不跟随链接的目录采集。"""

import ctypes as c
import os
import shutil
import struct
from contextlib import contextmanager
from pathlib import Path

K = c.WinDLL("kernel32", use_last_error=True)
K.CreateFileW.restype = c.c_void_p
INVALID = c.c_void_p(-1).value
DIRECTORY, REPARSE, SPECIAL = 16, 1024, 0xA00
OPEN_EXISTING, OPEN_SAFE = 3, 0x02200000
LIST, READ_ATTR, DELETE = 1, 128, 65536
SHARE_ALL, SHARE_READ_WRITE = 7, 3
BOTH_INFO = 10
HEADER = struct.Struct("<IIqqqqqqII32xQ")
EPOCH = 11644473600


def volumes():
    """返回固定卷字节容量和可用量，保留离线错误。"""
    result = {}
    for root in os.listdrives():
        if K.GetDriveTypeW(root) == 3:
            try:
                result[root] = shutil.disk_usage(root)._asdict()
                # Capture identity in every new volume observation (older snapshots remain readable).
                name = c.create_unicode_buffer(1024)
                if K.GetVolumeNameForVolumeMountPointW(root, name, len(name)):
                    result[root]["volumeId"] = name.value
                try:
                    result[root]["volumeSerial"] = os.stat(root).st_dev
                except OSError:
                    pass
            except OSError as error:
                result[root] = {"error": str(error)}
    return result


def local(path):
    """将输入转为本机路径，拒绝网络、设备、数据流和别名尾缀。"""
    p = Path(os.path.abspath(os.path.expandvars(path)))
    if (
        len(p.drive) != 2
        or K.GetDriveTypeW(p.anchor) != 3
        or any(":" in part or part.endswith((" ", ".")) for part in p.parts[1:])
    ):
        raise ValueError(f"不支持的路径 {p}")
    return p


def key(path):
    """取卷序列号和 NTFS 文件索引，失败交给调用者。"""
    s = os.lstat(path)
    return f"{s.st_dev}:{s.st_ino}"


@contextmanager
def opened(path, access=LIST, share=SHARE_READ_WRITE):
    """按指定访问和共享模式打开对象，返回不跟随重解析点的句柄。"""
    raw = K.CreateFileW(
        "\\\\?\\" + str(path), access, share, None, OPEN_EXISTING, OPEN_SAFE, None
    )
    if raw == INVALID:
        raise c.WinError(c.get_last_error())
    handle = c.c_void_p(raw)
    try:
        info = c.create_string_buffer(52)
        if not K.GetFileInformationByHandle(handle, info):
            raise c.WinError(c.get_last_error())
        (attrs,) = struct.unpack_from("I", info)
        if attrs & REPARSE:
            raise ValueError(f"重解析点 {path}")
        yield handle
    finally:
        K.CloseHandle(handle)


@contextmanager
def chain(path):
    """逐级固定祖先，防止遍历期间目录被置换。"""
    if path.parent == path:
        yield
        return
    with chain(path.parent), opened(path, READ_ATTR):
        yield


def entries(handle, volume, restart=False):
    """从目录句柄分批读取名称、属性、身份、长度、分配和三个时间。"""
    buf = c.create_string_buffer(65536)
    # FileIdBothDirectoryRestartInfo 仅在重新枚举的第一批重置游标。
    mode = BOTH_INFO + 1 if restart else BOTH_INFO
    while K.GetFileInformationByHandleEx(handle, mode, buf, len(buf)):
        mode = BOTH_INFO
        offset = 0
        while True:
            step, _, born, access, modified, _, size, alloc, attrs, n, inode = (
                HEADER.unpack_from(buf, offset)
            )
            name = c.wstring_at(c.addressof(buf) + offset + HEADER.size, n // 2)
            if name not in (".", ".."):
                times = [t // 10000000 - EPOCH for t in (modified, access, born)]
                yield [name, attrs, f"{volume}:{inode}", size, alloc, *times]
            if not step:
                break
            offset += step
    if c.get_last_error() != 18:
        raise c.WinError(c.get_last_error())


def verify_handle(handle, p, expected, directory=False):
    """核对句柄的最终路径、预期身份及目录或文件数据流，异常时拒绝。"""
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
    if f"{volume}:{inode}" != expected:
        raise PermissionError("句柄身份变化")
    # 有额外数据流时，原审批范围不足以涵盖所有内容。
    streams = c.create_string_buffer(65536)
    if not K.GetFileInformationByHandleEx(handle, 7, streams, len(streams)):
        # NTFS 无命名流的目录没有默认数据流，查询返回 ERROR_HANDLE_EOF。
        if directory and c.get_last_error() == 38:
            return
        raise c.WinError(c.get_last_error())
    if directory:
        if int.from_bytes(streams.raw[4:8], "little"):
            raise PermissionError("目录附加数据流")
    elif (
        int.from_bytes(streams.raw[:4], "little")
        or c.wstring_at(c.addressof(streams) + 24, 7) != "::$DATA"
    ):
        raise PermissionError("存在未审批的附加数据流")
