"""一次性管理员只读核对，仅记录基线拒绝目录下的文件索引、分配长度和来源序号。"""

import ctypes as c
import json
from pathlib import Path
import struct
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from disk import DIRECTORY, REPARSE, chain, entries, opened

ROOT = Path("D:/AIStudio/StorageGuardian")


def allow_metadata():
    """启用当前已提升诊断进程的备份读取权限，进程退出即失效。"""
    adv = c.WinDLL("advapi32", use_last_error=True)
    token = c.c_void_p()
    if not adv.OpenProcessToken(c.c_void_p(-1), 0x28, c.byref(token)):
        raise c.WinError(c.get_last_error())
    try:
        luid = c.c_longlong()
        if not adv.LookupPrivilegeValueW(None, "SeBackupPrivilege", c.byref(luid)):
            raise c.WinError(c.get_last_error())
        data = struct.pack("<IqI", 1, luid.value, 2)
        c.set_last_error(0)
        if (
            not adv.AdjustTokenPrivileges(token, False, data, 0, None, None)
            or c.get_last_error()
        ):
            raise c.WinError(c.get_last_error())
    finally:
        c.windll.kernel32.CloseHandle(token)


def collect(p, index, stream, errors):
    """按已授权根枚举文件身份，跳过所有重解析点。"""
    try:
        with opened(p) as handle:
            for name, attrs, fid, _, size, *_ in entries(handle, 0):
                if attrs & REPARSE:
                    continue
                if attrs & DIRECTORY:
                    collect(p / name, index, stream, errors)
                else:
                    stream.write(
                        struct.pack("<IQQ", index, int(fid.split(":")[1]), size)
                    )
    except (OSError, ValueError) as error:
        errors.append([index, str(error)])


def audit():
    """读取已生成的缺口清单，只向新文件写入本次证据。"""
    paths = json.loads((ROOT / "restricted-roots-1.json").read_text(encoding="utf8"))
    allow_metadata()
    errors = []
    base = ROOT / ("restricted-" + str(time.time_ns()))
    with base.with_suffix(".bin").open("xb") as stream:
        for index, raw in enumerate(paths):
            p = Path(raw)
            if (
                p.anchor != "C:\\"
                or len(p.parts) < 2
                or ".." in p.parts
                or ":" in raw[2:]
            ):
                raise ValueError("超出 C 盘范围")
            try:
                with chain(p.parent):
                    collect(p, index, stream, errors)
            except (OSError, ValueError) as error:
                errors.append([index, str(error)])
    with base.with_suffix(".json").open("x", encoding="utf8") as stream:
        json.dump(dict(paths=paths, errors=errors), stream)


if __name__ == "__main__":
    audit()
