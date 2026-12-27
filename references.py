"""只在明确配置的 JSON 工作流及运行进程中查找引用，不保存正文或命令行。"""

import json
import os
from pathlib import Path
from disk import chain, local
from environment import powershell

MAX_JSON = 16 * 1024 * 1024


def strings(obj):
    """迭代嵌套工作流中的字符串值，避免持久化无关字段。"""
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, (list, dict)):
        for child in obj.values() if isinstance(obj, dict) else obj:
            yield from strings(child)


class References:
    """应用引用模块，缓存本次查询的来源文件名和进程证据。"""

    def __init__(self, cfg):
        """索引明确的 JSON 配置根，权限失败和非法 JSON 记作覆盖缺口。"""
        self.by_name = {}
        self.errors = []
        self.count = 0
        self.commands = []
        self.process_names = set()
        for raw in cfg.get("referenceRoots", []):
            root = local(raw)
            try:
                self.read(root)
            except (ValueError, OSError, RecursionError) as exc:
                self.errors.append(dict(path=str(root), error=type(exc).__name__))
        processes = powershell(
            "ConvertTo-Json -InputObject @(Get-CimInstance Win32_Process | Select-Object ProcessId,Name,CommandLine) -Compress"
        )
        if isinstance(processes, dict):
            self.errors.append(dict(error="进程查询失败"))
        else:
            for proc in processes:
                self.process_names.add(proc.get("Name", "").lower())
                cmd = proc.get("CommandLine")
                if cmd and proc["ProcessId"] != os.getpid():
                    self.commands.append(
                        (cmd.lower().replace("/", "\\"), proc["ProcessId"])
                    )

    def read(self, p):
        """遍历无重解析点的配置根，索引短路径和文件名，不读取模型文件。"""
        with chain(p):
            if p.is_dir():
                for child in p.iterdir():
                    if child.suffix.lower() == ".json" or child.is_dir():
                        self.read(child)
                return
            if p.suffix.lower() != ".json" or p.stat().st_size > MAX_JSON:
                raise ValueError("仅支持指定大小内的 JSON")
            try:
                obj = json.loads(p.read_text(encoding="utf-8-sig"))
            except (ValueError, OSError) as error:
                self.errors.append(dict(path=str(p), error=type(error).__name__))
                return
            self.count += 1
            for value in strings(obj):
                if len(value) <= 1024 and "." in value:
                    name = value.replace("/", "\\").rsplit("\\", 1)[-1].lower()
                    self.by_name.setdefault(name, set()).add(str(p))

    def find(self, path):
        """返回可能的同名资源和命令行绝对路径命中，未命中不能证明无引用。"""
        p = Path(path)
        return dict(
            workflows=sorted(self.by_name.get(p.name.lower(), ())),
            pids=[pid for command, pid in self.commands if str(p).lower() in command],
        )

    def require_clear(self, paths):
        """执行前遇到已知引用或配置缺口时拒绝。"""
        if self.errors:
            raise PermissionError("引用检查不完整")
        for path in paths:
            if any(self.find(path).values()):
                raise PermissionError(f"应用可能仍引用 {path}")


def inspect(cfg, paths):
    """输出按路径查到的引用和覆盖范围，不回传命令行。"""
    index = References(cfg)
    return dict(
        files=index.count,
        errors=index.errors,
        matchedNames=len(index.by_name),
        items=[dict(path=str(local(p)), **index.find(local(p))) for p in paths],
        limitation="同名仅为线索，无法证明未保存工程、后台服务或二进制项目无引用",
    )
