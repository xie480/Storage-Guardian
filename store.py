"""本地快照、目录版本及追加事件存储。"""

import ctypes as c
import json
import os
import sqlite3
import sys
import time
import zlib
from journal import prepare
from pathlib import Path

from disk import DIRECTORY, REPARSE, chain, entries, key, local, opened, volumes

CONFIG = Path(__file__).with_name("config.example.json")
GIB = 1 << 30
SCHEMA = """
CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY, scope TEXT, stamp REAL, result TEXT);
CREATE TABLE IF NOT EXISTS dirs(scope TEXT,path TEXT,first INTEGER,last INTEGER,
    identity TEXT,logical INTEGER,allocated INTEGER,files INTEGER,mtime INTEGER,body BLOB,
    PRIMARY KEY(scope,path,first)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY,stamp REAL,kind TEXT,data TEXT);
PRAGMA user_version=1;
"""


def encode(data):
    """返回稳定的 JSON 表示用于身份比较与存储。"""
    return json.dumps(data, sort_keys=True, separators=(",", ":"))


def connect(path):
    """打开数据库并迁移空库，拒绝未来版本。"""
    db = sqlite3.connect(path, timeout=10)
    db.row_factory = sqlite3.Row
    db.execute("pragma journal_mode=persist")
    db.execute("pragma temp_store=memory")
    db.execute("pragma cache_size=-16384")
    if db.execute("pragma user_version").fetchone()[0] > 1:
        raise ValueError("数据库版本过高")
    db.executescript(SCHEMA)
    return db


def event(db, kind, data):
    """在当前事务中追加事件，返回不可复用序号。"""
    return db.execute(
        "insert into events(stamp,kind,data) values(?,?,?)",
        (time.time(), kind, encode(data)),
    ).lastrowid


def events(db, kind=None):
    """按时间顺序迭代指定类别的完整事件。"""
    for row in db.execute(
        "select * from events where ? is null or kind=? order by id", (kind, kind)
    ):
        yield dict(row) | {"data": json.loads(row["data"])}


def snapshot(db, number=None):
    """取指定或最近成功快照，缺失时拒绝推测。"""
    row = db.execute(
        "select result from scans where id=coalesce(?,(select max(id) from scans))",
        (number,),
    ).fetchone()
    if not row:
        raise ValueError("没有对应快照")
    return json.loads(row[0])


def peak():
    """返回 Windows 当前进程峰值工作集字节数。"""
    data = (c.c_size_t * 12)()
    if c.windll.psapi.GetProcessMemoryInfo(c.c_void_p(-1), data, c.sizeof(data)):
        return data[1]


def scan(db, cfg, paths, timeout=0):
    """在单个写事务内采集不重叠根，取消或超时回滚。"""
    roots = sorted(set(map(local, paths)))
    if not roots or any(set(p.parents).intersection(roots) for p in roots):
        raise ValueError("请提供互不包含的扫描根")
    scope = encode(list(map(str, roots)))
    start = time.time()
    began = time.monotonic()
    issues = []
    counters = {"directories": 0, "links": 0}
    seen = set()
    visited = {}
    home = local(cfg["data"])

    def check():
        """按目录与大批次检查超时，抛出后自动回滚。"""
        if timeout and time.monotonic() - began >= timeout:
            raise TimeoutError("扫描超时")

    def walk(p, dev, expected=None):
        """递归返回去重后的逻辑、分配和文件数，记录缺口。"""
        check()
        totals = [0, 0, 0]
        if p == home:
            issues.append([str(p), "自身数据目录"])
            return totals
        try:
            with opened(p) as handle:
                identity = key(p)
                if identity in visited or (expected and identity != expected):
                    raise ValueError("目录身份变化或重复")
                modified = int(p.stat().st_mtime)
                changed = dirty.get(p.anchor)
                rows = None
                if expected and changed is not None and identity not in changed:
                    prior = db.execute(
                        """select body from dirs where scope=? and path=? and
                        identity=? and mtime=? and last is null""",
                        (scope, str(p), identity, modified),
                    ).fetchone()
                    if prior and prior[0]:
                        cache = json.loads(zlib.decompress(prior[0]))
                        if isinstance(cache, dict) and not any(
                            f[2] in changed for f in cache["rows"]
                        ):
                            rows = cache["rows"]
                            counters["reused"] += 1
                if rows is None:
                    rows = []
                    for row in entries(handle, dev):
                        rows.append(row)
                        if len(rows) % 4096 == 0:
                            check()
                visited[identity] = str(p)
                counters["directories"] += 1
                if counters["directories"] % 128 == 0:
                    time.sleep(cfg["pauseMs"] / 1000)
                if counters["directories"] % 20000 == 0:
                    print(counters, file=sys.stderr, flush=True)
                aliases = []
                for row in rows:
                    name, attrs, fid, size, alloc = row[:5]
                    if attrs & REPARSE:
                        issues.append([str(p / name), "跳过重解析点"])
                        continue
                    if attrs & DIRECTORY:
                        sub = walk(p / name, dev, fid)
                        totals = [a + b for a, b in zip(totals, sub)]
                        continue
                    # 同一卷只记一次分配，仍保留别名记录以供审核。
                    token = int(fid.split(":")[1])
                    if token in seen:
                        aliases.append(name)
                        counters["links"] += 1
                    else:
                        seen.add(token)
                        totals[0] += size
                        totals[1] += alloc
                        totals[2] += 1
                payload = zlib.compress(
                    encode(dict(rows=rows, aliases=aliases)).encode(), 1
                )
                values = (identity, *totals, modified, payload)
                old = db.execute(
                    """select identity,logical,allocated,files,mtime,body
                    from dirs where scope=? and path=? and last is null""",
                    (scope, str(p)),
                ).fetchone()
                if not old or tuple(old) != values:
                    if old:
                        db.execute(
                            "update dirs set last=? where scope=? and path=? and last is null",
                            (number, scope, str(p)),
                        )
                    db.execute(
                        "insert into dirs values(?,?,?,NULL,?,?,?,?,?,?)",
                        (scope, str(p), number, *values),
                    )
                return totals
        except (OSError, ValueError) as error:
            if isinstance(error, TimeoutError):
                raise
            issues.append([str(p), str(error)])
            return [0, 0, 0]

    with db:
        db.execute("begin immediate")
        previous = db.execute(
            "select max(id) from scans where scope=?", (scope,)
        ).fetchone()[0]
        number = db.execute(
            "insert into scans(scope,stamp) values(?,?)", (scope, start)
        ).lastrowid
        result = dict(
            id=number,
            scope=scope,
            stamp=start,
            previous=previous,
            roots={},
            issues=issues,
            counts=counters,
        )
        before = snapshot(db, previous) if previous and cfg.get("usn", True) else {}
        cursors, dirty, modes = prepare(roots, before, check)
        result.update(journal=cursors, modes=modes)
        counters["reused"] = 0
        last_dev = None
        for p in roots:
            try:
                with chain(p.parent):
                    dev = os.lstat(p).st_dev
                    if dev != last_dev:
                        seen.clear()
                        last_dev = dev
                    result["roots"][str(p)] = walk(p, dev)
            except OSError as error:
                if isinstance(error, TimeoutError):
                    raise
                issues.append([str(p), str(error)])
        # 缺失目录结束旧版本；差分时通过 issues 区分缺失与不可读。
        if previous:
            for path, fid in db.execute(
                "select path,identity from dirs where scope=? and last is null",
                (scope,),
            ):
                if visited.get(fid) != path:
                    db.execute(
                        "update dirs set last=? where scope=? and path=? and last is null",
                        (number, scope, path),
                    )
        result["volumes"] = volumes()
        result["gap"] = {
            p: result["volumes"][p]["used"] - totals[1]
            for p, totals in result["roots"].items()
            if "used" in result["volumes"].get(p, {})
        }
        result.update(seconds=time.monotonic() - began, peakBytes=peak())
        db.execute("update scans set result=? where id=?", (encode(result), number))
    return result


def directories(db, snap):
    """按路径顺序返回指定版本的有效目录。"""
    return db.execute(
        """select * from dirs where scope=? and first<=? and (last is null or last>?)
                         order by path""",
        (snap["scope"], snap["id"], snap["id"]),
    )


def unpack(row):
    """把压缩目录还原为文件名到元数据的映射。"""
    if not row or not row["body"]:
        return {}
    body = json.loads(zlib.decompress(row["body"]))
    if isinstance(body, list):
        return {f[0]: f for f in body}
    aliases = set(body["aliases"])
    files = {}
    for f in body["rows"]:
        if not f[1] & (DIRECTORY | REPARSE):
            if f[0] in aliases:
                f[4] = 0
            files[f[0]] = f
    return files
