"""非特权 USN 读取与完整遍历比对。"""

import json
from pathlib import Path
import struct
import time
import unittest
from journal import decode
from store import CONFIG, connect, scan, directories, unpack


class JournalTests(unittest.TestCase):
    """验证日志解析与 Windows 真实目录变更。"""

    def test_decode(self):
        """检查游标推进、父身份收集与损坏输入。"""
        data = struct.pack("<qIHHQQqqI20x", 128, 64, 2, 0, 3, 8, 1, 1, 1)
        ids = set()
        self.assertEqual(128, decode(data, 11, ids))
        self.assertEqual({"11:3", "11:8"}, ids)
        with self.assertRaises(ValueError):
            decode(data[:-1], 11, ids)

    def test_live(self):
        """新增和原地追加后，增量结果与强制重读一致。"""
        root = Path(__file__).resolve().parent / ".test-runs" / str(time.time_ns())
        (root / "nested").mkdir(parents=True)
        (root / "other").mkdir()
        p = root / "nested" / "sample"
        p.write_bytes(b"first")
        cfg = json.loads(CONFIG.read_text())
        cfg["data"] = str(root / ".test-data")
        db = connect(":memory:")
        self.addCleanup(db.close)
        scan(db, cfg, [root])
        with p.open("ab") as stream:
            stream.write(b"next")
        (p.parent / "extra").touch()
        inc = scan(db, cfg, [root])
        full = scan(db, cfg | {"usn": False}, [root])
        self.assertEqual(inc["roots"], full["roots"])
        self.assertEqual(inc["roots"][str(root)][0], 9)
        self.assertEqual(
            [sorted(unpack(r)) for r in directories(db, inc)],
            [sorted(unpack(r)) for r in directories(db, full)],
        )
