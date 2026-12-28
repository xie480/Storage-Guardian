"""目录清理回归，仅操作 D 盘独立合成目录和内存库。"""

import _winapi
import gzip
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import actions
from cache_tree import AE, GRADLE, preview, valid_child
from protection import Protection, add
from store import connect, event, events

TEST_BASE = Path(r"D:\Codex\StorageGuardian-cache-tests")


class CacheTests(unittest.TestCase):
    """使用真实 NTFS 句柄和模拟确认验证计划边界，保留失败现场。"""

    def setUp(self):
        """独立创建样本、进程快照和两份空库。"""
        TEST_BASE.mkdir(parents=True, exist_ok=True)
        self.base = Path(tempfile.mkdtemp(dir=TEST_BASE))
        self.root = self.base / "Adobe" / "After Effects" / "Disk Cache"
        self.file = self.root / "ab" / ("a" * 32 + ".aecache")
        self.file.parent.mkdir(parents=True)
        self.file.write_bytes(b"x" * 8192)
        self.cfg = {"rules": {}}
        self.db = connect(":memory:")
        self.policy = connect(":memory:")
        self.addCleanup(self.db.close)
        self.addCleanup(self.policy.close)
        self.ps = self.enterContext(
            patch(
                "references.powershell", return_value=[dict(Name="System", ProcessId=4)]
            )
        )
        self.enterContext(patch("actions.consent"))

    def report(self):
        """返回当前合成样本报告，包含真实身份和全部内容摘要。"""
        with self.db:
            return preview(self.db, self.cfg, Protection(self.policy), str(self.root))

    def prepare(self, report=None, action="delete"):
        """按指定报告和动作创建单项计划并返回摘要。"""
        report = report or self.report()
        with self.db:
            return actions.plan(
                self.db,
                self.cfg,
                Protection(self.policy),
                action,
                report["report"],
                [1],
            )["plan"]

    def execute(self, digest):
        """只对本测试在内存库生成的合成计划调用执行层，返回审计行。"""
        self.assertTrue(self.root.is_relative_to(self.base))
        return actions.apply(self.db, self.policy, self.cfg, digest)[0]

    def test_real_delete(self):
        """真实删除多层合成缓存并检查消费与逐项审计。"""
        report = self.report()
        row = report["items"][0]
        self.assertEqual(
            [str(self.root), str(self.file.parent), str(self.file)],
            [i["path"] for i in row["cacheTree"]],
        )
        self.assertEqual("8.00 KB", row["logicalSize"])
        digest = self.prepare(report)
        self.assertNotIn("error", self.execute(digest))
        self.assertFalse(self.root.exists())
        self.assertEqual(6, len(list(events(self.db, "cache-step"))))
        with self.assertRaisesRegex(PermissionError, "重放"):
            self.execute(digest)

    def test_adobe_named_caches(self):
        """真实命名的 ICV/LCV 合成缓存可预览，旧格式继续被识别。"""
        uuid = "ab000000-1111-2222-3333-444444444444"
        icv = self.file.parent / f"{uuid}.ADBE ICV.F123456.{'A' * 12}.aecache"
        lcv = self.file.parent / f"{uuid}.ADBE LCV.F123456.{'A+' * 46}.aecache"
        for path in (icv, lcv):
            path.write_bytes(b"synthetic cache")
        files = {
            Path(item["path"]).name
            for item in self.report()["items"][0]["cacheTree"]
            if not item["directory"]
        }
        self.assertEqual({self.file.name, icv.name, lcv.name}, files)

    def test_adobe_name_rejections(self):
        """未知类型、长度、分片、后缀及 Gradle 路径仍不放行。"""
        uuid = "ab000000-1111-2222-3333-444444444444"
        names = (
            f"{uuid}.ADBE ICV.F123456.{'A' * 11}.aecache",
            f"{uuid}.ADBE LCV.F123456.{'A' * 12}.aecache",
            f"{uuid}.ADBE XYZ.F123456.{'A' * 12}.aecache",
            f"{uuid}.ADBE ICV.F123456.{'A' * 12}.aep",
            f"{uuid}.ADBE ICV.F123456.{'A' * 12}.aecache.bak",
            f"{uuid}.ADBE ICV.F123456.{'A' * 12}.aecache:private",
            f"{uuid}.ADBE ICV.invalid.{'A' * 12}.aecache",
            "anything.aecache",
        )
        for name in names:
            with self.subTest(name=name):
                self.assertFalse(valid_child(AE, self.file.parent / name, False))
        good = f"{uuid}.ADBE ICV.F123456.{'A' * 12}.aecache"
        self.assertFalse(valid_child(AE, self.root / "ff" / good, False))
        self.assertFalse(valid_child(AE, self.root / good, False))
        self.assertFalse(valid_child(GRADLE, self.file.parent / good, False))
        wrong = self.root / "ff" / good
        wrong.parent.mkdir()
        wrong.write_bytes(b"not a supported cache location")
        with self.assertRaises(PermissionError):
            self.report()

    def test_directory_index_shrinks_on_real_delete(self):
        """大量真实 NTFS 子目录移除后，根目录索引收缩不影响已授权删除。"""
        for number in range(193):
            bucket = self.root / f"{number:02x}"
            if bucket == self.file.parent:
                continue
            bucket.mkdir()
            (bucket / (f"{number:032x}" + ".aecache")).write_bytes(b"cache")
        report = self.report()
        root_before = report["items"][0]["cacheTree"][0]
        self.assertGreater(root_before["logical"], 0, "需要实际占用索引的 NTFS 目录")
        result = self.execute(self.prepare(report))
        self.assertNotIn("error", result)
        self.assertFalse(self.root.exists())
        self.assertEqual(
            2 * len(report["items"][0]["cacheTree"]),
            len(list(events(self.db, "cache-step"))),
        )

    def test_gradle(self):
        """真实删除符合构建缓存格式的合成 gzip 文件。"""
        self.root = self.base / ".gradle" / "caches" / "build-cache-1"
        self.root.mkdir(parents=True)
        (self.root / ("a" * 32)).write_bytes(gzip.compress(b"sample"))
        self.assertNotIn("error", self.execute(self.prepare()))
        self.assertFalse(self.root.exists())

    def test_protect(self):
        """计划后新增精确保护时，同级文件也完整保留。"""
        sibling = self.file.with_name("b" * 32 + ".aecache")
        sibling.write_bytes(b"other")
        digest = self.prepare()
        with self.policy:
            add(self.policy, str(self.file), "exact", "保留")
        self.assertIn("白名单", self.execute(digest)["error"])
        self.assertTrue(sibling.exists())
        with self.assertRaises(PermissionError):
            self.report()

    def test_content(self):
        """长度及时间还原后仍能根据摘要识别改写。"""
        digest = self.prepare()
        st = self.file.stat()
        self.file.write_bytes(b"y" * st.st_size)
        os.utime(self.file, ns=(st.st_atime_ns, st.st_mtime_ns))
        self.assertIn("变化", self.execute(digest)["error"])

    def test_add(self):
        """新增缓存也超出授权，禁止扩大范围。"""
        digest = self.prepare()
        (self.root / ("f" * 32 + ".aecache")).write_bytes(b"new")
        self.assertIn("error", self.execute(digest))
        self.assertTrue(self.file.exists())

    def test_lock(self):
        """普通读取占用阻止操作。"""
        digest = self.prepare()
        with self.file.open("rb"):
            self.assertIn("error", self.execute(digest))

    def test_hardlink(self):
        """缓存文件在树外有第二路径时拒绝。"""
        os.link(self.file, self.base / "other")
        with self.assertRaises(PermissionError):
            self.report()

    def test_junction(self):
        """链接到树外的目录绝不遍历。"""
        target = self.base / "outside"
        target.mkdir()
        _winapi.CreateJunction(str(target), str(self.root / "cc"))
        with self.assertRaises((ValueError, OSError)):
            self.report()

    def test_directory_stream(self):
        """拒绝目录上的额外数据流。"""
        with open(str(self.root) + ":extra", "xb") as stream:
            stream.write(b"private")
        with self.assertRaises(PermissionError):
            self.report()

    def test_mixed(self):
        """遇到项目文件拒绝整棵树。"""
        (self.root / "project.aep").touch()
        with self.assertRaises(PermissionError):
            self.report()

    def test_empty(self):
        """空目录没有可验证的缓存内容。"""
        self.root = self.base / "Adobe" / "After Effects" / "24.0" / "Disk Cache"
        self.root.mkdir(parents=True)
        with self.assertRaises(PermissionError):
            self.report()

    def test_running(self):
        """没有命令行路径的应用进程也会拦截。"""
        digest = self.prepare()
        self.ps.return_value = [dict(Name="AfterFX.exe", ProcessId=10)]
        self.assertIn("运行", self.execute(digest)["error"])

    def test_keep(self):
        """计划后保留以及试图隔离目录都不能执行。"""
        report = self.report()
        with self.assertRaises(PermissionError):
            self.prepare(report, "isolate")
        digest = self.prepare(report)
        with self.db:
            event(self.db, "keep", report["items"][0]["token"])
        with self.assertRaises(PermissionError):
            self.execute(digest)

    def test_interrupted(self):
        """第一项完成后第二项失败，记录未决路径并禁止重放。"""
        digest = self.prepare()
        original = actions.operate

        def fail_directory(handle, item, action):
            """对文件透传真实句柄操作，遇到目录注入错误。"""
            if item["directory"]:
                raise OSError("模拟故障")
            original(handle, item, action)

        with patch("actions.operate", side_effect=fail_directory):
            self.assertIn("模拟故障", self.execute(digest)["error"])
        self.assertTrue(self.root.exists())
        self.assertFalse(self.file.exists())
        self.assertEqual(
            "待核对", list(events(self.db, "cache-step"))[-1]["data"]["status"]
        )
        with self.assertRaises(PermissionError):
            self.execute(digest)

    def test_expiry(self):
        """过期计划不会进入操作或写入批准。"""
        digest = self.prepare()
        with (
            patch("actions.time.time", return_value=float("inf")),
            self.assertRaisesRegex(PermissionError, "过期"),
        ):
            self.execute(digest)
        self.assertFalse(list(events(self.db, "approved")))
        self.assertTrue(self.file.exists())

    def test_changed_identity(self):
        """替换为内容及时间相同的新文件也必须拒绝。"""
        digest = self.prepare()
        st = self.file.stat()
        parent = self.file.parent.stat()
        old = self.base / "original"
        self.file.rename(old)
        self.file.write_bytes(old.read_bytes())
        os.utime(self.file, ns=(st.st_atime_ns, st.st_mtime_ns))
        os.utime(self.file.parent, ns=(parent.st_atime_ns, parent.st_mtime_ns))
        self.assertIn("error", self.execute(digest))
        self.assertTrue(self.file.exists())

    def test_late_arrival(self):
        """删除期间新建的项目文件必须保留，目录非空时停止。"""
        digest = self.prepare()
        original = actions.operate
        project = self.file.parent / "work.aep"

        def inject(handle, item, action):
            """在首次句柄操作后注入未审批文件，返回原操作结果。"""
            original(handle, item, action)
            project.write_bytes(b"new project")

        with patch("actions.operate", side_effect=inject):
            self.assertIn("error", self.execute(digest))
        self.assertEqual(project.read_bytes(), b"new project")
        self.assertTrue(self.root.exists())

    def test_ancestor_link(self):
        """从联接祖先进入有效缓存根也拒绝。"""
        alias = self.base / "alias"
        target = self.base / "outside"
        target.mkdir()
        (self.base / "Adobe").rename(target / "Adobe")
        _winapi.CreateJunction(str(target), str(alias))
        self.root = alias / "Adobe" / "After Effects" / "Disk Cache"
        with self.assertRaises((ValueError, OSError)):
            self.report()

    def test_incomplete_process_query(self):
        """空进程快照与查询错误都不提供候选。"""
        for result in ([], {"error": "denied"}):
            self.ps.return_value = result
            with self.assertRaises(PermissionError):
                self.report()

    def test_wrong_root(self):
        """通用同名目录不能套用 AE 规则。"""
        target = self.base / "Disk Cache"
        self.root.rename(target)
        self.root = target
        with self.assertRaises(PermissionError):
            self.report()

    def test_process_path(self):
        """其他进程命令行引用子项也必须拦截。"""
        self.ps.return_value = [
            dict(Name="tool.exe", ProcessId=1, CommandLine=str(self.file))
        ]
        with self.assertRaises(PermissionError):
            self.report()
