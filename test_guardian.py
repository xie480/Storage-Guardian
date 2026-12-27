"""Windows 实盘只增样本、内存 SQLite 与模拟执行回归测试。"""

import _winapi
import io
import json
import os
import sqlite3
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from actions import APPROVAL_POLICY, apply, available, consent, guard_file, plan, selected
from analysis_core import BLOCK, alerts, baseline, classify, records
from disk import key, local
from environment import inspect_tree
from guardian import main
from protection import Protection, add
from review import duplicate_groups, fetch, review
from store import CONFIG, connect, event, events, scan, snapshot

ROOT = Path(__file__).resolve().parent / ".test-runs" / str(time.time_ns())


class GuardianTests(unittest.TestCase):
    """集成测试模块，所有破坏性调用均拦截，不回收样本。"""

    def setUp(self):
        """为每例建立独立目录、片段文件及双库。"""
        self.root = ROOT / self._testMethodName
        self.root.mkdir(parents=True)
        self.file = self.root / "download.part"
        self.file.write_bytes(b"x" * 8192)
        self.db = connect(":memory:")
        self.policy = connect(":memory:")
        self.addCleanup(self.policy.close)
        self.addCleanup(self.db.close)
        self.cfg = json.loads(CONFIG.read_text())
        self.cfg["data"] = str(ROOT / "test-data")
        self.cfg["pauseMs"] = 0
        self.cfg["reviewExclude"] = []
        self.cfg["referenceRoots"] = []
        processes = patch("references.powershell", return_value=[])
        processes.start()
        self.addCleanup(processes.stop)
        self.snap = scan(self.db, self.cfg, [self.root])
        self.report = review(
            self.db, self.cfg, Protection(self.policy), self.snap, None
        )
        self.row = self.report["items"][0]
        self.db.commit()

    def make_plan(self):
        """为唯一测试片段创建计划，绝不调用真实清理。"""
        with self.db:
            return plan(
                self.db,
                self.cfg,
                Protection(self.policy),
                "delete",
                self.report["report"],
                [1],
            )

    def test_baseline(self):
        """首扫与重复采集不产生伪增长。"""
        self.assertIsNone(self.row["delta"])
        second = scan(self.db, self.cfg, [self.root])
        self.assertEqual(self.snap, baseline(self.db, second))
        self.assertTrue(
            all(r["delta"] == 0 for r in records(self.db, self.snap, second))
        )
        self.assertEqual(2, snapshot(self.db)["id"])

    def test_diff(self):
        """实测新增及增长，反向读取验证缩小与消失。"""
        with self.file.open("ab") as stream:
            stream.write(b"x" * 8192)
        (self.root / "new.txt").touch()
        now = scan(self.db, self.cfg, [self.root])
        self.assertEqual(
            {r["change"] for r in records(self.db, self.snap, now)}, {"增大", "新增"}
        )
        self.assertEqual(
            {r["change"] for r in records(self.db, now, self.snap)}, {"缩小", "消失"}
        )

    def test_incomplete(self):
        """权限失败与目录缺失必须可追踪。"""
        with patch("store.entries", side_effect=PermissionError("denied")):
            failed = scan(self.db, self.cfg, [self.root])
        self.assertTrue(failed["issues"])
        self.assertTrue(scan(self.db, self.cfg, [self.root / "missing"])["issues"])

    def test_rollback(self):
        """超时与取消都只保留完整版本。"""
        with self.assertRaises(TimeoutError):
            scan(self.db, self.cfg, [self.root], 1e-12)
        with (
            patch("store.entries", side_effect=KeyboardInterrupt),
            self.assertRaises(KeyboardInterrupt),
        ):
            scan(self.db, self.cfg, [self.root])
        self.assertEqual(1, snapshot(self.db)["id"])
        self.assertEqual("ok", self.db.execute("pragma integrity_check").fetchone()[0])

    def test_share(self):
        """硬链接不重复计量且不能绕过保护。"""
        alias = self.root / "alias.part"
        os.link(self.file, alias)
        snap = scan(self.db, self.cfg, [self.root])
        self.assertEqual(1, snap["counts"]["links"])
        add(self.policy, str(alias), "exact", "保护")
        self.assertFalse(
            review(self.db, self.cfg, Protection(self.policy), snap, None)["items"]
        )

    def test_junction(self):
        """真实外部联接和模拟循环重解析项均不得下钻。"""
        target = self.root.parent / "outside"
        target.mkdir()
        _winapi.CreateJunction(str(target), str(self.root / "link"))
        self.assertTrue(scan(self.db, self.cfg, [self.root])["issues"])
        with patch("store.entries", return_value=[["cycle", 1040, "1:1", 0, 0]]):
            self.assertEqual(1, len(scan(self.db, self.cfg, [self.root])["issues"]))

    def test_boundary(self):
        """拒绝 UNC 和 ADS，路径大小写与兄弟目录边界正确。"""
        for path in [r"\\server\share\file", str(self.file) + ":abc"]:
            with self.assertRaises(ValueError):
                local(path)
        add(self.policy, str(self.root), "tree", "保留")
        policy = Protection(self.policy)
        self.assertTrue(policy.matches(str(self.file).upper(), "new"))
        self.assertFalse(policy.matches(str(self.root) + "-extra", "new"))

    def test_rule_history(self):
        """撤销是追加事件，不会批准操作。"""
        number = add(self.policy, str(self.root / "*.part"), "pattern", "下载")
        self.assertTrue(Protection(self.policy).matches(str(self.file), key(self.file)))
        event(self.policy, "unprotect", number)
        self.assertFalse(Protection(self.policy).rules)
        self.assertFalse(list(events(self.db, "approved")))

    def test_stale_plan(self):
        """计划过期、保留、伪造摘要与选择歧义均拒绝。"""
        obj = self.make_plan()
        with self.assertRaises(PermissionError):
            available(self.db, obj | {"expires": 0})
        with self.assertRaises(ValueError):
            fetch(self.db, "plan", "fake")
        for ids in [[], [0], [1, 1], [2]]:
            with self.assertRaises(ValueError):
                selected(self.report, ids)
        event(self.db, "keep", self.row["token"])
        with self.assertRaises(PermissionError):
            available(self.db, obj)

    def test_recheck(self):
        """模拟批准后新增白名单，必须在调用执行原语前拦截。"""
        obj = self.make_plan()

        def protect_after_consent(*_):
            """模拟独立会话在审批返回前已提交规则。"""
            with self.policy:
                add(self.policy, str(self.file), "exact", "保护")

        with (
            patch("actions.consent", side_effect=protect_after_consent),
            patch("actions.operate") as op,
        ):
            result = apply(self.db, self.policy, self.cfg, obj["plan"])
            self.assertIn("白名单", result[0]["error"])
            op.assert_not_called()

    def test_stream(self):
        """附加私有数据流不在计划范围内。"""
        with open(str(self.file) + ":note", "xb") as stream:
            stream.write(b"private")
        with self.assertRaises(PermissionError):
            self.make_plan()

    def test_interactive(self):
        """非交互审批永远拒绝。"""
        obj = self.make_plan()
        with (
            patch("sys.stdin.isatty", return_value=False),
            self.assertRaises(PermissionError),
        ):
            apply(self.db, self.policy, self.cfg, obj["plan"])

    def test_interactive_typed_approval(self):
        """无 Windows Hello 也能由本人在终端按计划确认；执行仍被 Mock。"""
        obj = self.make_plan()
        with (
            patch("sys.stdin.isatty", return_value=True),
            patch("sys.stdout.isatty", return_value=True),
            patch("builtins.input", return_value="delete " + obj["plan"]) as ask,
            patch("actions.operate") as operation,
        ):
            apply(self.db, self.policy, self.cfg, obj["plan"])
            self.assertIn(obj["plan"], ask.call_args.args[0])
            operation.assert_called_once()
        self.assertEqual(APPROVAL_POLICY, list(events(self.db, "approved"))[-1]["data"]["method"])

    def test_interactive_rejected_or_cancelled(self):
        """错误摘要、EOF 和中断都不能批准或执行。"""
        obj = self.make_plan()
        for result in ("delete wrong", EOFError(), KeyboardInterrupt()):
            with (
                patch("sys.stdin.isatty", return_value=True),
                patch("sys.stdout.isatty", return_value=True),
                patch("builtins.input", side_effect=result if isinstance(result, BaseException) else None,
                      return_value=result),
                patch("actions.operate") as op,
                self.assertRaises(PermissionError),
            ):
                apply(self.db, self.policy, self.cfg, obj["plan"])
            op.assert_not_called()
        self.assertFalse(list(events(self.db, "approved")))
        self.assertEqual(3, len(list(events(self.db, "denied"))))

    def test_redirected_output(self):
        """只有输入输出均为交互终端，才允许出现确认提示。"""
        with (
            patch("sys.stdin.isatty", return_value=True),
            patch("sys.stdout.isatty", return_value=False),
            patch("builtins.input") as ask,
            self.assertRaises(PermissionError),
        ):
            consent("unprotect", {"rule": 1})
        ask.assert_not_called()

    def test_old_approval_policy(self):
        """切换策略后旧计划失效，必须重新生成并确认。"""
        obj = self.make_plan()
        obj.pop("approvalPolicy")
        with self.assertRaises(PermissionError):
            available(self.db, obj)

    def test_auth_status_no_device(self):
        """只报告当前终端交互能力，JSON 查询不触发确认。"""
        stream = io.StringIO()
        with redirect_stdout(stream), patch("sys.stdin.isatty", return_value=False), patch("builtins.input") as ask:
            self.assertEqual(0, main(["auth-status", "--json"]))
        data = json.loads(stream.getvalue())["data"]
        self.assertFalse(data["windowsHelloRequired"])
        self.assertFalse(data["available"])
        self.assertEqual(APPROVAL_POLICY, data["method"])
        ask.assert_not_called()

    def test_replay(self):
        """模拟执行后不可重放。"""
        obj = self.make_plan()
        with patch("actions.consent"), patch("actions.operate") as op:
            apply(self.db, self.policy, self.cfg, obj["plan"])
            op.assert_called_once()
            with self.assertRaises(PermissionError):
                apply(self.db, self.policy, self.cfg, obj["plan"])

    def test_file_contract(self):
        """父目录、身份、大小、引用异常不可处理。"""
        for change in [
            {"count": 1},
            {"identity": "wrong"},
            {"logical": 0},
            {"eligible": False},
        ]:
            with self.assertRaises(PermissionError):
                guard_file(
                    self.file, self.row | change, Protection(self.policy), self.cfg
                )
        with self.file.open("rb"), self.assertRaises(OSError):
            self.make_plan()

    def test_changed_reference(self):
        """旧字节码缺失对应源文件时阻止执行。"""
        folder = self.root / "__pycache__"
        folder.mkdir()
        p = folder / "lost.cpython-313.pyc"
        p.write_bytes(b"data")
        meta = p.stat()
        row = self.row | dict(
            identity=key(p),
            logical=4,
            mtime=int(meta.st_mtime),
            attrs=meta.st_file_attributes,
        )
        with self.assertRaisesRegex(PermissionError, "源文件"):
            guard_file(p, row, Protection(self.policy), self.cfg)

    def test_new_reference(self):
        """审批等待期间出现工作流引用，执行必须失败。"""
        folder = self.root / "workflows"
        folder.mkdir()
        self.cfg["referenceRoots"] = [str(folder)]
        obj = self.make_plan()
        (folder / "current.json").write_text(json.dumps({"model": self.file.name}))
        with patch("actions.consent"), patch("actions.operate") as operation:
            result = apply(self.db, self.policy, self.cfg, obj["plan"])
            self.assertIn("引用", result[0]["error"])
            operation.assert_not_called()

    def test_batch_revalidation(self):
        """最后一项在计划后变化，第一项也不得执行。"""
        second = self.root / "another.part"
        second.write_bytes(b"x" * 4096)
        now = scan(self.db, self.cfg, [self.root])
        with self.db:
            report = review(self.db, self.cfg, Protection(self.policy), now, self.snap)
            obj = plan(
                self.db,
                self.cfg,
                Protection(self.policy),
                "delete",
                report["report"],
                [1, 2],
            )
        with second.open("ab") as stream:
            stream.write(b"changed")
        with patch("actions.consent"), patch("actions.operate") as operation:
            result = apply(self.db, self.policy, self.cfg, obj["plan"])
            self.assertEqual(2, len(result))
            self.assertTrue(all("预检" in entry["status"] for entry in result))
            operation.assert_not_called()

    def test_changed_config(self):
        """换用其他保护配置不可消费现有计划。"""
        obj = self.make_plan()
        with patch("actions.consent") as confirm, self.assertRaises(PermissionError):
            apply(
                self.db, self.policy, self.cfg | {"reviewExclude": ["X"]}, obj["plan"]
            )
        confirm.assert_not_called()

    def test_duplicate(self):
        """只把内容一致且独立的文件归为重复组。"""
        copy = self.root / "copy"
        copy.write_bytes(self.file.read_bytes())
        self.assertEqual(1, len(duplicate_groups([self.file, copy])))

    def test_git(self):
        """模拟不同拓扑及活动证据，确认只有合并干净树可继续。"""
        for dirty, exclusive, active, expected in [
            ("", 0, False, "已合并"),
            ("?? x", 0, False, "有本地"),
            ("", 1, False, "未合并"),
            ("", 0, True, "锁定"),
        ]:
            with patch(
                "environment.git",
                side_effect=["a", "b", "topic", dirty, str(exclusive), "a", "1"],
            ):
                result = inspect_tree(self.root.parent, self.root, active, [], set())
                self.assertTrue(result["state"].startswith(expected))

    def test_partial_failure(self):
        """多目标执行发生失败后跳过下一项，逐项留痕。"""
        for name in ("second.part", "third.part"):
            (self.root / name).write_bytes(b"y" * 4096)
        now = scan(self.db, self.cfg, [self.root])
        with self.db:
            report = review(self.db, self.cfg, Protection(self.policy), now, self.snap)
            obj = plan(
                self.db,
                self.cfg,
                Protection(self.policy),
                "isolate",
                report["report"],
                [1, 2, 3],
            )
        with (
            patch("actions.consent"),
            patch("actions.operate", side_effect=[None, OSError("busy")]) as op,
        ):
            result = apply(self.db, self.policy, self.cfg, obj["plan"])
        self.assertEqual(2, op.call_count)
        self.assertEqual("前项失败，跳过", result[-1]["status"])
        self.assertEqual(3, len(list(events(self.db, "audit"))))

    def test_transaction_lock(self):
        """两个连接争用写锁，失败后可恢复，迁移版本可读。"""
        path = self.root / "test.db"
        a, b = connect(path), connect(path)
        b.execute("pragma busy_timeout=1")
        with a:
            a.execute("begin immediate")
            with self.assertRaises(sqlite3.OperationalError):
                b.execute("begin immediate")
        with b:
            event(b, "ok", True)
        self.assertEqual(1, b.execute("pragma user_version").fetchone()[0])
        a.close()
        b.close()

    def test_rules(self):
        """验证保护优先、普通文档不自动授权、低余量告警。"""
        for path in [r"C:\Windows\foo.part", r"C:\.codex\memories\x", r"C:\a\.env"]:
            self.assertEqual(BLOCK, classify(path, self.cfg)[0])
        self.assertEqual("未知", classify("notes.docx", self.cfg)[0])
        self.assertTrue(list(alerts(self.cfg | {"freeRatio": 1}, self.snap, None)))

    def test_json(self):
        """JSON 拒绝自动审批并保留版本字段。"""
        stream = io.StringIO()
        config = self.root / "fixture-config.json"
        config.write_text(json.dumps(self.cfg), encoding="utf8")
        with (
            redirect_stdout(stream),
            patch("guardian.CONFIG", config),
            patch("guardian.connect", return_value=self.db),
            patch.object(Path, "mkdir"),
        ):
            self.assertEqual(3, main(["apply", "fake", "--json"]))
        self.assertEqual(1, json.loads(stream.getvalue())["version"])
