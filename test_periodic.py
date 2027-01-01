"""Period report tests use only independent synthetic volume observations."""

import hashlib
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path

from periodic import report
from store import SCHEMA

MB = 1 << 20
GB = 1 << 30


def volume(used, total=GB, identity="volume-a"):
    result = dict(total=total, used=used, free=total - used)
    if identity is not None:
        result["volumeId"] = identity
    return result


def insert(db, day, volumes, *, scope="same", roots=None, issues=None):
    stamp = (
        datetime.fromisoformat(day + "T18:00:00").timestamp()
        if isinstance(day, str)
        else day.timestamp()
    )
    payload = dict(volumes=volumes, scope=scope, roots=roots or {}, issues=issues or [])
    return db.execute(
        "insert into scans(scope,stamp,result) values(?,?,?)",
        (scope, stamp, json.dumps(payload)),
    ).lastrowid


class PeriodReportTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        self.addCleanup(self.db.close)

    def test_week_slow_growth_accumulates(self):
        start = datetime(2026, 12, 27, 18)
        for i in range(8):
            insert(
                self.db,
                start + timedelta(days=i),
                {"C:\\": volume(100 * MB + i * 10 * MB)},
            )
        r = report(self.db, "week", datetime(2027, 1, 4, 20))
        self.assertEqual(r["coverage"], "covered")
        self.assertEqual(r["observedDays"], 7)
        self.assertEqual(r["intervalDays"], 7)
        self.assertEqual(r["disks"][0]["netGrowth"], 70 * MB)
        self.assertEqual(r["disks"][0]["freeDelta"], -70 * MB)
        self.assertEqual(r["disks"][0]["usedChangePercent"], 70)
        self.assertEqual(
            r["reportId"], report(self.db, "week", datetime(2027, 1, 5))["reportId"]
        )

    def test_month_previous_calendar_and_leap_year(self):
        start = datetime(2024, 1, 31, 18)
        for i in range(30):
            insert(
                self.db, start + timedelta(days=i), {"C:\\": volume(100 * MB + i * MB)}
            )
        r = report(self.db, "month", datetime(2024, 3, 1))
        self.assertEqual(r["start"], "2024-02-01T00:00:00")
        self.assertEqual(r["end"], "2024-03-01T00:00:00")
        self.assertEqual(r["coverage"], "covered")
        self.assertEqual(r["disks"][0]["netGrowth"], 29 * MB)

    def test_partial_and_no_baseline_or_endpoint(self):
        insert(self.db, "2026-12-26", {"C:\\": volume(100 * MB)})
        r = report(self.db, "week", datetime(2026, 12, 28))
        self.assertEqual(r["coverage"], "insufficient")
        self.assertIsNone(r["disks"][0]["netGrowth"])
        insert(self.db, "2026-12-27", {"C:\\": volume(110 * MB)})
        r = report(self.db, "week", datetime(2026, 12, 28))
        self.assertEqual(r["coverage"], "partial")
        self.assertTrue(r["fallbackBaseline"])
        self.assertEqual(r["intervalDays"], 1)
        self.assertEqual(r["disks"][0]["netGrowth"], 10 * MB)
        r = report(self.db, "week", datetime(2027, 1, 4))
        self.assertEqual(r["disks"][0]["status"], "no_endpoint")
        self.assertIsNone(r["disks"][0]["netGrowth"])

    def test_volume_identity_changes_and_capacity(self):
        a = {
            "C:\\": volume(10 * MB, identity="old"),
            "D:\\": volume(10 * MB),
            "E:\\": volume(20 * MB),
            "F:\\": volume(0, identity=None),
            "H:\\": volume(20 * MB),
        }
        b = {
            "C:\\": volume(20 * MB, identity="new"),
            "D:\\": volume(30 * MB, total=2 * GB),
            "F:\\": volume(10 * MB, identity=None),
            "G:\\": volume(100 * MB),
            "H:\\": {"error": "fixture"},
        }
        insert(self.db, "2026-12-27", a)
        insert(self.db, "2027-01-03", b)
        rows = {
            r["drive"]: r
            for r in report(self.db, "week", datetime(2027, 1, 4))["disks"]
        }
        self.assertEqual(rows["C:\\"]["status"], "replaced")
        self.assertIsNone(rows["C:\\"]["netGrowth"])
        self.assertEqual(rows["D:\\"]["status"], "capacity_changed")
        self.assertEqual(rows["D:\\"]["capacityDelta"], GB)
        self.assertIsNone(rows["D:\\"]["netGrowth"])
        self.assertEqual(rows["E:\\"]["status"], "missing")
        self.assertEqual(rows["G:\\"]["status"], "added")
        self.assertEqual(rows["H:\\"]["status"], "unavailable")
        self.assertEqual(rows["F:\\"]["status"], "conditional")
        self.assertIsNone(rows["F:\\"]["usedChangePercent"])
        self.assertEqual(rows["F:\\"]["netGrowth"], 10 * MB)

    def test_separate_directory_evidence_and_coverage_gaps(self):
        root = r"C:\fixture"
        insert(self.db, "2026-12-27", {"C:\\": volume(100 * MB)}, scope="other")
        aid = insert(
            self.db,
            "2026-12-30",
            {"C:\\": volume(130 * MB)},
            scope="daily",
            roots={root: [10 * MB, 10 * MB, 2]},
            issues=[[root + r"\child", "fixture"]],
        )
        insert(
            self.db,
            "2027-01-03",
            {"C:\\": volume(200 * MB)},
            scope="daily",
            roots={root: [50 * MB, 40 * MB, 2]},
            issues=[],
        )
        r = report(self.db, "week", datetime(2027, 1, 4))
        self.assertEqual(r["attributionBaseline"]["id"], aid)
        self.assertEqual(r["disks"][0]["netGrowth"], 100 * MB)
        evidence = r["disks"][0]["attribution"][0]
        self.assertEqual(evidence["allocatedDelta"], 30 * MB)
        self.assertEqual(evidence["issuesBefore"], 1)
        self.assertIn("不能归因整段", r["disks"][0]["note"])

    def test_rolling_and_readonly_cli(self):
        root = Path(__file__).parent / ".test-runs"
        root.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=root) as tmp:
            folder = Path(tmp)
            path = folder / "guardian.db"
            with sqlite3.connect(path) as db:
                db.executescript(SCHEMA)
                for i in range(8):
                    insert(
                        db,
                        datetime(2026, 12, 27, 18) + timedelta(days=i),
                        {"C:\\": volume(20 * MB + i * MB)},
                    )
            db.close()
            cfg = folder / "config.json"
            cfg.write_text(json.dumps({"data": str(folder)}), encoding="utf8")
            old = hashlib.sha256(path.read_bytes()).hexdigest()
            command = [
                sys.executable,
                "-B",
                str(Path(__file__).with_name("guardian.py")),
                "weekly",
                "--rolling",
                "--until",
                "2027-01-04",
                "--config",
                str(cfg),
                "--json",
            ]
            r = subprocess.run(
                command, capture_output=True, text=True, encoding="utf8", check=True
            )
            data = json.loads(r.stdout)["data"]
            self.assertEqual(data["intervalDays"], 7)
            self.assertEqual(data["disks"][0]["netGrowth"], 7 * MB)
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), old)
            self.assertFalse((folder / "policy.db").exists())
            self.assertEqual(
                data["reportId"],
                json.loads(
                    subprocess.run(
                        command,
                        capture_output=True,
                        text=True,
                        encoding="utf8",
                        check=True,
                    ).stdout
                )["data"]["reportId"],
            )


if __name__ == "__main__":
    unittest.main()
