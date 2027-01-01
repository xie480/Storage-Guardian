"""Read-only weekly and monthly volume reports from committed observations."""

import hashlib
import json
import sqlite3
from datetime import datetime, timedelta
from pathlib import Path, PureWindowsPath

from review import readable_size


def read_database(path):
    """Do not create a database, migrate schema, or refresh policy evidence."""
    db = sqlite3.connect(
        Path(path).resolve().as_uri() + "?mode=ro", uri=True, timeout=10
    )
    db.row_factory = sqlite3.Row
    db.execute("pragma query_only=on")
    db.execute("begin")  # consistent read snapshot across report queries
    return db


def _time(stamp):
    return datetime.fromtimestamp(stamp).isoformat(timespec="seconds")


def observation(row):
    item = json.loads(row["result"])
    return dict(id=row["id"], stamp=row["stamp"], data=item)


def _choose(db, sql, args):
    row = db.execute(sql, args).fetchone()
    return observation(row) if row else None


def _valid_volume(v):
    return (
        isinstance(v, dict)
        and all(type(v.get(k)) is int and v[k] >= 0 for k in ("total", "used", "free"))
        and v["total"] > 0
        and v["used"] + v["free"] == v["total"]
    )


def _identity(snapshot, drive):
    volume = snapshot.get("volumes", {}).get(drive, {})
    journal = snapshot.get("journal", {}).get(drive, {})
    return volume.get("volumeId"), volume.get(
        "volumeSerial", journal.get("volume")
    ) or None


def _root_deltas(old, current, drive):
    """Only same-scope roots with valid observations and no overlapping gaps.
    Attribution is partial: no filesystem access, no double counting children.
    """
    if old.get("scope") != current.get("scope"):
        return [], "扫描目录范围不同，不能归因"

    def gaps(root, snapshot):
        r = PureWindowsPath(root)
        nested = 0
        for issue in snapshot.get("issues", []):
            if not isinstance(issue, list) or not issue:
                return None
            problem = PureWindowsPath(issue[0])
            if problem == r or problem in r.parents:
                return None
            if r in problem.parents:
                nested += 1
        return nested

    roots = []
    for root, size in current.get("roots", {}).items():
        prior = old.get("roots", {}).get(root)
        if PureWindowsPath(root).anchor.casefold() != drive.casefold() or not prior:
            continue
        old_gaps, new_gaps = gaps(root, old), gaps(root, current)
        if old_gaps is None or new_gaps is None:
            continue
        if len(prior) < 2 or len(size) < 2:
            continue
        if type(prior[1]) is not int or type(size[1]) is not int:
            continue
        roots.append(
            dict(
                path=root,
                allocatedBefore=prior[1],
                allocatedAfter=size[1],
                allocatedDelta=size[1] - prior[1],
                issuesBefore=old_gaps,
                issuesAfter=new_gaps,
            )
        )
    roots.sort(key=lambda x: (-abs(x["allocatedDelta"]), x["path"]))
    return (
        roots,
        "仅同范围的已观测重点扫描根；有子目录缺口时差值不完整，分配量变化不等于整个卷归因",
    )


def _volume_row(drive, old, current):
    a = old.get("volumes", {}).get(drive)
    b = current.get("volumes", {}).get(drive)
    before = {k: a[k] for k in ("total", "used", "free")} if _valid_volume(a) else None
    after = {k: b[k] for k in ("total", "used", "free")} if _valid_volume(b) else None
    row = dict(
        drive=drive,
        before=before,
        after=after,
        status="",
        identity="unknown",
        usedDelta=None,
        freeDelta=None,
        capacityDelta=None,
        usedChangePercent=None,
        utilizationChangePoints=None,
        netGrowth=None,
        attribution=[],
        note="",
    )
    if before is None or after is None:
        row["status"] = (
            "added"
            if a is None and after
            else "missing"
            if b is None and before
            else "unavailable"
        )
        row["note"] = {
            "added": "基线未记录此盘",
            "missing": "本期未记录此盘",
            "unavailable": "至少一端的卷测量不可用",
        }[row["status"]]
        return row
    aid, aserial = _identity(old, drive)
    bid, bserial = _identity(current, drive)
    if (aid and bid and aid != bid) or (
        aserial is not None and bserial is not None and aserial != bserial
    ):
        row.update(
            status="replaced",
            identity="different",
            note="盘符对应卷身份已变化，不合并计算增长",
        )
        return row
    verified = bool(
        aid
        and bid
        and aid == bid
        or aserial is not None
        and bserial is not None
        and aserial == bserial
    )
    row["identity"] = "matched" if verified else "unknown"
    row["capacityDelta"] = after["total"] - before["total"]
    row["usedDelta"] = after["used"] - before["used"]
    row["freeDelta"] = after["free"] - before["free"]
    row["usedChangePercent"] = (
        round(row["usedDelta"] * 100 / before["used"], 2) if before["used"] else None
    )
    row["utilizationChangePoints"] = round(
        100 * (after["used"] / after["total"] - before["used"] / before["total"]), 2
    )
    if row["capacityDelta"]:
        row.update(
            status="capacity_changed",
            note="卷容量发生变化；仅列两端真实观测差值，不归入长期净增长",
        )
        return row
    row["status"] = "comparable" if verified else "conditional"
    row["netGrowth"] = row["usedDelta"]
    roots, note = _root_deltas(old, current, drive)
    row["attribution"] = roots
    row["note"] = (
        "" if verified else "历史卷身份未验证，盘符及容量一致；差值仅作趋势参考。"
    ) + note
    return row


def _period(kind, now, endpoint=None):
    if kind == "rolling7":
        stop = (
            datetime.fromtimestamp(endpoint["stamp"])
            if endpoint
            else now.replace(hour=0, minute=0, second=0, microsecond=0)
        )
        return stop - timedelta(days=7), stop, True
    if kind == "week":
        stop = now.replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(
            days=now.weekday()
        )
        return stop - timedelta(days=7), stop, False
    stop = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    return (stop - timedelta(days=1)).replace(day=1), stop, False


def report(db, kind, as_of=None):
    """Week/month means the last completed natural period. Rolling uses latest
    actual snapshot and seven local calendar days. Missing boundaries are partial, never estimated.
    """
    if kind not in ("week", "month", "rolling7"):
        raise ValueError("未知报告周期")
    now = datetime.fromtimestamp(as_of.timestamp()) if as_of else datetime.now()
    select = "select id,stamp,result from scans where result is not null and "
    latest = _choose(
        db, select + "stamp<=? order by stamp desc,id desc limit 1", (now.timestamp(),)
    )
    start, end, rolling = _period(kind, now, latest)
    begin, finish = start.timestamp(), end.timestamp()
    endpoint = (
        latest
        if rolling
        else _choose(
            db,
            select + "stamp>=? and stamp<? order by stamp desc,id desc limit 1",
            (begin, finish),
        )
    )
    baseline = (
        _choose(db, select + "stamp<=? order by stamp desc,id desc limit 1", (begin,))
        if rolling
        else _choose(
            db, select + "stamp<? order by stamp desc,id desc limit 1", (begin,)
        )
    )
    fallback = False
    if endpoint and not baseline:
        baseline = _choose(
            db,
            select + "stamp>=? and stamp<? order by stamp,id limit 1",
            (begin, endpoint["stamp"]),
        )
        fallback = bool(baseline)
    if endpoint and baseline and baseline["stamp"] >= endpoint["stamp"]:
        baseline = None
    observations = db.execute(
        "select stamp from scans where result is not null and stamp>=? and stamp "
        + ("<=" if rolling else "<")
        + " ? order by stamp",
        (begin, finish),
    ).fetchall()
    days = {datetime.fromtimestamp(x[0]).date() for x in observations}
    period_days = (end.date() - start.date()).days + (1 if rolling else 0)
    coverage = "insufficient"
    if baseline and endpoint:
        close_start = not fallback and 0 <= begin - baseline["stamp"] <= 86400
        close_end = 0 <= finish - endpoint["stamp"] <= 86400
        coverage = (
            "covered"
            if close_start and close_end and len(days) >= period_days
            else "partial"
        )
    result = dict(
        kind=kind,
        start=start.isoformat(),
        end=end.isoformat(),
        endInclusive=rolling,
        baseline=dict(id=baseline["id"], timestamp=_time(baseline["stamp"]))
        if baseline
        else None,
        endpoint=dict(id=endpoint["id"], timestamp=_time(endpoint["stamp"]))
        if endpoint
        else None,
        observedDays=len(days),
        expectedDays=period_days,
        coverage=coverage,
        intervalDays=round((endpoint["stamp"] - baseline["stamp"]) / 86400, 2)
        if baseline and endpoint
        else None,
        fallbackBaseline=fallback,
        disks=[],
    )
    attribution_base = None
    if endpoint and baseline:
        scope = endpoint["data"].get("scope")
        attribution_base = (
            baseline
            if baseline["data"].get("scope") == scope
            else _choose(
                db,
                select
                + "scope=? and stamp<=? and stamp<? order by stamp desc,id desc limit 1",
                (scope, begin, endpoint["stamp"]),
            )
        )
        if attribution_base is None:
            attribution_base = _choose(
                db,
                select + "scope=? and stamp>=? and stamp<? order by stamp,id limit 1",
                (scope, begin, endpoint["stamp"]),
            )
    result["attributionBaseline"] = (
        dict(id=attribution_base["id"], timestamp=_time(attribution_base["stamp"]))
        if attribution_base
        else None
    )
    if endpoint:
        old = baseline["data"] if baseline else {}
        current = endpoint["data"]
        drives = sorted(set(old.get("volumes", {})) | set(current.get("volumes", {})))
        for drive in drives:
            row = _volume_row(drive, old, current)
            if not baseline:
                row.update(status="no_baseline", note="缺少更早真实快照，不能计算变化")
            elif (
                attribution_base
                and attribution_base["id"] != baseline["id"]
                and row["status"] in ("comparable", "conditional")
            ):
                ar = _volume_row(drive, attribution_base["data"], current)
                if ar["status"] in ("comparable", "conditional"):
                    row["attribution"] = ar["attribution"]
                    row["note"] += "；另有独立的同范围目录观测，不能归因整段卷变化。"
            result["disks"].append(row)
    elif baseline:
        for drive in sorted(baseline["data"].get("volumes", {})):
            row = _volume_row(drive, baseline["data"], {})
            row.update(status="no_endpoint", note="目标周期内未采集到真实快照")
            result["disks"].append(row)
    # Evidence fingerprint, stable for repeated calls at the same period and observations.
    result["reportId"] = hashlib.sha256(
        json.dumps(
            result, sort_keys=True, ensure_ascii=False, separators=(",", ":")
        ).encode("utf8")
    ).hexdigest()
    result["markdownText"] = markdown(result)
    return result


def signed(value):
    if value is None:
        return "未知"
    return ("+" if value > 0 else "-" if value < 0 else "") + readable_size(abs(value))


def markdown(result):
    title = {"week": "自然周报", "month": "自然月报", "rolling7": "近7日滚动报告"}[
        result["kind"]
    ]
    coverage = {
        "covered": "日常观测覆盖",
        "partial": "覆盖不足，仅比较实际观测",
        "insufficient": "缺少基线或期末观测",
    }[result["coverage"]]

    def point(item):
        return f"#{item['id']} · {item['timestamp']}" if item else "缺失"

    lines = [
        f"# 磁盘{title}",
        f"周期：{result['start']} 至 {result['end']}"
        + ("（含终点）" if result["endInclusive"] else "（不含终点）"),
        f"覆盖：{coverage} · {result['observedDays']}/{result['expectedDays']} 个日历日有快照",
        f"基线：{point(result['baseline'])}；期末：{point(result['endpoint'])}。",
        "真实区间："
        + (
            str(result["intervalDays"]) + " 天"
            if result["intervalDays"] is not None
            else "未知"
        ),
        f"目录观测基线（同范围）：{point(result['attributionBaseline'])}；只说明实际目录观测区间。",
        "报告摘要：" + result["reportId"],
        "",
    ]
    lines.append(
        "| 磁盘 | 上次总 / 已用 / 空余 | 本次总 / 已用 / 空余 | 净增长 | 空余变化 | 已用变化% / 使用率百分点 | 状态 |"
    )
    lines.append("|---|---|---|---:|---:|---:|---|")

    def amount(v):
        return (
            "未知"
            if v is None
            else " / ".join(readable_size(v[k]) for k in ("total", "used", "free"))
        )

    def pct(v, unit):
        return "未知" if v is None else f"{v:+.2f}{unit}"

    labels = {
        "comparable": "身份一致",
        "conditional": "条件比较",
        "capacity_changed": "容量变更",
        "replaced": "卷更换",
        "added": "新增盘符",
        "missing": "缺失盘符",
        "unavailable": "测量不可用",
        "no_baseline": "缺少基线",
        "no_endpoint": "缺少期末快照",
    }
    for r in result["disks"]:
        lines.append(
            f"| {r['drive']} | {amount(r['before'])} | {amount(r['after'])} | {signed(r['netGrowth'])} | {signed(r['freeDelta'])} | {pct(r['usedChangePercent'], '%')} / {pct(r['utilizationChangePoints'], 'pp')} | {labels[r['status']]} |"
        )
    for r in result["disks"]:
        if r["capacityDelta"]:
            lines.append(
                f"\n- {r['drive']} 容量变化 {signed(r['capacityDelta'])}；两端已用差 {signed(r['usedDelta'])}。"
            )
        lines.append(f"\n- {r['drive']}：{r['note']}")
        for item in r["attribution"]:
            lines.append(
                f"  - 已观测重点根：{item['path']} · 分配空间 {signed(item['allocatedDelta'])}（子目录缺口 {item['issuesBefore']} → {item['issuesAfter']}）"
            )
    lines.append(
        "\n趋势报告仅基于既有快照，不是清理建议或审批。缺失观测、换盘、容量变化及未知卷身份不推算。"
    )
    return "\n".join(lines)
