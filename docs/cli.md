# 命令与存储模型

以下示例省略 `python -B guardian.py`。含空格的路径用引号。以 `--config 路径` 传入 UTF-8 JSON，顶层键覆盖示例配置。只使用可信、普通本地目录。data 控制业务库和导出位置，保护库固定使用安装默认根，避免切换配置丢失保护。个人配置请命名为 config.json 并留在本机。

## 采集与查询

- `scan --all` 扫描已挂载固定盘符。`scan C:\ D:\Codex` 可指定多个不重叠的根。无参数或 --quick 使用 quick。`--timeout 1800` 按秒设置协作超时，Ctrl+C 取消。系统调用阻塞时须等待返回。单线程每 128 个目录暂停 pauseMs，进度输出至 stderr。
- `history` 列出快照，`history --scan 1` 查看所有缺口。history 后可用 review、keep、plan、approved、audit 查事件。只有 approved 而无 audit 时视为未决，不得重试执行。
- `diff --old 2 --scan 3` 比较同范围快照。用 `--days 1` 或 `--days 7` 找截止点之前最近基线。`--since 2026-12-01 --until 2026-12-20T23:59:59` 使用本地时间，结束点选不晚于该时间的最近扫描。基线不足时报错。消失指不再可见，不能证明已删除。目录变化受缺口和硬链接归属影响。
- `largest --type dir|file|growth`、`diff` 可结合 --under、--top。diff 按变化绝对值排序。growth 取正增长。diagnose 和 candidates 提供全量证据。已知类型目录、长期未修改文件通常从 32 MiB 起筛选，largeMiB 控制大文件。规则键使用 Windows 路径通配符，值是类别。growthGiB 按真实两次观测的区间触发，每日巡检时近似每日增长。
- `report --scan 1 --with-git` 新建或复用同摘要的 Markdown、JSON 和 .items.json。默认返回前 20 项，完整文件不截断。可通过 `--compare 文件1 文件2` 仅对明确指定的文件读取内容比对 SHA-256。daily 自动扫描重点范围、比较上一次同范围记录、枚举关联树、导出报告。Git 是生成报告当时的实时状态。
- `detail 3 --report H` 与 `keep 3 5 --report H` 使用完整报告摘要 H。保留匹配路径、身份、大小、修改时间及分类。记录一直有效至指纹变化。保护和审批见[安全设计](security.md)。

## 周报与月报

- `weekly`：上一完整自然周（本地周一 00:00 至下周一，不含结束时刻）。`monthly`：上一完整自然月（本地月初至下月初）。`weekly --rolling`：以截止前最新真实快照为终点，向前滚动 7 个日历日。
- `--until 2027-01-04T20:00:00` 指定报告截至时间（默认本地现在），可复算过去周期。自然周期基线为周期起点前最近成功快照，期末为周期内最后成功快照；滚动基线为起点或之前最近快照，终点为截止前最新成功快照。缺少更早基线时，只有至少两次周期内真实观测才用第一条与最后一条做不足覆盖的局部比较；不按天外推。两端都在边界 24 小时内且每天均有记录，才标记日常观测覆盖。滚动窗口计含两端日期，实际间隔 7 天时可能覆盖 8 个日历日期。
- 每次扫描已有 `volumes`，不限定目录扫描范围。新增卷 GUID 和可用卷序列号字段用于检出同盘符换盘；旧快照缺身份只作有条件比较，容量变更独立标记，不计净增长；无法观测、新增/缺失盘符不猜测。百分比为已用差相对基线已用（基线为零时未知），使用率百分点为两端已用/总容量之差。
- 同一范围的已观测扫描根可以说明分配空间实际增减；另用不同时间的同范围根数据时列出独立的目录基线和覆盖缺口，不把局部增减解释为整个磁盘变化或自动清理依据。
- 默认直接输出中文 Markdown；`--json` 返回 `reportId`（确定性摘要）、`kind/start/end/endInclusive`、`baseline/endpoint/attributionBaseline`（编号和真实时间）、`coverage/observedDays/expectedDays/intervalDays/fallbackBaseline`、`disks`（字节容量、差值、百分比、身份、状态及归因证据）、`markdownText`。同周期和同一快照输入重跑摘要相同，报告自身不写入数据库、无需策略库、不触发额外扫描；适合调度端按摘要去重。原始结构化值为字节，展示统一 KB/MB/GB。报告不是审批、清理计划或候选清单。

## 预览一个缓存目录

`preview-cache "D:\示例\Adobe\After Effects\24.0\Disk Cache" --json` 只读取指定目录并保存审核报告。先核对 `items[0].impact` 和 `cacheTree` 中的全部路径、大小与摘要。`size` 表示分配空间，`logicalSize` 表示逻辑长度，原始字节字段仍保留。

使用返回的完整摘要 H 执行 `detail 1 --report H`。决定保留时用 `keep 1 --report H`。明确选择永久删除后才用 `plan 1 --report H --action delete`。生成计划不会删除内容。本人确认和中断处理见[整目录缓存](security.md#整目录缓存)。

## JSON 契约 v1

追加 --json，stdout 为单个 JSON 对象。成功返回 `{"version":1,"ok":true,"data":...}`，参数或运行错误返回 `{"version":1,"ok":false,"error":{"type":"...","message":"..."}}`。apply 仅限交互终端，不支持 JSON 输入或自动确认。退出码 0 表示命令完成，2 表示参数、数据或执行错误，3 表示权限或审批拒绝，4 表示审计中存在失败，130 表示中断。成功仍需检查 issues、error 与 unknown 状态。

| data | 主要字段 |
|---|---|
|scan|id 为整数，previous 为整数或 null，stamp 为 Unix 秒，roots 映射到逻辑字节、分配字节和去重文件数三元组，issues 为数量，gap 为卷差额|
|diff、largest|scan、previous、items 和 volumeDelta。delta 为有符号分配变化，未知为 null，logicalDelta 为文件逻辑变化|
|report、daily|report 为 64 位十六进制摘要，items 为候选数组，count 含保留项，retained 为保留数，estimate 为分配上限，markdown 为绝对路径，worktrees 为实时附加树状态|
|候选|id 从 1 起且仅在该报告有效，path、identity、category、impact、risk、evidence、recovery、mtime、allocated、eligible、estimate、kept。count 存在表示目录|
|plan|plan 为摘要，items 为绑定范围，action 为操作，expires 为 Unix 秒|

## 持久化

guardian.db 的 scans 保存范围、采集时间、卷、USN 游标和缺口。dirs 主键为 scope、path、first，版本有效期为 [first,last)，last 为空表示当前。目录条目与硬链接别名压缩保存，旧版文件列表仍可读。events 追加审核、决定、计划与审计。policy.db 单独追加保护、身份观察与撤销事件。

默认按卷尝试 USN 增量。modes 给出实际模式，counts.reused 为免重读条目的目录数。配置 usn 为 false 可强制重新枚举。首次运行、游标过期、日志换代、硬链接变动或不支持的记录会重新枚举该卷范围。仍逐目录验证访问权与身份。USN 不能保证捕获尚未提交的写入。详见[补充验收](incremental.md)。

`references 路径...` 检查配置目录中的 JSON 引用及进程命令行线索。`auth-status` 仅报告当前调用是否为交互终端（`method`、`interactive`、`available`、`windowsHelloRequired=false`），不调用 Windows Hello；非交互 JSON 查询不代表用户的独立终端不可用，也不阻止准备计划。`history denied` 查询未完成交互确认的计划。旧审批策略的计划需要重新生成。

空库按 user_version 从 0 初始化至 1，拒绝未来版本。SQLite 写事务串行，锁等待 10 秒。中断后重开由回滚日志恢复，重新扫描，不续跑中断的删除。`check` 应返回两个 ok。`backup` 创建带时间戳的新目录并逐库在线备份，跨库非原子，建议暂停巡检和审批后进行。恢复前核验两库和最新保护事件。禁止直接用旧备份覆盖现有数据。报告和历史不自动淘汰。
