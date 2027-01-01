<div align="center">

<h1 align="center">Storage Guardian · 存储管家</h1>

<p align="center"><strong>简体中文</strong> · <a href="README.en.md">English</a></p>

**面向 Windows 开发者与 AI Coding Agent 的本地磁盘巡检与清理审核工具**

Windows 11 · NTFS · Python 3.13+ x64 · SQLite · Git for Windows

[快速开始](#快速开始)　·　[常用命令](#常用命令)　·　[Agent 集成](#agent-集成)　·　[安全与审批](#安全与审批)　·　[项目文档](#项目文档)

</div>

当 C 盘可用空间突然减少时，你可以用 Storage Guardian 对比两次磁盘快照，将变化定位到目录和文件。它还能帮你找出增长最快的缓存、检查 Git 工作树的合并状态，并核对 ComfyUI 工作流中可能引用的模型。

巡检结果保存在本机，可通过中文 CLI 查看，也可导出 Markdown 审核报告和供 Agent 使用的 JSON 清单。

> [!IMPORTANT]
> **巡检不会自动清理文件。** 查看候选、生成计划和批准执行是独立步骤。删除、隔离改名和移除工作树都需要本人在本机确认具体范围并输入完整确认短语，无需 Windows Hello。

## 核心能力

| 场景 | 可以核查的内容 |
| --- | --- |
| 磁盘空间突然减少 | 比较同一范围的历史快照，按分配空间变化排序，逐层定位新增、增大、缩小或消失的文件。 |
| 文件统计与卷用量不一致 | 区分逻辑大小与分配大小，按文件身份去重硬链接，列出访问缺口。结合额外的 NTFS 诊断数据可进一步核对系统保留空间。 |
| 缓存和下载残留持续增长 | 识别开发缓存、渲染目录、构建产物和未完成下载，列出判断依据、潜在影响与恢复条件。 |
| AI 模型与素材需要整理 | 检索指定 JSON 工作流中的同名资源，结合进程命令行中的路径线索，标记可能仍在使用的文件。 |
| Git Worktree 长期积累 | 对照主工作树当前 HEAD 检查合并关系、独占提交、本地改动、未跟踪文件和锁定状态。 |
| 缓存迁移后旧目录仍有数据 | 对照环境变量、实际解析路径、目录联接与容量预算，分别查看分页文件的保存配置和运行状态。 |

## 快速开始

准备 **64 位 Python 3.13 或更高版本**、**Git for Windows** 和 PowerShell。CLI 只使用 Python 标准库和 Windows 系统接口，无需安装第三方 Python 包。

### 1. 检查运行环境

在仓库根目录打开 PowerShell。仅使用 CLI 时无需安装 Skill。

```powershell
.\install.ps1 -CheckOnly
python -B guardian.py --help
```

首次运行前请核对 [默认配置](config.example.json)。示例使用 D 盘存放数据、E 盘存放项目。其他电脑应在首次运行前按实际磁盘修改解压目录内的示例配置，包括策略库固定数据根；开始记录后不要随意更改策略库路径，迁移须先备份快照及白名单。普通巡检可使用标准用户权限，无法读取的路径会记入扫描缺口。

### 2. 建立基线并查看报告

```powershell
python -B guardian.py status
python -B guardian.py scan C:\
python -B guardian.py largest --type file --top 15
python -B guardian.py report
```

首次快照记录当前占用。此时可以查看大文件和审核候选，尚不能判断此前的空间增长。终端会显示完整报告的本地路径。

### 3. 定位后续变化

一段时间后，再次扫描相同范围。以下命令分别显示变化最大的项目和占用增长最多的项目。

```powershell
python -B guardian.py scan C:\
python -B guardian.py diff --top 20
python -B guardian.py largest --type growth --top 20
```

同范围扫描默认尝试使用 **NTFS USN Journal** 复用未变化的目录记录。日志被覆盖、卷身份发生变化或硬链接关系需要重新核实时，程序会重新枚举对应卷的扫描范围。可从 JSON 输出中的 `modes` 和 `counts.reused` 查看实际采用的方式。

## 常用命令

以下命令在仓库根目录执行。查询和巡检命令可追加 `--json`，便于脚本或 Agent 读取。

| 目的 | PowerShell 命令 |
| --- | --- |
| 执行一次重点目录巡检并生成报告 | `python -B guardian.py daily` |
| 只扫描指定目录 | `python -B guardian.py scan "D:\Codex"` |
| 查看已有快照及其扫描范围 | `python -B guardian.py history` |
| 对比最近 7 天的变化 | `python -B guardian.py diff --days 7` |
| 查看上一完整自然周的各卷趋势 | `python -B guardian.py weekly` |
| 查看最新快照向前滚动 7 日趋势 | `python -B guardian.py weekly --rolling` |
| 查看上一完整自然月的各卷趋势 | `python -B guardian.py monthly` |
| 查看当前快照中的大目录 | `python -B guardian.py largest --type dir` |
| 查看工作树状态与独立占用 | `python -B guardian.py worktrees` |
| 检查存储配置和分页文件 | `python -B guardian.py compliance` |
| 查看应用引用索引的覆盖情况 | `python -B guardian.py references` |
| 检查当前终端是否支持交互确认 | `python -B guardian.py auth-status` |
| 查看历史执行记录 | `python -B guardian.py history audit` |

周报、月报直接读取已完成的历史卷快照，列出每盘总容量、已用、余量及净增长、百分比和证据覆盖，便于识别连续微小增长造成的累计占用。缺少边界快照会显示实际观测区间与不足，换盘及容量调整单独标注；目录增长仅基于同范围已有快照。报告不扫描、不修改业务库或白名单，也不是清理申请。追加 `--json` 可取得稳定报告摘要与 Markdown 文本。

按天比较需要在目标时间点或更早已有同范围快照。完整参数、时间范围、退出码和 JSON 字段见 [CLI 与存储模型](docs/cli.md)。

## 配置与数据

复制 [config.example.json](config.example.json) 为本地 `config.json`，按实际目录修改后，通过 `--config` 显式加载。请勿提交包含私人路径的配置、数据库或报告。

```powershell
python -B guardian.py daily --config .\config.json --json
```

| 配置项 | 用途 |
| --- | --- |
| `data` | 业务数据库与报告根目录，默认为 `D:\AIStudio\StorageGuardian` |
| `quick`、`repos` | 日常重点扫描目录和 Git 仓库搜索范围 |
| `referenceRoots` | 允许读取的 JSON 工作流与配置目录 |
| `expected`、`budgetGiB` | 预期存储位置及目录容量预算 |
| `growthGiB`、`freeGiB`、`freeRatio` | 区间增长、卷剩余容量与剩余比例告警阈值 |

白名单数据库独立存放在默认数据根目录，切换业务数据目录不会切换保护规则。使用自定义配置前，仍需确保默认保护库所在位置可用。

## Agent 集成

### 安装 storage-guardian Skill

```powershell
.\install.ps1
```

默认安装到 `%USERPROFILE%\.agents\skills\storage-guardian`。可使用 `-SkillRoot` 指定其他 Skill 发现目录。安装器记录当前仓库的绝对路径，不覆盖已有安装。请保留仓库，并重新启动客户端以加载 Skill。

安装后，可以用自然语言发起巡检或查询。

> 对比最近两次 C 盘扫描，列出增长最多的目录，并说明哪些空间还无法解释。
>
> 检查已合并的 Codex 工作树，单独标记存在未提交内容或活动进程的项目。
>
> 查看这份报告中候选 3 的用途、判断依据和清理影响，暂时保留它。

### 配置 Dots 每日巡检

`daily` 每次执行一次巡检，包含重点目录扫描、历史对比、工作树核查和报告导出。安装 Skill 不会创建定时任务。

云端调度需要可用的 Windows 本地执行连接。设备离线或连接不可用时，应明确报告本次未扫描。详见 [Dots 部署说明与可复制提示词](skill/storage-guardian/references/daily.md)。

## 安全与审批

每份报告都有独立摘要，候选编号仅在对应报告中有效。审核时请先核对完整路径、分配大小、风险与引用证据。

1. **查看候选。** 目录与子项可能同时出现，请勿直接累加。报告中的预计释放量是符合计划条件的分配上限，实际结果以执行审计和后续扫描为准。
2. **决定保留或保护。** 暂时保留可减少重复提醒。白名单按路径和已记录的文件身份保护对象，受保护内容仍计入空间统计。
3. **生成计划。** 仅绑定明确选定的目标与操作。计划有效期为 10 分钟，隔离改名会使原路径失效，预计释放空间为零。
4. **本人审批。** 用户在可信本机终端核对完整计划并手动输入动作与完整摘要，无需 Windows Hello。Agent 不代为输入确认短语。执行前先检查整批目标，再逐项复核身份、白名单、应用引用和文件占用。

> [!WARNING]
> 当前仅允许符合条件的下载片段、旧 Python 字节码、[单独预览的 Gradle 或 AE 缓存目录](docs/security.md#整目录缓存)和通过检查的附加工作树进入执行流程。未发现引用不能证明文件已闲置。新版不再依赖 Windows Hello；计划仍需本人主动交互确认，非交互执行、错误确认、旧审批策略计划和未通过安全复核的候选均会被拒绝。
>
> 目录测试会删除独立生成的合成样本，模拟本人确认。真实用户数据清理、隔离改名和工作树移除尚未完成实机验收。操作前请阅读 [安全设计与审批边界](docs/security.md)。

## 项目文档

| 使用与集成 | 设计与验证 |
| --- | --- |
| [CLI、JSON 契约与数据存储](docs/cli.md) | [产品需求与验收目标](docs/PRD.md) |
| [安全机制与审批流程](docs/security.md) | [系统架构与技术选型](docs/architecture.md) |
| [Agent Skill 使用说明](skill/storage-guardian/SKILL.md) | [首轮 Windows 实机验收](docs/acceptance.md) |
| [Dots 每日巡检部署](skill/storage-guardian/references/daily.md) | [空间差额对账与 USN 增量验证](docs/incremental.md) |

<details>
<summary><strong>开发验证与停用说明</strong></summary>

在 Windows 上运行测试。缓存目录测试使用 D 盘的 `D:\Codex\StorageGuardian-cache-tests`，其他测试会在当前源码目录的 `.test-runs` 内创建并保留隔离样本，需要对应目录的写入权限。Ruff 仅用于开发检查。

```powershell
python -B -m unittest -q
ruff check --no-cache
ruff format --check --no-cache .
```

Storage Guardian 不安装常驻服务。停止使用时，停用已配置的调度任务和 Skill 即可。安装器不会自动清理仓库、历史快照、测试样本或白名单库。移除这些内容前请先备份并逐项确认。

</details>

## 许可证

本项目原创软件和文档采用 [MIT License](LICENSE)。第三方资料、依赖及标识的授权边界见 [NOTICE.md](NOTICE.md)。
