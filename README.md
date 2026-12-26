# Storage Guardian · 存储管家

Windows 本机磁盘巡检工具。先记录空间变化，再按证据审核每个候选。无需管理员权限启动，无法读取的范围会单列。

**Python 3.13+ x64 · Git for Windows · NTFS · 无第三方运行依赖**

## 第一次使用

在项目根打开 PowerShell。以下命令只做检查、扫描和报告生成，不清理文件。

```powershell
.\install.ps1 -CheckOnly
python -B guardian.py status
python -B guardian.py scan C:\
python -B guardian.py report
```

首次扫描建立基线。之后再扫相同范围，用 `diff` 追踪变化。日常推荐 `python -B guardian.py daily`，范围由 [示例配置](config.example.json) 中的 quick 决定。报告保存在 `D:\AIStudio\StorageGuardian\reports`。报告中的目录和子项会重叠，请看报告估计上限，勿直接相加。

| 想知道什么 | 在 python -B guardian.py 后追加 |
| --- | --- |
| 最近一次扫描与卷余量 | status |
| 哪些文件最大 | largest --type file --top 15 |
| 一周前至今的变化 | diff --days 7 |
| 目录下有哪些大文件 | largest --type file --under "D:\\Codex" |
| 哪些工作树已合并 | worktrees |
| 缓存与分页配置是否生效 | compliance |
| 档案是否完好 | check |

## 把审核交给 Agent

运行 `.\install.ps1` 将 Skill 安装到用户的 `.agents\skills\storage-guardian`。可通过 `-SkillRoot` 指定其他发现目录。脚本记录当前仓库的绝对路径，保留仓库并重启客户端。已存在的安装不会被覆盖。使用 [Dots 每日提示词与部署步骤](skill/storage-guardian/references/daily.md) 在有本地连接的私有工作区配置调度。

普通扫描不会创建批准。**请本人在可信本机终端核对计划。** Agent、云端和脚本不应获得交互审批权限。当前执行范围仅限满足条件的下载片段、旧 Python 字节码、经完整复核的附加工作树。高价值文件和普通目录只做分析。真实破坏性路径尚未验收。

## 增量与审批

默认对同范围快照使用 NTFS USN 日志。运行 `python -B guardian.py references` 查看流程索引覆盖，`python -B guardian.py auth-status` 检查本人认证设备。认证不可用时保留只读巡检，禁止执行清理和撤销白名单。参阅[差额对账、增量实现和实机验证](docs/incremental.md)。

## 文档

[PRD](docs/PRD.md) · [架构与选型](docs/architecture.md) · [存储和 CLI](docs/cli.md) · [安全与审批](docs/security.md) · [实机验收](docs/acceptance.md) · [Skill](skill/storage-guardian/SKILL.md)

## 验证与卸载

运行 `python -B -m unittest -q`。样本保留在 `D:\Codex\StorageGuardian\tests`，权限不足时测试会失败。开发检查可使用 Ruff。

停用 Dots 任务和 Skill 即可停止使用，没有常驻服务。先备份数据。移除 Skill、仓库、测试目录、快照或白名单库都需要逐项授权，安装器不执行卸载或自动清理。
