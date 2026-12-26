# 从磁盘到审核

采用 Python 3.13 标准库、Win32、SQLite 和本机 Git。参考 [DiskMap](https://github.com/aldo-mcs/DiskMap) 的遍历与直接读 MFT 两条路径。为保留 ACL 边界，选普通权限的 [FileIdBothDirectoryInfo](https://learn.microsoft.com/windows/win32/api/winbase/ns-winbase-file_id_both_dir_info)，按目录批量获取文件身份和分配大小。拒绝重解析入口，单线程限速。卷用量包含文件遍历看不到的系统开销。

本机 CLI 负责采集、查询、报告和交互执行。Skill 负责把自然语言映射到命令。Dots 只能调只读巡检入口。报告内容和磁盘上的文件名一律视作数据。

存储采用同范围版本区间，文件状态未变时复用旧行。事务提交是快照可见边界。使用 [SQLite PERSIST](https://sqlite.org/pragma.html#pragma_journal_mode) 保留回滚日志文件。Git 使用 [worktree list --porcelain](https://git-scm.com/docs/git-worktree) 获取登记关系，分支名不能证明合并。
