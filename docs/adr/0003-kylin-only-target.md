# 0003: 目标环境固定为 Kylin V10 SP3

**状态**：接受

**日期**：2026-12-01

## 背景

监控工具只在 Kylin V10 SP3 交易服务器上运行；部署环境、内核、Python 与 BCC 均由该机型统一提供。

## 决策

1. 目标环境固定为 **Kylin V10 SP3 / Python 3.7.9 / 内核 4.19.90 / x86_64 / BCC**。
2. 代码只保留该环境的执行路径；运行时检查只验证 Kylin 目标前提：Linux、x86_64、内核 4.19、内核头文件、BCC、tracefs、kallsyms、权限与输出目录。
3. 新监控器只按 Kylin 4.19 的 kprobe/tracepoint/uprobe 能力实现；无法在该环境加载的写法不得合入。
4. 依赖与版本事实统一记录在 `docs/FACTS.md`。

## 结果

- 源码与测试按 Python 3.7 语法编写。
- `exec` / `shm` 使用 Kylin 4.19 的 `__x64_sys_*`、`ksys_*`、`do_shmat` 等符号。
- 真机验证只针对 Kylin 4.19；Kylin 单元测试不代表内核路径已验证。
