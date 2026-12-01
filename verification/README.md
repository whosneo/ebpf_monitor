# 真机验证证据

本目录只放真机验证案例与运行证据，不放产品代码。

- 案例：`cases/<name>.case.md`，写清前置（内核/硬件/BCC/binary/symbols/配置）、命令、预期与证据文件名。
- 证据：`evidence/<case>/<date>/`，至少包含 `manifest.json`（git SHA、`uname -a`、BCC 版本、config hash、命令输出、CSV 样本、日志摘要）。
- 环境不可用返回 3 并记录原因；不得把 Kylin 的 unit 结果或“未运行”写成真机通过。
- `tools/ops doctor` 与 `tools/ops smoke` 是入口；案例只引用它们，不复制实现。

Kylin 的 `~/ebpf` 保留历史真机证据：`logs/`（真实加载/采集日志）、`analysis/reports/`（三台服务器 2025-11-05～07 报告）、`temp/nic_latency_spike/`（NIC spike 脚本与样例）。同步脚本排除这些目录，不覆盖、不删除。
