# eBPF 系统监控工具

[![Python Version](https://img.shields.io/badge/python-3.7-blue)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/platform-Kylin%20V10-orange)](https://www.kylinos.cn/)
[![Kernel](https://img.shields.io/badge/kernel-4.19-blue)](https://www.kernel.org/)

基于 eBPF + BCC 的 eBPF 监控系统。当前支持 13 个 active 监控器（含 ufunc 用户态函数、nic 低延时网卡 for SWIFT-2200N：exec、open、bio、syscall、kfunc、interrupt、page_fault、context_switch、udp、shm、process_trade、nic、ufunc），另有 7 个 experimental 监控器；唯一事实表见 `docs/contracts/monitors.md`。以聚合统计模式为主，支持控制台/CSV 输出（PROMETHEUS_CONFIG 辅助；无内置 HTTP exporter）。

**nic（低延时网卡）**：代码已接入（通用 netdev/napi 统计，针对 SWIFT-2200N 的 driver 符号仍是占位），默认 `enabled: false`。没有 SWIFT-2200N 量化证据，不要当成硬件监控已可用。

## 当前真实状态

- **监控器**：见 `docs/contracts/monitors.md`（13 active + 7 experimental，含 ufunc、ProcessTargetManager、watchdog/CSV retention）。默认配置只启用 udp、process_trade（占位进程名）；无 PID 过滤的系统级探针默认关闭。nic / ufunc / shm 默认禁用。
- **输出**：控制台与 CSV。`PROMETHEUS_CONFIG` 只是声明式字段提取，没有 HTTP exporter，不监听 9200。`config/prometheus.yml` 仍把抓取目标写成 `host.docker.internal:9200`，按该文件启动 Prometheus 抓不到本程序。
- **架构**：依赖注入（ApplicationContext），监控器通过 @register_monitor 自动注册，声明式 CONFIG_SCHEMA + CSV/CONSOLE/PROMETHEUS_CONFIG。
- **硬约束**：目标环境固定为 Kylin V10 SP3 / Python 3.7.9 / 内核 4.19.90 / x86_64；使用 BCC + kprobe/tracepoint（ufunc 为 BCC uprobe）；不迁移 CO-RE。
- **分析工具**：`analyze_*` 现有 exec、bio、kfunc、open、syscall、interrupt、page_fault、nic。`monitor_types` 还列了 udp、process_trade、ufunc，但没有对应方法，`--type` 也不接受这三项。context_switch、shm 未登记。

## 快速开始

```bash
# 运行用系统 Python 3.7 与系统包 python3-bpfcc。不要 pip install bcc。
# 需 root 或 CAP_SYS_ADMIN。默认只启用 udp、process_trade，进程名是占位。
sudo python3 main.py

# 只跑已接入配置的监控器。nic 可以显式加载，但 driver 符号仍是占位。
sudo python3 main.py -m udp,process_trade

# 后台守护；PID 文件 temp/monitor.pid
sudo python3 main.py -d
sudo python3 main.py --daemon-status
sudo python3 main.py --daemon-stop
```

配置见 `config/monitor_config.yaml`；交易机减负可用 `config/monitor_config.trading_server.yaml`（各监控器 enabled、interval、过滤参数等）。

`config/grafana/` 与 `config/alert_rules.yml` 是样例，没有对应的指标端点。说明见 docs/USER_GUIDE.md。

## 文档

- **当前状态与短期目标**：docs/ROADMAP.md
- **监控器契约**：docs/contracts/monitors.md（注册名/C/map/配置/测试/analyzer 的唯一事实表）
- **环境与依赖事实**：docs/FACTS.md（Python/BCC/内核/依赖版本的唯一入口）
- **错误与健康契约**：docs/contracts/errors.md
- **决策记录**：docs/adr/0001-documentation-strategy-and-core-constraints.md
- **用户指南**：docs/USER_GUIDE.md
- **架构**：docs/ARCHITECTURE.md
- **设计（稳定性/多进程/ufunc）**：docs/design/trading-server-stability-and-process-targeting.md
- **ADR 0002**：docs/adr/0002-process-targeting-and-ufunc.md
- **ADR 0003**：docs/adr/0003-kylin-only-target.md

## 代码质量与测试

- 全量检查在 Kylin 执行：`ssh kylin 'cd ~/ebpf && make check'`（ruff、vermin 3.7 语法下限、契约校验、源码红线、pytest 与工具用例）。
- 仅测试：`ssh kylin 'cd ~/ebpf && python3 -m pytest tests/ -q'`。本机不执行仓库代码。
- 新监控器必须配套 unit + smoke 测试（使用 DI mock），并更新 `docs/contracts/monitors.md`。
- 本机不执行仓库代码；执行类验证统一复制到 Kylin，详见 `AGENTS.md`「验证」。

所有变更必须符合 ADR 规则：只记录当前事实或有明确验收标准的短期目标，无愿景语言。
