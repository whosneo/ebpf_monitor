# eBPF 系统监控工具用户指南

## 当前能力概述

本工具是 eBPF 监控系统，基于 eBPF + BCC，支持 13 个 active 监控器与 3 个 experimental 监控器（唯一事实表见 `docs/contracts/monitors.md`）。以聚合统计模式为主，输出是控制台和 CSV。`PROMETHEUS_CONFIG` 只做声明式字段提取，没有 HTTP exporter。目标环境为 Kylin V10 SP3：Python 3.7.9、内核 4.19.90、x86_64。运行用系统 Python 与系统包 `python3-bpfcc`，不要 `pip install bcc`。

**已支持监控器**（当前真实状态）：
- active：exec、open、bio、syscall、kfunc（内核 kprobe）、interrupt、page_fault、context_switch、udp（方向、调用耗时）、shm（次数/错误/延迟，无锁竞争列）、特定进程（process_trade，专用）、nic（低延时网卡）、ufunc（用户态 uprobe，默认 disabled）。
- experimental：fdcount、queue_depth、tcp_connection。都未接入默认配置，但都有 C 文件。queue_depth 不是硬件队列深度。tcp_connection 不是当前连接数。

**nic（低延时网卡）**：`nic.py` / `nic.c` 已接入，探针是通用 netdev/napi。SWIFT-2200N 的 driver 符号仍是占位，`queue_events` 不是硬件队列深度。默认 `enabled: false`。`-m nic` 可以显式加载，这不等于硬件验证已通过。`analysis/collect_nic_metrics.py --product SWIFT-2200N` 只给采集结果打产品标记，不能代替真卡证据。

## 快速运行

```bash
# 默认只跑 yaml 里 enabled 的监控器（udp、process_trade；进程名是占位）
sudo python3 main.py

# 只跑特定监控器。显式 -m 会忽略该监控器在 YAML 里的 enabled: false，
# 仅本次进程生效，不改配置文件。不要把 experimental 或未改进程名的配置直接拿去交易机。
sudo python3 main.py -m udp,process_trade

# 守护进程。PID 文件是 temp/monitor.pid
sudo python3 main.py -d
sudo python3 main.py --daemon-status
sudo python3 main.py --daemon-stop
```

配置文件：`config/monitor_config.yaml`（每监控器可配 enabled、interval、target_* 过滤、min_* 阈值等）。

## 日志

- 文件：`logs/monitor.log`。格式固定为时间、级别、logger 名、行号、消息，INFO 时也不降成只有消息的短格式。
- 控制台带 logger 名。`--verbose` 只把全局级别调到 DEBUG，不改格式，也不覆盖 YAML 中显式配置的 logger 级别。
- 每天 0 点轮转，保留 14 个已轮转文件；单文件超过 50MiB 另存，已轮转文件合计超过 200MiB 删最旧的。编码 UTF-8。启动时会先清理一次超限的旧轮转文件。
- 启动/加载失败带栈。周期采集、map/pid、输出/CSV 错误同一类 60 秒一条，汇总行以 `log_summary` 开头。
- 日志文件写入/清理失败计入健康快照的 `log.write_errors` / `log.prune_errors`；日志初始化失败会回退到 stderr 并记录 `startup_failed`。

## Prometheus + Grafana + 告警

本程序不提供 HTTP exporter，不监听 9200。`PROMETHEUS_CONFIG` 没有被 scrape 的端点。

- `config/prometheus.yml` 的 `ebpf_monitor` job 指向 `host.docker.internal:9200`。用这个文件启动 Prometheus 抓不到本程序。
- `config/grafana/` 是仪表板与 provisioning 样例。shm 面板是访问次数，不是竞争率。没有导出器时这些查询抓不到本程序。
- `config/alert_rules.yml` 是 PromQL 样例，含 bio、syscall、process_trade、nic 等表达式。没有导出器时这些规则不会对着本程序生效。nic 规则旁的注释也写了要等指标导出之后。没有 shm 竞争率规则。
- `docs/FACTS.md` 记录 Prometheus / Grafana 镜像未在 Kylin 验证。

仓库不负责部署 Prometheus 或 Grafana。

## 数据输出与分析

- 运行时 CSV 写到 `output/`。按日分割用 `analysis/preprocess_data.sh`，结果在 `analysis/daily_data/<主机名>/`。
- 有 `analyze_*` 且 `--type` 接受的类型：exec、bio、kfunc、open、syscall、interrupt、page_fault、nic、udp、process_trade、ufunc。
  ```bash
  cd analysis
  python3 analyzer.py --date YYYYMMDD --type udp
  ```
- `--type all` 遍历 `monitor_types` 并调用对应 `analyze_*`。context_switch、shm 不在列表中。
- `analyze_nic` 只汇总报文数、字节、延迟和 `queue_events`，不是硬件队列深度分析。
- `analyze_udp` 按方向汇总成功调用次数、返回字节及含等待的调用耗时，单独展示历史口径。`target_ports` 没有内核过滤。
- `analyze_process_trade` 分 syscall / ipc。IPC 行的 error、min、max 是采集端填的 0，报告不当成测得值。
- `analyze_ufunc` 按函数汇总次数与延迟。这不是 uprobe 附着成功的证据。

报告默认保存到 reports/<hostname>/。

## 配置与过滤示例（nic）

```yaml
monitors:
  nic:
    enabled: false          # 硬件验证完成后改为 true，或用 -m nic 显式运行
    interval: 2
    target_interfaces: []   # e.g. ["eth0"]
    target_processes: []    # e.g. ["zmb"]
    min_queue_depth: 0
    min_latency_us: 0
```

类似配置适用于 udp（target_ports、min_packet_size）、shm、process_trade 等。

## 低延时网卡（nic）专项（SWIFT-2200N）

- 已接入主流程和 `config/monitor_config.yaml`，默认禁用。
- 现有探针是通用 netdev/napi。`queue_events` 与延迟来自这些软件侧探针，不是 SWIFT-2200N 硬件队列或 ring 深度。
- `analysis/nic_spike_verification.md` 记录的是 2026-07-03 在虚拟/普通网卡上的 spike，没有 SWIFT-2200N 量化数据。
- `analyze_nic` 只做基础汇总。告警样例里的 nic 规则没有导出器，不会对着本程序生效。

## 注意事项与限制

- 必须 root 或具备 CAP_SYS_ADMIN 能力。
- 单元测试用 mock BCC，不需要 root。Kylin 上的 udp smoke 不能代替交易机证据。UDP 回环验收见 `verification/cases/udp.case.md`。
- tools/ops smoke 每次在独立临时目录写 CSV，成功时输出目录路径，避免触发常规 output 目录的保留清理。
- 任何新能力必须遵守硬约束（BCC 路线、无愿景文档）。
- 下一阶段工作唯一来源：docs/ROADMAP.md。

更多细节与验收标准见 ROADMAP.md 和 docs/adr/0001-documentation-strategy-and-core-constraints.md。


## Trading server profile

```bash
sudo python3 main.py -c config/monitor_config.trading_server.yaml
```

- 主配置默认启用 udp、process_trade（非空占位 comm 时启用内核 PID 过滤）。本 profile 额外启用 shm，`app.environment` 为 production，日志级别 INFO。
- 两份配置里的 `zmb` / `zme` 都是占位，部署前改成真实 comm（内核最多 15 字符）。
- 把 `process_trade` 的 `zmb_processes` 与 `zme_processes` 都改成空列表，会监控全部进程，并在全机 `raw_syscalls` 上记账。udp 的 `target_processes` 为空时同样是全部允许，且不启用内核 PID 过滤。

## process_trade pre-fix note

修复前 Python 期望 map `process_trade_stats`，C 使用 `trade_syscall_stats`，CSV 可能一直为空。现已统一为 `process_trade_stats` / `process_trade_ipc_stats`。

## udp / nic filtering

UDP 只统计配对成功且返回值非负的 udp_sendmsg、udp_recvmsg 调用。按线程和方向配对，按线程组主进程名与方向汇总。零字节成功计一次，失败不计。min_packet_size 按单次返回字节数过滤，等于阈值时保留。

返回探针按符号预留 1024 个并发实例，全机共享，未命中 PID 过滤的调用也可能占用实例。大量线程阻塞接收时注意 udp_failures 中的 replaced 和 abandoned。时间戳缓存可容纳 10240 个线程，满时回退到按调用配对。需要 sched:sched_process_exit 清理线程缓存。

CSV 保留 packet_count 列名表示成功调用次数，total_bytes 是返回值之和。重复读取（MSG_PEEK）、截断和合并发送可能使调用数与线上包数不同。avg_latency_us、min_latency_us、max_latency_us 为函数耗时，含阻塞等待。latency_sample_count 等于已配对成功调用数，call_total_ns 为其总耗时。throughput_mbps 保留空列。UDP 按 CPU 独立统计，切换代次并等待旧写入完成后再合并计数与极值。等待超时保留旧数据供下次采集。漏探针或 map 满仍可能少计，排查时检查健康快照的 udp_failures。


- `target_processes`：已生效（空列表 = 全部）。
- `target_ports`（udp）、`target_interfaces`（nic）：**暂不支持**（C 侧 key 无字段）；非空配置会打 WARNING。

## ufunc（用户态函数）

- 默认 `enabled: false`。
- 配置 `targets[].binary` + `symbols[].name`（运维从有源码的构建提供；实现不臆造交易符号）。
- 使用 BCC uprobe；以 Kylin 4.19 运行时能力为准；失败时该监控器 soft-fail，不影响其它监控器。

## Health / restart

- 进程内 watchdog 可按 app 配置自动 `restart_monitor`（Factory 新建，CSV 新文件）。
- `get_health()` 每 60 秒写一行 `health_snapshot` 日志。没有 Prometheus HTTP 服务。
- 内核 PID 过滤开着但一个目标进程都没匹配到时，健康状态是 `degraded`，日志里有 `target_not_running`。过滤保持开启，不会因此改成全机采集。

## CSV retention

见 `output.csv_retention`（max_age_days / max_total_bytes_mb / max_files_per_monitor）。
