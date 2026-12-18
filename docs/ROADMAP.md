# eBPF 监控系统 - 当前状态与下一阶段工作

**最后更新**：2026-12-18（UDP 内核探针开销分析与优化）

本文档是项目下一阶段工作的**唯一真相来源**。只记录当前真实事实和有明确验收标准的短期目标，不包含任何未来愿景或长期规划。

## 当前真实状态

本项目是**eBPF 监控系统**，基于 eBPF + BCC 实现低开销系统监控。

**当前支持的监控器（13 active + 3 experimental，唯一事实表见 `docs/contracts/monitors.md`）**：
- **exec**：进程执行监控（事件模式）。
- **open / bio / syscall / interrupt / page_fault / context_switch**：系统级聚合统计。
- **kfunc**：内核函数 kprobe（`/proc/kallsyms`），**不是**用户态 uprobe；代码/配置/注册名均为 `kfunc`（map `kfunc_stats`）。
- **udp / shm / nic / process_trade**：可按进程名过滤（ProcessTargetManager）；udp/nic 的 `target_ports` / `target_interfaces` **未实现内核过滤**（非空配置打 WARNING）。shm 只输出次数、错误和延迟，不输出锁竞争率。
- **process_trade**：map 为 `process_trade_stats` + `process_trade_ipc_stats`；支持 `monitor_syscalls` / `monitor_ipc` 门控；**pre-fix 版本曾因 map 名不一致导致空 CSV**。
- **ufunc**：BCC uprobe/uretprobe 用户态函数统计；默认 `enabled: false`；符号/路径由运维提供；uprobe 不可用时软失败。交易机尚未提供 binary/symbols 证据。
- **nic**：默认 `enabled: false`。通用 netdev/napi 已接入；driver-specific 符号与硬件队列深度仍是占位。2026-12-09 Kylin smoke 通过；原零字节原子更新导致的 LLVM 编译失败已修。
- **experimental**：fdcount、queue_depth、tcp_connection。都未接入默认配置。queue_depth 的 map 是 `queue_depth_stats`，深度是 issue 时 inflight 均值。tcp_connection 只计 `sock:inet_sock_set_state` 变迁，不是当前连接数。cache_miss、memory_pressure、tcp_full、system_summary 已取消注册。

**运行时稳定性（已实现）**：
- tools/ops smoke 使用独立临时 CSV 目录，常规监控仍按配置执行保留策略。
- UDP 按进程名与方向统计成功调用及返回字节，min_packet_size 按单次返回值过滤。耗时包含阻塞等待，历史吞吐列留空。
- UDP 统计按 CPU 分开写入，切换代次后只合并已完成的旧代。采集超时保留数据。健康快照 udp_failures 记录配对、进程名及 map 操作异常。
- UDP 在同一线程中复用收发时间戳，线程退出时回收。返回探针显式设置 maxactive=1024。统计槽与键均检查代次。
- 命令行 `-m <names>` 显式选择会忽略这些监控器在 YAML 里的 `enabled: false`（仅本次进程，不改配置）；不传 `-m` 时仍只启动 yaml 中 enabled 的监控器。
- `restart_monitor`：Factory 新建实例（不复用 cleanup 后对象）。
- Watchdog：死线程 / stale success / error delta + 重启退避。
- `get_health()` 每 60 秒写一行 `health_snapshot`。内核 PID 过滤开启且匹配 PID 为 0 时状态是 `degraded`，并打 `target_not_running` 节流警告；不关闭过滤。无内置 Prometheus HTTP exporter。样例 `config/prometheus.yml` 仍指向 `host.docker.internal:9200`，本程序不监听该端口。
- 日志文件固定 detailed（含 logger 名与行号），不随级别改成 simple。每天 0 点轮转，backupCount 14，单文件 50MiB，已轮转合计 200MiB；启动时也执行一次清理。周期采集、map/pid、输出/CSV 错误 60 秒一条 `log_summary`。日志写失败/清理失败计入 `get_health().log`。
- CSV retention（可配置）；输出缓冲 drop 计数。
- 主配置默认只启用 udp、process_trade（占位进程名，内核 PID 过滤）。无 PID 过滤的系统级探针和仅用户态过滤的 shm 默认关闭。
- `config/monitor_config.trading_server.yaml` 在此基础上额外启用 shm，日志为 production/INFO。

**输出**：控制台 / CSV。`PROMETHEUS_CONFIG` 只提取字段，没有 HTTP 服务。

**离线分析**：`analyze_*` 与 `--type` 覆盖 exec、bio、kfunc、open、syscall、interrupt、page_fault、nic、udp、process_trade、ufunc。`analyze_udp` 按方向汇总成功调用次数、返回字节及含等待的调用耗时，单独展示历史口径。`analyze_process_trade` 分 syscall/ipc；IPC 的 error/min/max 是采集端填的 0。`analyze_ufunc` 按函数汇总次数与延迟，不是 uprobe 附着证据。context_switch、shm 未登记。预处理识别上述 `monitor_types` 前缀，并保留历史前缀 `func`、`context_switch`。

**已核对的 Kylin 虚拟机事实（2026-12-09，4.19.90 / Python 3.7.9）**：契约检查、`pytest tests/` 与工具单测通过；`sudo python3 main.py -m nic` / `-m exec` 在默认 yaml（`enabled: false`）下加载为 1/1，nic 健康状态为 `healthy`；`tools/ops smoke` 矩阵覆盖 13 个 active，12 个退出码 0，ufunc 在无 targets 时退出码 3（`target_not_configured`，不是失败）。非 root 的 `doctor` 因缺 `CAP_SYS_ADMIN` 返回 3。`verification/cases/` 没有交易机证据。

**硬约束**：
- 必须使用 root 或 CAP_SYS_ADMIN。
- 目标环境固定为 Kylin V10 SP3：Python 3.7.9、内核 4.19.90、x86_64、BCC（系统级 kprobe/tracepoint 路线）。
- **不迁移 CO-RE / libbpf**；ufunc 的 uprobe 为 BCC attach，以 Kylin 4.19 运行时能力为准，不可用时软失败。

## 硬约束

- 不迁移到 CO-RE。
- 文档中永远不写未来愿景、长期规划或宏大目标。
- 所有目标必须可验证（有明确的验收标准）。
- 新能力必须在现有 BCC + 统计/事件模式框架下务实实现。

## 下一阶段工作（短期可验证）

### P0. UDP 数据准确性与端到端验证（Kylin 回环已通过）
以 IPv4 udp_sendmsg / udp_recvmsg 成功返回的调用为单位，按调用进程和方向统计返回字节数与内核函数耗时。区分历史 CSV 与新口径，禁止解释为网络时延。

**验收标准**：在 Kylin 上用开启 PID 过滤的目标进程收发 10000 次、每次 100 字节，另加非目标流量。逐方向对照应用成功返回、BPF map、CSV 和离线报告，核对次数、字节、有效耗时样本与非目标排除。交易机复验独立归档。

**结果**：Kylin 回环收发各 10000 次、1000000 字节，应用、map、CSV、报告一致。非目标流量、EAGAIN、零长度与 64 字节阈值通过。复验见 [udp.case.md](../verification/cases/udp.case.md)。持续并发结果见下节，交易机开销尚未验证。

### P0. UDP 持续并发与性能验证（Kylin 修复后通过）
四线程回环持续收发，比较无监控、默认周期 PID 过滤开关、短周期和停流后读取。逐方向检查次数、字节、样本、极值关系和输出错误。记录吞吐、CPU、P99 与 P99.9，不设未经交易机确认的性能合格线。

**结果**：修复前默认过滤、全量、短周期和停流后读取分别少计 67、60、2177、8 次。切换代次与每 CPU 汇总后复测 15 组通过，12 个监控组共 273080784 次收发调用，次数、字节和样本均与应用一致。满载回环默认过滤组每秒 1133004 对，无监控 2250262 对。交易机性能仍待验收。详见 [并发复验](../verification/cases/udp.case.md)。

### P0. UDP 内核探针性能（Kylin 矩阵通过）
用四线程回环分项测量探针触发、PID 过滤、配对、进程名和聚合成本，优化后复跑相同 15 组矩阵。要求调用、字节、样本零差异且诊断无异常，比较每秒收发对和尾延迟。

**结果**：线程时间戳复用后，配对阶段每收发对的增量 CPU 时间估算从 578 降至 204 纳秒。15 组复测全部通过，284529796 次受监控调用零差异。默认过滤组每秒 1188810 对，比优化前增加 4.9%，仍比本次无监控基线低 45.5%。详见 [UDP 案例](../verification/cases/udp.case.md)。

### A. 真机验证 ufunc / pid_allow
**目标**：在目标交易机上用运维提供的 binary+symbols 验证 ufunc 与 pid_allow。
**验收标准**：
- `ufunc` load/attach 成功或明确 soft-fail 原因记入日志。
- process_trade/udp 在非空 targets 下 cflags 含 `-DENABLE_PID_FILTER=1` 且开销可接受。

### B. nic 真机与 driver 符号
**目标**：SWIFT-2200N 上验证 nic 占位探针。
**验收标准**：验证报告更新 `analysis/nic_spike_verification.md` 量化数据。

### C. analyzer 补齐 udp / process_trade / ufunc（已完成，2026-12-09）
**验收**：`analyze_udp`、`analyze_process_trade`、`analyze_ufunc` 已实现；`--type` 含这三项；`--type all` 不再因缺少方法报错。IPC 的 error/min/max 在报告中标明为填充 0，不当成测得值。

## 已知限制与说明

- udp `target_ports`、nic `target_interfaces`：C key 无对应字段，配置非空仅 WARNING。
- `process_trade` / `udp` 空进程列表 = 全部允许，且不启用内核 PID 过滤。主配置与 trading profile 都写了非空占位 comm，部署时改成真实进程名。
- 任何偏离本 ROADMAP 的工作，必须先更新本文档或新增 ADR。

**维护规则**：本文件是活文档。每次完成一项工作后，必须更新“当前真实状态”和相应目标的完成情况。
