# eBPF 系统监控工具架构设计文档

## 概述

本文档描述当前 eBPF 系统监控工具的实际架构。项目是 eBPF 监控系统，基于 eBPF + BCC 实现低开销监控，支持 **13 个 active 监控器与 3 个 experimental 监控器**（唯一事实表见 `docs/contracts/monitors.md`）。输出是 CSV 与控制台。`PROMETHEUS_CONFIG` 只做声明式提取，没有 HTTP exporter。

## 当前真实状态

**支持的监控器（13 active + 3 experimental，当前真实状态）**：
exec（事件）、open、bio、syscall、**kfunc**（内核 kprobe）、interrupt、page_fault、context_switch、udp、shm、process_trade、nic、**ufunc**（BCC uprobe，默认 disabled）。experimental：fdcount、queue_depth、tcp_connection。详见契约表。

**nic**：`nic.py` / `nic.c` 已接入，默认 `enabled: false`。探针是通用 netdev/napi；SWIFT-2200N driver 符号与硬件队列深度仍是占位。`analysis/collect_nic_metrics.py` 能按产品名打标，不是真卡验证。

**核心特性（已实现）**：
- 依赖注入（ApplicationContext + MonitorContext）替代单例，提升可测试性。
- 监控器自动注册（@register_monitor）。
- 声明式配置（CONFIG_SCHEMA）、输出（CSV_COLUMNS / CONSOLE_FORMAT / PROMETHEUS_CONFIG）。
- 统计聚合模式为主（内核 map 累积 + 定期 pop 输出），部分为事件模式。
- ProcessTargetManager + 可选 BPF `pid_allow`（写新后删旧，运行时 refresh）。
- 运行时：`restart_monitor`（Factory 新建）、watchdog、`get_health` 60s 限速日志、CSV retention。
- Python 侧使用 MonitorDataUtils 统一延迟/吞吐/大小计算。
- 测试：pytest + MagicMock bcc + DI fixtures。单测不加载内核。执行环境是 Kylin，不是跨平台支持矩阵。

**硬约束**：
- 目标环境为 Kylin V10 SP3（Python 3.7.9、内核 4.19.90、x86_64）；仅使用 BCC + kprobe/tracepoint（ufunc 额外允许 BCC uprobe attach）。
- 不迁移 CO-RE / libbpf。
- 文档只记录当前事实或有明确验收标准的短期目标（见 ROADMAP.md）。

## 主要组件

- **ProcessTargetManager**（`src/utils/process_target_manager.py`）：按进程名维护 PID 集合，`sync_pid_allow_map` 写新后删旧。
- **ufunc**：BCC uprobe 用户态函数统计，默认 disabled。
- **稳定性**：`eBPFMonitor.restart_monitor` / watchdog / `get_health`；CSV retention；无 Prometheus HTTP exporter。


- **main.py / ebpf_monitor.py**：入口与主控制器，加载配置、创建 ApplicationContext、启动启用的监控器。
- **ApplicationContext**：依赖注入容器，管理 ConfigManager、LogManager、OutputController、MonitorRegistry 等。
- **BaseMonitor**：所有监控器的基类。负责 eBPF 加载（get_ebpf_code）、_collect_and_output（Kylin BCC 的 HashTable.pop 先读后删，并发更新可能少计）、格式化派发、should_collect 过滤。子类仅需声明 CONFIG_SCHEMA、CSV/CONSOLE/PROMETHEUS 及可选 should_collect/_initialize。
- **UDP**：udp_stats 是每 CPU 哈希表，键含进程名、方向和代次。用户态递增 udp_generation 后，等待 udp_sequence 中仍处于奇数的 CPU 序号变化，再取出非活动代并合并。内核在读取代次前和写完后各递增一次本 CPU 序号。等待超时不删除数据。每个 CPU 的值也记录代次，写入时清零不同代的旧槽，读取时忽略不匹配的槽。单个统计值占 48 字节，预分配开销随 possible CPU 数增长，两个代次共享 10240 个键。
- **UDP 配对**：BCC 自动挂载入口 kprobe 和 sched_process_exit 清理探针，返回探针通过 BCC attach_kretprobe 显式设置每个符号 maxactive=1024，避免重复挂载。udp_thread_ts 按 pid_tgid 保存收发两个时间戳，返回时清零，线程退出时回收。缓存容量 10240 个线程，插入失败时改用 udp_start_ts 按调用插入和删除，不淘汰正在阻塞的调用。
- **注册与发现**：decorators.register_monitor + monitor_registry 动态导入。
- **输出**：output_controller 写 CSV 和控制台。`PROMETHEUS_CONFIG` 不产生 scrape 端点。
- **eBPF C 程序**：active 监控器各有 `src/ebpf/<name>.c`，由 BCC 编译加载。experimental 里只有 fdcount 有 C 文件。nic 的 driver-specific 符号是占位。
- **分析**：`analysis/analyzer.py` 对 exec、bio、kfunc、open、syscall、interrupt、page_fault、nic、udp、process_trade、ufunc 有 `analyze_*`，`--type` 接受这些名字。context_switch、shm 未登记。

## 数据流

配置 → ApplicationContext → 各 Monitor（load_ebpf → run → 定时/事件 _collect_and_output → output_controller）→ CSV / 控制台。

内核 eBPF map（统计聚合）→ 用户态 pop → 过滤 → 格式化输出。

详见 ROADMAP.md “当前真实状态”与各监控器实现（src/monitors/*.py + src/ebpf/*.c）。

## 扩展新监控器

1. 在 src/ebpf/ 新增 <name>.c（统计模式推荐使用 BPF_HASH + update_nic_stats 风格的原子累积）。
2. 在 src/monitors/ 新增 <name>.py，继承 BaseMonitor，实现：
   - @register_monitor("name")
   - CONFIG_SCHEMA（声明式）
   - CSV_COLUMNS / CONSOLE_FORMAT / PROMETHEUS_CONFIG（优先使用声明式）
   - 可选：should_collect、_initialize、mode 重写。
3. 在 config/monitor_config.yaml 添加对应节。
4. 添加对应 unit 测试（tests/unit/test_<name>_monitor.py，使用 mock_monitor_context）。
5. 更新 ROADMAP.md “当前真实状态”与验收标准。
6. 如涉及新分析能力，扩展 analysis/analyzer.py + data_utils.py。

任何架构/策略变更必须先更新 ROADMAP 或新增 ADR。

参考实现：src/monitors/udp.py、src/monitors/nic.py、src/monitors/base.py。
