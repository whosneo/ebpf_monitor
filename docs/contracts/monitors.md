# 监控器契约（唯一事实表）

本表是监控器注册名、C 文件、统计 map、配置节、测试文件与 analyzer 支持的唯一事实来源。README、ROADMAP、ARCHITECTURE 与 USER_GUIDE 只引用本表，不维护第二份清单。

`status` 语义：

- `active`：已接入默认配置与 C 程序，属于当前支持范围。
- `experimental`：已注册但未接入默认配置；缺 C 文件的不保证可加载，选中前必须补齐并重新验收。

`config` 为 `yes` 表示 `config/monitor_config.yaml` 的 `monitors:` 下有同名节；`missing` 表示未配置。`analyzer` 为 `yes` 只表示名字出现在 `analysis/analyzer.py` 的 `monitor_types`，不表示有 `analyze_*` 或 `--type` 接受该名字。当前有分析方法且 `--type` 接受的是 exec、bio、kfunc、open、syscall、interrupt、page_fault、nic、udp、process_trade、ufunc。`test_file` 为 `-` 表示没有专属单测文件，契约测试仍会 import 生产类。

| monitor | status | mode | c_file | maps | config | test_file | analyzer | notes |
|---|---|---|---|---|---|---|---|---|
| exec | active | event | src/ebpf/exec.c | - | yes | - | yes | perf buffer 事件模式 |
| open | active | statistical | src/ebpf/open.c | open_stats | yes | - | yes | min_count/show_errors |
| bio | active | statistical | src/ebpf/bio.c | bio_stats | yes | - | yes | min_latency_us |
| syscall | active | statistical | src/ebpf/syscall.c | syscall_stats | yes | - | yes | categories/errors |
| kfunc | active | statistical | src/ebpf/kfunc.c | kfunc_stats | yes | - | yes | 仅内核 kprobe |
| interrupt | active | statistical | src/ebpf/interrupt.c | interrupt_stats | yes | - | yes | 系统级 |
| page_fault | active | statistical | src/ebpf/page_fault.c | page_fault_stats | yes | - | yes | 系统级 |
| context_switch | active | statistical | src/ebpf/context_switch.c | context_switch_stats | yes | - | no | analyzer 未接入 |
| udp | active | statistical | src/ebpf/udp.c | udp_stats | yes | tests/unit/test_udp_nic_targets.py | yes | target_processes 生效；target_ports 未实现内核过滤；analyze_udp 汇总报文/字节/方向/加权延迟 |
| shm | active | statistical | src/ebpf/shm.c | shm_stats | yes | - | no | analyzer 未接入 |
| process_trade | active | statistical | src/ebpf/process_trade.c | process_trade_stats, process_trade_ipc_stats | yes | tests/unit/test_process_trade_monitor.py | yes | monitor_syscalls/monitor_ipc 门控；analyze_process_trade 分 syscall/ipc，IPC 的 error/min/max 为填充 0 |
| nic | active | statistical | src/ebpf/nic.c | nic_stats | yes | tests/unit/test_nic_monitor.py | yes | 默认 disabled；driver 符号占位；analyze_nic 仅基础汇总 |
| ufunc | active | statistical | src/ebpf/ufunc.c | ufunc_stats | yes | tests/unit/test_ufunc_monitor.py | yes | 默认 disabled；BCC uprobe；软失败；analyze_ufunc 按函数汇总次数与延迟 |
| fdcount | experimental | statistical | src/ebpf/fdcount.c | pid_fd_count | missing | tests/unit/test_fdcount_monitor.py | no | 未接入默认配置 |
| cache_miss | experimental | statistical | - | cache_stats | missing | tests/unit/test_cache_monitor.py | no | 缺 C 程序 |
| memory_pressure | experimental | statistical | - | pressure_stats | missing | tests/unit/test_memory_pressure_monitor.py | no | 缺 C 程序 |
| queue_depth | experimental | statistical | - | bio_stats | missing | tests/unit/test_queue_depth_monitor.py | no | 缺 C 程序；依赖 bio 的 map |
| tcp_connection | experimental | statistical | - | tcp_stats | missing | tests/unit/test_tcp_connection_monitor.py | no | 缺 C 程序 |
| tcp_full | experimental | statistical | - | tcp_full_stats | missing | tests/unit/test_tcp_full_monitor.py | no | 缺 C 程序 |
| system_summary | experimental | statistical | - | system_stats | missing | tests/unit/test_system_summary_monitor.py | no | 缺 C 程序 |
