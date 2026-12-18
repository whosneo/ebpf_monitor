# 错误分类与健康契约

本文件是运行时错误类别与 `get_health()` 字段的唯一约定。日志、`tools/ops` 的 `category` 与监控器健康快照必须使用这里的稳定字符串；新增类别必须同时更新 `src/utils/error_taxonomy.py`、本文件与相关测试。

## 错误分类

| 类别 | 含义 | 处理 |
|---|---|---|
| `config_invalid` / `config_missing` | 配置非法或缺失 | 失败关闭，退出 1 |
| `startup_failed` | 启动阶段未捕获异常（含日志初始化失败兜底） | 写 stderr/日志后退出 1 |
| `usage` | 命令用法错误 | 退出 2 |
| `permission_denied` | 非 root 且无 CAP_SYS_ADMIN | 环境不可用，退出 3 |
| `kernel_unsupported` | 内核低于 Kylin 目标 4.19 | 环境不可用，退出 3 |
| `headers_missing` | 缺内核头文件 | 环境不可用，退出 3 |
| `bcc_import_failed` | 无法 import bpfcc | 环境不可用，退出 3 |
| `tracefs_missing` / `kallsyms_unreadable` | tracefs/kallsyms 不可用 | 环境不可用，退出 3 |
| `hardware_unavailable` | 目标网卡/硬件不存在 | 环境不可用，退出 3 |
| `probe_attach_failed` | kprobe/tracepoint/uprobe attach 失败 | 监控器失败；ufunc/nic 可按已声明能力软失败 |
| `map_missing` / `map_lookup_failed` | 统计 map 不存在或读取失败 | 监控器降级/失败 |
| `collect_failed` | 采集循环异常 | 监控器降级 |
| `target_not_found` | 配置的目标进程不存在 | 软等待或降级，不伪造成功 |
| `target_not_running` | 内核 PID 过滤已开，但当前没有匹配 PID | 60 秒节流警告；健康 `degraded`；不关闭过滤，不把 `reason_category` 钉成 `failed` |
| `uprobe_symbol_missing` | 运维提供的 binary/符号不存在 | ufunc 软失败，其他监控器不受影响 |
| `no_success` | 超过一个周期没有成功采集 | 健康 `degraded`/`failed`，watchdog 可重启 |
| `monitor_load_failed` / `monitor_start_failed` | 加载或启动失败 | 监控器失败 |
| `monitor_unknown` | 指定的注册名不存在 | 创建失败，保留其它监控器 |
| `monitor_not_running` | 进程在运行但监控器线程不在 | 健康 `failed` |
| `restart_failed` / `cleanup_failed` | 重启或清理失败 | 保留旧实例或标记降级 |
| `output_io_failed` / `output_dropped` | CSV/控制台写入失败或队列丢弃 | 健康 `degraded`，不得把丢弃写成 0 |

软失败只允许用于已声明的可选能力（当前为 `ufunc` 的 uprobe、`nic` 的 driver-specific 探针），且必须写入 `reason_category`；不得用软失败掩盖配置错误、权限问题或代码缺陷。软等待（如 `ufunc.waiting_for_process`）在 `get_health()` 中只能是 `starting`（从未成功）或 `degraded`（曾成功后又等待），不得报 `healthy`。内核 PID 过滤开启且 `pid_match_count == 0` 时，正在运行的监控器是 `degraded`，不得报 `healthy`；这不是永久失败，不写 `reason_category`。

## 健康快照

`BaseMonitor.get_health()` 返回：

| 字段 | 类型 | 语义 |
|---|---|---|
| `type` | string | 注册名 |
| `state` | string | `starting` / `healthy` / `degraded` / `failed` / `disabled` / `stopped` |
| `enabled` | bool | 配置是否启用 |
| `running` | bool | 采集线程是否运行 |
| `thread_alive` | bool | 线程是否存活 |
| `last_success_ts` | float | 最近成功采集的 Unix 时间；从未成功为 0 |
| `last_success_age_s` | float \| null | 距最近成功的秒数；从未成功为 `null`，**不是 0** |
| `collect_error_count` | int | 采集异常累计 |
| `map_lookup_fail_count` | int | map 读取失败累计 |
| `output_drop_count` | int | 输出队列丢弃累计 |
| `output_error_count` | int | CSV/控制台写入与刷新失败累计 |
| `reason_category` | string \| null | 最近失败/降级类别；软等待也在这里写明原因 |
| `cleaned_up` | bool | 资源是否已清理 |
| `pid_filter_enabled` | bool | 是否启用内核 PID 过滤 |
| `pid_match_count` | int \| null | 当前匹配 PID 数；未启用过滤为 `null`，不是 0 |

`eBPFMonitor.get_health()` 额外返回进程级 `state`、`reason_category`、`running`、`watchdog_enabled`、`monitors`、`start_time` 与 `log`（日志文件路径及 `write_errors`/`prune_errors`）。进程状态按监控器状态聚合：任一 `failed` → `failed`；否则任一 `degraded` → `degraded`；全部 `healthy` → `healthy`；未运行 → `stopped`；其余 → `starting`。

`udp.get_health().udp_failures` 在首次采集前为空，之后按 CPU 汇总当前实例的累计异常。start_failed 为入口写失败，replaced 为入口覆盖未配对记录，unpaired 为返回时无入口，comm_failed 为进程名读取失败，stats_failed 为统计写失败，delete_failed 为配对记录删除失败，abandoned 为线程退出时缓存中仍有未清空的时间戳。一个异常可能触发多个计数，不能相加推算漏报数。每次采集发现计数增长时 collect_error_count 增加一次，按 collect_failed 节流记录。

`ufunc.get_health()` 额外返回 `waiting_for_process`、`attached_count`、`uprobe_unavailable`；软等待时状态按上面的 `starting`/`degraded` 规则聚合，不能是 `healthy`。

## 日志行

外壳由 formatter 提供：文件固定 `detailed`（时间、级别、logger 名、行号），不随 INFO/DEBUG 切换。控制台带 logger 名。不要在消息里再手写 `[ClassName]`。

可被外部检索的事件使用 `event key=value`，`category=` 必须是本文件的稳定字符串：

- 启动、加载、attach 的一次性失败：`logger.error(..., exc_info=True)`，第一条失败带栈。
- 周期采集、map 读取、pid 刷新、输出/CSV 写入：同一 key 60 秒内只保留一条；首条带栈便于定位，窗口内的重复只计数。窗口结束后的下一次输出或显式 `flush_expired` 写一条 `log_summary key=%s category=%s suppressed=%s window_s=%s`（不带栈）。
- 周期错误必须增加计数（`collect_error_count` / `map_lookup_fail_count` / `output_error_count`）。不要据此把 `reason_category` 钉死，否则 `get_health()` 会把还能采集的监控器标成永久 `failed`。
- `reason_category` 仍表示当前无法继续的失败（加载、启动、清理、配置缺失）；软等待写 `target_not_found`/`probe_attach_failed`，但健康状态由等待规则处理，不是永久 `failed`。
- watchdog 的 `dead_thread` / `stale_success` / `no_success_yet` / `error_delta` 是 `reason=` 字段，不是 `category=`；`no_success` 为健康类别保留值。

## 禁止项

- 不得 `except Exception: pass` 或裸 `except:`；捕获后必须记录日志、设置 `reason_category`、更新计数或重新抛出。
- 不得用旧健康值冒充当前状态；采样失败时保留 `unknown`，不能写成 0。
- 不得把 `pid` 等无界值作为 Prometheus 标签；使用聚合或 top-N。
