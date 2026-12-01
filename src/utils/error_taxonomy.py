#!/usr/bin/env python
# encoding: utf-8
"""错误分类与健康状态的稳定字符串。

本模块只定义常量，不依赖 bcc / yaml，Python 2.7 与 3.x 均可导入。
日志、get_health() 与 tools/ops 的 category 必须使用这里的值；新增值必须
同步 docs/contracts/errors.md。
"""

# 配置/输入
CONFIG_INVALID = "config_invalid"
CONFIG_MISSING = "config_missing"
USAGE = "usage"

# 运行环境
ENV_UNAVAILABLE = "env_unavailable"
PERMISSION_DENIED = "permission_denied"
KERNEL_UNSUPPORTED = "kernel_unsupported"
KERNEL_OLD = "kernel_old"
ARCH_UNSUPPORTED = "arch_unsupported"
HEADERS_MISSING = "headers_missing"
BCC_IMPORT_FAILED = "bcc_import_failed"
TRACEFS_MISSING = "tracefs_missing"
KALLSYMS_UNREADABLE = "kallsyms_unreadable"
KALLSYMS_MASKED = "kallsyms_masked"
HARDWARE_UNAVAILABLE = "hardware_unavailable"

# 加载/采集
PROBE_ATTACH_FAILED = "probe_attach_failed"
MAP_MISSING = "map_missing"
MAP_LOOKUP_FAILED = "map_lookup_failed"
COLLECT_FAILED = "collect_failed"
TARGET_NOT_FOUND = "target_not_found"
TARGET_NOT_RUNNING = "target_not_running"
TARGET_NOT_CONFIGURED = "target_not_configured"
SYMBOL_PLACEHOLDER = "symbol_placeholder"
UPROBE_SYMBOL_MISSING = "uprobe_symbol_missing"
NO_SUCCESS = "no_success"
MONITOR_UNKNOWN = "monitor_unknown"
MONITOR_NOT_ACTIVE = "monitor_not_active"
MONITOR_LOAD_FAILED = "monitor_load_failed"
MONITOR_START_FAILED = "monitor_start_failed"
MONITOR_NOT_RUNNING = "monitor_not_running"
RESTART_FAILED = "restart_failed"
CLEANUP_FAILED = "cleanup_failed"
IMPORT_FAILED = "import_failed"
SMOKE_EXCEPTION = "smoke_exception"

# 输出
OUTPUT_IO_FAILED = "output_io_failed"
OUTPUT_DROPPED = "output_dropped"
OUTPUT_MISSING = "output_missing"
OUTPUT_UNWRITABLE = "output_unwritable"

CATEGORIES = (
    CONFIG_INVALID,
    CONFIG_MISSING,
    USAGE,
    ENV_UNAVAILABLE,
    PERMISSION_DENIED,
    KERNEL_UNSUPPORTED,
    KERNEL_OLD,
    ARCH_UNSUPPORTED,
    HEADERS_MISSING,
    BCC_IMPORT_FAILED,
    TRACEFS_MISSING,
    KALLSYMS_UNREADABLE,
    KALLSYMS_MASKED,
    HARDWARE_UNAVAILABLE,
    PROBE_ATTACH_FAILED,
    MAP_MISSING,
    MAP_LOOKUP_FAILED,
    COLLECT_FAILED,
    TARGET_NOT_FOUND,
    TARGET_NOT_RUNNING,
    TARGET_NOT_CONFIGURED,
    SYMBOL_PLACEHOLDER,
    UPROBE_SYMBOL_MISSING,
    NO_SUCCESS,
    MONITOR_UNKNOWN,
    MONITOR_NOT_ACTIVE,
    MONITOR_LOAD_FAILED,
    MONITOR_START_FAILED,
    MONITOR_NOT_RUNNING,
    RESTART_FAILED,
    CLEANUP_FAILED,
    IMPORT_FAILED,
    SMOKE_EXCEPTION,
    OUTPUT_IO_FAILED,
    OUTPUT_DROPPED,
    OUTPUT_MISSING,
    OUTPUT_UNWRITABLE,
)

# 健康状态
STATE_STARTING = "starting"
STATE_HEALTHY = "healthy"
STATE_DEGRADED = "degraded"
STATE_FAILED = "failed"
STATE_DISABLED = "disabled"
STATE_STOPPED = "stopped"

STATES = (
    STATE_STARTING,
    STATE_HEALTHY,
    STATE_DEGRADED,
    STATE_FAILED,
    STATE_DISABLED,
    STATE_STOPPED,
)


def is_known_category(value):
    # type: (object) -> bool
    return value in CATEGORIES
