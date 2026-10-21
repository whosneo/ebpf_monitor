#!/usr/bin/env python
# encoding: utf-8
"""进程文件描述符计数监控器

使用 BCC kprobe/tracepoint 监控 sys_open 和 sys_close 系统调用，
统计每个进程的文件描述符计数。

模式：STATISTICAL（统计聚合模式）
"""

from .base import BaseMonitor
from ..utils.process_target_manager import decode_comm
from ..utils.decorators import register_monitor


@register_monitor("fdcount")
class FdcountMonitor(BaseMonitor):
    """进程文件描述符计数监控器 - 统计聚合模式

    通过 kprobe/tracepoint 监控 sys_open/sys_close，
    统计每个进程当前的打开文件描述符数量。
    """

    CONFIG_SCHEMA = {
        "interval": {
            "type": int,
            "required": False,
            "default": 2,
            "min": 1,
        },
    }

    # 统计 map 名必须与 C 端 BPF_HASH(map_name, ...) 一致（D24 约定）
    # C 端: BPF_HASH(pid_fd_count, u32, u64)
    STATS_TABLES = [("pid_fd_count", "default")]

    CSV_COLUMNS = [
        ("comm", "comm"),
        ("pid", "pid"),
        ("fd_count", "fd_count"),
    ]

    CONSOLE_FORMAT = (
        "{:<10} {:>5} {:>8}",
        ["comm", "pid", "fd_count"],
        ["COMM", "PID", "FD_COUNT"],
    )

    PROMETHEUS_CONFIG = {
        "labels": [
            ("comm", "comm"),
            ("pid", "pid"),
        ],
        "metrics": [
            ("fd_count", "gauge", "File descriptor count", "fd_count", None),
        ],
    }

    def _initialize(self, config):
        """可选初始化"""
        self.interval = int(config.get("interval") or 2)

    def should_collect(self, key, value):
        """是否收集数据 - 始终收集"""
        return True

    def _normalize_stat_row(self, stat_data, record_type):
        """归一化统计行，提取 fd_count 相关字段"""
        out = dict(stat_data)
        out["comm"] = __import__('src.utils.monitor_data_utils').monitor_data_utils.decode_comm(out.get("comm", b""))
        out["pid"] = int(out.get("pid") or 0)
        out["fd_count"] = int(out.get("fd_count") or 0)
        return out