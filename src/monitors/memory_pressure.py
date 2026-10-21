#!/usr/bin/env python
# encoding: utf-8
"""内存压力监控器

使用 kmem tracepoint 或 page_fault monitor 扩展，
监控内存压力指标：PG_scanned, PG_active, PG_inactive等。

⚠️ 重要：此功能有显著性能开销，默认 disabled。
在配置中设置 monitor_pressure=true 以启用。
"""

import time

from .base import BaseMonitor
from ..utils.decorators import register_monitor
from ..utils.monitor_data_utils import MonitorDataUtils


@register_monitor("memory_pressure")
class MemoryPressureMonitor(BaseMonitor):
    """内存压力监控器 - 追踪内存压力指标"""

    CONFIG_SCHEMA = {
        "interval": {
            "type": int,
            "required": False,
            "default": 5,
            "min": 1,
        },
        "monitor_pressure": {
            "type": bool,
            "required": False,
            "default": False,
        }
    }

    # 统计 map 名 - 与 C 端 kmem monitor 保持一致（D24 约定）
    # 仅在monitor_pressure=true时启用
    STATS_TABLES = [("pressure_stats", "default")]

    CSV_COLUMNS = [
        ("timestamp", "timestamp"),
        ("time_str", "time_str"),
        ("pg_scanned", "pg_scanned"),
        ("pg_active", "pg_active"),
        ("pg_inactive", "pg_inactive"),
        ("pg_fault_minor", "pg_fault_minor"),
        ("pg_fault_major", "pg_fault_major"),
    ]

    CONSOLE_FORMAT = (
        "{:<22} {:>10} {:>10} {:>10}",
        ["time_str", "pg_scanned", "pg_active", "pg_fault_minor"],
        ["TIME", "PG_SCAN", "PG_ACTIVE", "PG_MINOR_FAULT"],
    )

    PROMETHEUS_CONFIG = {
        "labels": [],
        "metrics": [
            ("pg_scanned_total", "counter", "Pages scanned", "pg_scanned", None),
            ("pg_faults_minor_total", "counter", "Minor page faults", "pg_fault_minor", None),
        ],
    }

    def _initialize(self, config):
        """初始化内存压力监控器"""
        self.interval = int(config.get("interval") or 5)
        self.monitor_pressure = config.get("monitor_pressure", False)
        if not self.monitor_pressure:
            self.logger.warning(
                "memory_pressure: Set monitor_pressure=true in config to enable "
                "(note: significant performance overhead)"
            )

    def should_collect(self, key, value):
        """仅在monitor_pressure开启时收集"""
        return getattr(self, "monitor_pressure", False)

    def _normalize_stat_row(self, stat_data, record_type):
        """从stat_data中提取字段；未找到键时返回默认值0"""
        out = dict(stat_data)
        # 确保所有声明式列都有默认值
        for col in ["pg_scanned", "pg_active", "pg_inactive",
                     "pg_fault_minor", "pg_fault_major"]:
            if col not in out:
                out[col] = 0
        # 确保时间字段存在
        if "timestamp" not in out:
            out["timestamp"] = time.time()
        if "time_str" not in out:
            out["time_str"] = MonitorDataUtils.format_timestamp(out["timestamp"])
        return out