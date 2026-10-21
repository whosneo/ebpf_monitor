#!/usr/bin/env python
# encoding: utf-8
"""系统-wide汇总指标监控器

定期从BPF统计map读取聚合指标，输出系统-wide快照。
支持的指标：
- context_switches：进程上下文切换总次数
- cpu_interrupts：CPU中断总次数
- syscalls：系统调用总次数
- cpu_load_1m/5m/15m：负载平均值
- process_count：进程总数
"""

import time

from .base import BaseMonitor
from ..utils.decorators import register_monitor
from ..utils.monitor_data_utils import MonitorDataUtils


@register_monitor("system_summary")
class SystemSummaryMonitor(BaseMonitor):
    """系统-wide汇总监控器 - 从BPF map读取聚合指标"""

    CONFIG_SCHEMA = {
        "interval": {
            "type": int,
            "required": False,
            "default": 10,
            "min": 1,
        }
    }

    # 统计 map 名必须与 C 端保持一致（D24 约定）
    STATS_TABLES = [("system_stats", "default")]

    CSV_COLUMNS = [
        ("timestamp", "timestamp"),
        ("time_str", "time_str"),
        ("context_switches", "context_switches"),
        ("cpu_interrupts", "cpu_interrupts"),
        ("syscalls", "syscalls"),
        ("cpu_load_1m", "cpu_load_1m"),
        ("cpu_load_5m", "cpu_load_5m"),
        ("cpu_load_15m", "cpu_load_15m"),
        ("process_count", "process_count"),
    ]

    CONSOLE_FORMAT = (
        "{:<22} {:>12} {:>12} {:>12}",
        ["time_str", "context_switches", "cpu_interrupts", "syscalls"],
        ["TIME", "CTX/S", "IRQ/S", "SYSC/S"],
    )

    PROMETHEUS_CONFIG = {
        "labels": [],
        "metrics": [
            ("context_switches_total", "counter", "Total context switches", "context_switches", None),
            ("cpu_interrupts_total", "counter", "Total CPU interrupts", "cpu_interrupts", None),
            ("syscalls_total", "counter", "Total syscalls", "syscalls", None),
        ],
    }

    def _initialize(self, config):
        """初始化系统-wide汇总监控器"""
        self.interval = int(config.get("interval") or 10)

    def should_collect(self, key, value):
        """始终收集（由 tick 驱动）"""
        return True

    def _normalize_stat_row(self, stat_data, record_type):
        """从stat_data中提取字段；未找到键时返回默认值0"""
        out = dict(stat_data)
        # 确保所有声明式列都有默认值
        for col in ["context_switches", "cpu_interrupts", "syscalls",
                     "cpu_load_1m", "cpu_load_5m", "cpu_load_15m", "process_count"]:
            if col not in out:
                out[col] = 0
        # 确保时间字段存在
        if "timestamp" not in out:
            out["timestamp"] = time.time()
        if "time_str" not in out:
            out["time_str"] = MonitorDataUtils.format_timestamp(out["timestamp"])
        return out