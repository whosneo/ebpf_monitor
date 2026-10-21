#!/usr/bin/env python
# encoding: utf-8
"""磁盘队列深度监控器

使用已有的 bio monitor tracepoint（block:rq_issue/block:rq_complete）
计算每个进程的平均队列深度和利用率。

统计维度：
- (进程名) -> (队列深度计数, 总字节数, 平均延迟)
"""

import time

from .base import BaseMonitor
from ..utils.decorators import register_monitor
from ..utils.monitor_data_utils import MonitorDataUtils


@register_monitor("queue_depth")
class QueueDepthMonitor(BaseMonitor):
    """磁盘队列深度监控器 - 追踪磁盘I/O队列深度"""

    CONFIG_SCHEMA = {
        "interval": {
            "type": int,
            "required": False,
            "default": 2,
            "min": 1,
        }
    }

    # 统计 map 名必须与 C 端 bio monitor 保持一致（D24 约定）
    STATS_TABLES = [("bio_stats", "default")]

    CSV_COLUMNS = [
        ("timestamp", "timestamp"),
        ("time_str", "time_str"),
        ("comm", "comm"),
        ("queue_depth", "queue_depth"),
        ("total_bytes", "total_bytes"),
        ("avg_latency_us", "avg_latency_us"),
    ]

    CONSOLE_FORMAT = (
        "{:<16} {:>8} {:>10} {:>10}",
        ["comm", "queue_depth", "total_bytes", "avg_latency_us"],
        ["COMM", "QUEUE_DEPTH", "BYTES", "AVG_US"],
    )

    PROMETHEUS_CONFIG = {
        "labels": [("comm", "comm")],
        "metrics": [
            ("queue_depth", "gauge", "Avg disk queue depth", "queue_depth", None),
        ],
    }

    def _initialize(self, config):
        """初始化磁盘队列深度监控器"""
        self.interval = int(config.get("interval") or 2)

    def should_collect(self, key, value):
        """始终收集"""
        return True

    def _normalize_stat_row(self, stat_data, record_type):
        """从stat_data中提取字段；未找到键时返回默认值"""
        out = dict(stat_data)
        # 确保所有声明式列都有默认值
        for col in ["comm", "queue_depth", "total_bytes", "avg_latency_us"]:
            if col not in out:
                out[col] = "" if col == "comm" else 0
        # 确保时间字段存在
        if "timestamp" not in out:
            out["timestamp"] = time.time()
        if "time_str" not in out:
            out["time_str"] = MonitorDataUtils.format_timestamp(out["timestamp"])
        return out