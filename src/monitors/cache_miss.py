#!/usr/bin/env python
# encoding: utf-8
"""缓存miss统计监控器

使用 perf_event_open 采集 cache-references 和 cache-misses，
计算每进程的缓存miss率。

⚠️ 重要：此功能有显著性能开销，默认 disabled。
仅在关键性能分析场景下启用。
"""

import time

from .base import BaseMonitor
from ..utils.decorators import register_monitor
from ..utils.monitor_data_utils import MonitorDataUtils


@register_monitor("cache_miss")
class CacheMissMonitor(BaseMonitor):
    """缓存miss统计监控器 - 追踪CPU缓存miss率"""

    CONFIG_SCHEMA = {
        "interval": {
            "type": int,
            "required": False,
            "default": 10,
            "min": 1,
        },
        "monitor_cache": {
            "type": bool,
            "required": False,
            "default": False,
        }
    }

    # 统计 map 名 - 与 C 端 cache monitor 保持一致（D24 约定）
    # 仅在monitor_cache=true时启用
    STATS_TABLES = [("cache_stats", "default")]

    CSV_COLUMNS = [
        ("timestamp", "timestamp"),
        ("time_str", "time_str"),
        ("pid", "pid"),
        ("cache_refs", "cache_refs"),
        ("cache_misses", "cache_misses"),
        ("miss_rate", "miss_rate"),
    ]

    CONSOLE_FORMAT = (
        "{:<8} {:>8} {:>10} {:>10}",
        ["pid", "cache_refs", "cache_misses", "miss_rate"],
        ["PID", "REFERENCES", "MISSES", "MISS_RATE%"],
    )

    PROMETHEUS_CONFIG = {
        "labels": [("pid", "pid")],
        "metrics": [
            ("cache_misses_total", "counter", "Total cache misses", "cache_misses", None),
        ],
    }

    def _initialize(self, config):
        """初始化缓存miss监控器"""
        self.interval = int(config.get("interval") or 10)
        self.monitor_cache = config.get("monitor_cache", False)
        if not self.monitor_cache:
            self.logger.warning(
                "cache_miss: Set monitor_cache=true in config to enable "
                "(note: significant performance overhead)"
            )

    def should_collect(self, key, value):
        """仅在monitor_cache开启时收集"""
        return getattr(self, "monitor_cache", False)

    def _normalize_stat_row(self, stat_data, record_type):
        """从stat_data中提取字段；未找到键时返回默认值"""
        out = dict(stat_data)
        # 确保所有声明式列都有默认值
        for col in ["pid", "cache_refs", "cache_misses", "miss_rate"]:
            if col not in out:
                out[col] = 0 if col != "pid" else 0
        # 计算miss_rate如果有引用
        if "cache_refs" in out and "cache_misses" in out and out["cache_refs"] > 0:
            out["miss_rate"] = (out["cache_misses"] * 100.0 / out["cache_refs"])
        else:
            out["miss_rate"] = 0.0
        # 确保时间字段存在
        if "timestamp" not in out:
            out["timestamp"] = time.time()
        if "time_str" not in out:
            out["time_str"] = MonitorDataUtils.format_timestamp(out["timestamp"])
        return out