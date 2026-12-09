#!/usr/bin/env python
"""进程侧磁盘队列深度。

独立 BPF 程序，map 为 queue_depth_stats，不读取 bio 的 bio_stats。
avg_queue_depth 是完成请求在 issue 时的平均 inflight，不是硬件队列深度。
平均延迟由 total_ns/count 在用户态计算。
"""

from .base import BaseMonitor
from ..utils.decorators import register_monitor
from ..utils.monitor_data_utils import MonitorDataUtils
from ..utils.process_target_manager import decode_comm


@register_monitor("queue_depth")
class QueueDepthMonitor(BaseMonitor):
    """磁盘 inflight 深度。不是硬件队列。"""

    CONFIG_SCHEMA = {
        "interval": {
            "type": int,
            "required": False,
            "default": 2,
            "min": 1,
        }
    }

    STATS_TABLES = [("queue_depth_stats", "default")]

    CSV_COLUMNS = [
        ("comm", "comm"),
        ("count", "count"),
        ("total_bytes", "total_bytes"),
        ("avg_queue_depth", "avg_queue_depth"),
        ("avg_latency_us", "avg_latency_us"),
        ("min_latency_us", "min_latency_us"),
        ("max_latency_us", "max_latency_us"),
    ]

    CONSOLE_FORMAT = (
        "{:<16} {:>8} {:>10} {:>8.1f} {:>10.1f}",
        [
            "comm",
            "count",
            "total_bytes",
            "avg_queue_depth",
            "avg_latency_us",
        ],
        ["COMM", "COUNT", "BYTES", "AVG_QD", "AVG_US"],
    )

    PROMETHEUS_CONFIG = {
        "labels": [("comm", "comm")],
        "metrics": [
            (
                "disk_inflight_avg",
                "gauge",
                "Average inflight at block_rq_issue, not hardware queue depth",
                "avg_queue_depth",
                None,
            ),
        ],
    }

    def _initialize(self, config):
        self.interval = int(config.get("interval") or 2)

    def should_collect(self, key, value):
        return True

    def _normalize_stat_row(self, stat_data, record_type):
        out = dict(stat_data)
        count = int(out.get("count") or 0)
        out["comm"] = decode_comm(out.get("comm", ""))
        out["count"] = count
        out["total_bytes"] = int(out.get("total_bytes") or 0)
        out["avg_queue_depth"] = MonitorDataUtils.calc_queue_depth_avg(
            int(out.get("total_depth") or 0), count
        )
        out["avg_latency_us"] = MonitorDataUtils.calc_avg_latency_us(
            int(out.get("total_ns") or 0), count
        )
        out["min_latency_us"] = MonitorDataUtils.calc_min_latency_us(
            int(out.get("min_ns") or 0)
        )
        out["max_latency_us"] = MonitorDataUtils.calc_max_latency_us(
            int(out.get("max_ns") or 0)
        )
        return out
