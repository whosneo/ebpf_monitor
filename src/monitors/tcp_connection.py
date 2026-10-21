#!/usr/bin/env python
# encoding: utf-8
"""TCP连接状态监控器

使用 BCC kprobe/tracepoint 监控 TCP 连接状态变迁，
统计各状态连接数量和持久时长。

监控的 TCP 状态：
- TCP_ESTABLISHED:  established
- TCP_SYN_SENT:     syn sent
- TCP_SYN_RECV:     syn received
- TCP_FIN_WAIT1:    fin wait1
- TCP_FIN_WAIT2:    fin wait2
- TCP_TIME_WAIT:    time wait
- TCP_CLOSE:        closed
- TCP_CLOSE_WAIT:   close wait
- TCP_LAST_ACK:     last ack
- TCP_LISTEN:       listening
- TCP_CLOSING:      closing
"""

import time

from .base import BaseMonitor
from ..utils.decorators import register_monitor
from ..utils.monitor_data_utils import MonitorDataUtils


# TCP状态常量（与内核tcp.h保持一致）
TCP_ESTABLISHED = 1
TCP_SYN_SENT = 2
TCP_SYN_RECV = 3
TCP_FIN_WAIT1 = 4
TCP_FIN_WAIT2 = 5
TCP_TIME_WAIT = 6
TCP_CLOSE = 7
TCP_CLOSE_WAIT = 8
TCP_LAST_ACK = 9
TCP_LISTEN = 10
TCP_CLOSING = 11

TCP_STATE_STR = {
    TCP_ESTABLISHED: "ESTABLISHED",
    TCP_SYN_SENT: "SYN_SENT",
    TCP_SYN_RECV: "SYN_RECV",
    TCP_FIN_WAIT1: "FIN_WAIT1",
    TCP_FIN_WAIT2: "FIN_WAIT2",
    TCP_TIME_WAIT: "TIME_WAIT",
    TCP_CLOSE: "CLOSE",
    TCP_CLOSE_WAIT: "CLOSE_WAIT",
    TCP_LAST_ACK: "LAST_ACK",
    TCP_LISTEN: "LISTEN",
    TCP_CLOSING: "CLOSING",
}


@register_monitor("tcp_connection")
class TcpConnectionMonitor(BaseMonitor):
    """TCP连接状态监控器 - 追踪 TCP 连接状态变迁"""

    CONFIG_SCHEMA = {
        "interval": {
            "type": int,
            "required": False,
            "default": 5,
            "min": 1,
        }
    }

    # 统计 map 名必须与 C 端 BPF 程序保持一致（D24 约定）
    STATS_TABLES = [("tcp_stats", "default")]

    CSV_COLUMNS = [
        ("timestamp", "timestamp"),
        ("time_str", "time_str"),
        ("state", "state"),
        ("state_str", "state_str"),
        ("count", "count"),
        ("total_ns", "total_ns"),
    ]

    CONSOLE_FORMAT = (
        "{:<8} {:>6} {:>8} {:>10}",
        ["state", "state_str", "count", "total_ns"],
        ["STATE", "STATE_STR", "COUNT", "TOTAL_NS"],
    )

    PROMETHEUS_CONFIG = {
        "labels": [("state", "state")],
        "metrics": [
            ("tcp_connections", "gauge", "TCP connections per state", "count", None),
        ],
    }

    def _initialize(self, config):
        """初始化 TCP 连接监控器"""
        self.interval = int(config.get("interval") or 5)

    def should_collect(self, key, value):
        """始终收集"""
        return True

    def _normalize_stat_row(self, stat_data, record_type):
        """从stat_data中提取字段；未找到键时返回默认值"""
        out = dict(stat_data)
        # 确保所有声明式列都有默认值
        for col in ["state", "state_str", "count", "total_ns"]:
            if col not in out:
                out[col] = 0 if col != "state_str" else "UNKNOWN"
        # 确保时间字段存在
        if "timestamp" not in out:
            out["timestamp"] = time.time()
        if "time_str" not in out:
            out["time_str"] = MonitorDataUtils.format_timestamp(out["timestamp"])
        # 将数字状态码转换为字符串
        if isinstance(out.get("state"), int) and out["state"] in TCP_STATE_STR:
            out["state_str"] = TCP_STATE_STR[out["state"]]
        return out