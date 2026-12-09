#!/usr/bin/env python
"""TCP 状态变迁监控器。

挂 sock:inet_sock_set_state，按 (old_state, new_state) 计数。
transition_count 是 attach 之后观察到的变迁次数，不是当前连接数。
attach 前已经存在的 socket 不会出现。
"""

from .base import BaseMonitor
from ..utils.decorators import register_monitor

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
TCP_NEW_SYN_RECV = 12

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
    TCP_NEW_SYN_RECV: "NEW_SYN_RECV",
}


def state_to_str(state):
    try:
        return TCP_STATE_STR.get(int(state), "UNKNOWN")
    except (TypeError, ValueError):
        return "UNKNOWN"


@register_monitor("tcp_connection")
class TcpConnectionMonitor(BaseMonitor):
    """TCP 状态变迁计数。不是连接存量。"""

    CONFIG_SCHEMA = {
        "interval": {
            "type": int,
            "required": False,
            "default": 5,
            "min": 1,
        }
    }

    STATS_TABLES = [("tcp_transition_stats", "default")]

    CSV_COLUMNS = [
        ("old_state", "old_state"),
        ("old_state_str", "old_state", state_to_str),
        ("new_state", "new_state"),
        ("new_state_str", "new_state", state_to_str),
        ("transition_count", "transition_count"),
    ]

    CONSOLE_FORMAT = (
        "{:<14} {:<14} {:>10}",
        [
            ("old_state", state_to_str),
            ("new_state", state_to_str),
            "transition_count",
        ],
        ["OLD", "NEW", "TRANSITIONS"],
    )

    PROMETHEUS_CONFIG = {
        "labels": [("old_state", "old_state"), ("new_state", "new_state")],
        "metrics": [
            (
                "tcp_state_transitions",
                "counter",
                "Observed TCP state transitions, not live connections",
                "transition_count",
                None,
            ),
        ],
    }

    def _initialize(self, config):
        self.interval = int(config.get("interval") or 5)

    def should_collect(self, key, value):
        return True

    def _normalize_stat_row(self, stat_data, record_type):
        out = dict(stat_data)
        out["old_state"] = int(out.get("old_state") or 0)
        out["new_state"] = int(out.get("new_state") or 0)
        out["transition_count"] = int(out.get("transition_count") or 0)
        return out
