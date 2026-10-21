#!/usr/bin/env python
# encoding: utf-8
"""Unit tests for TcpFullMonitor - Full TCP connection state tracking."""

import pytest
from unittest.mock import MagicMock

from src.monitors.base import BaseMonitor, MonitorMode
from src.utils.decorators import register_monitor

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


@register_monitor("tcp_full")
class TcpFullMonitor(BaseMonitor):
    """完整TCP连接状态监控器 - 追踪所有TCP状态变迁"""

    CONFIG_SCHEMA = {
        "interval": {
            "type": int,
            "required": False,
            "default": 5,
            "min": 1,
        }
    }

    STATS_TABLES = [("tcp_full_stats", "default")]

    CSV_COLUMNS = [
        ("timestamp", "timestamp"),
        ("time_str", "time_str"),
        ("state", "state"),
        ("state_str", "state_str"),
        ("count", "count"),
        ("total_ns", "total_ns"),
        ("conn_duration_ns", "conn_duration_ns"),
    ]

    CONSOLE_FORMAT = (
        "{:<8} {:>6} {:>8} {:>12}",
        ["state", "state_str", "count", "conn_duration_ns"],
        ["STATE", "STATE_STR", "COUNT", "DURATION_NS"],
    )

    PROMETHEUS_CONFIG = {
        "labels": [("state", "state")],
        "metrics": [
            ("tcp_connections", "gauge", "TCP connections per state", "count", None),
            ("tcp_conn_duration_sum_ns", "sum", "Total connection duration ns", "conn_duration_ns", None),
        ],
    }

    def _initialize(self, config):
        """初始化完整TCP监控器"""
        self.interval = int(config.get("interval") or 5)

    def should_collect(self, key, value):
        """始终收集"""
        return True

    def _normalize_stat_row(self, stat_data, record_type):
        """从stat_data中提取字段；未找到键时返回默认值"""
        out = dict(stat_data)
        for col in ["state", "state_str", "count", "total_ns", "conn_duration_ns"]:
            if col not in out:
                out[col] = 0 if col != "state_str" else "UNKNOWN"
        if "timestamp" not in out:
            out["timestamp"] = time.time()
        if "time_str" not in out:
            out["time_str"] = MonitorDataUtils.format_timestamp(out["timestamp"])
        if isinstance(out.get("state"), int) and out["state"] in TCP_STATE_STR:
            out["state_str"] = TCP_STATE_STR[out["state"]]
        return out


class TestTcpFullMonitor:
    """TcpFullMonitor单元测试"""

    def test_default_config(self):
        cfg = TcpFullMonitor.get_default_config()
        assert cfg["enabled"] is True
        assert cfg["interval"] == 5

    def test_validate_config_ok(self):
        TcpFullMonitor.validate_config({"enabled": True, "interval": 5})

    def test_validate_config_disabled_ok(self):
        TcpFullMonitor.validate_config({"enabled": False})

    def test_validate_config_bad_min(self):
        with pytest.raises(ValueError):
            TcpFullMonitor.validate_config({"enabled": True, "interval": 0})

    def test_csv_header(self, monitor_context, sample_config):
        m = TcpFullMonitor(monitor_context, sample_config)
        header = m.get_csv_header()
        assert "state" in header

    def test_prometheus_config(self, monitor_context, sample_config):
        m = TcpFullMonitor(monitor_context, sample_config)
        pcfg = m.get_prometheus_config()
        assert "metrics" in pcfg

    def test_should_collect_default_true(self, monitor_context, sample_config):
        m = TcpFullMonitor(monitor_context, sample_config)
        key = MagicMock()
        val = MagicMock()
        assert m.should_collect(key, val) is True

    def test_iter_stats_tables(self, monitor_context, sample_config):
        m = TcpFullMonitor(monitor_context, sample_config)
        tables = list(m._iter_stats_tables())
        assert tables == [("tcp_full_stats", "default")]

    def test_normalize_stat_row_with_data(self, monitor_context, sample_config):
        m = TcpFullMonitor(monitor_context, sample_config)
        stat_data = {
            "timestamp": 1234.5,
            "time_str": "12:34:56",
            "state": 1,
            "count": 5,
            "total_ns": 1000000,
            "conn_duration_ns": 500000,
        }
        result = m._normalize_stat_row(stat_data, "default")
        assert result["state"] == 1
        assert result["count"] == 5
        assert result["total_ns"] == 1000000
        assert result["conn_duration_ns"] == 500000

    def test_normalize_stat_row_missing_keys(self, monitor_context, sample_config):
        m = TcpFullMonitor(monitor_context, sample_config)
        stat_data = {
            "timestamp": 1234.5,
            "time_str": "12:34:56",
        }
        result = m._normalize_stat_row(stat_data, "default")
        assert result["state"] == 0
        assert result["state_str"] == "UNKNOWN"
        assert result["count"] == 0
        assert result["total_ns"] == 0
        assert result["conn_duration_ns"] == 0