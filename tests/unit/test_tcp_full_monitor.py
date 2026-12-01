#!/usr/bin/env python
# encoding: utf-8
"""Unit tests for TcpFullMonitor - full TCP connection state tracking."""

import pytest
from unittest.mock import MagicMock

from src.monitors.tcp_full_monitor import TcpFullMonitor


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
