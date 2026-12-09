#!/usr/bin/env python
"""Unit tests for TcpConnectionMonitor - TCP state transition counts."""

import pytest
from unittest.mock import MagicMock

from src.monitors.tcp_connection import TcpConnectionMonitor, state_to_str


class TestTcpConnectionMonitor:
    def test_default_config(self):
        cfg = TcpConnectionMonitor.get_default_config()
        assert cfg["enabled"] is True
        assert cfg["interval"] == 5

    def test_validate_config_ok(self):
        TcpConnectionMonitor.validate_config({"enabled": True, "interval": 5})

    def test_validate_config_disabled_ok(self):
        TcpConnectionMonitor.validate_config({"enabled": False})

    def test_validate_config_bad_min(self):
        with pytest.raises(ValueError):
            TcpConnectionMonitor.validate_config({"enabled": True, "interval": 0})

    def test_csv_header_is_transition_not_live_count(self, monitor_context, sample_config):
        header = TcpConnectionMonitor(monitor_context, sample_config).get_csv_header()
        assert "transition_count" in header
        assert "old_state" in header
        assert "new_state" in header
        assert header.count("timestamp") == 1
        assert "total_ns" not in header

    def test_prometheus_is_not_live_connections(self, monitor_context, sample_config):
        metrics = TcpConnectionMonitor(monitor_context, sample_config).get_prometheus_config()["metrics"]
        names = [item[0] for item in metrics]
        assert names == ["tcp_state_transitions"]

    def test_should_collect_default_true(self, monitor_context, sample_config):
        m = TcpConnectionMonitor(monitor_context, sample_config)
        assert m.should_collect(MagicMock(), MagicMock()) is True

    def test_iter_stats_tables(self, monitor_context, sample_config):
        m = TcpConnectionMonitor(monitor_context, sample_config)
        assert list(m._iter_stats_tables()) == [("tcp_transition_stats", "default")]

    def test_normalize_stat_row_with_data(self, monitor_context, sample_config):
        m = TcpConnectionMonitor(monitor_context, sample_config)
        result = m._normalize_stat_row({
            "old_state": 2,
            "new_state": 1,
            "transition_count": 5,
        }, "default")
        assert result["old_state"] == 2
        assert result["new_state"] == 1
        assert result["transition_count"] == 5
        assert state_to_str(result["new_state"]) == "ESTABLISHED"

    def test_normalize_stat_row_missing_keys(self, monitor_context, sample_config):
        m = TcpConnectionMonitor(monitor_context, sample_config)
        result = m._normalize_stat_row({}, "default")
        assert result["old_state"] == 0
        assert result["new_state"] == 0
        assert result["transition_count"] == 0
        assert state_to_str(result["new_state"]) == "UNKNOWN"

    def test_c_file_counts_transitions_not_live_sockets(self):
        with open("src/ebpf/tcp_connection.c", "r", encoding="utf-8") as handle:
            text = handle.read()
        assert "BPF_HASH(tcp_transition_stats" in text
        assert "TRACEPOINT_PROBE(sock, inet_sock_set_state)" in text
        assert "IPPROTO_TCP" in text
        assert "不是当前连接数" in text
