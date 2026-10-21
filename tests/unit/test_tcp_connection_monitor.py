#!/usr/bin/env python
# encoding: utf-8
"""Unit tests for TcpConnectionMonitor - TCP connection state statistics."""

import pytest
from unittest.mock import MagicMock

from src.monitors.base import BaseMonitor, MonitorMode
from src.utils.decorators import register_monitor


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

    # 统计 map 名 - 与 C 端 BPF 程序保持一致（D24 约定）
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
        return out


class TestTcpConnectionMonitor:
    """TcpConnectionMonitor单元测试"""

    def test_default_config(self):
        """测试默认配置"""
        cfg = TcpConnectionMonitor.get_default_config()
        assert cfg["enabled"] is True
        assert cfg["interval"] == 5

    def test_validate_config_ok(self):
        """测试配置验证通过"""
        TcpConnectionMonitor.validate_config({"enabled": True, "interval": 5})

    def test_validate_config_disabled_ok(self):
        """测试禁用配置验证"""
        TcpConnectionMonitor.validate_config({"enabled": False})

    def test_validate_config_bad_min(self):
        """测试间隔过小应失败"""
        with pytest.raises(ValueError):
            TcpConnectionMonitor.validate_config({"enabled": True, "interval": 0})

    def test_csv_header(self, monitor_context, sample_config):
        """测试CSV表头生成"""
        m = TcpConnectionMonitor(monitor_context, sample_config)
        header = m.get_csv_header()
        assert "state" in header

    def test_prometheus_config(self, monitor_context, sample_config):
        """测试Prometheus配置"""
        m = TcpConnectionMonitor(monitor_context, sample_config)
        pcfg = m.get_prometheus_config()
        assert "metrics" in pcfg

    def test_should_collect_default_true(self, monitor_context, sample_config):
        """测试should_collect返回True"""
        m = TcpConnectionMonitor(monitor_context, sample_config)
        key = MagicMock()
        val = MagicMock()
        assert m.should_collect(key, val) is True

    def test_iter_stats_tables(self, monitor_context, sample_config):
        """测试STATS_TABLES正确产出"""
        m = TcpConnectionMonitor(monitor_context, sample_config)
        tables = list(m._iter_stats_tables())
        assert tables == [("tcp_stats", "default")]

    def test_normalize_stat_row_with_data(self, monitor_context, sample_config):
        """测试归一化带完整数据"""
        m = TcpConnectionMonitor(monitor_context, sample_config)
        stat_data = {
            "timestamp": 1234.5,
            "time_str": "12:34:56",
            "state": 1,
            "count": 5,
            "total_ns": 1000000,
        }
        result = m._normalize_stat_row(stat_data, "default")
        assert result["state"] == 1
        assert result["count"] == 5
        assert result["total_ns"] == 1000000

    def test_normalize_stat_row_missing_keys(self, monitor_context, sample_config):
        """测试归一化缺少键时的默认值"""
        m = TcpConnectionMonitor(monitor_context, sample_config)
        stat_data = {
            "timestamp": 1234.5,
            "time_str": "12:34:56",
            # 有意缺少一些键
        }
        result = m._normalize_stat_row(stat_data, "default")
        # 应该有默认值
        assert result["state"] == 0
        assert result["state_str"] == "UNKNOWN"
        assert result["count"] == 0
        assert result["total_ns"] == 0