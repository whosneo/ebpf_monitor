#!/usr/bin/env python
# encoding: utf-8
"""Unit tests for FdcountMonitor - file descriptor count statistics."""

import pytest
from unittest.mock import MagicMock

from src.monitors.fdcount import FdcountMonitor


class TestFdcountMonitor:
    """FdcountMonitor单元测试"""

    def test_default_config(self):
        """测试默认配置"""
        cfg = FdcountMonitor.get_default_config()
        assert cfg["enabled"] is True
        assert cfg["interval"] == 2

    def test_validate_config_ok(self):
        """测试配置验证通过"""
        FdcountMonitor.validate_config({"enabled": True, "interval": 2})

    def test_validate_config_disabled_ok(self):
        """测试禁用配置验证"""
        FdcountMonitor.validate_config({"enabled": False})

    def test_validate_config_bad_min(self):
        """测试间隔过小应失败"""
        with pytest.raises(ValueError):
            FdcountMonitor.validate_config({"enabled": True, "interval": 0})

    def test_csv_header(self, monitor_context, sample_config):
        """测试CSV表头生成"""
        m = FdcountMonitor(monitor_context, sample_config)
        header = m.get_csv_header()
        assert "comm" in header

    def test_prometheus_config(self, monitor_context, sample_config):
        """测试Prometheus配置"""
        m = FdcountMonitor(monitor_context, sample_config)
        pcfg = m.get_prometheus_config()
        assert "metrics" in pcfg

    def test_should_collect_default_true(self, monitor_context, sample_config):
        """测试should_collect返回True"""
        m = FdcountMonitor(monitor_context, sample_config)
        key = MagicMock()
        val = MagicMock()
        assert m.should_collect(key, val) is True

    def test_iter_stats_tables(self, monitor_context, sample_config):
        """测试STATS_TABLES正确产出"""
        m = FdcountMonitor(monitor_context, sample_config)
        tables = list(m._iter_stats_tables())
        assert tables == [("pid_fd_count", "default")]

    def test_normalize_stat_row_with_data(self, monitor_context, sample_config):
        """测试归一化带完整数据"""
        m = FdcountMonitor(monitor_context, sample_config)
        stat_data = {
            "timestamp": 1234.5,
            "time_str": "12:34:56",
            "comm": "test_process",
            "pid": 1234,
            "fd_count": 50,
        }
        result = m._normalize_stat_row(stat_data, "default")
        assert result["comm"] == "test_process"
        assert result["pid"] == 1234
        assert result["fd_count"] == 50

    def test_normalize_stat_row_missing_keys(self, monitor_context, sample_config):
        """测试归一化缺少键时的默认值"""
        m = FdcountMonitor(monitor_context, sample_config)
        stat_data = {
            "timestamp": 1234.5,
            "time_str": "12:34:56",
            # 有意缺少一些键
        }
        result = m._normalize_stat_row(stat_data, "default")
        # 应该有默认值
        assert result["comm"] == ""
        assert result["pid"] == 0
        assert result["fd_count"] == 0
