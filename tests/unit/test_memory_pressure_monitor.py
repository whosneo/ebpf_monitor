#!/usr/bin/env python
# encoding: utf-8
"""Unit tests for MemoryPressureMonitor - memory pressure statistics."""

import pytest
from unittest.mock import MagicMock

from src.monitors.memory_pressure import MemoryPressureMonitor


class TestMemoryPressureMonitor:
    """MemoryPressureMonitor单元测试"""

    def test_default_config(self):
        """测试默认配置（monitor_pressure默认false）"""
        cfg = MemoryPressureMonitor.get_default_config()
        assert cfg["enabled"] is True
        assert cfg["interval"] == 5
        assert cfg["monitor_pressure"] is False

    def test_validate_config_ok(self):
        """测试配置验证通过"""
        MemoryPressureMonitor.validate_config({
            "enabled": True, "interval": 5, "monitor_pressure": True
        })

    def test_validate_config_disabled_ok(self):
        """测试禁用配置验证"""
        MemoryPressureMonitor.validate_config({"enabled": False})

    def test_validate_config_bad_min(self):
        """测试间隔过小应失败"""
        with pytest.raises(ValueError):
            MemoryPressureMonitor.validate_config({"enabled": True, "interval": 0})

    def test_should_collect_false_by_default(self, monitor_context, sample_config):
        """测试默认monitor_pressure=false时should_collect返回False"""
        m = MemoryPressureMonitor(monitor_context, sample_config)
        key = MagicMock()
        val = MagicMock()
        assert m.should_collect(key, val) is False

    def test_should_collect_true_when_enabled(self, monitor_context, sample_config):
        """测试monitor_pressure=true时should_collect返回True"""
        m = MemoryPressureMonitor(monitor_context, sample_config)
        # 手动设置monitor_pressure
        m.monitor_pressure = True
        key = MagicMock()
        val = MagicMock()
        assert m.should_collect(key, val) is True

    def test_iter_stats_tables(self, monitor_context, sample_config):
        """测试STATS_TABLES产出"""
        m = MemoryPressureMonitor(monitor_context, sample_config)
        tables = list(m._iter_stats_tables())
        assert tables == [("pressure_stats", "default")]

    def test_normalize_stat_row_with_data(self, monitor_context, sample_config):
        """测试归一化带完整数据"""
        m = MemoryPressureMonitor(monitor_context, sample_config)
        # 先设置monitor_pressure=True
        m.monitor_pressure = True
        stat_data = {
            "timestamp": 1234.5,
            "time_str": "12:34:56",
            "pg_scanned": 100,
            "pg_active": 50,
            "pg_inactive": 30,
            "pg_fault_minor": 5,
            "pg_fault_major": 1,
        }
        result = m._normalize_stat_row(stat_data, "default")
        assert result["pg_scanned"] == 100
        assert result["pg_active"] == 50
        assert result["pg_fault_minor"] == 5

    def test_normalize_stat_row_missing_keys(self, monitor_context, sample_config):
        """测试归一化缺少键时的默认值"""
        m = MemoryPressureMonitor(monitor_context, sample_config)
        # 先设置monitor_pressure=True
        m.monitor_pressure = True
        stat_data = {
            "timestamp": 1234.5,
            "time_str": "12:34:56",
            # 有意缺少一些键
        }
        result = m._normalize_stat_row(stat_data, "default")
        # 应该有默认值0
        assert result["pg_scanned"] == 0
        assert result["pg_active"] == 0
        assert result["pg_fault_minor"] == 0
