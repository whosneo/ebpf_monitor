#!/usr/bin/env python
# encoding: utf-8
"""Unit tests for CacheMissMonitor - cache miss statistics."""

import pytest
from unittest.mock import MagicMock

from src.monitors.cache_miss import CacheMissMonitor


class TestCacheMissMonitor:
    """CacheMissMonitor单元测试"""

    def test_default_config(self):
        """测试默认配置（monitor_cache默认false）"""
        cfg = CacheMissMonitor.get_default_config()
        assert cfg["enabled"] is True
        assert cfg["interval"] == 10
        assert cfg["monitor_cache"] is False

    def test_validate_config_ok(self):
        """测试配置验证通过"""
        CacheMissMonitor.validate_config({
            "enabled": True, "interval": 10, "monitor_cache": True
        })

    def test_validate_config_disabled_ok(self):
        """测试禁用配置验证"""
        CacheMissMonitor.validate_config({"enabled": False})

    def test_validate_config_bad_min(self):
        """测试间隔过小应失败"""
        with pytest.raises(ValueError):
            CacheMissMonitor.validate_config({"enabled": True, "interval": 0})

    def test_should_collect_false_by_default(self, monitor_context, sample_config):
        """测试默认monitor_cache=false时should_collect返回False"""
        m = CacheMissMonitor(monitor_context, sample_config)
        key = MagicMock()
        val = MagicMock()
        assert m.should_collect(key, val) is False

    def test_should_collect_true_when_enabled(self, monitor_context, sample_config):
        """测试monitor_cache=true时should_collect返回True"""
        m = CacheMissMonitor(monitor_context, sample_config)
        # 手动设置monitor_cache
        m.monitor_cache = True
        key = MagicMock()
        val = MagicMock()
        assert m.should_collect(key, val) is True

    def test_iter_stats_tables(self, monitor_context, sample_config):
        """测试STATS_TABLES产出"""
        m = CacheMissMonitor(monitor_context, sample_config)
        tables = list(m._iter_stats_tables())
        assert tables == [("cache_stats", "default")]

    def test_normalize_stat_row_with_data(self, monitor_context, sample_config):
        """测试归一化带完整数据"""
        m = CacheMissMonitor(monitor_context, sample_config)
        # 先设置monitor_cache=True
        m.monitor_cache = True
        stat_data = {
            "timestamp": 1234.5,
            "time_str": "12:34:56",
            "pid": 1234,
            "cache_refs": 1000000,
            "cache_misses": 50000,
        }
        result = m._normalize_stat_row(stat_data, "default")
        assert result["pid"] == 1234
        assert result["cache_refs"] == 1000000
        assert result["cache_misses"] == 50000
        # miss_rate should be calculated
        assert abs(result["miss_rate"] - 5.0) < 0.1

    def test_normalize_stat_row_no_refs(self, monitor_context, sample_config):
        """测试当cache_refs=0时miss_rate为0"""
        m = CacheMissMonitor(monitor_context, sample_config)
        # 先设置monitor_cache=True
        m.monitor_cache = True
        stat_data = {
            "timestamp": 1234.5,
            "time_str": "12:34:56",
            "pid": 1234,
            "cache_refs": 0,
            "cache_misses": 0,
        }
        result = m._normalize_stat_row(stat_data, "default")
        assert result["pid"] == 1234
        assert result["cache_refs"] == 0
        assert result["cache_misses"] == 0
        assert result["miss_rate"] == 0.0
