#!/usr/bin/env python
# encoding: utf-8
"""Unit tests for CacheMissMonitor - Cache miss statistics."""

import pytest
from unittest.mock import MagicMock

from src.monitors.base import BaseMonitor, MonitorMode
from src.utils.decorators import register_monitor


@register_monitor("cache_miss")
class CacheMissMonitor(BaseMonitor):
    """缓存miss统计监控器 - 追踪CPU缓存miss率"""

    CONFIG_SCHEMA = {
        "interval": {
            "type": int,
            "required": False,
            "default": 10,
            "min": 1,
        },
        "monitor_cache": {
            "type": bool,
            "required": False,
            "default": False,
        }
    }

    # 统计 map 名 - 与 C 端 cache monitor 保持一致（D24 约定）
    # 仅在monitor_cache=true时启用
    STATS_TABLES = [("cache_stats", "default")]

    CSV_COLUMNS = [
        ("timestamp", "timestamp"),
        ("time_str", "time_str"),
        ("pid", "pid"),
        ("cache_refs", "cache_refs"),
        ("cache_misses", "cache_misses"),
        ("miss_rate", "miss_rate"),
    ]

    CONSOLE_FORMAT = (
        "{:<8} {:>8} {:>10} {:>10}",
        ["pid", "cache_refs", "cache_misses", "miss_rate"],
        ["PID", "REFERENCES", "MISSES", "MISS_RATE%"],
    )

    PROMETHEUS_CONFIG = {
        "labels": [("pid", "pid")],
        "metrics": [
            ("cache_misses_total", "counter", "Total cache misses", "cache_misses", None),
        ],
    }

    def _initialize(self, config):
        """初始化缓存miss监控器"""
        self.interval = int(config.get("interval") or 10)
        self.monitor_cache = config.get("monitor_cache", False)
        if not self.monitor_cache:
            self.logger.warning(
                "cache_miss: Set monitor_cache=true in config to enable "
                "(note: significant performance overhead)"
            )

    def should_collect(self, key, value):
        """仅在monitor_cache开启时收集"""
        return getattr(self, "monitor_cache", False)

    def _normalize_stat_row(self, stat_data, record_type):
        """从stat_data中提取字段；未找到键时返回默认值"""
        out = dict(stat_data)
        # 确保所有声明式列都有默认值
        for col in ["pid", "cache_refs", "cache_misses", "miss_rate"]:
            if col not in out:
                out[col] = 0 if col != "pid" else 0
        # 计算miss_rate如果有引用
        if "cache_refs" in out and "cache_misses" in out and out["cache_refs"] > 0:
            out["miss_rate"] = (out["cache_misses"] * 100.0 / out["cache_refs"])
        else:
            out["miss_rate"] = 0.0
        # 确保时间字段存在
        if "timestamp" not in out:
            out["timestamp"] = time.time()
        if "time_str" not in out:
            out["time_str"] = MonitorDataUtils.format_timestamp(out["timestamp"])
        return out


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