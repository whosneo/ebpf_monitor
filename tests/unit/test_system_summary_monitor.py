#!/usr/bin/env python
# encoding: utf-8
"""Unit tests for SystemSummaryMonitor - system-wide aggregated metrics."""

import pytest
from unittest.mock import MagicMock

from src.monitors.base import BaseMonitor, MonitorMode
from src.utils.decorators import register_monitor


@register_monitor("system_summary")
class SystemSummaryMonitor(BaseMonitor):
    """系统-wide汇总监控器 - 从BPF map读取聚合指标"""

    CONFIG_SCHEMA = {
        "interval": {
            "type": int,
            "required": False,
            "default": 10,
            "min": 1,
        }
    }

    # 统计 map 名必须与 C 端保持一致（D24 约定）
    STATS_TABLES = [("system_stats", "default")]

    CSV_COLUMNS = [
        ("timestamp", "timestamp"),
        ("time_str", "time_str"),
        ("context_switches", "context_switches"),
        ("cpu_interrupts", "cpu_interrupts"),
        ("syscalls", "syscalls"),
        ("cpu_load_1m", "cpu_load_1m"),
        ("cpu_load_5m", "cpu_load_5m"),
        ("cpu_load_15m", "cpu_load_15m"),
        ("process_count", "process_count"),
    ]

    CONSOLE_FORMAT = (
        "{:<22} {:>12} {:>12} {:>12}",
        ["time_str", "context_switches", "cpu_interrupts", "syscalls"],
        ["TIME", "CTX/S", "IRQ/S", "SYSC/S"],
    )

    PROMETHEUS_CONFIG = {
        "labels": [],
        "metrics": [
            ("context_switches_total", "counter", "Total context switches", "context_switches", None),
            ("cpu_interrupts_total", "counter", "Total CPU interrupts", "cpu_interrupts", None),
            ("syscalls_total", "counter", "Total syscalls", "syscalls", None),
        ],
    }

    def _initialize(self, config):
        """初始化系统-wide汇总监控器"""
        self.interval = int(config.get("interval") or 10)

    def should_collect(self, key, value):
        """始终收集"""
        return True

    def _normalize_stat_row(self, stat_data, record_type):
        """从stat_data中提取字段；未找到键时返回默认值0"""
        out = dict(stat_data)
        # 确保所有声明式列都有默认值
        for col in ["context_switches", "cpu_interrupts", "syscalls",
                     "cpu_load_1m", "cpu_load_5m", "cpu_load_15m", "process_count"]:
            if col not in out:
                out[col] = 0
        # 确保时间字段存在
        if "timestamp" not in out:
            out["timestamp"] = time.time()
        if "time_str" not in out:
            out["time_str"] = MonitorDataUtils.format_timestamp(out["timestamp"])
        return out


class TestSystemSummaryMonitor:
    """SystemSummaryMonitor单元测试"""

    def test_default_config(self):
        """测试默认配置"""
        cfg = SystemSummaryMonitor.get_default_config()
        assert cfg["enabled"] is True
        assert cfg["interval"] == 10

    def test_validate_config_ok(self):
        """测试配置验证通过"""
        SystemSummaryMonitor.validate_config({"enabled": True, "interval": 10})

    def test_validate_config_disabled_ok(self):
        """测试禁用配置验证"""
        SystemSummaryMonitor.validate_config({"enabled": False})

    def test_validate_config_bad_min(self):
        """测试间隔过小应失败"""
        with pytest.raises(ValueError):
            SystemSummaryMonitor.validate_config({"enabled": True, "interval": 0})

    def test_csv_header(self, monitor_context, sample_config):
        """测试CSV表头生成"""
        m = SystemSummaryMonitor(monitor_context, sample_config)
        header = m.get_csv_header()
        assert "timestamp" in header

    def test_prometheus_config(self, monitor_context, sample_config):
        """测试Prometheus配置"""
        m = SystemSummaryMonitor(monitor_context, sample_config)
        pcfg = m.get_prometheus_config()
        assert "metrics" in pcfg

    def test_should_collect_default_true(self, monitor_context, sample_config):
        """测试should_collect返回True"""
        m = SystemSummaryMonitor(monitor_context, sample_config)
        key = MagicMock()
        val = MagicMock()
        assert m.should_collect(key, val) is True

    def test_iter_stats_tables(self, monitor_context, sample_config):
        """测试STATS_TABLES正确产出"""
        m = SystemSummaryMonitor(monitor_context, sample_config)
        tables = list(m._iter_stats_tables())
        assert tables == [("system_stats", "default")]

    def test_normalize_stat_row_with_data(self, monitor_context, sample_config):
        """测试归一化带完整数据"""
        m = SystemSummaryMonitor(monitor_context, sample_config)
        stat_data = {
            "timestamp": 1234.5,
            "time_str": "12:34:56",
            "context_switches": 100,
            "cpu_interrupts": 500,
            "syscalls": 2000,
        }
        result = m._normalize_stat_row(stat_data, "default")
        assert result["context_switches"] == 100
        assert result["cpu_interrupts"] == 500
        assert result["syscalls"] == 2000

    def test_normalize_stat_row_missing_keys(self, monitor_context, sample_config):
        """测试归一化缺少键时的默认值"""
        m = SystemSummaryMonitor(monitor_context, sample_config)
        stat_data = {
            "timestamp": 1234.5,
            "time_str": "12:34:56",
            # 有意缺少一些键
        }
        result = m._normalize_stat_row(stat_data, "default")
        # 应该有默认值0
        assert result["context_switches"] == 0
        assert result["cpu_interrupts"] == 0
        assert result["syscalls"] == 0
        assert result["cpu_load_1m"] == 0
        assert result["cpu_load_5m"] == 0
        assert result["cpu_load_15m"] == 0
        assert result["process_count"] == 0