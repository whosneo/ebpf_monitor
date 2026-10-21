#!/usr/bin/env python
# encoding: utf-8
"""Unit tests for QueueDepthMonitor - Disk queue depth statistics."""

import pytest
from unittest.mock import MagicMock

from src.monitors.base import BaseMonitor, MonitorMode
from src.utils.decorators import register_monitor


@register_monitor("queue_depth")
class QueueDepthMonitor(BaseMonitor):
    """磁盘队列深度监控器 - 追踪磁盘I/O队列深度"""

    CONFIG_SCHEMA = {
        "interval": {
            "type": int,
            "required": False,
            "default": 2,
            "min": 1,
        }
    }

    # 统计 map 名 - 与 C 端 bio monitor 保持一致（D24 约定）
    STATS_TABLES = [("bio_stats", "default")]

    CSV_COLUMNS = [
        ("timestamp", "timestamp"),
        ("time_str", "time_str"),
        ("comm", "comm"),
        ("queue_depth", "queue_depth"),
        ("total_bytes", "total_bytes"),
        ("avg_latency_us", "avg_latency_us"),
    ]

    CONSOLE_FORMAT = (
        "{:<16} {:>8} {:>10} {:>10}",
        ["comm", "queue_depth", "total_bytes", "avg_latency_us"],
        ["COMM", "QUEUE_DEPTH", "BYTES", "AVG_US"],
    )

    PROMETHEUS_CONFIG = {
        "labels": [("comm", "comm")],
        "metrics": [
            ("queue_depth", "gauge", "Avg disk queue depth", "queue_depth", None),
        ],
    }

    def _initialize(self, config):
        """初始化磁盘队列深度监控器"""
        self.interval = int(config.get("interval") or 2)

    def should_collect(self, key, value):
        """始终收集"""
        return True

    def _normalize_stat_row(self, stat_data, record_type):
        """从stat_data中提取字段；未找到键时返回默认值"""
        out = dict(stat_data)
        # 确保所有声明式列都有默认值
        for col in ["comm", "queue_depth", "total_bytes", "avg_latency_us"]:
            if col not in out:
                out[col] = "" if col == "comm" else 0
        # 确保时间字段存在
        if "timestamp" not in out:
            out["timestamp"] = time.time()
        if "time_str" not in out:
            out["time_str"] = MonitorDataUtils.format_timestamp(out["timestamp"])
        return out


class TestQueueDepthMonitor:
    """QueueDepthMonitor单元测试"""

    def test_default_config(self):
        """测试默认配置"""
        cfg = QueueDepthMonitor.get_default_config()
        assert cfg["enabled"] is True
        assert cfg["interval"] == 2

    def test_validate_config_ok(self):
        """测试配置验证通过"""
        QueueDepthMonitor.validate_config({"enabled": True, "interval": 2})

    def test_validate_config_disabled_ok(self):
        """测试禁用配置验证"""
        QueueDepthMonitor.validate_config({"enabled": False})

    def test_validate_config_bad_min(self):
        """测试间隔过小应失败"""
        with pytest.raises(ValueError):
            QueueDepthMonitor.validate_config({"enabled": True, "interval": 0})

    def test_csv_header(self, monitor_context, sample_config):
        """测试CSV表头生成"""
        m = QueueDepthMonitor(monitor_context, sample_config)
        header = m.get_csv_header()
        assert "queue_depth" in header

    def test_prometheus_config(self, monitor_context, sample_config):
        """测试Prometheus配置"""
        m = QueueDepthMonitor(monitor_context, sample_config)
        pcfg = m.get_prometheus_config()
        assert "metrics" in pcfg

    def test_should_collect_default_true(self, monitor_context, sample_config):
        """测试should_collect返回True"""
        m = QueueDepthMonitor(monitor_context, sample_config)
        key = MagicMock()
        val = MagicMock()
        assert m.should_collect(key, val) is True

    def test_iter_stats_tables(self, monitor_context, sample_config):
        """测试STATS_TABLES正确产出"""
        m = QueueDepthMonitor(monitor_context, sample_config)
        tables = list(m._iter_stats_tables())
        assert tables == [("bio_stats", "default")]

    def test_normalize_stat_row_with_data(self, monitor_context, sample_config):
        """测试归一化带完整数据"""
        m = QueueDepthMonitor(monitor_context, sample_config)
        stat_data = {
            "timestamp": 1234.5,
            "time_str": "12:34:56",
            "comm": "test_process",
            "queue_depth": 5,
            "total_bytes": 4096,
        }
        result = m._normalize_stat_row(stat_data, "default")
        assert result["comm"] == "test_process"
        assert result["queue_depth"] == 5
        assert result["total_bytes"] == 4096

    def test_normalize_stat_row_missing_keys(self, monitor_context, sample_config):
        """测试归一化缺少键时的默认值"""
        m = QueueDepthMonitor(monitor_context, sample_config)
        stat_data = {
            "timestamp": 1234.5,
            "time_str": "12:34:56",
            # 有意缺少一些键
        }
        result = m._normalize_stat_row(stat_data, "default")
        # 应该有默认值
        assert result["comm"] == ""
        assert result["queue_depth"] == 0
        assert result["total_bytes"] == 0
        assert result["avg_latency_us"] == 0