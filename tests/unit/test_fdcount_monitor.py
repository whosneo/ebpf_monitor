#!/usr/bin/env python
# encoding: utf-8
"""Unit tests for FdcountMonitor - File descriptor count statistics."""

import pytest
from unittest.mock import MagicMock

from src.monitors.base import BaseMonitor, MonitorMode
from src.utils.decorators import register_monitor


@register_monitor("fdcount")
class FdcountMonitor(BaseMonitor):
    """进程文件描述符计数监控器 - 统计聚合模式

    通过 kprobe/tracepoint 监控 sys_open/sys_close，
    统计每个进程当前的打开文件描述符数量。
    """

    CONFIG_SCHEMA = {
        "interval": {
            "type": int,
            "required": False,
            "default": 2,
            "min": 1,
        }
    }

    # 统计 map 名必须与 C 端 BPF_HASH(map_name, ...) 一致（D24 约定）
    # C 端: BPF_HASH(pid_fd_count, u32, u64)
    STATS_TABLES = [("pid_fd_count", "default")]

    CSV_COLUMNS = [
        ("comm", "comm"),
        ("pid", "pid"),
        ("fd_count", "fd_count"),
    ]

    CONSOLE_FORMAT = (
        "{:<10} {:>5} {:>8}",
        ["comm", "pid", "fd_count"],
        ["COMM", "PID", "FD_COUNT"],
    )

    PROMETHEUS_CONFIG = {
        "labels": [
            ("comm", "comm"),
            ("pid", "pid"),
        ],
        "metrics": [
            ("fd_count", "gauge", "File descriptor count", "fd_count", None),
        ],
    }

    def _initialize(self, config):
        """可选初始化"""
        self.interval = int(config.get("interval") or 2)

    def should_collect(self, key, value):
        """是否收集数据 - 始终收集"""
        return True

    def _normalize_stat_row(self, stat_data, record_type):
        """归一化统计行，提取 fd_count 相关字段"""
        out = dict(stat_data)
        out["comm"] = __import__('src.utils.monitor_data_utils').monitor_data_utils.decode_comm(out.get("comm", b""))
        out["pid"] = int(out.get("pid") or 0)
        out["fd_count"] = int(out.get("fd_count") or 0)
        return out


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