#!/usr/bin/env python
"""Unit tests for QueueDepthMonitor - per-process disk inflight, not bio_stats."""

import pytest
from unittest.mock import MagicMock

from src.monitors.queue_depth import QueueDepthMonitor


class TestQueueDepthMonitor:
    def test_default_config(self):
        cfg = QueueDepthMonitor.get_default_config()
        assert cfg["enabled"] is True
        assert cfg["interval"] == 2

    def test_validate_config_ok(self):
        QueueDepthMonitor.validate_config({"enabled": True, "interval": 2})

    def test_validate_config_disabled_ok(self):
        QueueDepthMonitor.validate_config({"enabled": False})

    def test_validate_config_bad_min(self):
        with pytest.raises(ValueError):
            QueueDepthMonitor.validate_config({"enabled": True, "interval": 0})

    def test_csv_header(self, monitor_context, sample_config):
        header = QueueDepthMonitor(monitor_context, sample_config).get_csv_header()
        assert "avg_queue_depth" in header
        assert "avg_latency_us" in header
        assert header.count("timestamp") == 1

    def test_prometheus_config(self, monitor_context, sample_config):
        metrics = QueueDepthMonitor(monitor_context, sample_config).get_prometheus_config()["metrics"]
        assert metrics[0][0] == "disk_inflight_avg"

    def test_should_collect_default_true(self, monitor_context, sample_config):
        m = QueueDepthMonitor(monitor_context, sample_config)
        assert m.should_collect(MagicMock(), MagicMock()) is True

    def test_iter_stats_tables_is_not_bio(self, monitor_context, sample_config):
        m = QueueDepthMonitor(monitor_context, sample_config)
        assert list(m._iter_stats_tables()) == [("queue_depth_stats", "default")]

    def test_normalize_computes_averages(self, monitor_context, sample_config):
        m = QueueDepthMonitor(monitor_context, sample_config)
        result = m._normalize_stat_row({
            "comm": b"dd",
            "count": 4,
            "total_bytes": 4096,
            "total_depth": 10,
            "total_ns": 4000,
            "min_ns": 500,
            "max_ns": 1500,
        }, "default")
        assert result["comm"] == "dd"
        assert result["count"] == 4
        assert result["total_bytes"] == 4096
        assert result["avg_queue_depth"] == 2.5
        assert result["avg_latency_us"] == 1.0
        assert result["min_latency_us"] == 0.5
        assert result["max_latency_us"] == 1.5

    def test_normalize_stat_row_missing_keys(self, monitor_context, sample_config):
        m = QueueDepthMonitor(monitor_context, sample_config)
        result = m._normalize_stat_row({}, "default")
        assert result["comm"] == ""
        assert result["count"] == 0
        assert result["avg_queue_depth"] == 0
        assert result["avg_latency_us"] == 0

    def test_c_file_does_not_reuse_bio_stats(self):
        with open("src/ebpf/queue_depth.c", "r", encoding="utf-8") as handle:
            text = handle.read()
        assert "BPF_HASH(queue_depth_stats" in text
        assert "BPF_HASH(bio_stats" not in text
        assert "TRACEPOINT_PROBE(block, block_rq_issue)" in text
        assert "TRACEPOINT_PROBE(block, block_rq_complete)" in text
        assert "不是硬件队列" in text
