#!/usr/bin/env python
"""Unit tests for udp/nic/shm target_processes filtering."""

import time
from unittest.mock import MagicMock

from src.monitors.udp import UdpMonitor
from src.monitors.nic import NicMonitor
from src.monitors.shm import ShmMonitor

def test_udp_filters_target_processes(monitor_context):
    cfg = {
        "enabled": True,
        "interval": 2.0,
        "target_processes": ["zmb"],
        "target_ports": [8080],
        "min_packet_size": 0,
    }
    m = UdpMonitor(monitor_context, cfg)
    key_ok = MagicMock()
    key_ok.comm = b"zmb"
    key_bad = MagicMock()
    key_bad.comm = b"other"
    val = MagicMock(total_bytes=100, count=1)
    assert m.should_collect(key_ok, val) is True
    assert m.should_collect(key_bad, val) is False
    # unsupported ports warning
    assert any(
        "target_ports" in str(c) and "unsupported" in str(c).lower()
        for c in monitor_context.logger.warning.call_args_list
    ) or monitor_context.logger.warning.called

def test_udp_empty_targets_allow_all(monitor_context):
    cfg = {
        "enabled": True,
        "interval": 2.0,
        "target_processes": [],
        "min_packet_size": 0,
    }
    m = UdpMonitor(monitor_context, cfg)
    key = MagicMock()
    key.comm = b"any"
    val = MagicMock(total_bytes=10, count=1)
    assert m.should_collect(key, val) is True
    assert m.get_extra_cflags() == []

def test_udp_extra_cflags_with_targets(monitor_context):
    cfg = {
        "enabled": True,
        "interval": 2.0,
        "target_processes": ["zmb"],
        "min_packet_size": 0,
    }
    m = UdpMonitor(monitor_context, cfg)
    assert "-DENABLE_PID_FILTER=1" in m.get_extra_cflags()


def test_udp_empty_pid_filter_is_degraded_but_stays_enabled(monitor_context):
    cfg = {
        "enabled": True,
        "interval": 2.0,
        "target_processes": ["zmb"],
        "min_packet_size": 0,
    }
    m = UdpMonitor(monitor_context, cfg)
    m._ptm._pids = set()
    m._ptm._last_refresh = 1e18
    m.running = True
    m.last_success_ts = time.time()

    health = m.get_health()

    assert health["state"] == "degraded"
    assert health["pid_filter_enabled"] is True
    assert health["pid_match_count"] == 0
    assert health["reason_category"] is None
    assert "-DENABLE_PID_FILTER=1" in m.get_extra_cflags()


def test_udp_matched_pids_stay_healthy(monitor_context):
    cfg = {
        "enabled": True,
        "interval": 2.0,
        "target_processes": ["zmb"],
        "min_packet_size": 0,
    }
    m = UdpMonitor(monitor_context, cfg)
    m._ptm._pids = {10}
    m._ptm._last_refresh = 1e18
    m.running = True
    m.last_success_ts = time.time()

    health = m.get_health()

    assert health["state"] == "healthy"
    assert health["pid_match_count"] == 1

def test_nic_filters_target_processes(monitor_context):
    cfg = {
        "enabled": True,
        "interval": 2.0,
        "target_processes": ["trade"],
        "target_interfaces": ["eth0"],
        "min_queue_depth": 0,
        "min_latency_us": 0,
    }
    m = NicMonitor(monitor_context, cfg)
    key_ok = MagicMock()
    key_ok.comm = b"trade"
    key_bad = MagicMock()
    key_bad.comm = b"x"
    val = MagicMock(queue_events=0, total_ns=0, count=1)
    assert m.should_collect(key_ok, val) is True
    assert m.should_collect(key_bad, val) is False
    assert monitor_context.logger.warning.called

def test_udp_on_collect_tick_syncs_pid_allow(monitor_context):
    cfg = {
        "enabled": True,
        "interval": 2.0,
        "target_processes": ["zmb"],
        "min_packet_size": 0,
    }
    m = UdpMonitor(monitor_context, cfg)
    m.bpf = MagicMock()
    m._ptm.refresh = MagicMock()
    m._ptm.sync_pid_allow_map = MagicMock()
    m._on_collect_tick()
    m._ptm.sync_pid_allow_map.assert_called_with(m.bpf, "pid_allow")

def test_shm_uses_ptm(monitor_context):
    cfg = {
        "enabled": True,
        "interval": 2.0,
        "target_processes": ["zmb"],
        "target_shmids": [],
    }
    m = ShmMonitor(monitor_context, cfg)
    header = m.get_csv_header()
    assert "contention_rate" not in header
    assert "monitor_contention" not in ShmMonitor.CONFIG_SCHEMA
    assert "monitor_barriers" not in ShmMonitor.CONFIG_SCHEMA
    key_ok = MagicMock()
    key_ok.comm = b"zmb"
    key_ok.shmid = 1
    key_bad = MagicMock()
    key_bad.comm = b"nope"
    key_bad.shmid = 1
    assert m.should_collect(key_ok, MagicMock()) is True
    assert m.should_collect(key_bad, MagicMock()) is False


def test_udp_successful_calls_and_size_threshold(monitor_context):
    monitor = UdpMonitor(monitor_context, {
        "enabled": True, "interval": 2.0, "target_processes": ["zmb"],
        "min_packet_size": 64,
    })
    assert monitor.get_extra_cflags() == ["-DENABLE_PID_FILTER=1", "-DUDP_MIN_BYTES=64"]
    data = dict(timestamp=1, comm="zmb", direction=2, count=2, total_bytes=200,
                total_ns=7500, min_ns=2500, max_ns=5000)
    row = monitor.format_for_csv(data)
    assert row["direction"] == "RECV"
    assert row["packet_count"] == row["latency_sample_count"] == 2
    assert row["call_total_ns"] == 7500
    assert row["avg_latency_us"] == 3.75
    assert row["throughput_mbps"] == ""


def test_udp_flip_waits_for_old_writers_and_aggregates_slots(monitor_context):
    import ctypes as ct
    from tests.conftest import MockBPF

    class Key(ct.Structure):
        _fields_ = [("comm", ct.c_char * 16), ("direction", ct.c_uint), ("generation", ct.c_uint)]
        __hash__ = object.__hash__

    class Value(ct.Structure):
        _fields_ = [(k, ct.c_uint64) for k in
                    ("count", "total_bytes", "total_ns", "min_ns", "max_ns", "generation")]

    monitor = UdpMonitor(monitor_context, {"enabled": True, "interval": 2.0})
    monitor.bpf = MockBPF()
    table = monitor.bpf.get_table("udp_stats")
    old, new = Key(b"worker", 1, 0), Key(b"worker", 1, 1)
    table[old] = [Value(), Value(2, 200, 300, 100, 200), Value(1, 50, 50, 50, 50)]
    table[new] = [Value(1, 8, 10, 10, 10, 1), Value(10, 1000, 1000, 100, 100, 0)]
    generations = monitor.bpf.get_table("udp_generation")
    generations.Leaf = ct.c_uint
    generations[0] = ct.c_uint(0)
    sequence = MagicMock()
    # CPU 0 finishes the old write and starts a new one. CPU 1 was initially idle.
    sequence.__getitem__.side_effect = [[1, 2], [1, 3], [3, 3], [4, 4]]
    monitor.bpf._tables["udp_sequence"] = sequence
    counters = monitor.bpf.get_table("udp_failures")
    for i in range(7):
        counters[i] = [0, 0]
    counters[4] = [1, 2]
    monitor._collect_and_output()
    assert generations[0].value == 1
    assert list(table.keys()) == [new]
    assert sequence.__getitem__.call_count == 3
    monitor.output_controller.handle_data.assert_called_once()
    row = monitor.output_controller.handle_data.call_args[0][1]
    assert (row["count"], row["total_bytes"], row["total_ns"]) == (3, 250, 350)
    assert (row["min_ns"], row["max_ns"]) == (50, 200)
    assert monitor.get_health()["udp_failures"]["stats_failed"] == 3
    monitor._collect_and_output()
    assert monitor.collect_error_count == 1
    assert not table.keys()
    assert monitor.output_controller.handle_data.call_count == 2
    assert monitor.output_controller.handle_data.call_args[0][1]["count"] == 1


def test_udp_writer_timeout_preserves_unread_keys(monitor_context, monkeypatch):
    import ctypes as ct
    import pytest
    from tests.conftest import MockBPF

    monitor = UdpMonitor(monitor_context, {"enabled": True, "interval": 2.0})
    monitor.bpf = MockBPF()
    generations = monitor.bpf.get_table("udp_generation")
    generations.Leaf = ct.c_uint
    generations[0] = ct.c_uint(0)
    monitor.bpf.get_table("udp_sequence")[0] = [1]
    table = monitor.bpf.get_table("udp_stats")
    table["old"] = 123
    ticks = iter([0, 1])
    monkeypatch.setattr("src.monitors.udp.time.monotonic", lambda: next(ticks))
    with pytest.raises(RuntimeError, match="writers"):
        monitor._collect_and_output()
    assert table["old"] == 123
    monitor.output_controller.handle_data.assert_not_called()
