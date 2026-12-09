#!/usr/bin/env python
"""Unit tests for restart/watchdog/retention/drop counters."""

import os
import time
from unittest.mock import MagicMock


from src.utils.csv_writer import select_files_for_retention, CsvWriter
from src.ebpf_monitor import eBPFMonitor, MonitorStatus
from src.monitors.base import BaseMonitor
from src.utils.decorators import register_monitor

@register_monitor("stab_dummy")
class StabDummy(BaseMonitor):
    CONFIG_SCHEMA = {}
    CSV_COLUMNS = [("x", "x")]

def test_select_files_retention_max_files(tmp_path):
    now = time.time()
    files = [
        (str(tmp_path / "m_20200101_000001.csv"), now - 100, 100),
        (str(tmp_path / "m_20200101_000002.csv"), now - 50, 100),
        (str(tmp_path / "m_20200101_000003.csv"), now - 10, 100),
    ]
    # keep only 2 newest
    deleted = select_files_for_retention(files, max_age_days=30, max_total_bytes=10**9, max_files=2)
    assert len(deleted) == 1
    assert deleted[0].endswith("000001.csv")

def test_select_files_retention_age():
    now = time.time()
    files = [
        ("old.csv", now - 10 * 86400, 10),
        ("new.csv", now - 1, 10),
    ]
    deleted = select_files_for_retention(files, max_age_days=7, max_total_bytes=10**9, max_files=100)
    assert "old.csv" in deleted
    assert "new.csv" not in deleted

def test_csv_writer_apply_retention_deletes(tmp_path):
    logger = MagicMock()
    # create files
    for i in range(5):
        p = tmp_path / "nic_2020010{}_120000.csv".format(i)
        p.write_text("a")
        os.utime(p, (time.time() - i * 100, time.time() - i * 100))
    w = CsvWriter(
        tmp_path,
        ",",
        True,
        logger,
        retention={
            "enabled": True,
            "max_age_days": 365,
            "max_total_bytes_mb": 4096,
            "max_files_per_monitor": 2,
        },
    )
    deleted = w.apply_retention(force=True)
    assert len(deleted) >= 3
    remaining = list(tmp_path.glob("*.csv"))
    assert len(remaining) <= 2

def test_output_drop_count():
    from src.utils.output_controller import OutputController
    from collections import deque

    oc = MagicMock(spec=OutputController)
    # drive real handle_data logic by constructing minimal object
    real = object.__new__(OutputController)
    real.running = True
    real.monitors = {"m": MagicMock()}
    real.buffer_size = 2
    real.buffer_lock = __import__("threading").Lock()
    real.data_buffer = {"m": deque(maxlen=2)}
    real.output_drop_count = __import__("collections").defaultdict(int)
    real.logger = MagicMock()
    # call real method
    OutputController.handle_data(real, "m", {"a": 1})
    OutputController.handle_data(real, "m", {"a": 2})
    OutputController.handle_data(real, "m", {"a": 3})  # should drop
    assert real.output_drop_count["m"] >= 1

def test_restart_monitor_factory_only():
    """restart_monitor must create via factory, never reuse cleaned instance."""
    context = MagicMock()
    logger = MagicMock()
    context.get_logger.return_value = logger
    context.output_controller = MagicMock()

    app_cfg = MagicMock()
    app_cfg.watchdog_enabled = False
    app_cfg.watchdog_interval = 10
    app_cfg.watchdog_stale_intervals = 5
    app_cfg.watchdog_error_delta = 50
    app_cfg.watchdog_max_restarts_per_window = 3
    app_cfg.watchdog_restart_window_s = 60
    context.config_manager.get_app_config.return_value = app_cfg
    context.config_manager.get_monitors_config.return_value = MagicMock(stab_dummy={
        "enabled": True, "interval": 1.0
    })

    registry = MagicMock()
    registry.get_registered_monitors.return_value = {"stab_dummy": StabDummy}
    registry.get_monitor_names.return_value = ["stab_dummy"]
    context.get_monitor_registry.return_value = registry

    old = MagicMock()
    old.is_running.return_value = True
    old.enabled = True
    created = []

    new = MagicMock()
    new.enabled = True
    new.load_ebpf_program.return_value = True
    new.run.return_value = True
    new.collect_error_count = 0

    factory = MagicMock()

    def create_monitor(cls, name, cfg, ignore_enabled=False):
        created.append((cls, name, ignore_enabled))
        return new

    factory.create_monitor.side_effect = create_monitor
    context.get_monitor_factory.return_value = factory

    mon = eBPFMonitor.__new__(eBPFMonitor)
    mon.context = context
    mon.logger = logger
    mon.monitor_registry = registry
    mon.output_controller = context.output_controller
    mon.monitors_config = context.config_manager.get_monitors_config()
    mon.all_monitors = {"stab_dummy": StabDummy}
    mon.selected_monitors = ["stab_dummy"]
    mon.monitors = {"stab_dummy": old}
    mon.monitor_status = {"stab_dummy": MonitorStatus("stab_dummy", loaded=True, running=True)}
    mon.running = True
    mon.state_lock = __import__("threading").RLock()
    mon.stats = {"start_time": time.time()}
    mon.watchdog_enabled = False
    mon.watchdog_interval = 10
    mon.watchdog_stale_intervals = 5
    mon.watchdog_error_delta = 50
    mon.watchdog_max_restarts_per_window = 3
    mon.watchdog_restart_window_s = 60
    mon._watchdog_thread = None
    mon._watchdog_stop = __import__("threading").Event()

    ok = mon.restart_monitor("stab_dummy", reason="test")
    assert ok is True
    old.stop.assert_called()
    old.cleanup.assert_called()
    factory.create_monitor.assert_called()
    assert created == [(StabDummy, "stab_dummy", False)]
    assert mon.monitors["stab_dummy"] is new
    assert mon.monitors["stab_dummy"] is not old
    assert mon.monitor_status["stab_dummy"].restart_count == 1

def test_restart_preserves_explicit_selection():
    """-m 显式选择的监控器重启后仍忽略 enabled: false。"""
    old = MagicMock()
    old.is_running.return_value = True
    new = MagicMock()
    new.enabled = True
    new.load_ebpf_program.return_value = True
    new.run.return_value = True
    new.collect_error_count = 0
    calls = []

    def create_monitor(cls, name, cfg, ignore_enabled=False):
        calls.append(ignore_enabled)
        return new

    mon, _factory, _context = _make_restart_harness(old, create_monitor)
    mon._explicit_monitors = True

    assert mon.restart_monitor("stab_dummy", reason="explicit") is True
    assert calls == [True]


def test_restart_backoff_degraded():
    context = MagicMock()
    logger = MagicMock()
    context.get_logger.return_value = logger
    mon = eBPFMonitor.__new__(eBPFMonitor)
    mon.logger = logger
    mon.context = context
    mon.all_monitors = {"stab_dummy": StabDummy}
    mon.monitors = {}
    mon.monitor_status = {
        "stab_dummy": MonitorStatus("stab_dummy")
    }
    mon.monitor_status["stab_dummy"].restart_timestamps = [time.time()] * 3
    mon.watchdog_max_restarts_per_window = 3
    mon.watchdog_restart_window_s = 60
    mon.state_lock = __import__("threading").RLock()
    mon.monitors_config = MagicMock()
    ok = mon.restart_monitor("stab_dummy", reason="storm")
    assert ok is False
    assert mon.monitor_status["stab_dummy"].degraded is True

def _make_restart_harness(old, factory_side_effect):
    """Minimal eBPFMonitor shell for restart_monitor tests."""
    context = MagicMock()
    logger = MagicMock()
    context.get_logger.return_value = logger
    context.output_controller = MagicMock()
    context.config_manager.get_monitors_config.return_value = MagicMock(
        stab_dummy={"enabled": True, "interval": 1.0}
    )
    factory = MagicMock()
    factory.create_monitor.side_effect = factory_side_effect
    context.get_monitor_factory.return_value = factory

    mon = eBPFMonitor.__new__(eBPFMonitor)
    mon.context = context
    mon.logger = logger
    mon.output_controller = context.output_controller
    mon.monitors_config = context.config_manager.get_monitors_config()
    mon.all_monitors = {"stab_dummy": StabDummy}
    mon.monitors = {"stab_dummy": old} if old is not None else {}
    mon.monitor_status = {
        "stab_dummy": MonitorStatus("stab_dummy", loaded=True, running=True)
    }
    mon.state_lock = __import__("threading").RLock()
    mon.watchdog_max_restarts_per_window = 3
    mon.watchdog_restart_window_s = 60
    return mon, factory, context

def test_restart_load_failure_keeps_old_instance():
    """AC1: load fail after restart must not drop the monitor key / old instance."""
    old = MagicMock()
    old.is_running.return_value = True
    failed = MagicMock()
    failed.enabled = True
    failed.load_ebpf_program.return_value = False

    mon, factory, context = _make_restart_harness(old, lambda *a, **k: failed)
    ok = mon.restart_monitor("stab_dummy", reason="load_fail")
    assert ok is False
    # Old instance still in map — coverage not lost
    assert "stab_dummy" in mon.monitors
    assert mon.monitors["stab_dummy"] is old
    # Old was not torn down (create-new-first path)
    old.stop.assert_not_called()
    old.cleanup.assert_not_called()
    failed.cleanup.assert_called()
    assert mon.monitor_status["stab_dummy"].error == "reload load failed"
    # Not "running with no instance"
    assert mon.monitors["stab_dummy"] is not None

def test_restart_create_failure_keeps_old_instance():
    """AC1: factory create exception leaves previous monitor in place."""
    old = MagicMock()
    old.is_running.return_value = True

    def boom(*a, **k):
        raise RuntimeError("factory down")

    mon, factory, context = _make_restart_harness(old, boom)
    ok = mon.restart_monitor("stab_dummy", reason="create_fail")
    assert ok is False
    assert mon.monitors["stab_dummy"] is old
    old.stop.assert_not_called()
    assert "create failed" in (mon.monitor_status["stab_dummy"].error or "")

def test_restart_run_failure_keeps_new_instance_in_map():
    """AC1: run fail still leaves a monitor entry (new instance, not running)."""
    old = MagicMock()
    old.is_running.return_value = True
    new = MagicMock()
    new.enabled = True
    new.load_ebpf_program.return_value = True
    new.run.return_value = False
    new.collect_error_count = 0

    mon, factory, context = _make_restart_harness(old, lambda *a, **k: new)
    ok = mon.restart_monitor("stab_dummy", reason="run_fail")
    assert ok is False
    assert "stab_dummy" in mon.monitors
    assert mon.monitors["stab_dummy"] is new
    assert mon.monitor_status["stab_dummy"].running is False
    assert mon.monitor_status["stab_dummy"].loaded is True
    assert mon.monitor_status["stab_dummy"].error == "reload run failed"
    old.stop.assert_called()
    old.cleanup.assert_called()

def test_watchdog_triggers_on_dead_thread():
    mon = eBPFMonitor.__new__(eBPFMonitor)
    mon.logger = MagicMock()
    mon.watchdog_stale_intervals = 5
    mon.watchdog_error_delta = 50
    mon.stats = {"start_time": time.time()}
    mon.state_lock = __import__("threading").RLock()

    fake = MagicMock()
    fake.is_thread_alive.return_value = False
    fake.interval = 2
    fake.last_success_ts = time.time()
    fake.collect_error_count = 0

    mon.monitors = {"stab_dummy": fake}
    mon.monitor_status = {
        "stab_dummy": MonitorStatus("stab_dummy", running=True)
    }
    mon.monitor_status["stab_dummy"].last_error_count_snapshot = 0

    called = []

    def fake_restart(name, reason=""):
        called.append((name, reason))
        return True

    mon.restart_monitor = fake_restart
    mon._watchdog_tick()
    assert called and called[0][1] == "dead_thread"

def test_watchdog_skips_no_success_yet_when_waiting_for_process():
    """AC2: soft-wait must not thrash via no_success_yet when last_success_ts==0."""
    mon = eBPFMonitor.__new__(eBPFMonitor)
    mon.logger = MagicMock()
    mon.watchdog_stale_intervals = 5
    mon.watchdog_error_delta = 50
    # started long ago so no_success_yet would fire without the soft-wait skip
    mon.stats = {"start_time": time.time() - 1000}
    mon.state_lock = __import__("threading").RLock()

    fake = MagicMock()
    fake.is_thread_alive.return_value = True
    fake.interval = 2
    fake.last_success_ts = 0
    fake.collect_error_count = 0
    fake.waiting_for_process = True

    mon.monitors = {"ufunc": fake}
    mon.monitor_status = {"ufunc": MonitorStatus("ufunc", running=True)}
    mon.monitor_status["ufunc"].last_error_count_snapshot = 0

    called = []

    def fake_restart(name, reason=""):
        called.append((name, reason))
        return True

    mon.restart_monitor = fake_restart
    mon._watchdog_tick()
    assert called == [], "watchdog must not restart soft-wait monitor for no_success_yet; got {}".format(called)

def test_watchdog_still_restarts_dead_thread_during_soft_wait():
    """Dead thread remains a restart trigger even while waiting_for_process."""
    mon = eBPFMonitor.__new__(eBPFMonitor)
    mon.logger = MagicMock()
    mon.watchdog_stale_intervals = 5
    mon.watchdog_error_delta = 50
    mon.stats = {"start_time": time.time() - 1000}
    mon.state_lock = __import__("threading").RLock()

    fake = MagicMock()
    fake.is_thread_alive.return_value = False
    fake.interval = 2
    fake.last_success_ts = 0
    fake.collect_error_count = 0
    fake.waiting_for_process = True

    mon.monitors = {"ufunc": fake}
    mon.monitor_status = {"ufunc": MonitorStatus("ufunc", running=True)}
    mon.monitor_status["ufunc"].last_error_count_snapshot = 0

    called = []
    mon.restart_monitor = lambda name, reason="": called.append((name, reason)) or True
    mon._watchdog_tick()
    assert called and called[0][1] == "dead_thread"

def test_get_health_structure():
    mon = eBPFMonitor.__new__(eBPFMonitor)
    mon.running = True
    mon.watchdog_enabled = True
    mon.stats = {"start_time": 1.0}
    mon.state_lock = __import__("threading").RLock()
    fake = MagicMock()
    fake.get_health.return_value = {"type": "x", "running": True}
    mon.monitors = {"x": fake}
    st = MonitorStatus("x")
    st.restart_count = 2
    mon.monitor_status = {"x": st}
    h = mon.get_health()
    assert h["running"] is True
    assert "x" in h["monitors"]
    assert h["monitors"]["x"]["restart_count"] == 2

def test_health_clears_stale_soft_wait_reason_when_monitor_recovers():
    mon = eBPFMonitor.__new__(eBPFMonitor)
    mon.running = True
    mon.watchdog_enabled = True
    mon.stats = {"start_time": 1.0}
    mon.state_lock = __import__("threading").RLock()
    fake = MagicMock()
    fake.get_health.return_value = {"type": "x", "state": "healthy"}
    mon.monitors = {"x": fake}
    st = MonitorStatus("x")
    st.error = "waiting_for_process"
    st.reason_category = "target_not_found"
    mon.monitor_status = {"x": st}
    h = mon.get_health()
    assert st.error is None
    assert st.reason_category is None
    assert h["monitors"]["x"]["reason_category"] is None


def test_health_log_rate_limited_60s():
    """Design §9.2: logger.info health_snapshot at most every 60s."""
    mon = eBPFMonitor.__new__(eBPFMonitor)
    mon.logger = MagicMock()
    mon._last_health_log_ts = 0.0
    mon._health_log_interval_s = 60.0
    mon.running = True
    mon.watchdog_enabled = True
    mon.stats = {"start_time": 1.0}
    mon.state_lock = __import__("threading").RLock()
    mon.monitors = {}
    mon.monitor_status = {}
    mon._maybe_log_health()
    mon._maybe_log_health()  # same window — should not log twice
    info_calls = [c for c in mon.logger.info.call_args_list if c[0] and "health_snapshot" in str(c[0][0])]
    assert len(info_calls) == 1
    # force next window
    mon._last_health_log_ts = time.time() - 61
    mon._maybe_log_health()
    info_calls = [c for c in mon.logger.info.call_args_list if c[0] and "health_snapshot" in str(c[0][0])]
    assert len(info_calls) == 2

def test_create_monitors_passes_ignore_enabled_for_explicit_selection():
    """-m 显式选择时，工厂收到 ignore_enabled=True；默认选择为 False。"""
    for explicit, expected in ((True, True), (False, False)):
        mon = eBPFMonitor.__new__(eBPFMonitor)
        mon.logger = MagicMock()
        mon.context = MagicMock()
        mon.monitors_config = MagicMock()
        mon.monitors_config.stab_dummy = {"enabled": False, "interval": 1.0}
        mon.all_monitors = {"stab_dummy": StabDummy}
        mon.selected_monitors = ["stab_dummy"]
        mon._explicit_monitors = explicit
        mon.monitors = {}
        mon.monitor_status = {}
        mon.state_lock = __import__("threading").RLock()

        created = MagicMock()
        created.enabled = True
        factory = MagicMock()
        factory.create_monitor.return_value = created
        mon.context.get_monitor_factory.return_value = factory

        mon._create_monitors()

        factory.create_monitor.assert_called_once_with(
            StabDummy,
            "stab_dummy",
            mon.monitors_config.stab_dummy,
            ignore_enabled=expected,
        )
        assert mon.monitors["stab_dummy"] is created


def test_default_selection_skips_unconfigured():
    """未写入配置的 experimental 监控器不得进入默认启动列表。"""
    mon = eBPFMonitor.__new__(eBPFMonitor)
    mon.logger = MagicMock()
    mon.monitor_registry = MagicMock()
    mon.monitor_registry.get_monitor_names.return_value = ["udp", "cache_miss"]

    class Cfg(object):
        udp = {"enabled": True}

    mon.monitors_config = Cfg()
    assert mon._configured_monitor_names() == ["udp"]
