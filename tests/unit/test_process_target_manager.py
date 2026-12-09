#!/usr/bin/env python
"""Unit tests for ProcessTargetManager and pid_allow resync ordering."""

import logging
from unittest.mock import MagicMock

from src.utils.log_throttle import LogThrottle
from src.utils.process_target_manager import (
    ProcessTargetManager,
    truncate_comm,
    sync_pid_allow_write_then_delete,
)

def test_empty_targets_allow_all():
    ptm = ProcessTargetManager([], MagicMock())
    assert ptm.should_include_comm("anything") is True
    assert ptm.should_include_pid(1) is True
    assert ptm.targets_nonempty is False

def test_nonempty_filters_comm():
    ptm = ProcessTargetManager(["trade_app", "zmb"], MagicMock())
    assert ptm.should_include_comm("trade_app") is True
    assert ptm.should_include_comm("other") is False

def test_truncate_comm_15():
    long_name = "a" * 20
    assert len(truncate_comm(long_name)) == 15

def test_sync_write_then_delete_order():
    table = {1: 1, 2: 1, 99: 1}
    ops = []
    sync_pid_allow_write_then_delete(table, {2, 3}, ops)
    # must not clear-first: first ops should be updates, not mass delete of all
    assert ops[0].startswith("update:")
    assert "update:2" in ops
    assert "update:3" in ops
    assert "delete:1" in ops
    assert "delete:99" in ops
    assert 1 not in table
    assert 99 not in table
    assert table[2] == 1
    assert table[3] == 1
    # never empty-then-write pattern: no "clear" ops
    assert not any(o == "clear" for o in ops)
    # first operation is not deleting everything
    assert not ops[0].startswith("delete:")

def test_sync_pid_allow_map_uses_write_then_delete():
    """Drive ProcessTargetManager.sync_pid_allow_map against a mock table."""
    ptm = ProcessTargetManager(["no_such_proc_xyz"], MagicMock())
    # force pids
    ptm._pids = {10, 20}
    ptm._last_refresh = 1e18  # skip refresh

    class Tbl(dict):
        def keys(self):
            return list(dict.keys(self))

        def update(self, k, v):
            self[k] = v

        def pop(self, k):
            return dict.pop(self, k)

    tbl = Tbl({5: 1, 10: 1})
    bpf = MagicMock()
    bpf.get_table.return_value = tbl
    ptm.sync_pid_allow_map(bpf, "pid_allow")
    assert 10 in tbl
    assert 20 in tbl
    assert 5 not in tbl

def _pid_allow_table():
    class Tbl(dict):
        def keys(self):
            return list(dict.keys(self))

        def update(self, k, v):
            self[k] = v

        def pop(self, k):
            return dict.pop(self, k)

    return Tbl()


def test_sync_empty_pid_set_warns_once_and_keeps_targets():
    logger = MagicMock()
    ptm = ProcessTargetManager(["zmb"], logger)
    ptm._pids = set()
    ptm._last_refresh = 1e18
    bpf = MagicMock()
    bpf.get_table.return_value = _pid_allow_table()

    ptm.sync_pid_allow_map(bpf, "pid_allow")
    ptm.sync_pid_allow_map(bpf, "pid_allow")

    warnings = [
        call for call in logger.log.call_args_list
        if call[0] and call[0][0] == logging.WARNING
        and "pid_filter_empty" in str(call[0][1])
    ]
    assert len(warnings) == 1
    assert "target_not_running" in warnings[0][0]
    assert ptm.targets_nonempty is True


def test_sync_without_targets_does_not_warn_empty_filter():
    logger = MagicMock()
    ptm = ProcessTargetManager([], logger)
    ptm._last_refresh = 1e18
    bpf = MagicMock()
    bpf.get_table.return_value = _pid_allow_table()
    ptm.sync_pid_allow_map(bpf, "pid_allow")
    assert not any(
        "pid_filter_empty" in str(call) for call in logger.log.call_args_list
    )


def test_refresh_flushes_expired_summary_without_new_error():
    logger = MagicMock()
    ptm = ProcessTargetManager([], logger)
    now = [50.0]
    ptm._log_throttle = LogThrottle(60.0, time_fn=lambda: now[0])
    ptm._log_throttle.emit(
        logger, "ptm_refresh", 30,
        "process_target_refresh_failed category=%s error=%s", "collect_failed", "boom",
        category="collect_failed",
    )
    ptm._log_throttle.emit(
        logger, "ptm_refresh", 30,
        "process_target_refresh_failed category=%s error=%s", "collect_failed", "boom",
        category="collect_failed",
    )
    now[0] = 111.0
    ptm.refresh()
    messages = [call[0][1] for call in logger.log.call_args_list]
    assert "log_summary key=%s category=%s suppressed=%s window_s=%s" in messages


def test_missing_pid_allow_map_is_throttled_and_lazy():
    logger = MagicMock()
    ptm = ProcessTargetManager(["no_such_proc_xyz"], logger)
    ptm._pids = {10}
    ptm._last_refresh = 1e18
    now = [50.0]
    ptm._log_throttle = LogThrottle(60.0, time_fn=lambda: now[0])
    bpf = MagicMock()
    bpf.get_table.side_effect = RuntimeError("no map")
    ptm.sync_pid_allow_map(bpf, "pid_allow")
    ptm.sync_pid_allow_map(bpf, "pid_allow")
    map_logs = [
        call for call in logger.log.call_args_list
        if call[0] and call[0][1] == "map_lookup_failed category=%s map=%s error=%s"
    ]
    assert len(map_logs) == 1
    assert map_logs[0][1].get("exc_info") is True
    # 参数在调用时绑定，但格式串本身不被 .format 提前展开
    assert "%s" in map_logs[0][0][1]


def test_missing_pid_allow_map_uses_map_missing_category():
    logger = MagicMock()
    ptm = ProcessTargetManager(["no_such_proc_xyz"], logger)
    ptm._pids = {10}
    ptm._last_refresh = 1e18
    bpf = MagicMock()
    bpf.get_table.side_effect = KeyError("pid_allow")
    ptm.sync_pid_allow_map(bpf, "pid_allow")
    args, kwargs = logger.log.call_args
    assert args[0] == 40
    assert args[1] == "map_missing category=%s map=%s error=%s"
    assert args[2] == "map_missing"
    assert kwargs.get("exc_info") is True
