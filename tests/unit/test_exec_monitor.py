#!/usr/bin/env python
"""ExecMonitor 事件错误限速（不依赖真实 perf buffer）。"""

from unittest.mock import MagicMock

from src.monitors.exec import ExecMonitor


def test_event_errors_are_throttled(monitor_context, sample_config):
    monitor = ExecMonitor(monitor_context, sample_config)
    monitor_context.output_controller.handle_data.side_effect = RuntimeError("bad event")

    monitor._handle_event(0, 0, 0)
    monitor._handle_event(0, 0, 0)

    assert monitor.collect_error_count == 2
    assert monitor_context.logger.log.call_count == 1
    args, kwargs = monitor_context.logger.log.call_args
    assert args[1] == "collect_failed category=%s monitor=%s error_type=%s error=%s"
    assert kwargs.get("exc_info") is not None
