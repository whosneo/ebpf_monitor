#!/usr/bin/env python
"""健康快照契约：unknown 不能写成 0，reason/state 必须稳定。"""

import time

from src.monitors.base import BaseMonitor
from src.utils.decorators import register_monitor
from src.utils.error_taxonomy import (
    STATE_DEGRADED,
    STATE_FAILED,
    STATE_STARTING,
    NO_SUCCESS,
    TARGET_NOT_FOUND,
)

@register_monitor("health_dummy")
class HealthDummy(BaseMonitor):
    CONFIG_SCHEMA = {}
    CSV_COLUMNS = []

def test_last_success_age_is_null_until_success(monitor_context, sample_config):
    monitor = HealthDummy(monitor_context, sample_config)
    health = monitor.get_health()
    assert health["last_success_age_s"] is None
    assert health["state"] == STATE_STARTING

def test_last_success_age_is_number_after_success(monitor_context, sample_config):
    monitor = HealthDummy(monitor_context, sample_config)
    monitor.running = True
    monitor.last_success_ts = time.time() - 10
    health = monitor.get_health()
    assert health["state"] == "healthy"
    assert 9 <= health["last_success_age_s"] <= 12

def test_reason_category_marks_failed(monitor_context, sample_config):
    monitor = HealthDummy(monitor_context, sample_config)
    monitor.reason_category = NO_SUCCESS
    health = monitor.get_health()
    assert health["state"] == STATE_FAILED
    assert health["reason_category"] == NO_SUCCESS

def test_output_drops_mark_degraded(monitor_context, sample_config):
    monitor = HealthDummy(monitor_context, sample_config)
    monitor.running = True
    monitor.output_controller.output_drop_count = {"health_dummy": 2}
    health = monitor.get_health()
    assert health["state"] == STATE_DEGRADED
    assert health["output_drop_count"] == 2


def test_output_errors_mark_degraded(monitor_context, sample_config):
    monitor = HealthDummy(monitor_context, sample_config)
    monitor.running = True
    monitor.output_controller.output_error_count = {"health_dummy": 3}
    health = monitor.get_health()
    assert health["state"] == STATE_DEGRADED
    assert health["output_error_count"] == 3


def test_soft_wait_is_not_healthy(monitor_context, sample_config):
    monitor = HealthDummy(monitor_context, sample_config)
    monitor.running = True
    monitor.waiting_for_process = True
    monitor.reason_category = TARGET_NOT_FOUND
    monitor.last_success_ts = 0.0
    assert monitor.get_health()["state"] == STATE_STARTING
    monitor.last_success_ts = time.time()
    health = monitor.get_health()
    assert health["state"] == STATE_DEGRADED
    assert health["reason_category"] == TARGET_NOT_FOUND

def test_disabled_monitor_is_disabled(monitor_context):
    monitor = HealthDummy(monitor_context, {"enabled": False})
    assert monitor.get_health()["state"] == "disabled"


def test_pid_filter_off_count_is_null(monitor_context, sample_config):
    monitor = HealthDummy(monitor_context, sample_config)
    monitor.running = True
    monitor.last_success_ts = time.time()
    health = monitor.get_health()
    assert health["state"] == "healthy"
    assert health["pid_filter_enabled"] is False
    assert health["pid_match_count"] is None
