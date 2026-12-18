#!/usr/bin/env python3
"""单监控器冒烟：真加载、真 attach、等一个周期、读健康、清理。"""

import tempfile
import time
from pathlib import Path

from . import doctor
from .common import (
    STATUS_FAIL,
    STATUS_OK,
    STATUS_UNAVAILABLE,
    Report,
)
from tools.factcheck.check import parse_contract


def _contract_row(root, monitor):
    rows, problems = parse_contract(root)
    if problems:
        return None, "契约表非法: {}".format("; ".join(problems))
    for row in rows:
        if row["monitor"] == monitor:
            return row, None
    return None, "未知监控器: {}".format(monitor)


def _preflight(root, config_path):
    report = doctor.run(root=root, config_path=config_path)
    if report.exit_code() == 0:
        return None
    for item in report.checks:
        if item.status in ("fail", "unavailable"):
            return item
    return None


def _monitor_config(monitors_config, name):
    config = getattr(monitors_config, name, None)
    return config if isinstance(config, dict) else {}


def _has_required_targets(monitor, monitors_config):
    """ufunc 没有 targets 时只会软等待，不能算 smoke 成功。"""
    if monitor != "ufunc":
        return True
    targets = _monitor_config(monitors_config, "ufunc").get("targets")
    return isinstance(targets, list) and bool(targets)


def run(root=None, monitor=None, seconds=5, config_path=None, preflight=True, sleep_fn=None):
    root = Path(root) if root else Path(__file__).resolve().parents[2]
    config_path = Path(config_path) if config_path else root / "config/monitor_config.yaml"
    sleep_fn = sleep_fn or time.sleep
    report = Report()

    if not monitor:
        report.add("smoke", STATUS_FAIL, "usage", "缺少 --monitor")
        return report

    row, error = _contract_row(root, monitor)
    if error:
        report.add("smoke", STATUS_FAIL, "monitor_unknown", error)
        return report
    if row["status"] != "active":
        report.add("smoke", STATUS_UNAVAILABLE, "monitor_not_active",
                   "{} 是 experimental，未接入默认配置".format(monitor))
        return report

    if preflight:
        blocker = _preflight(root, config_path)
        if blocker is not None:
            status = STATUS_UNAVAILABLE if blocker.status == "unavailable" else STATUS_FAIL
            report.add("smoke", status, blocker.category, blocker.detail)
            return report

    try:
        from src.utils.application_context import ApplicationContext
    except Exception as error:
        report.add("smoke", STATUS_FAIL, "import_failed", str(error))
        return report

    ebpf = None
    context = None
    try:
        # OutputController 在构造时即执行保留策略，必须提前隔离。
        output_dir = tempfile.mkdtemp(prefix="ebpf-smoke-")
        context = ApplicationContext(str(config_path), output_dir=output_dir)
        registry = context.get_monitor_registry()
        context.config_manager.parse_validate_monitors_config([monitor])
        if monitor not in registry.get_monitor_names():
            report.add("smoke", STATUS_FAIL, "monitor_unknown",
                       "未注册: {}".format(monitor))
            return report
        monitors_config = context.config_manager.get_monitors_config()
        if not _has_required_targets(monitor, monitors_config):
            report.add("smoke", STATUS_UNAVAILABLE, "target_not_configured",
                       "{} 需要 targets 才能冒烟；当前未配置".format(monitor))
            return report
        ebpf = context.get_ebpf_monitor([monitor])
        if not ebpf.load():
            report.add("smoke", STATUS_FAIL, "monitor_load_failed",
                       "加载失败，见日志")
            return report
        if not ebpf.start():
            report.add("smoke", STATUS_FAIL, "monitor_start_failed",
                       "启动失败，见日志")
            return report

        sleep_fn(float(seconds))
        health = ebpf.get_health()
        item = (health.get("monitors") or {}).get(monitor) or {}
        if not item.get("running"):
            report.add("smoke", STATUS_FAIL, "monitor_not_running",
                       "监控器未运行")
            return report
        if not item.get("last_success_ts"):
            report.add("smoke", STATUS_FAIL, "no_success",
                       "{}s 内没有成功采集".format(seconds))
            return report
        if item.get("collect_error_count") or item.get("map_lookup_fail_count"):
            report.add("smoke", STATUS_FAIL, "collect_failed",
                       "collect_errors={} map_lookup_failures={}".format(
                           item.get("collect_error_count"),
                           item.get("map_lookup_fail_count")))
            return report
        report.add("smoke", STATUS_OK, "monitor_ok",
                   "{} 在 {}s 内采集成功 output={}".format(monitor, seconds, output_dir))
        return report
    except Exception as error:
        report.add("smoke", STATUS_FAIL, "smoke_exception", str(error))
        return report
    finally:
        if ebpf is not None:
            try:
                ebpf.stop()
            except Exception as error:
                report.add("cleanup", "warn", "cleanup_failed",
                           "停止失败: {}".format(error))
            try:
                ebpf.cleanup()
            except Exception as error:
                report.add("cleanup", "warn", "cleanup_failed",
                           "清理监控器失败: {}".format(error))
        if context is not None:
            try:
                context.cleanup()
            except Exception as error:
                report.add("cleanup", "warn", "cleanup_failed",
                           "清理上下文失败: {}".format(error))
