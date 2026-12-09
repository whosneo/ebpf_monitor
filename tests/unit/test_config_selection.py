#!/usr/bin/env python
"""显式 -m 与 enabled 的配置解析语义。"""

from types import SimpleNamespace

import pytest

from src.utils import config_manager as config_manager_module
from src.utils.config_manager import ConfigManager


def _manager(monitors):
    manager = ConfigManager.__new__(ConfigManager)
    manager.config_data = {"monitors": monitors}
    return manager


def _fake_validate(captured):
    def validate(monitors):
        captured.update(monitors)
        return SimpleNamespace(**monitors)

    return validate


def test_configured_names_only_include_yaml_sections():
    manager = _manager({
        "udp": {"enabled": True},
        "nic": {"enabled": False},
    })
    assert manager.get_configured_monitor_names() == ["udp", "nic"]


def test_explicit_selection_enables_selected_monitor(monkeypatch):
    captured = {}
    monkeypatch.setattr(
        config_manager_module.MonitorsConfig,
        "validate",
        _fake_validate(captured),
    )
    manager = _manager({
        "nic": {"enabled": False},
        "udp": {"enabled": True},
    })

    manager.parse_validate_monitors_config(["nic"])

    assert manager.monitors_config.nic["enabled"] is True
    assert manager.monitors_config.udp["enabled"] is True


def test_no_selection_keeps_config_enabled(monkeypatch):
    captured = {}
    monkeypatch.setattr(
        config_manager_module.MonitorsConfig,
        "validate",
        _fake_validate(captured),
    )
    manager = _manager({
        "nic": {"enabled": False},
        "udp": {"enabled": True},
    })

    manager.parse_validate_monitors_config()

    assert manager.monitors_config.nic["enabled"] is False
    assert manager.monitors_config.udp["enabled"] is True


def test_explicit_selection_ignores_missing_monitor(monkeypatch):
    captured = {}
    monkeypatch.setattr(
        config_manager_module.MonitorsConfig,
        "validate",
        _fake_validate(captured),
    )
    manager = _manager({"udp": {"enabled": True}})

    manager.parse_validate_monitors_config(["fdcount"])

    assert manager.monitors_config.udp["enabled"] is True
    assert "fdcount" not in captured


if __name__ == "__main__":
    pytest.main([__file__, "-q"])
