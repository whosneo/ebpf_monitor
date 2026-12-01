#!/usr/bin/env python
# encoding: utf-8
"""监控器契约测试：所有注册项必须与 docs/contracts/monitors.md 一致。"""

import importlib
import pkgutil
import re
from pathlib import Path

import pytest

import src.monitors
from src.monitors.base import BaseMonitor
from src.utils.decorators import MONITOR_REGISTRY
from tools.factcheck.check import (
    _map_set,
    parse_analyzer_types,
    parse_c_maps,
    parse_config_sections,
    parse_contract,
)

ROOT = Path(__file__).resolve().parents[2]


def _import_all_monitors():
    for info in pkgutil.iter_modules(src.monitors.__path__):
        if info.name == "base":
            continue
        importlib.import_module("src.monitors.{}".format(info.name))


_import_all_monitors()
ROWS, CONTRACT_PROBLEMS = parse_contract(ROOT)
ROWS_BY_NAME = {row["monitor"]: row for row in ROWS}
PRODUCTION_REGISTRY = {
    name: cls for name, cls in MONITOR_REGISTRY.items()
    if cls.__module__.startswith("src.monitors.")
}


def test_contract_is_well_formed():
    assert CONTRACT_PROBLEMS == []


def test_registry_matches_contract():
    assert set(PRODUCTION_REGISTRY) == set(ROWS_BY_NAME)


@pytest.mark.parametrize("name", sorted(ROWS_BY_NAME))
def test_monitor_contract(name):
    row = ROWS_BY_NAME[name]
    cls = PRODUCTION_REGISTRY[name]
    assert issubclass(cls, BaseMonitor)
    assert cls.get_monitor_type() == name
    assert isinstance(getattr(cls, "CSV_COLUMNS", []), list)

    expected_maps = _map_set(row["maps"])
    if row["status"] == "active":
        assert row["c_file"] != "-"
        assert (ROOT / row["c_file"]).is_file()
        assert row["config"] == "yes"
        assert name in parse_config_sections(ROOT)
        c_name = Path(row["c_file"]).name
        assert expected_maps <= parse_c_maps(ROOT)[c_name]

    if row["test_file"] != "-":
        test_text = (ROOT / row["test_file"]).read_text(encoding="utf-8")
        assert "from src.monitors." in test_text
        assert re.search(r"^\s*@register_monitor\s*\(", test_text, re.M) is None

    assert (row["analyzer"] == "yes") == (name in parse_analyzer_types(ROOT))


def test_all_registered_monitors_imported_by_contract_test():
    assert set(PRODUCTION_REGISTRY) == set(ROWS_BY_NAME)
