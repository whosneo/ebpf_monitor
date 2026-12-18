#!/usr/bin/env python3
"""factcheck 自身用例：用临时仓库验证契约对账。"""

import tempfile
import unittest
from pathlib import Path

from tools.factcheck import check as factcheck

CONTRACT_HEADER = (
    "| monitor | status | mode | c_file | maps | config | test_file | analyzer | notes |\n"
    "|---|---|---|---|---|---|---|---|---|\n"
)
ROW = "| foo | active | statistical | src/ebpf/foo.c | foo_stats | yes | tests/unit/test_foo_monitor.py | yes | 测试 |\n"
DOCS = ("README.md", "docs/ROADMAP.md", "docs/ARCHITECTURE.md", "docs/USER_GUIDE.md",
        "docs/design/trading-server-stability-and-process-targeting.md")


def _write(root, relative, text):
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _tree(root, row=ROW, c_text="BPF_HASH(foo_stats, u32, u64);\n"):
    _write(root, "docs/contracts/monitors.md", "# 契约\n\n" + CONTRACT_HEADER + row)
    _write(root, "src/monitors/foo.py",
           'from .base import BaseMonitor\n\n@register_monitor("foo")\n'
           'class FooMonitor(BaseMonitor):\n'
           '    STATS_TABLES = [("foo_stats", "default")]\n')
    if c_text is not None:
        _write(root, "src/ebpf/foo.c", c_text)
    _write(root, "config/monitor_config.yaml", "monitors:\n  foo:\n    enabled: true\n")
    _write(root, "analysis/analyzer.py", "monitor_types = ['foo']\n")
    _write(root, "tests/unit/test_foo_monitor.py",
           "from src.monitors.foo import FooMonitor\n")
    for relative in DOCS:
        _write(root, relative, "当前支持 1 个监控器。\n")


class FactcheckTest(unittest.TestCase):
    def test_percpu_table_name_is_fourth_argument(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _tree(root, c_text='BPF_TABLE("percpu_hash", struct key, struct data, foo_stats, 10240);')
            self.assertEqual(factcheck.parse_c_maps(root)["foo.c"], {"foo_stats"})

    def test_consistent_tree_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _tree(root)
            result = factcheck.check(root)
            self.assertEqual(result["problems"], [])
            self.assertEqual(result["active"], 1)

    def test_missing_c_file_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _tree(root, c_text=None)
            result = factcheck.check(root)
            self.assertTrue(any("缺少 C 文件" in item for item in result["problems"]))

    def test_map_mismatch_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _tree(root, c_text="BPF_HASH(other_stats, u32, u64);\n")
            result = factcheck.check(root)
            self.assertTrue(any("C 文件缺 map" in item for item in result["problems"]))

    def test_doc_count_mismatch_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _tree(root)
            _write(root, "README.md", "当前支持 2 个监控器。\n")
            result = factcheck.check(root)
            self.assertTrue(any("监控器计数" in item for item in result["problems"]))

    def test_experimental_without_c_file_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            row = ("| bar | experimental | statistical | - | bar_stats | missing | - | no | 占位 |\n"
                   "| foo | active | statistical | src/ebpf/foo.c | foo_stats | yes | tests/unit/test_foo_monitor.py | yes | 测试 |\n")
            _tree(root, row=row)
            _write(root, "src/monitors/bar.py",
                   'from .base import BaseMonitor\n\n@register_monitor("bar")\n'
                   'class BarMonitor(BaseMonitor):\n'
                   '    STATS_TABLES = [("bar_stats", "default")]\n')
            result = factcheck.check(root)
            self.assertEqual(result["problems"], [])


if __name__ == "__main__":
    unittest.main()
