#!/usr/bin/env python3
"""sourcecheck 自身用例。"""

import tempfile
import unittest
from pathlib import Path

from tools.sourcecheck import check as sourcecheck


def _write(root, relative, text):
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _tree(root, test_text, monitor_text='@register_monitor("foo")\nclass Foo:\n    pass\n'):
    _write(root, "docs/contracts/monitors.md",
           "| monitor | status | mode | c_file | maps | config | test_file | analyzer | notes |\n"
           "|---|---|---|---|---|---|---|---|---|\n"
           "| foo | experimental | statistical | - | foo_stats | missing | tests/unit/test_foo_monitor.py | no | 测试 |\n")
    _write(root, "src/monitors/foo.py", monitor_text)
    _write(root, "tests/unit/test_foo_monitor.py", test_text)
    _write(root, "config/monitor_config.yaml", "monitors:\n  foo:\n    enabled: false\n")
    _write(root, "config/monitor_config.trading_server.yaml", "monitors:\n  foo:\n    enabled: false\n")
    _write(root, "analysis/analyzer.py", "monitor_types = []\n")


class SourcecheckTest(unittest.TestCase):
    def test_clean_test_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _tree(root, "from src.monitors.foo import Foo\n")
            self.assertEqual(sourcecheck.check(root)["problems"], [])

    def test_duplicate_class_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _tree(root, "from src.monitors.base import BaseMonitor\n"
                        "@register_monitor('foo')\nclass Foo(BaseMonitor):\n    pass\n")
            problems = sourcecheck.check(root)["problems"]
            self.assertTrue(any("不得重新注册" in item for item in problems))
            self.assertTrue(any("不得复制" in item for item in problems))

    def test_missing_production_import_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _tree(root, "def test_x():\n    assert True\n")
            problems = sourcecheck.check(root)["problems"]
            self.assertTrue(any("必须 import 生产监控器" in item for item in problems))

    def test_silent_except_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _tree(root, "from src.monitors.foo import Foo\n")
            _write(root, "src/utils/bad.py",
                   "def f():\n    try:\n        pass\n"
                   "    except Exception:\n        pass\n")
            problems = sourcecheck.check(root)["problems"]
            self.assertTrue(any("静默 pass" in item for item in problems))

    def test_old_name_and_print_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _tree(root, "from src.monitors.foo import Foo\n",
                  '@register_monitor("func")\nclass Foo:\n    def x(self):\n        print("x")\n')
            problems = sourcecheck.check(root)["problems"]
            self.assertTrue(any("旧注册名 func" in item for item in problems))
            self.assertTrue(any("不得直接 print" in item for item in problems))


if __name__ == "__main__":
    unittest.main()
