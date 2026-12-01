#!/usr/bin/env python3
"""smoke 用例：未知/未启用监控器在导入项目代码前返回固定类别。"""

import unittest

from tools.ops import common, smoke


class SmokeTest(unittest.TestCase):
    def test_unknown_monitor_fails(self):
        report = smoke.run(monitor="no_such_monitor", preflight=False)
        self.assertEqual(report.exit_code(), common.EXIT_FAIL)
        self.assertTrue(any(item.category == "monitor_unknown" for item in report.checks))

    def test_experimental_monitor_is_unavailable(self):
        report = smoke.run(monitor="cache_miss", preflight=False)
        self.assertEqual(report.exit_code(), common.EXIT_UNAVAILABLE)
        self.assertTrue(any(item.category == "monitor_not_active" for item in report.checks))

    def test_missing_monitor_is_usage_failure(self):
        report = smoke.run(monitor=None, preflight=False)
        self.assertEqual(report.exit_code(), common.EXIT_FAIL)
        self.assertTrue(any(item.category == "usage" for item in report.checks))


if __name__ == "__main__":
    unittest.main()
