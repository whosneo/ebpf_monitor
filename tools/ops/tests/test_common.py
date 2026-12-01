#!/usr/bin/env python3
"""ops 公共类型与退出码用例。"""

import unittest

from tools.ops import common


class ReportTest(unittest.TestCase):
    def test_ok_and_warn_exit_zero(self):
        report = common.Report()
        report.add("a", common.STATUS_OK, "ok", "")
        report.add("b", common.STATUS_WARN, "warn", "")
        self.assertEqual(report.exit_code(), common.EXIT_OK)

    def test_fail_wins_over_unavailable(self):
        report = common.Report()
        report.add("a", common.STATUS_UNAVAILABLE, "env", "")
        report.add("b", common.STATUS_FAIL, "code", "")
        self.assertEqual(report.exit_code(), common.EXIT_FAIL)

    def test_unavailable_exit_three(self):
        report = common.Report()
        report.add("a", common.STATUS_UNAVAILABLE, "env", "")
        self.assertEqual(report.exit_code(), common.EXIT_UNAVAILABLE)

    def test_usage_code_is_two(self):
        self.assertEqual(common.EXIT_USAGE, 2)


if __name__ == "__main__":
    unittest.main()
