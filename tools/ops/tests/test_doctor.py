#!/usr/bin/env python3
"""doctor 用例：配置失败必须优先于环境不可用。"""

import tempfile
import unittest
from pathlib import Path

from tools.ops import doctor
from tools.ops import common


def _dirs(root):
    for name in ("output", "logs", "temp", "config"):
        (root / name).mkdir(parents=True, exist_ok=True)


class DoctorTest(unittest.TestCase):
    def test_invalid_config_is_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _dirs(root)
            (root / "config/monitor_config.yaml").write_text("monitors: [", encoding="utf-8")
            report = doctor.run(root=root, config_path=root / "config/monitor_config.yaml")
            self.assertEqual(report.exit_code(), common.EXIT_FAIL)
            self.assertTrue(any(item.category == "config_invalid" for item in report.checks))

    def test_missing_config_is_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _dirs(root)
            report = doctor.run(root=root, config_path=root / "config/nope.yaml")
            self.assertEqual(report.exit_code(), common.EXIT_FAIL)
            self.assertTrue(any(item.category == "config_invalid" for item in report.checks))

    def test_report_is_json_serializable(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _dirs(root)
            (root / "config/monitor_config.yaml").write_text(
                "monitors:\n  bio:\n    enabled: false\n", encoding="utf-8")
            report = doctor.run(root=root, config_path=root / "config/monitor_config.yaml")
            data = report.as_dict()
            self.assertIn("exit_code", data)
            self.assertIsInstance(data["checks"], list)


if __name__ == "__main__":
    unittest.main()
