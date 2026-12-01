#!/usr/bin/env python3
"""源码红线：测试不得复制监控器实现，监控器不得留下旧名或调试输出。"""

import argparse
import re
import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tools.factcheck.check import parse_contract

MONITOR_GLOB = "src/monitors/*.py"
CONFIG_FILES = ("config/monitor_config.yaml", "config/monitor_config.trading_server.yaml")
REGISTER_RE = re.compile(r'^[ \t]*@register_monitor\s*\(\s*["\']([^"\']+)["\']', re.M)
CLASS_RE = re.compile(r"^[ \t]*class\s+\w+\s*\(\s*BaseMonitor\s*\)", re.M)
BARE_EXCEPT_RE = re.compile(r"^[ \t]*except\s*:\s*$", re.M)
SILENT_EXCEPT_RE = re.compile(r"except\s+(?:Exception\s*)?:\s*\n[ \t]*pass\b", re.M)


def _read(path):
    return path.read_text(encoding="utf-8")


def check(root):
    problems = []
    rows, contract_problems = parse_contract(root)
    problems.extend(contract_problems)

    for row in rows:
        test_file = row["test_file"]
        if test_file == "-":
            continue
        path = root / test_file
        if not path.is_file():
            problems.append("{}: 契约测试文件不存在".format(test_file))
            continue
        text = _read(path)
        if REGISTER_RE.search(text):
            problems.append("{}: 测试文件不得重新注册监控器".format(test_file))
        if CLASS_RE.search(text):
            problems.append("{}: 测试文件不得复制 BaseMonitor 实现".format(test_file))
        if "from src.monitors." not in text and "import src.monitors." not in text:
            problems.append("{}: 测试文件必须 import 生产监控器".format(test_file))

    for path in sorted((root / "src/monitors").glob("*.py")):
        text = _read(path)
        relative = str(path.relative_to(root))
        for name in REGISTER_RE.findall(text):
            if name == "func":
                problems.append("{}: 旧注册名 func 已禁用，使用 kfunc".format(relative))
        if re.search(r"^[ \t]*print\s*\(", text, re.M):
            problems.append("{}: 监控器不得直接 print，使用 logger".format(relative))

    for path in sorted((root / "src").rglob("*.py")):
        text = _read(path)
        relative = str(path.relative_to(root))
        if BARE_EXCEPT_RE.search(text):
            problems.append("{}: 禁止裸 except".format(relative))
        if SILENT_EXCEPT_RE.search(text):
            problems.append("{}: 禁止 except 后静默 pass".format(relative))

    for relative in CONFIG_FILES:
        path = root / relative
        if not path.is_file():
            continue
        text = _read(path)
        if re.search(r"^  func:\s*$", text, re.M):
            problems.append("{}: 配置不得使用旧监控器名 func".format(relative))

    return {
        "checked": len(rows),
        "problems": problems,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description="源码红线检查")
    parser.add_argument("--root", default=str(Path(__file__).resolve().parents[2]))
    args = parser.parse_args(argv)
    result = check(Path(args.root))
    print("sourcecheck: checked={}".format(result["checked"]))
    for problem in result["problems"]:
        print("FAIL: {}".format(problem))
    return 1 if result["problems"] else 0


if __name__ == "__main__":
    sys.exit(main())
