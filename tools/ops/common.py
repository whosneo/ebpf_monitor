#!/usr/bin/env python3
"""探针公共类型与只读环境检查。"""

import os
import platform
import re
import subprocess
import sys
from pathlib import Path

EXIT_OK = 0
EXIT_FAIL = 1
EXIT_USAGE = 2
EXIT_UNAVAILABLE = 3

STATUS_OK = "ok"
STATUS_WARN = "warn"
STATUS_FAIL = "fail"
STATUS_UNAVAILABLE = "unavailable"


class Check(object):
    def __init__(self, name, status, category, detail):
        self.name = name
        self.status = status
        self.category = category
        self.detail = detail

    def as_dict(self):
        return {
            "name": self.name,
            "status": self.status,
            "category": self.category,
            "detail": self.detail,
        }


class Report(object):
    def __init__(self):
        self.checks = []

    def add(self, name, status, category, detail):
        self.checks.append(Check(name, status, category, detail))
        return self.checks[-1]

    def exit_code(self):
        if any(item.status == STATUS_FAIL for item in self.checks):
            return EXIT_FAIL
        if any(item.status == STATUS_UNAVAILABLE for item in self.checks):
            return EXIT_UNAVAILABLE
        return EXIT_OK

    def as_dict(self):
        return {
            "exit_code": self.exit_code(),
            "checks": [item.as_dict() for item in self.checks],
        }

    def print_table(self):
        for item in self.checks:
            print("{:<24} {:<12} {:<28} {}".format(
                item.name, item.status, item.category, item.detail))


def kernel_release():
    return platform.release()


def kernel_version():
    parts = kernel_release().split(".")
    numbers = []
    for part in parts[:3]:
        match = re.match(r"(\d+)", part)
        numbers.append(int(match.group(1)) if match else 0)
    while len(numbers) < 3:
        numbers.append(0)
    return tuple(numbers)


def is_root():
    return hasattr(os, "geteuid") and os.geteuid() == 0


def effective_caps():
    try:
        text = Path("/proc/self/status").read_text(encoding="utf-8")
    except OSError:
        return 0
    match = re.search(r"^CapEff:\s*([0-9a-fA-F]+)$", text, re.M)
    return int(match.group(1), 16) if match else 0


def has_bpf_privilege():
    if is_root():
        return True
    caps = effective_caps()
    # CAP_SYS_ADMIN(21) 适用于 4.19 等没有 CAP_BPF 的内核；CAP_BPF(39) 适用于 5.8+。
    return bool(caps & (1 << 21)) or bool(caps & (1 << 39))


def command_exists(name):
    for directory in os.environ.get("PATH", "").split(os.pathsep):
        candidate = Path(directory) / name
        if candidate.is_file() and os.access(str(candidate), os.X_OK):
            return True
    return False


def run_capture(argv, timeout=10):
    try:
        process = subprocess.Popen(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        stdout, stderr = process.communicate(timeout=timeout)
        return (
            process.returncode,
            stdout.decode("utf-8", "replace"),
            stderr.decode("utf-8", "replace"),
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return 127, "", str(error)


def project_root():
    return Path(__file__).resolve().parents[2]


def format_report(report, as_json=False):
    if as_json:
        import json
        print(json.dumps(report.as_dict(), ensure_ascii=False, indent=2))
    else:
        report.print_table()
        print("exit_code={}".format(report.exit_code()))
    return report.exit_code()
