#!/usr/bin/env python3
"""运行环境预检：只读，不加载 eBPF、不启动监控器。"""

import os
import platform
import re
import sys
from pathlib import Path

from .common import (
    STATUS_FAIL,
    STATUS_OK,
    STATUS_UNAVAILABLE,
    STATUS_WARN,
    Report,
    command_exists,
    has_bpf_privilege,
    kernel_release,
    kernel_version,
    run_capture,
)

CONFIG_PATH = "config/monitor_config.yaml"


def _read_text(path):
    try:
        return path.read_text(encoding="utf-8")
    except OSError:
        return None


def _is_dir(path):
    try:
        return path.is_dir()
    except OSError:
        return False


def _load_yaml(path):
    try:
        import yaml
    except ImportError:
        return None, "PyYAML 不可用"
    text = _read_text(path)
    if text is None:
        return None, "配置文件不存在: {}".format(path)
    try:
        data = yaml.safe_load(text)
    except Exception as error:
        return None, "YAML 解析失败: {}".format(error)
    if not isinstance(data, dict):
        return None, "配置根节点必须是 mapping"
    return data, None


def _iter_monitor_configs(data):
    monitors = data.get("monitors") if isinstance(data, dict) else None
    if not isinstance(monitors, dict):
        return
    for name, config in monitors.items():
        if isinstance(config, dict):
            yield name, config


def _process_names():
    names = set()
    proc = Path("/proc")
    try:
        entries = list(proc.iterdir())
    except OSError:
        return names
    for entry in entries:
        if not entry.name.isdigit():
            continue
        text = _read_text(entry / "comm")
        if text is not None:
            names.add(text.strip())
    return names


def _check_config(data, error, root, report):
    if error:
        report.add("config", STATUS_FAIL, "config_invalid", error)
        return
    monitors = data.get("monitors") if isinstance(data, dict) else None
    if not isinstance(monitors, dict):
        report.add("config", STATUS_FAIL, "config_invalid", "缺少 monitors mapping")
        return
    report.add("config", STATUS_OK, "config_ok",
               "{} 个监控器配置节".format(len(monitors)))

    required = [name for name, cfg in _iter_monitor_configs(data)
                if cfg.get("enabled") is True]
    report.add("config_enabled", STATUS_OK, "config_ok",
               "enabled 监控器: {}".format(", ".join(required) if required else "无"))

    targets = set()
    for _name, config in _iter_monitor_configs(data):
        for key in ("target_processes", "zmb_processes", "zme_processes"):
            values = config.get(key)
            if isinstance(values, list):
                targets.update(str(item) for item in values if str(item))
    if targets:
        running = _process_names()
        missing = sorted(name for name in targets if name not in running)
        if missing:
            report.add("target_processes", STATUS_WARN, "target_not_running",
                       "配置的进程当前未运行: {}".format(", ".join(missing)))
        else:
            report.add("target_processes", STATUS_OK, "target_ok",
                       "配置的进程均在运行")
    else:
        report.add("target_processes", STATUS_WARN, "target_not_configured",
                   "未配置 target_processes/zmb/zme（空 = 全部允许）")


def _check_ufunc(data, root, report):
    monitors = data.get("monitors") if isinstance(data, dict) else {}
    ufunc = monitors.get("ufunc") if isinstance(monitors, dict) else None
    if not isinstance(ufunc, dict):
        return
    targets = ufunc.get("targets")
    if not isinstance(targets, list) or not targets:
        report.add("ufunc_targets", STATUS_WARN, "symbol_not_configured",
                   "ufunc 未配置 targets（默认 disabled）")
        return
    for target in targets:
        if not isinstance(target, dict):
            continue
        binary = str(target.get("binary") or "")
        if not binary:
            report.add("ufunc_binary", STATUS_FAIL, "config_invalid",
                       "ufunc target 缺少 binary")
            continue
        if binary.startswith("/path/to/"):
            report.add("ufunc_binary", STATUS_WARN, "symbol_placeholder",
                       "ufunc binary 仍是占位: {}".format(binary))
            continue
        path = Path(binary)
        if not path.is_file():
            report.add("ufunc_binary", STATUS_FAIL, "uprobe_symbol_missing",
                       "ufunc binary 不存在: {}".format(binary))
            continue
        symbols = target.get("symbols")
        if isinstance(symbols, list) and symbols:
            names = [str(item.get("name")) for item in symbols
                     if isinstance(item, dict) and item.get("name")]
            if names and command_exists("nm"):
                rc, out, _err = run_capture(["nm", "-D", binary])
                if rc == 0:
                    missing = [name for name in names if name not in out]
                    if missing:
                        report.add("ufunc_symbols", STATUS_FAIL, "uprobe_symbol_missing",
                                   "binary 缺少符号: {}".format(", ".join(missing)))
                        continue
        report.add("ufunc_binary", STATUS_OK, "symbol_ok",
                   "ufunc binary 可用: {}".format(binary))


def run(root=None, config_path=None):
    root = Path(root) if root else Path(__file__).resolve().parents[2]
    config_path = Path(config_path) if config_path else root / CONFIG_PATH
    report = Report()

    if not sys.platform.startswith("linux"):
        report.add("os", STATUS_FAIL, "kernel_unsupported",
                   "仅支持 Linux，当前 {}".format(sys.platform))
        return report
    report.add("os", STATUS_OK, "os_ok", "Linux")

    if platform.machine() not in ("x86_64", "amd64"):
        report.add("architecture", STATUS_WARN, "arch_unsupported",
                   "当前 {}，syscall 号按 x86_64 设计".format(platform.machine()))
    else:
        report.add("architecture", STATUS_OK, "arch_ok", "x86_64")

    release = kernel_release()
    version = kernel_version()
    if version < (3, 10, 0):
        report.add("kernel", STATUS_FAIL, "kernel_unsupported",
                   "{} 低于 3.10".format(release))
    elif version < (4, 17, 0):
        report.add("kernel", STATUS_WARN, "kernel_old",
                   "{}；4.17 以下需走兼容分支".format(release))
    else:
        report.add("kernel", STATUS_OK, "kernel_ok", release)

    if has_bpf_privilege():
        report.add("privilege", STATUS_OK, "permission_ok",
                   "root 或 CAP_BPF/CAP_SYS_ADMIN")
    else:
        report.add("privilege", STATUS_UNAVAILABLE, "permission_denied",
                   "需要 root 或 CAP_BPF/CAP_SYS_ADMIN")

    headers = Path("/lib/modules/{}/build".format(release))
    if not _is_dir(headers / "include"):
        report.add("kernel_headers", STATUS_UNAVAILABLE, "headers_missing",
                   "缺少 {}（安装 linux-headers-{}）".format(headers, release))
    else:
        report.add("kernel_headers", STATUS_OK, "headers_ok", str(headers))

    rc, _out, err = run_capture([sys.executable, "-c", "import bcc"])
    if rc != 0:
        report.add("bcc", STATUS_UNAVAILABLE, "bcc_import_failed",
                   (err.strip().splitlines() or ["import bcc 失败"])[-1])
    else:
        report.add("bcc", STATUS_OK, "bcc_ok", "import bcc 成功")

    tracefs = [Path("/sys/kernel/debug/tracing"), Path("/sys/kernel/tracing")]
    if not any(_is_dir(path) for path in tracefs):
        report.add("tracefs", STATUS_UNAVAILABLE, "tracefs_missing",
                   "未找到 debugfs/tracefs tracing 目录")
    else:
        report.add("tracefs", STATUS_OK, "tracefs_ok", "tracefs 可访问")

    try:
        with open("/proc/kallsyms", "r") as handle:
            sample = [handle.readline() for _ in range(5)]
    except OSError as error:
        report.add("kallsyms", STATUS_UNAVAILABLE, "kallsyms_unreadable",
                   str(error))
    else:
        if sample and all(line.startswith("0000000000000000") for line in sample if line):
            report.add("kallsyms", STATUS_WARN, "kallsyms_masked",
                       "符号地址被 kptr_restrict 隐藏；按名 probe 通常仍可用")
        else:
            report.add("kallsyms", STATUS_OK, "kallsyms_ok", "可读取符号")

    for directory in ("output", "logs", "temp"):
        path = root / directory
        if not _is_dir(path):
            report.add("output_{}".format(directory), STATUS_FAIL, "output_missing",
                       "目录不存在: {}".format(path))
        elif not os.access(str(path), os.W_OK):
            report.add("output_{}".format(directory), STATUS_FAIL, "output_unwritable",
                       "目录不可写: {}".format(path))
        else:
            report.add("output_{}".format(directory), STATUS_OK, "output_ok", str(path))

    data, error = _load_yaml(config_path)
    _check_config(data, error, root, report)
    if data is not None:
        _check_ufunc(data, root, report)
    return report
