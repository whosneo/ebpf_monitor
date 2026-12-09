#!/usr/bin/env python
"""离线分析：udp / process_trade / ufunc 的 analyze_* 与 --type。"""

import os
import sys

import pytest

ANALYSIS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "analysis"))
if ANALYSIS_DIR not in sys.path:
    sys.path.insert(0, ANALYSIS_DIR)

from analyzer import (  # noqa: E402
    EBPFAnalyzer,
    TYPE_CHOICES,
    build_parser,
    run_analysis,
)

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
DATE = "20261209"


def _analyzer(tmp_path):
    return EBPFAnalyzer(
        str(tmp_path / "daily_data"),
        str(tmp_path / "reports"),
        hostname="testhost",
    )


def _write_daily(tmp_path, monitor_type, header, rows):
    directory = tmp_path / "daily_data" / "testhost"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "{}_{}.csv".format(monitor_type, DATE)
    lines = [",".join(header)]
    for row in rows:
        lines.append(",".join(str(item) for item in row))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _report(tmp_path, monitor_type):
    path = tmp_path / "reports" / "testhost" / "{}_{}.txt".format(monitor_type, DATE)
    return path.read_text(encoding="utf-8")


def test_type_choices_cover_monitor_types(tmp_path):
    analyzer = _analyzer(tmp_path)
    for name in analyzer.monitor_types:
        assert name in TYPE_CHOICES
        assert callable(getattr(analyzer, "analyze_" + name))
    for name in ("udp", "process_trade", "ufunc", "all"):
        assert name in TYPE_CHOICES
    parser = build_parser()
    assert parser.parse_args(["--date", DATE, "--type", "udp"]).type == "udp"
    assert parser.parse_args(["--date", DATE, "--type", "process_trade"]).type == "process_trade"
    assert parser.parse_args(["--date", DATE, "--type", "ufunc"]).type == "ufunc"
    with pytest.raises(SystemExit):
        parser.parse_args(["--date", DATE, "--type", "shm"])


def test_type_all_missing_files_does_not_fail(tmp_path, caplog):
    analyzer = _analyzer(tmp_path)
    failed = run_analysis(analyzer, "all", DATE)
    assert failed == []
    assert "缺少 analyze_" not in caplog.text


def test_analyze_udp_weights_latency_by_packets(tmp_path):
    header = [
        "timestamp", "time_str", "comm", "direction", "packet_count", "total_bytes",
        "size_mb", "avg_latency_us", "min_latency_us", "max_latency_us", "throughput_mbps",
    ]
    rows = [
        [1, "t", "zmb", "SEND", 10, 1000, 0, 100.0, 10.0, 200.0, 1.0],
        [2, "t", "zmb", "RECV", 30, 3000, 0, 50.0, 5.0, 80.0, 2.0],
        [3, "t", "zme", "SEND", 10, 500, 0, 20.0, 20.0, 20.0, 0.5],
    ]
    _write_daily(tmp_path, "udp", header, rows)
    analyzer = _analyzer(tmp_path)
    assert run_analysis(analyzer, "udp", DATE) == []
    text = _report(tmp_path, "udp")
    assert "总报文: 50" in text
    assert "总字节: 4,500" in text
    assert "加权平均延迟(us): 54.0" in text
    assert "最小延迟(us): 5.0" in text
    assert "最大延迟(us): 200.0" in text
    assert "SEND" in text and "RECV" in text
    assert "target_ports 没有内核过滤" in text
    assert "不累加 throughput_mbps" in text


def test_analyze_process_trade_splits_ipc_zeros(tmp_path):
    header = [
        "timestamp", "time_str", "record_type", "comm", "category", "count",
        "error_count", "error_rate", "avg_latency_us", "min_latency_us", "max_latency_us",
    ]
    rows = [
        [1, "t", "syscall", "zmb", "NETWORK", 100, 10, 10.0, 20.0, 1.0, 40.0],
        [2, "t", "syscall", "zmb", "FILE_IO", 50, 0, 0.0, 10.0, 2.0, 15.0],
        [3, "t", "ipc", "zmb", "IPC_SHM", 40, 0, 0.0, 30.0, 0.0, 0.0],
    ]
    _write_daily(tmp_path, "process_trade", header, rows)
    analyzer = _analyzer(tmp_path)
    assert run_analysis(analyzer, "process_trade", DATE) == []
    text = _report(tmp_path, "process_trade")
    syscall_part, ipc_part = text.split("【ipc】", 1)
    assert "syscall 调用次数: 150" in syscall_part
    assert "syscall 错误次数: 10" in syscall_part
    assert "syscall 错误率: 6.67%" in syscall_part
    assert "加权平均延迟(us): 16.7" in syscall_part
    assert "不是测得值" in ipc_part
    assert "IPC 调用次数: 40" in ipc_part
    assert "IPC 加权平均延迟(us): 30.0" in ipc_part
    assert "最大延迟" not in ipc_part
    assert "最小延迟" not in ipc_part


def test_analyze_ufunc_ranks_functions(tmp_path):
    header = [
        "timestamp", "time_str", "comm", "func_id", "func_name", "tgid",
        "count", "avg_latency_us", "max_latency_us",
    ]
    rows = [
        [1, "t", "zmb", 1, "handle_order", 100, 10, 100.0, 200.0],
        [2, "t", "zmb", 1, "handle_order", 100, 30, 50.0, 80.0],
        [3, "t", "zme", 2, "match", 200, 10, 20.0, 25.0],
    ]
    _write_daily(tmp_path, "ufunc", header, rows)
    analyzer = _analyzer(tmp_path)
    assert run_analysis(analyzer, "ufunc", DATE) == []
    text = _report(tmp_path, "ufunc")
    assert "总调用次数: 50" in text
    assert "加权平均延迟(us): 54.0" in text
    assert "最大延迟(us): 200.0" in text
    assert "handle_order" in text
    assert "match" in text
    assert "不是 uprobe 附着成功的证据" in text


def test_preprocess_recognizes_trade_prefixes():
    path = os.path.join(REPO_ROOT, "analysis", "preprocess_data.sh")
    with open(path, "r", encoding="utf-8") as handle:
        text = handle.read()
    assert "nic|udp|process_trade|ufunc" in text
