"""Kylin-only loopback verification. Run from the repository root as root."""

import csv
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace


def exchange(count, size):
    payload = b"x" * size
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        addr = sock.getsockname()
        sock.settimeout(2)
        sent = received = 0
        for _ in range(count):
            sent += sock.sendto(payload, addr)
            data = sock.recv(65535)
            if data != payload:
                raise ValueError("UDP payload mismatch")
            received += len(data)
        sock.setblocking(False)
        try:
            sock.recv(1)
        except BlockingIOError:
            pass  # EAGAIN must not add a sample or leave a pending entry.
        else:
            raise ValueError("expected an empty socket")
    return {"SEND": (count, sent), "RECV": (count, received)}


def verify_csv(path, target, snapshot):
    with path.open(newline="") as stream:
        rows = list(csv.DictReader(stream))
    if len(rows) != 2:
        raise ValueError(rows)
    for direction, (count, size, ns) in snapshot.items():
        row, = [r for r in rows if r["direction"] == direction]
        actual = tuple(int(row[k]) for k in (
            "packet_count", "total_bytes", "latency_sample_count", "call_total_ns"))
        if row["comm"] != target or actual != (count, size, count, ns):
            raise ValueError(row)
        if abs(float(row["avg_latency_us"]) - ns / count / 1000) > 1e-6:
            raise ValueError(row)


def collect(work, minimum=0):
    from src.monitors.udp import UdpMonitor, direction_to_str
    from src.utils.config_manager import ConfigManager
    from src.utils.log_manager import LogManager
    from src.utils.monitor_factory import MonitorFactory
    from src.utils.output_controller import OutputController

    raw = work / "raw" / "loopback"
    raw.mkdir(parents=True)
    config = ConfigManager()
    logs = LogManager(config, log_dir=str(work / "logs"))
    output = OutputController(config, logs, str(raw))
    context = SimpleNamespace(config_manager=config, log_manager=logs, output_controller=output)
    target = "udpcheck{}".format(os.getpid())
    Path("/proc/self/comm").write_text(target)
    monitor = MonitorFactory(context).create_monitor(UdpMonitor, "udp", {
        "enabled": True, "interval": 2.0, "target_processes": [target],
        "min_packet_size": minimum,
    })
    try:
        if not monitor.load_ebpf_program():
            raise RuntimeError("UDP load failed")
        stats = monitor.bpf.get_table("udp_stats")
        subprocess.run([sys.executable, "-c",
                        "from tools.ops.udp_accuracy import exchange; exchange(20, 77)"],
                       check=True)
        if list(stats.keys()):
            raise ValueError("non-target traffic recorded")
        if minimum:
            exchange(7, minimum - 1)
            expected = exchange(3, minimum)
        else:
            expected = exchange(10000, 100)
        # Read before the production collector pops the same quiescent map.
        snapshot = {}
        for key, value in stats.items():
            value = monitor._stat_value(value)
            if key.comm.decode() != target or not 0 < value.min_ns <= value.max_ns:
                raise ValueError((key.comm, value.min_ns, value.max_ns))
            snapshot[direction_to_str(key.direction)] = (value.count, value.total_bytes, value.total_ns)
        print("application", expected, "map", snapshot, flush=True)
        if {d: v[:2] for d, v in snapshot.items()} != expected:
            raise ValueError("application/map mismatch")
        if list(monitor.bpf.get_table("udp_start_ts").keys()):
            raise ValueError("unpaired calls")
        output.register_monitor("udp", monitor)
        if not output.start():
            raise RuntimeError("output start failed")
        monitor._collect_and_output()
        if not minimum:
            exchange(1, 0)
            zero = {direction_to_str(k.direction): (sum(p.count for p in v), sum(p.total_bytes for p in v))
                    for k, v in stats.items()}
            if zero != {"SEND": (1, 0), "RECV": (1, 0)}:
                raise ValueError(("zero-length datagram", zero))
            print("zero-length map", zero)
    finally:
        output.stop()
        monitor.cleanup()
    verify_csv(next(raw.glob("udp_*.csv")), target, snapshot)
    (work / "counts.json").write_text(json.dumps(dict(application=expected, map=snapshot)))
    return snapshot


def analyze(work, snapshot):
    sys.path.insert(0, str(Path("analysis").resolve()))
    from analyzer import EBPFAnalyzer, run_analysis

    date = time.strftime("%Y-%m-%d")
    day = date.replace("-", "")
    subprocess.run(["bash", "analysis/preprocess_data.sh", "-o", str(work / "raw"),
                    "-d", str(work / "daily"), "--hostname", "loopback", "-t", "udp", date],
                   check=True)
    analyzer = EBPFAnalyzer(str(work / "daily"), str(work / "reports"), hostname="loopback")
    if run_analysis(analyzer, "udp", day):
        raise RuntimeError("analysis failed")
    report = (work / "reports" / "loopback" / ("udp_" + day + ".txt")).read_text()
    for direction, (count, size, ns) in snapshot.items():
        line = f"{direction} 调用={count} 字节={size} 样本={count} 总耗时(ns)={ns}"
        if line not in report:
            raise ValueError(report)
    print("verified", work)


if __name__ == "__main__":
    from tools.ops import doctor
    from tools.ops.common import format_report

    checks = doctor.run()
    if checks.exit_code():
        sys.exit(format_report(checks))
    work_dir = Path(tempfile.mkdtemp(prefix="udp-accuracy-"))
    print(work_dir, flush=True)
    analyze(work_dir, collect(work_dir))
    threshold_dir = work_dir / "min64"
    analyze(threshold_dir, collect(threshold_dir, minimum=64))
    print("UDP accuracy passed", work_dir)
