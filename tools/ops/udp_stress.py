"""Kylin UDP concurrency check. See verification/cases/udp.case.md."""

import csv
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

TARGET = "udploadtest"
MODES = {"off": None, "filtered": 2.0, "all": 2.0, "fast": 0.05, "drain": 60.0}


def audit(rows, count):
    result = {}
    for direction in ("SEND", "RECV"):
        group = [r for r in rows if r["comm"] == TARGET and r["direction"] == direction]
        calls = sum(int(r["packet_count"]) for r in group)
        size = sum(int(r["total_bytes"]) for r in group)
        samples = sum(int(r["latency_sample_count"]) for r in group)
        invalid = sum(
            int(r["total_bytes"]) != 100 * int(r["packet_count"]) or
            int(r["packet_count"]) != int(r["latency_sample_count"]) or
            not 0 < float(r["min_latency_us"]) <= float(r["avg_latency_us"]) <= float(r["max_latency_us"])
            for r in group)
        result[direction] = dict(rows=len(group), missed=count-calls,
                                 missing_bytes=count*100-size, missing_samples=count-samples,
                                 invalid_rows=invalid)
    return result


def trial(root, mode):
    from src.utils.application_context import ApplicationContext
    from src.monitors.udp import UdpMonitor

    work = Path(tempfile.mkdtemp(prefix=mode + "-", dir=str(root)))
    with subprocess.Popen([str(root / "load")], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, universal_newlines=True) as child:
        monitor = None
        try:
            if child.stdout.readline().strip() != "ready":
                raise RuntimeError("load startup failed")
            if mode != "off":
                context = ApplicationContext(output_dir=work)
                output = context.output_controller
                monitor = context.get_monitor_factory().create_monitor(UdpMonitor, "udp", {
                    "enabled": True, "interval": MODES[mode],
                    "target_processes": [] if mode == "all" else [TARGET],
                })
                if not monitor.load_ebpf_program():
                    raise RuntimeError("load failed")
                output.register_monitor("udp", monitor)
                if not output.start() or not monitor.run():
                    raise RuntimeError("start failed")
            cpu = time.process_time()
            stdout, _ = child.communicate("g", timeout=20)
            cpu = time.process_time() - cpu
            if child.returncode:
                raise RuntimeError("load failed {}".format(child.returncode))
            row = json.loads(stdout)
            row.update(mode=mode, run=work.name, rate=round(row["count"]/row["seconds"]),
                       monitor_cpu_pct=round(100*cpu/row["seconds"], 3))
            if monitor:
                if not monitor.stop():
                    raise RuntimeError("stop failed")
                monitor._collect_and_output()
                output.stop()
                row["errors"] = (monitor.collect_error_count + monitor.map_lookup_fail_count +
                                 output.output_drop_count["udp"] + output.output_error_count["udp"])
                row["pending"] = len(list(monitor.bpf.get_table("udp_start_ts").keys()))
                row["pending"] += sum(bool(v.send_ns) + bool(v.recv_ns)
                                      for v in monitor.bpf.get_table("udp_thread_ts").values())
                if mode != "all":
                    row["retained_threads"] = len(list(monitor.bpf.get_table("udp_thread_ts").keys()))
                row["udp_failures"] = monitor.get_health()["udp_failures"]
                with next(work.glob("udp_*.csv")).open(newline="") as stream:
                    data = list(csv.DictReader(stream))
                row.update(audit(data, row["count"]))
                row["foreign"] = sum(r["comm"] != TARGET for r in data)
            return row
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()
            if monitor:
                if monitor.running:
                    monitor.stop()
                if output.running:
                    output.stop()
                monitor.cleanup()
                context.cleanup()


def accurate(row):
    if row["mode"] == "off":
        return True
    if row.get("retained_threads", 0) or any(row.get("udp_failures", {}).values()):
        return False
    if row["errors"] or row["pending"] or (row["mode"] != "all" and row["foreign"]):
        return False
    for direction in ("SEND", "RECV"):
        stats = row[direction]
        if any(v for k, v in stats.items() if k != "rows"):
            return False
        if (stats["rows"] != 1 if row["mode"] == "drain" else stats["rows"] < 2):
            return False
    return True


def main():
    from tools.ops import doctor
    from tools.ops.common import format_report
    checks = doctor.run()
    if checks.exit_code():
        return format_report(checks)
    root = Path(tempfile.mkdtemp(prefix="udp-stress-"))
    print(root, flush=True)
    subprocess.run(["gcc", "-O2", "-Wall", "-Wextra", "-pthread", "tools/ops/udp_load.c",
                    "-o", str(root / "load")], check=True)
    passed = True
    with (root / "results.jsonl").open("w") as results:
        for round_id in range(3):
            modes = list(MODES)
            for mode in modes[round_id:] + modes[:round_id]:
                row = trial(root, mode)
                row["ok"] = accurate(row)
                passed &= row["ok"]
                print(json.dumps(row), file=results, flush=True)
                print(json.dumps(row), flush=True)
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
