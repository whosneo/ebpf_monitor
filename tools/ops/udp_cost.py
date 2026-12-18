"""Kylin-only cumulative probe cost experiment. Partial stages never produce CSV."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile


def stages(source):
    # Build short-lived measurement programs in memory from the exact deployed code.
    # Fail if an anchor changes rather than accidentally timing the full path.
    def cut(start, end):
        left = source.index(start)
        right = source.index(end, left)
        return source[:left] + "return 0;\n}\n\n" + source[right:]

    probes = source.index("int kprobe__udp_sendmsg(")
    handlers = source[probes:]
    empty = handlers.replace("return enter_udp(DIR_SEND);", "return 0;").replace(
        "return enter_udp(DIR_RECV);", "return 0;").replace(
        "return exit_udp(ctx, DIR_SEND);", "return 0;").replace(
        "return exit_udp(ctx, DIR_RECV);", "return 0;")
    if empty.count("return 0;") != 4:
        raise ValueError("UDP handlers changed")
    entries = "\n".join(block for block in empty.split("\n\n") if block.startswith("int kprobe__"))
    header = "#include <uapi/linux/ptrace.h>\n"
    pid = cut("u64 now = bpf_ktime_get_ns();", "int kprobe__udp_sendmsg(")
    return {
        "off": None,
        "entry": header + entries,
        "hooks": header + empty,
        "pid": pid.replace("return exit_udp(ctx, DIR_SEND);", "return 0;").replace(
            "return exit_udp(ctx, DIR_RECV);", "return 0;"),
        "pair": cut("struct udp_stats_key_t key = {};", "int kprobe__udp_sendmsg("),
        "comm": cut("u32 index = 0;", "int kprobe__udp_sendmsg("),
        "full": source,
    }


def run(binary, source):
    from bpfcc import BPF
    from src.monitors.udp import UdpMonitor

    with subprocess.Popen([str(binary)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          universal_newlines=True) as child:
        bpf = None
        try:
            if child.stdout.readline().strip() != "ready":
                raise RuntimeError("load not ready")
            if source:
                bpf = BPF(text=source, cflags=["-DENABLE_PID_FILTER=1"])
                if "int ret_udp_" in source:
                    UdpMonitor.attach_returns(bpf)
                if len(bpf.kprobe_fds) != source.count("int kprobe__") + source.count("int ret_"):
                    raise RuntimeError("unexpected BCC probe count")
                if "BPF_HASH(pid_allow," in source:
                    allowed = bpf.get_table("pid_allow")
                    allowed[allowed.Key(child.pid)] = allowed.Leaf(1)
            stdout, _ = child.communicate("g", timeout=15)
            if child.returncode:
                raise RuntimeError("load failed")
            row = json.loads(stdout)
            row["rate"] = round(row["count"] / row["seconds"])
            row["cpu_ns_per_pair"] = round(row["load_cpu_pct"] * 1e7 / row["rate"])
            return row
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()
            if bpf is not None:
                bpf.cleanup()


def main():
    from tools.ops import doctor
    from tools.ops.common import format_report

    checks = doctor.run()
    if checks.exit_code():
        return format_report(checks)
    work = Path(tempfile.mkdtemp(prefix="udp-cost-"))
    print(work, flush=True)
    binary = work / "load"
    subprocess.run(["gcc", "-O2", "-Wall", "-Wextra", "-pthread", "-DSECONDS=3",
                    "tools/ops/udp_load.c", "-o", str(binary)], check=True)
    variants = stages(Path("src/ebpf/udp.c").read_text())
    with (work / "results.jsonl").open("w") as stream:
        for shift in (0, 2, 4):
            names = list(variants)
            for name in names[shift:] + names[:shift]:
                row = run(binary, variants[name])
                row["stage"] = name
                print(json.dumps(row), file=stream, flush=True)
                print(name, row["rate"], row["cpu_ns_per_pair"], flush=True)


if __name__ == "__main__":
    sys.exit(main())
