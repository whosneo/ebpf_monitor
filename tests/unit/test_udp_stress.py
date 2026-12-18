"""Check the UDP benchmark verdict without loading BPF or generating traffic."""

from tools.ops.udp_stress import accurate, audit


def result():
    rows = [
        dict(comm="udploadtest", direction=direction, packet_count="10", total_bytes="1000",
             latency_sample_count="10", min_latency_us="1", max_latency_us="3", avg_latency_us="2")
        for direction in ("SEND", "RECV") for _ in range(2)
    ]
    return dict(mode="filtered", errors=0, pending=0, foreign=0, **audit(rows, 20))


def test_periodic_verdict_requires_complete_windows():
    assert accurate(result())
    for field in ("errors", "pending", "foreign"):
        row = result()
        row[field] = 1
        assert not accurate(row)
    for field in ("rows", "missed", "missing_bytes", "missing_samples", "invalid_rows"):
        row = result()
        row["RECV"][field] = 1
        assert not accurate(row)


def test_udp_stress_detects_partial_update_and_bad_extrema():
    item = dict(comm="udploadtest", direction="SEND", packet_count="2", total_bytes="100",
                latency_sample_count="2", min_latency_us="3", avg_latency_us="2", max_latency_us="4")
    stats = audit([item, dict(item, comm="other")], 3)
    assert stats["SEND"] == dict(rows=1, missed=1, missing_bytes=200, missing_samples=1,
                                 invalid_rows=1)
    assert stats["RECV"]["missed"] == 3


def test_udp_rejects_thread_slot_leaks_and_probe_errors():
    assert not accurate(dict(result(), retained_threads=1))
    assert not accurate(dict(result(), udp_failures={"abandoned": 1}))


def test_udp_cost_stages_are_cumulative():
    from pathlib import Path
    from tools.ops.udp_cost import stages

    source = (Path(__file__).resolve().parents[2] / "src/ebpf/udp.c").read_text()
    programs = stages(source)
    assert programs["off"] is None
    assert programs["full"] == source
    assert programs["entry"].count("int kprobe__") == 2
    assert "ret_udp_" not in programs["entry"]
    assert programs["hooks"].count("int ret_udp_") == 2
    assert "pid_allow.lookup" not in programs["hooks"]
    assert "pid_allow.lookup" in programs["pid"]
    assert "bpf_ktime_get_ns" not in programs["pid"]
    assert "bpf_ktime_get_ns" in programs["pair"]
    assert "leader->comm" not in programs["pair"]
    assert "leader->comm" in programs["comm"]
    assert "udp_stats.lookup" not in programs["comm"]
    assert "udp_stats.lookup" in programs["full"]


def test_udp_cost_detaches_even_when_bpf_has_no_open_tables(monkeypatch):
    from unittest.mock import MagicMock
    from tools.ops import udp_cost

    bpf = MagicMock()
    bpf.__bool__.return_value = False
    bpf.kprobe_fds = {"probe": 1}
    monkeypatch.setattr("bpfcc.BPF", MagicMock(return_value=bpf))
    child = MagicMock()
    child.stdout.readline.return_value = "ready"
    child.returncode = 0
    child.communicate.return_value = ('{"count": 3, "seconds": 1, "load_cpu_pct": 1}', None)
    popen = MagicMock()
    popen.return_value.__enter__.return_value = child
    monkeypatch.setattr(udp_cost.subprocess, "Popen", popen)
    udp_cost.run("load", "int kprobe__udp_sendmsg(")
    bpf.cleanup.assert_called_once()
