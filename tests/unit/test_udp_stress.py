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
