#!/usr/bin/env python
"""UDP 统计成功收发调用的返回字节和函数耗时，含阻塞等待。"""

from .base import BaseMonitor
from ..utils.monitor_data_utils import MonitorDataUtils
from ..utils.decorators import register_monitor
from ..utils.process_target_manager import ProcessTargetManager

# ==================== UDP常量定义 ====================

DIR_SEND = 1  # 发送方向
DIR_RECV = 2  # 接收方向

def direction_to_str(direction):
    """将方向代码转换为字符串"""
    if direction == DIR_SEND:
        return "SEND"
    elif direction == DIR_RECV:
        return "RECV"
    return "UNKNOWN"


@register_monitor("udp")
class UdpMonitor(BaseMonitor):
    """UDP网络通信监控器 - 统计聚合模式
    
    监控 UDP 成功调用次数、字节数和耗时。
    使用 MonitorDataUtils 进行通用的数据处理和格式化。
    """

    # 配置模式定义
    CONFIG_SCHEMA = {
        "target_ports": {
            "type": list,
            "required": False,
            "default": [],
            "item_type": int,
        },
        "target_processes": {
            "type": list,
            "required": False,
            "default": [],
            "item_type": str,
        },
        "min_packet_size": {
            "type": int,
            "required": False,
            "min": 0,
            "default": 0,
        },
    }

    CSV_COLUMNS = [
        ("comm", "comm"),
        ("direction", "direction", direction_to_str),
        ("packet_count", "count"),
        ("total_bytes", "total_bytes"),
        ("size_mb", "total_bytes", MonitorDataUtils.calc_size_mb),
        ("avg_latency_us", ("total_ns", "count"), MonitorDataUtils.calc_avg_latency_us),
        ("min_latency_us", "min_ns", MonitorDataUtils.calc_min_latency_us),
        ("max_latency_us", "max_ns", MonitorDataUtils.calc_max_latency_us),
        ("throughput_mbps", "total_ns", lambda _: ""),  # 保留历史列，不能由调用耗时推算吞吐
        ("latency_sample_count", "count"),
        ("call_total_ns", "total_ns"),
    ]

    CONSOLE_FORMAT = (
        "{:<16} {:>6} {:>10} {:>10} {:>10} {:>10} {:>10}",
        [
            "comm",
            ("direction", direction_to_str),
            "count",
            ("total_bytes", MonitorDataUtils.format_bytes),
            (("total_ns", "count"), lambda tn, c: "{:.3f}".format(MonitorDataUtils.calc_avg_latency_us(tn, c))),
            ("min_ns", lambda ns: "{:.3f}".format(MonitorDataUtils.calc_min_latency_us(ns))),
            ("max_ns", lambda ns: "{:.3f}".format(MonitorDataUtils.calc_max_latency_us(ns))),
        ],
        ["COMM", "DIR", "COUNT", "BYTES", "AVG_US", "MIN_US", "MAX_US"],
    )

    def _initialize(self, config):
        self.target_ports = list(config.get("target_ports") or [])
        self.target_processes = list(config.get("target_processes") or [])
        self.min_packet_size = int(config.get("min_packet_size") or 0)
        self._ptm = ProcessTargetManager(self.target_processes, self.logger)
        # 与 PTM 一致：截断后无真实名则不启用内核过滤
        self._pid_filter_enabled = bool(self._ptm.targets_nonempty)
        if self.target_ports:
            self.logger.warning(
                "udp: target_ports is configured but unsupported "
                "(C key has no port field); filtering ignored (D22)"
            )

    def _pid_filter_targets_nonempty(self):
        return bool(getattr(self, "_pid_filter_enabled", False))

    def get_extra_cflags(self):
        flags = ["-DENABLE_PID_FILTER=1"] if self._pid_filter_targets_nonempty() else []
        if self.min_packet_size:
            flags.append("-DUDP_MIN_BYTES={}".format(self.min_packet_size))
        return flags

    def _configure_ebpf_program(self):
        self._sync_pid_allow()

    def _sync_pid_allow(self):
        if self._pid_filter_targets_nonempty() and self.bpf is not None:
            self._ptm.refresh()
            self._ptm.sync_pid_allow_map(self.bpf, "pid_allow")

    def _on_collect_tick(self):
        """运行时刷新 pid_allow，避免 load 后新起目标进程被内核丢弃。"""
        self._sync_pid_allow()

    def should_collect(self, key, value):
        return self._ptm.should_include_comm(getattr(key, "comm", b""))
