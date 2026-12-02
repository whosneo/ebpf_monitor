#!/usr/bin/env python
"""
UDP网络通信监控器

负责加载和管理UDP网络通信监控eBPF程序，统计UDP收发速率、延迟分布。
采用统计模式，在内核态累积UDP统计，定期批量输出。

统计维度：
- (进程名, 方向) -> (报文数, 总字节, 延迟统计)

支持的监控场景：
- ZMB中间件UDP通信监控
- UDP报文延迟分析
- UDP收发速率统计

模式：STATISTICAL（统计聚合）
"""

# 标准库导入


# 本地模块导入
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

def calc_drop_rate(count, drop_count):
    """计算丢包率（百分比）"""
    total = count + drop_count
    if total == 0:
        return 0.0
    return (drop_count * 100.0) / total

# ==================== UDP监控器 ====================

@register_monitor("udp")
class UdpMonitor(BaseMonitor):
    """UDP网络通信监控器 - 统计聚合模式
    
    监控UDP收发报文数、字节数和延迟。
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
        ("throughput_mbps", ("total_bytes", "total_ns"), MonitorDataUtils.calc_throughput_mbps),
    ]

    CONSOLE_FORMAT = (
        "{:<16} {:>6} {:>10} {:>10} {:>10} {:>10} {:>10} {:>12}",
        [
            "comm",
            ("direction", direction_to_str),
            "count",
            ("total_bytes", MonitorDataUtils.format_bytes),
            (("total_ns", "count"), lambda tn, c: MonitorDataUtils.format_latency_ms(MonitorDataUtils.calc_avg_latency_us(tn, c))),
            ("min_ns", lambda ns: MonitorDataUtils.format_latency_ms(MonitorDataUtils.calc_min_latency_us(ns))),
            ("max_ns", lambda ns: MonitorDataUtils.format_latency_ms(MonitorDataUtils.calc_max_latency_us(ns))),
            (("total_bytes", "total_ns"), lambda tb, tn: MonitorDataUtils.format_throughput(MonitorDataUtils.calc_throughput_mbps(tb, tn))),
        ],
        ["COMM", "DIR", "COUNT", "BYTES", "AVG_LAT", "MIN_LAT", "MAX_LAT", "THROUGHPUT"],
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
        if self._pid_filter_targets_nonempty():
            return ["-DENABLE_PID_FILTER=1"]
        return []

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
        """判断是否应该收集数据"""
        # 目标进程过滤（空列表 = 全部）
        if not self._ptm.should_include_comm(getattr(key, "comm", b"")):
            return False
        # 最小报文大小过滤
        if self.min_packet_size > 0:
            avg_bytes = value.total_bytes / value.count if value.count > 0 else 0
            if avg_bytes < self.min_packet_size:
                return False
        return True

    def should_retain(self, key, value):
        """非目标进程的 key 弹出丢弃。报文偏小则保留，避免每轮清零后永远过不了阈值。"""
        if not self._ptm.should_include_comm(getattr(key, "comm", b"")):
            return False
        if self.min_packet_size <= 0:
            return False
        avg_bytes = value.total_bytes / value.count if value.count > 0 else 0
        return avg_bytes < self.min_packet_size
