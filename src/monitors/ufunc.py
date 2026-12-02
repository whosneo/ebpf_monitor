#!/usr/bin/env python
"""
用户态函数监控器（ufunc）

BCC attach_uprobe / attach_uretprobe，统计聚合模式。
默认 enabled: false。符号/函数列表由运维提供（D26），禁止臆造交易符号。
"""

import logging
import os
import time



from .base import BaseMonitor
from ..utils.monitor_data_utils import MonitorDataUtils
from ..utils.decorators import register_monitor
from ..utils.process_target_manager import ProcessTargetManager, decode_comm
from ..utils.error_taxonomy import (
    BCC_IMPORT_FAILED,
    PROBE_ATTACH_FAILED,
    TARGET_NOT_FOUND,
)
from ..utils.log_throttle import log_attach_results

@register_monitor("ufunc")
class UfuncMonitor(BaseMonitor):
    """用户态函数调用统计监控器"""

    CONFIG_SCHEMA = {
        "target_processes": {
            "type": list,
            "required": False,
            "default": [],
            "item_type": str,
        },
        "targets": {
            "type": list,
            "required": False,
            "default": [],
        },
        "probe_limit": {
            "type": int,
            "required": False,
            "min": 1,
            "max": 256,
            "default": 32,
        },
        "resolve_from_pid": {
            "type": bool,
            "required": False,
            "default": True,
        },
    }

    CSV_COLUMNS = [
        ("comm", "comm"),
        ("func_id", "func_id"),
        ("func_name", "func_name"),
        ("tgid", "tgid"),
        ("count", "count"),
        ("avg_latency_us", "avg_latency_us"),
        ("max_latency_us", "max_latency_us"),
    ]

    CONSOLE_FORMAT = (
        "{:<16} {:>6} {:<24} {:>8} {:>8} {:>10.1f} {:>10.1f}",
        [
            "comm",
            "func_id",
            "func_name",
            "tgid",
            "count",
            "avg_latency_us",
            "max_latency_us",
        ],
        ["COMM", "FID", "FUNC", "TGID", "COUNT", "AVG_US", "MAX_US"],
    )

    def _validate_requirements(self):
        """检查 BCC 是否具备 uprobe API；不可用时记状态，load 软失败。"""
        self._uprobe_available = True
        try:
            from bpfcc import BPF as _BPF  # noqa: F401
            # 测试用 MockBPF 与真实 BCC 均应提供 attach_uprobe
            if not hasattr(_BPF, "attach_uprobe") and not callable(
                getattr(_BPF, "__init__", None)
            ):
                self._uprobe_available = False
        except Exception as error:
            # 测试中 bcc 已由 conftest 注入；真实环境缺失则后续软失败。
            self._uprobe_available = False
            self.reason_category = BCC_IMPORT_FAILED
            self.logger.debug("ufunc: bcc import failed: %s", error)

    def _initialize(self, config):
        self.target_processes = list(config.get("target_processes") or [])
        self.targets = list(config.get("targets") or [])
        self.probe_limit = int(config.get("probe_limit") or 32)
        self.resolve_from_pid = bool(config.get("resolve_from_pid", True))
        self._ptm = ProcessTargetManager(self.target_processes, self.logger)
        self._pid_filter_enabled = bool(self._ptm.targets_nonempty)
        self._func_id_to_name = {}
        self._attach_specs = []
        self.attached_count = 0
        self.waiting_for_process = False
        self.uprobe_unavailable = False
        # 持续 attach 失败时不要每个 tick 重打同一组日志。
        self._last_attach_signature = None
        self._retry_interval_s = 5.0
        self._last_retry_ts = 0.0
        self._build_attach_specs()

    def _build_attach_specs(self):
        """从配置构建 attach 规格（占位符号，运维填写）。"""
        specs = []
        func_id = 0
        for target in self.targets:
            if not isinstance(target, dict):
                continue
            binary = target.get("binary") or ""
            symbols = target.get("symbols") or []
            for sym in symbols:
                if func_id >= self.probe_limit:
                    break
                if isinstance(sym, dict):
                    name = sym.get("name") or ""
                    retprobe = bool(sym.get("retprobe", False))
                else:
                    name = str(sym)
                    retprobe = False
                if not name:
                    continue
                specs.append({
                    "func_id": func_id,
                    "name": name,
                    "binary": binary,
                    "retprobe": retprobe,
                })
                self._func_id_to_name[func_id] = name
                func_id += 1
            if func_id >= self.probe_limit:
                break
        self._attach_specs = specs

    def _pid_filter_targets_nonempty(self):
        return bool(getattr(self, "_pid_filter_enabled", False))

    def get_extra_cflags(self):
        if self._pid_filter_targets_nonempty():
            return ["-DENABLE_PID_FILTER=1"]
        return []

    def get_ebpf_code(self):
        template_code = super(UfuncMonitor, self).get_ebpf_code()
        probe_functions = ""
        for spec in self._attach_specs:
            fid = spec["func_id"]
            if spec.get("retprobe"):
                probe_functions += """
int trace_ufunc_entry_{fid}(struct pt_regs *ctx) {{
    ufunc_entry_store({fid});
    return 0;
}}
int trace_ufunc_ret_{fid}(struct pt_regs *ctx) {{
    ufunc_ret_update({fid});
    return 0;
}}
""".format(fid=fid)
            else:
                probe_functions += """
int trace_ufunc_entry_{fid}(struct pt_regs *ctx) {{
    ufunc_entry_count_only({fid});
    return 0;
}}
""".format(fid=fid)
        return template_code.replace("PROBE_FUNCTIONS", probe_functions)

    def _resolve_attach_specs(self):
        """解析可挂载的规格列表（binary 文件存在时）。"""
        # 规格为空时从配置重建（运维补全配置或进程出现后重试）
        if not self._attach_specs:
            self._build_attach_specs()
        resolved = []
        for spec in self._attach_specs:
            binary = spec.get("binary") or ""
            if not binary and self.resolve_from_pid:
                binary = self._resolve_binary_from_pid() or ""
            if not binary or not os.path.isfile(binary):
                continue
            s = dict(spec)
            s["binary"] = binary
            resolved.append(s)
        return resolved

    def load_ebpf_program(self):
        """
        软失败 / 软等待（设计 4.3.2）：
        - 无 binary / 进程时返回 True、attached_count=0、waiting_for_process=True，
          由 _on_collect_tick 周期性重试 resolve+attach；
        - 不因短暂无进程而让 eBPFMonitor 永久跳过本监控器。
        """
        if not self.enabled:
            return False

        resolved = self._resolve_attach_specs()
        if not resolved:
            # 无有效 binary：进入软等待（仍算 load 成功，便于 run 循环重试）
            self.waiting_for_process = True
            self.attached_count = 0
            self.reason_category = TARGET_NOT_FOUND
            self._log_throttle.emit(
                self.logger,
                "ufunc_wait_binary",
                logging.WARNING,
                "target_not_found category=%s error=%s",
                TARGET_NOT_FOUND,
                "等待目标进程/二进制（尚无有效路径）；每个周期将重试",
                category=TARGET_NOT_FOUND,
            )
            return True

        self._attach_specs = resolved
        self.waiting_for_process = False
        ok = super(UfuncMonitor, self).load_ebpf_program()
        if not ok:
            # 编译/BPF 加载失败不是 attach 软等待；不能把错误藏成成功。
            self.waiting_for_process = False
            self.attached_count = 0
            return False
        if self.attached_count > 0:
            self.waiting_for_process = False
            self.reason_category = None
        else:
            self.waiting_for_process = True
            self.reason_category = PROBE_ATTACH_FAILED
        return True

    def _load_reports_success(self):
        """0 个探针时由软等待路径自己报告，不输出加载成功。"""
        return int(getattr(self, "attached_count", 0)) > 0

    def _retry_load_attach(self):
        """处于 waiting_for_process 时，按 retry interval 重试解析路径并 attach。"""
        if self.attached_count > 0 and self.bpf is not None:
            self.waiting_for_process = False
            return
        now = time.monotonic()
        if now - self._last_retry_ts < self._retry_interval_s:
            return
        self._last_retry_ts = now
        resolved = self._resolve_attach_specs()
        if not resolved:
            self.reason_category = TARGET_NOT_FOUND
            return
        self._attach_specs = resolved
        self._log_throttle.emit(
            self.logger,
            "ufunc_retry_notice",
            logging.INFO,
            "ufunc retry load/attach",
        )
        # 若已有 bpf，先 cleanup 再重建（符号/路径可能变化）
        if self.bpf is not None:
            try:
                self.bpf.cleanup()
            except Exception as error:
                self.logger.debug("ufunc cleanup before reload: %s", error)
            self.bpf = None
            self._cleaned_up = False
        try:
            ok = super(UfuncMonitor, self).load_ebpf_program()
            if not ok:
                self.waiting_for_process = False
                self.attached_count = 0
                return
            if self.attached_count > 0:
                self.waiting_for_process = False
                self.reason_category = None
            else:
                self.waiting_for_process = True
                self.reason_category = PROBE_ATTACH_FAILED
        except Exception as e:
            self.waiting_for_process = True
            self.reason_category = PROBE_ATTACH_FAILED
            self._log_throttle.emit(
                self.logger,
                "ufunc_retry_attach",
                logging.WARNING,
                "probe_attach_failed category=%s error=%s",
                PROBE_ATTACH_FAILED, e,
                category=PROBE_ATTACH_FAILED,
                exc_info=True,
            )

    def _resolve_binary_from_pid(self):
        self._ptm.refresh()
        pids = self._ptm.get_pids()
        for pid in pids:
            exe = "/proc/{}/exe".format(pid)
            try:
                return os.readlink(exe)
            except (OSError, IOError):
                continue
        return None

    def _sync_pid_allow(self):
        if self._pid_filter_targets_nonempty() and self.bpf is not None:
            self._ptm.refresh()
            self._ptm.sync_pid_allow_map(self.bpf, "pid_allow")

    def _on_collect_tick(self):
        """运行时刷新 pid_allow，并在软等待时重试 attach。"""
        if self.waiting_for_process or self.attached_count == 0:
            self._retry_load_attach()
        self._sync_pid_allow()

    def _configure_ebpf_program(self):
        if self.bpf is None:
            return
        self._sync_pid_allow()

        attached = 0
        failures = []
        for spec in self._attach_specs:
            binary = spec["binary"]
            name = spec["name"]
            fid = spec["func_id"]
            target = "{}@{}".format(name, binary)
            try:
                self.bpf.attach_uprobe(
                    name=binary,
                    sym=name,
                    fn_name="trace_ufunc_entry_{}".format(fid),
                    pid=-1,
                )
                if spec.get("retprobe"):
                    self.bpf.attach_uretprobe(
                        name=binary,
                        sym=name,
                        fn_name="trace_ufunc_ret_{}".format(fid),
                        pid=-1,
                    )
                attached += 1
                self.logger.debug("probe_attach_ok target=%s", target)
            except Exception as e:
                failures.append((target, e))
        signature = tuple(
            sorted((target, type(exc).__name__, str(exc))
                   for target, exc in failures)
        )
        if signature != self._last_attach_signature:
            log_attach_results(self.logger, PROBE_ATTACH_FAILED, attached, failures)
            self._last_attach_signature = signature
        self.attached_count = attached
        if attached == 0:
            # 软等待：不抛异常，让 load 返回 True 并在 tick 中重试
            self.waiting_for_process = True
            self.reason_category = PROBE_ATTACH_FAILED
            self.uprobe_unavailable = False
            self._log_throttle.emit(
                self.logger,
                "ufunc_no_probe",
                logging.WARNING,
                "probe_attach_failed category=%s error=%s",
                PROBE_ATTACH_FAILED,
                "未挂上任何探针；进入 waiting_for_process",
                category=PROBE_ATTACH_FAILED,
            )
            return
        self.waiting_for_process = False
        self.reason_category = None
        self._last_attach_signature = None

    def _normalize_stat_row(self, stat_data, record_type):
        out = dict(stat_data)
        out["comm"] = decode_comm(out.get("comm", ""))
        fid = int(out.get("func_id") or 0)
        out["func_id"] = fid
        out["func_name"] = self._func_id_to_name.get(fid, "unknown_{}".format(fid))
        out["tgid"] = int(out.get("tgid") or 0)
        count = int(out.get("count") or 0)
        total_ns = int(out.get("total_ns") or 0)
        max_ns = int(out.get("max_ns") or 0)
        out["count"] = count
        out["avg_latency_us"] = MonitorDataUtils.calc_avg_latency_us(total_ns, count)
        out["max_latency_us"] = MonitorDataUtils.calc_max_latency_us(max_ns)
        return out

    def should_collect(self, key, value):
        return self._ptm.should_include_comm(getattr(key, "comm", b""))

    def get_health(self):
        h = super(UfuncMonitor, self).get_health()
        h["waiting_for_process"] = getattr(self, "waiting_for_process", False)
        h["uprobe_unavailable"] = getattr(self, "uprobe_unavailable", False)
        h["attached_count"] = getattr(self, "attached_count", 0)
        return h
