#!/usr/bin/env python
"""
eBPF监控器基类

提供所有监控器的共同接口和实现，定义标准的监控流程。
子类只需实现特定的抽象方法即可快速创建新的监控器。

监控器模式：
- STATISTICAL: 统计聚合模式，定期从BPF表读取统计数据
- EVENT: 事件驱动模式，实时处理perf_buffer事件
"""

# 标准库导入
import logging
import re
import time
from threading import Thread, Event

from abc import ABC
from enum import Enum
from pathlib import Path

# 第三方库导入
from bpfcc import BPF

# 本地模块导入
from ..utils.config_validator import ConfigValidator
from ..utils.data_processor import DataProcessor
from ..utils.decorators import MONITOR_REGISTRY, require_bpf_loaded
from ..utils.error_taxonomy import (
    CLEANUP_FAILED,
    COLLECT_FAILED,
    MAP_LOOKUP_FAILED,
    MAP_MISSING,
    MONITOR_LOAD_FAILED,
    MONITOR_START_FAILED,
    STATE_DEGRADED,
    STATE_DISABLED,
    STATE_FAILED,
    STATE_HEALTHY,
    STATE_STARTING,
    STATE_STOPPED,
)
from ..utils.log_throttle import LogThrottle

class MonitorMode(Enum):
    """监控器模式枚举
    
    定义监控器的数据收集方式：
    - STATISTICAL: 统计聚合模式，定期从内核BPF表读取聚合数据
    - EVENT: 事件驱动模式，实时处理perf_buffer事件
    """
    STATISTICAL = "statistical"  # 统计聚合模式（bio, syscall, kfunc, interrupt, page_fault, context_switch, open）
    EVENT = "event"  # 事件驱动模式（exec）

class BaseMonitor(ABC):
    """eBPF监控器基类

    定义了所有eBPF监控器的通用接口和实现。
    子类需要实现抽象方法来提供特定的监控功能。
    
    基本使用方法（按顺序）：
    BaseMonitor.validate_config(config)  # 解析、验证配置
    monitor = BaseMonitor(config)        # 初始化监控器
    monitor.load_ebpf_program()          # 加载eBPF程序
    monitor.run()                        # 开始监控
    monitor.stop()                       # 停止监控
    monitor.cleanup()                    # 清理资源
    """
    # 需要验证的tracepoint，子类可以重写
    REQUIRED_TRACEPOINTS = []

    # 声明式配置验证模式，子类可以重写
    CONFIG_SCHEMA = {}

    # 多表收集：[(map_name, record_type), ...]；None 表示使用默认单表 stats_name
    # 运行时可被实例 __dict__ 覆盖（见 _iter_stats_tables）
    STATS_TABLES = None

    MONITOR_THREAD_TIMEOUT = 5.0

    @classmethod
    def get_default_config(cls):
        """
        获取监控器默认配置

        Returns:
            Dict[str, Any]: 默认配置字典
        """
        base_config = {
            "enabled": True,
            "interval": 2,
        }
        if hasattr(cls, 'CONFIG_SCHEMA') and cls.CONFIG_SCHEMA:
            monitor_defaults = ConfigValidator.extract_defaults_from_schema(cls.CONFIG_SCHEMA)
            base_config.update(monitor_defaults)
        return base_config

    @classmethod
    def validate_config(cls, config):
        """
        验证监控器配置
        
        Args:
            config: 监控器配置字典
            
        Raises:
            ValueError: 配置验证失败时抛出
        """
        if config is None:
            raise ValueError("监控器配置不能为空")
        if not isinstance(config, dict):
            raise ValueError("监控器配置必须为字典，当前类型: {}".format(type(config).__name__))
        if len(config) == 0:
            raise ValueError("监控器配置不能为空字典")

        ConfigValidator.validate_required(config, ["enabled"])
        ConfigValidator.validate_bool(config.get("enabled"), "enabled")

        if not config.get("enabled"):
            return  # 如果监控器未启用，则跳过验证

        ConfigValidator.validate_required(config, ["interval"])
        ConfigValidator.validate_float(config.get("interval"), "interval", min_val=0.001)

        if hasattr(cls, 'CONFIG_SCHEMA') and cls.CONFIG_SCHEMA:
            ConfigValidator.validate_schema(config, cls.CONFIG_SCHEMA)

    @classmethod
    def get_monitor_type(cls):
        """
        获取监控器名称
        
        从注册表中查找当前类对应的名称
        
        Returns:
            str: 监控器名称
        """
        for _type, _class in MONITOR_REGISTRY.items():
            if _class == cls:
                return _type
        raise ValueError("监控器类 {} 未在注册表中找到".format(cls.__name__))

    def __init__(self, monitor_context, config):
        """
        初始化监控器基类
        
        Args:
            monitor_context: 监控器上下文,包含所有必要的依赖
            config: 监控器配置字典
        """
        # 从monitor_context提取依赖
        self.logger = monitor_context.logger
        self.output_controller = monitor_context.output_controller
        self.ebpf_file = monitor_context.ebpf_file_path
        self.compile_flags = monitor_context.compile_flags

        # 基本属性
        self.type = self.get_monitor_type()
        self.stats_name = "{}_stats".format(self.type)
        self.bpf = None

        # 运行状态
        self.running = False
        self.stop_event = Event()
        # noinspection PyTypeChecker
        self.monitor_thread = None

        # 自健康字段（Phase 4）
        self.last_success_ts = 0.0
        self.collect_error_count = 0
        self.map_lookup_fail_count = 0
        self.reason_category = None
        self._cleaned_up = False
        # 周期错误 60 秒一条；不把 reason_category 钉成 failed。
        self._log_throttle = LogThrottle(60.0)

        # 验证内核要求和依赖
        self._validate_requirements()

        # 从config提取配置
        self.enabled = config.get("enabled")

        if not self.enabled:
            self.logger.debug("{}监控器未启用".format(self.__class__.__name__))
            return

        self.interval = config.get("interval")

        # 自动从 CONFIG_SCHEMA 提取配置字段并赋值
        if hasattr(self.__class__, 'CONFIG_SCHEMA') and self.__class__.CONFIG_SCHEMA:
            for field_name in self.__class__.CONFIG_SCHEMA:
                if field_name in config:
                    setattr(self, field_name, config[field_name])

        # 应用配置（子类可以重写以进行额外初始化）
        self._initialize(config)

        self.logger.debug("{}监控器初始化完成".format(self.__class__.__name__))

    @property
    def mode(self):
        """
        监控器模式
        
        子类必须重写此属性以指定监控器模式。
        - MonitorMode.STATISTICAL: 统计聚合模式，定期从BPF表读取数据
        - MonitorMode.EVENT: 事件驱动模式，实时处理perf_buffer事件
        
        Returns:
            MonitorMode: 监控器模式
        """
        return MonitorMode.STATISTICAL

    def _validate_requirements(self):
        """
        验证内核要求和依赖

        子类可以重写此方法来验证特定的内核功能
        """
        for tp in self.REQUIRED_TRACEPOINTS:
            tp_path = "/sys/kernel/debug/tracing/events/{}/enable".format(tp.replace(":", "/"))
            if not Path(tp_path).exists():
                tp_path = "/sys/kernel/tracing/events/{}/enable".format(tp.replace(":", "/"))
                if not Path(tp_path).exists():
                    self.logger.warning("Tracepoint {} 可能不可用".format(tp))

    def _initialize(self, config):
        """
        初始化监控器
        
        子类可以重写此方法来初始化监控器特定的属性
        """
        pass

    def get_extra_cflags(self):
        """
        每监控器附加 cflags（D23）。

        子类可覆盖；默认空。不得修改 self.compile_flags 本身。
        """
        return []

    def load_ebpf_program(self):
        """
        加载eBPF程序
        
        标准化的eBPF程序加载流程
        
        Returns:
            bool: 加载是否成功
        """
        if not self.enabled:
            self.logger.warning("{}监控未启用".format(self.__class__.__name__))
            return False

        try:
            # 新 list：共享 compile_flags + 每监控器 extra（禁止原地 append 共享 list）
            cflags = list(self.compile_flags or []) + list(self.get_extra_cflags() or [])
            self.logger.debug(
                "加载eBPF程序: {}, 编译标志: {}".format(self.ebpf_file, cflags)
            )

            # 编译和加载eBPF程序
            self.bpf = BPF(text=self.get_ebpf_code(), cflags=cflags)
            # 配置程序
            self._configure_ebpf_program()

            # 软等待监控器（ufunc）在 0 个探针时不能报加载成功。
            if self._load_reports_success():
                self.logger.info("{} eBPF程序加载成功".format(self.__class__.__name__))
            return True
        except Exception as e:
            err = str(e)
            self.reason_category = MONITOR_LOAD_FAILED
            self.logger.error(
                "ebpf_load_failed category=%s monitor=%s error=%s",
                MONITOR_LOAD_FAILED, self.type, e,
                exc_info=True,
            )
            # 常见环境问题提示，便于区分代码 bug 与缺头文件/权限
            if "Failed to compile" in err or "Unable to find kernel headers" in err:
                self.logger.error(
                    "可能原因: 缺少匹配运行内核的头文件 "
                    "(/lib/modules/$(uname -r)/build)。"
                    "安装 linux-headers-$(uname -r) 后重试。"
                )
            elif "Operation not permitted" in err or "Permission denied" in err:
                self.logger.error(
                    "可能原因: 需要 root 或 CAP_SYS_ADMIN 权限。"
                )
            return False

    def get_ebpf_code(self):
        """
        获取eBPF程序代码
        
        子类可以重写此方法来修改代码（如动态生成探针）
        """
        with open(str(self.ebpf_file), "r") as f:
            ebpf_code = f.read()
        return ebpf_code

    def _configure_ebpf_program(self):
        """
        配置eBPF程序特定参数
        
        子类可以重写此方法来进行特定的eBPF程序配置
        """
        pass

    def _load_reports_success(self):
        """加载完成后是否可以记录 success。软等待监控器可覆盖。"""
        return True

    @require_bpf_loaded
    def run(self):
        """
        开始监控
        
        根据监控器模式启动相应的监控流程：
        - STATISTICAL: 启动统计定时器线程
        - EVENT: 启动事件轮询线程
        
        Returns:
            bool: 启动是否成功
        """
        if self.running:
            self.logger.warning("{}监控器已经在运行".format(self.__class__.__name__))
            return True

        try:
            self.stop_event.clear()
            self.monitor_thread = Thread(target=self._monitor_loop)
            self.monitor_thread.daemon = True
            self.monitor_thread.start()

            self.running = True
            self.logger.info("{}监控器启动成功 (模式: {})".format(
                self.__class__.__name__, self.mode.value))
            return True
        except Exception as e:
            self.reason_category = MONITOR_START_FAILED
            self.logger.error(
                "monitor_start_failed category=%s monitor=%s error=%s",
                MONITOR_START_FAILED, self.type, e,
                exc_info=True,
            )
            return False

    def _monitor_loop(self):
        """监控循环
        
        根据监控器模式调用不同的数据收集方法：
        - STATISTICAL: 定时调用 _collect_statistical_data()
        - EVENT: 轮询调用 _poll_events()
        """
        if self.mode == MonitorMode.EVENT:
            # 事件驱动模式：轮询perf_buffer
            self._event_monitor_loop()
        else:
            # 统计聚合模式：定时收集
            self._statistical_monitor_loop()

    def _on_collect_tick(self):
        """
        每个统计周期在 pop 前调用。

        子类可覆盖：pid_allow 刷新、ufunc 软等待时重试 attach 等。
        默认无操作。
        """
        pass

    def _statistical_monitor_loop(self):
        """统计聚合模式监控循环"""
        while not self.stop_event.is_set():
            # 等待指定的统计周期
            if self.stop_event.wait(self.interval):
                break  # 收到停止信号

            self._log_throttle.flush_expired(self.logger)
            try:
                self._on_collect_tick()
                self._collect_and_output()
            except Exception as e:
                self.collect_error_count += 1
                self._log_throttle.emit(
                    self.logger,
                    "collect_failed",
                    logging.ERROR,
                    "collect_failed category=%s monitor=%s error_type=%s error=%s",
                    COLLECT_FAILED, self.type, type(e).__name__, e,
                    category=COLLECT_FAILED,
                    exc_info=True,
                )

    def _event_monitor_loop(self):
        """事件驱动模式监控循环
        
        子类可以重写此方法以自定义事件轮询逻辑。
        默认实现调用 _poll_events() 方法。

        成功 poll（含 0 事件）会更新 last_success_ts，避免 watchdog
        因 EVENT 模式从不走统计 pop 路径而触发 no_success_yet 重启。
        """
        while not self.stop_event.is_set():
            self._log_throttle.flush_expired(self.logger)
            try:
                self._poll_events()
                # poll 正常返回即视为健康（无事件也算成功）
                self.last_success_ts = time.time()
            except Exception as e:
                self.collect_error_count += 1
                self._log_throttle.emit(
                    self.logger,
                    "event_collect_failed",
                    logging.ERROR,
                    "collect_failed category=%s monitor=%s error_type=%s error=%s",
                    COLLECT_FAILED, self.type, type(e).__name__, e,
                    category=COLLECT_FAILED,
                    exc_info=True,
                )
                # 短暂休眠后重试，避免错误循环消耗CPU
                if not self.stop_event.is_set():
                    self.stop_event.wait(0.1)

    def _poll_events(self):
        """轮询事件
        
        事件驱动模式的监控器需要重写此方法。
        默认实现从BPF表读取统计数据（与统计模式相同）。
        """
        self._collect_and_output()

    @require_bpf_loaded
    def stop(self):
        """停止监控。

        线程在超时后仍存活时返回 False，且不把 running 标成已停止。
        调用方不得在此之后销毁 BPF。
        """
        if not self.running and not self.is_thread_alive():
            self.logger.warning("{}监控器未运行".format(self.__class__.__name__))
            return True

        self.logger.info("正在停止{}监控...".format(self.__class__.__name__))
        self.stop_event.set()

        if self.monitor_thread and self.monitor_thread.is_alive():
            self.monitor_thread.join(timeout=self.MONITOR_THREAD_TIMEOUT)
            if self.monitor_thread.is_alive():
                self.logger.error(
                    "{}监控线程在 {:.1f}s 内未退出，保留 BPF".format(
                        self.__class__.__name__, self.MONITOR_THREAD_TIMEOUT
                    )
                )
                return False

        self.running = False
        self.logger.info("{}监控器已停止".format(self.__class__.__name__))
        return True

    def _iter_stats_tables(self):
        """
        解析 STATS_TABLES（D24）。

        顺序：
        1) 实例 __dict__ 中 STATS_TABLES 非 None
        2) 类属性 STATS_TABLES 非 None
        3) 默认 [(self.stats_name, "default")]
        """
        if "STATS_TABLES" in self.__dict__ and self.__dict__["STATS_TABLES"] is not None:
            tables = self.__dict__["STATS_TABLES"]
        elif type(self).STATS_TABLES is not None:
            tables = type(self).STATS_TABLES
        else:
            tables = [(self.stats_name, "default")]
        for item in tables:
            yield item

    def _normalize_stat_row(self, stat_data, record_type):
        """默认 no-op。子类可写平字段。record_type 来自 STATS_TABLES 第二元。"""
        return stat_data

    def _stats_keys(self, table):
        return list(table.keys())

    def _stat_value(self, key, value):
        return value

    def _collect_and_output(self):
        """收集并输出统计数据（多表 pop + normalize，BCC 哈希表读取与删除之间可能有并发写入）"""
        if self.bpf is None:
            # 软等待监控器（如 ufunc 的 waiting_for_process）可能在 attach 前就进入循环
            return

        any_success = False
        stats_list = []

        for map_name, record_type in self._iter_stats_tables():
            try:
                monitor_stats = self.bpf.get_table(map_name)
            except Exception as e:
                self.map_lookup_fail_count += 1
                self.collect_error_count += 1
                if isinstance(e, KeyError):
                    category = MAP_MISSING
                    event = "map_missing"
                    msg = "map_missing category=%s map=%s error=%s"
                else:
                    category = MAP_LOOKUP_FAILED
                    event = "map_lookup_failed"
                    msg = "map_lookup_failed category=%s map=%s error=%s"
                self._log_throttle.emit(
                    self.logger,
                    "{}:{}".format(event, map_name),
                    logging.ERROR,
                    msg,
                    category, map_name, e,
                    category=category,
                    exc_info=True,
                )
                continue

            any_success = True
            keys_to_process = self._stats_keys(monitor_stats)

            for key in keys_to_process:
                try:
                    peeked = monitor_stats[key]
                except KeyError:
                    continue
                except Exception as e:
                    self.collect_error_count += 1
                    self._log_throttle.emit(
                        self.logger,
                        "stat_read_failed:{}:{}".format(
                            map_name, type(e).__name__),
                        logging.WARNING,
                        "stat_read_failed category=%s map=%s error_type=%s error=%s",
                        COLLECT_FAILED, map_name, type(e).__name__, e,
                        category=COLLECT_FAILED,
                        exc_info=True,
                    )
                    continue

                try:
                    emit = self.should_collect(key, peeked)
                except Exception as e:
                    self.collect_error_count += 1
                    self._log_throttle.emit(
                        self.logger,
                        "stat_filter_failed:{}:{}".format(
                            map_name, type(e).__name__),
                        logging.WARNING,
                        "stat_filter_failed category=%s map=%s error_type=%s error=%s",
                        COLLECT_FAILED, map_name, type(e).__name__, e,
                        category=COLLECT_FAILED,
                        exc_info=True,
                    )
                    continue

                # 先读再决定是否弹出。阈值未达时留在 map 里跨 interval 累加；
                # 永远不会输出的 key（类别关闭、进程名不匹配）必须弹出，否则占满表。
                if not emit:
                    if self.should_retain(key, peeked):
                        continue
                    try:
                        monitor_stats.pop(key)
                    except KeyError:
                        pass
                    except Exception as e:
                        self.collect_error_count += 1
                        self._log_throttle.emit(
                            self.logger,
                            "stat_discard_failed:{}:{}".format(
                                map_name, type(e).__name__),
                            logging.WARNING,
                            "stat_discard_failed category=%s map=%s error_type=%s error=%s",
                            COLLECT_FAILED, map_name, type(e).__name__, e,
                            category=COLLECT_FAILED,
                            exc_info=True,
                        )
                    continue

                try:
                    value = self._stat_value(key, monitor_stats.pop(key))
                    stat_data = {"timestamp": time.time()}
                    stat_data.update(DataProcessor.struct_to_dict(key))
                    stat_data.update(DataProcessor.struct_to_dict(value))
                    stat_data = self._normalize_stat_row(stat_data, record_type)
                    stats_list.append(stat_data)
                except KeyError:
                    continue
                except Exception as e:
                    self.collect_error_count += 1
                    self._log_throttle.emit(
                        self.logger,
                        "stat_process_failed:{}:{}".format(
                            map_name, type(e).__name__),
                        logging.WARNING,
                        "stat_process_failed category=%s map=%s error_type=%s error=%s",
                        COLLECT_FAILED, map_name, type(e).__name__, e,
                        category=COLLECT_FAILED,
                        exc_info=True,
                    )
                    continue

        # 成功完成 pop 循环（含 0 行）且至少一张表可用 → 更新 last_success
        if any_success:
            self.last_success_ts = time.time()

        if not stats_list:
            return

        for stat in stats_list:
            self.output_controller.handle_data(self.type, stat)

    # noinspection PyUnusedLocal
    def should_collect(self, key, value):
        """
        判断是否应该收集数据
        
        子类可以重写此方法来提供特定的数据过滤逻辑
        
        Args:
            key: 键
            value: 值

        Returns:
            bool: 是否应该收集数据
        """
        return True

    def should_retain(self, key, value):
        """过滤未命中时是否把条目留在内核 map 里继续累加。

        默认 False：弹出并丢弃。适用于永远不会变成输出行的 key
        （类别关闭、进程名/shmid 不匹配、只看错误且本窗口无错误）。
        阈值过滤（min_count、min_latency、min_switches）
        必须返回 True，否则每个采集周期的 pop 会让计数永远达不到阈值。
        """
        return False

    def is_thread_alive(self):
        """监控线程是否仍存活"""
        if self.monitor_thread is None:
            return False
        return self.monitor_thread.is_alive()

    def get_health(self):
        """自健康快照（无 Prometheus exporter）。

        ``last_success_age_s`` 在从未成功时为 None，不能写成 0；调用方必须
        区分 unknown 与 zero。``pid_match_count`` 在未启用内核 PID 过滤时为
        None，不是 0。状态优先级：disabled > failed > degraded >
        healthy > starting/stopped。过滤开启且匹配 PID 为 0 时，正在运行的
        监控器是 degraded，不写 reason_category。
        """
        output_drops = 0
        try:
            drops = getattr(self.output_controller, "output_drop_count", None)
            if drops is not None:
                value = drops.get(self.type, 0)
                if isinstance(value, int) and not isinstance(value, bool):
                    output_drops = value
        except Exception:
            output_drops = 0

        output_errors = 0
        try:
            errors_map = getattr(self.output_controller, "output_error_count", None)
            if errors_map is not None:
                value = errors_map.get(self.type, 0)
                if isinstance(value, int) and not isinstance(value, bool):
                    output_errors = value
        except Exception:
            output_errors = 0

        enabled = bool(getattr(self, "enabled", False))
        running = bool(self.running)
        errors = int(self.collect_error_count)
        map_errors = int(self.map_lookup_fail_count)
        reason = getattr(self, "reason_category", None)
        waiting = getattr(self, "waiting_for_process", False) is True
        last_success = float(self.last_success_ts or 0.0)

        if not enabled:
            state = STATE_DISABLED
        elif getattr(self, "_cleaned_up", False):
            state = STATE_STOPPED
        elif waiting:
            # 软等待不是永久失败，但也绝不能报 healthy。
            state = STATE_STARTING if last_success <= 0 else STATE_DEGRADED
        elif reason:
            state = STATE_FAILED
        elif errors or map_errors or output_drops or output_errors:
            state = STATE_DEGRADED
        elif running and self._pid_filter_is_empty():
            # 空采集仍会刷新 last_success。过滤开着且 0 个 PID 时不能报 healthy。
            # 不写 reason_category，避免把还能在进程出现后恢复的监控器钉成 failed。
            state = STATE_DEGRADED
        elif running:
            state = STATE_HEALTHY
        else:
            state = STATE_STARTING

        age = None if last_success <= 0 else max(0.0, time.time() - last_success)
        return {
            "type": self.type,
            "state": state,
            "enabled": enabled,
            "running": running,
            "thread_alive": self.is_thread_alive(),
            "last_success_ts": last_success,
            "last_success_age_s": age,
            "collect_error_count": errors,
            "map_lookup_fail_count": map_errors,
            "output_drop_count": output_drops,
            "output_error_count": output_errors,
            "reason_category": reason,
            "cleaned_up": getattr(self, "_cleaned_up", False),
            "pid_filter_enabled": self._pid_filter_enabled_flag(),
            "pid_match_count": self._pid_match_count(),
        }

    def _pid_filter_enabled_flag(self):
        return bool(getattr(self, "_pid_filter_enabled", False))

    def _pid_match_count(self):
        """内核 PID 过滤未启用时返回 None，不用 0 表示「未过滤」。"""
        if not self._pid_filter_enabled_flag():
            return None
        ptm = getattr(self, "_ptm", None)
        if ptm is None:
            return 0
        try:
            return len(ptm.get_pids())
        except Exception:
            return 0

    def _pid_filter_is_empty(self):
        count = self._pid_match_count()
        return count == 0

    def cleanup(self):
        """清理资源（幂等操作）"""
        # cleanup职责：仅清理资源，不负责停止监控
        # 调用者应该先调用stop()再调用cleanup()
        # 此方法可以安全地多次调用

        # 检查是否已清理
        if getattr(self, "_cleaned_up", False):
            self.logger.debug("{} 资源已清理，跳过重复清理".format(self.__class__.__name__))
            return

        if self.is_thread_alive():
            self.logger.error(
                "{} 采集线程仍在运行，拒绝销毁 BPF".format(self.__class__.__name__)
            )
            return

        if self.bpf is not None:
            try:
                # 清理BPF对象
                self.bpf.cleanup()
                self.logger.debug("{}监控器eBPF资源清理完成".format(self.type))
            except Exception as e:
                self.reason_category = CLEANUP_FAILED
                self.logger.error(
                    "cleanup_failed category=%s monitor=%s error=%s",
                    CLEANUP_FAILED, self.type, e,
                    exc_info=True,
                )

        # 标记已清理（永久，禁止复用实例 restart）
        self._cleaned_up = True

    def is_running(self):
        """
        检查是否正在监控
        
        Returns:
            bool: 监控状态
        """
        return self.running

    # ==================== 格式化方法接口 ====================
    # 子类有三种方式提供格式化逻辑（优先级从高到低）：
    #
    # 方式1（最简洁）：声明 CSV_COLUMNS 和 CONSOLE_FORMAT
    #   CSV_COLUMNS 支持3种格式:
    #     ("列名", "数据键")                        — 简单映射
    #     ("列名", "数据键", transform_fn)           — 单键转换
    #     ("列名", ("键1","键2"), transform_fn)      — 多键转换
    #   CONSOLE_FORMAT 支持2种元组格式:
    #     二元组格式:
    #       ("格式串", ["键1", "键2"])                  — 简单格式化
    #       ("格式串", [("键1", fn), "键2"])            — 混合模式
    #     三元组（推荐，自动表头）:
    #       ("格式串", ["键1", "键2"], ["标题1", "标题2"]) — 自动表头+格式化
    #       ("格式串", [("键1", fn), "键2"], ["标题1", "标题2"]) — 混合模式+表头
    #   基类自动完成所有格式化，子类无需重写任何方法
    #
    # 方式2（灵活）：重写 monitor_csv_header/monitor_csv_data 和
    #              monitor_console_header/monitor_console_data 四个方法
    #
    # 方式3（完全控制）：直接重写 format_for_csv / format_for_console

    # 声明式CSV列定义
    # 支持3种格式:
    #   ("col", "key")                        — 简单映射 data[key]
    #   ("col", "key", fn)                    — 转换 fn(data[key])
    #   ("col", ("k1","k2"), fn)              — 多键 fn(data[k1], data[k2])
    # 转换函数可以是：
    #   - 无状态纯函数（模块级定义）
    #   - 类中定义的方法引用（如 self.xxx），通过子类中定义方法后在CSV_COLUMNS中引用
    #     例: class MyMonitor:
    #           def _fmt_xxx(self, v): return self.lookup[v]
    #           CSV_COLUMNS = [("xxx", "key", _fmt_xxx)]
    CSV_COLUMNS = []

    # 声明式控制台格式
    # 支持2种元组格式:
    #   二元组格式:
    #     ("fmt", ["k1", "k2"])                        — 简单映射
    #     ("fmt", [("k1", fn), "k2"])                  — 混合模式
    #     ("fmt", [("k1", fn), (("k1","k2"), fn)])     — 全转换
    #   三元组（推荐，自动表头）:
    #     ("fmt", ["k1", "k2"], ["COL1", "COL2"])      — 简单映射+表头
    #     ("fmt", [("k1", fn), "k2"], ["COL1", "COL2"]) — 混合模式+表头
    # 第3个元素是列标题列表，与第2个元素一一对应。
    # 转换函数同CSV_COLUMNS，支持实例方法
    CONSOLE_FORMAT = None

    # 声明式Prometheus指标定义
    # 格式: {
    #     "labels": [("label_name", "data_key"), ...],  # 标签映射
    #     "metrics": [
    #         ("metric_name", "gauge"|"counter", "help_text", value_source, transform_fn),
    #         ...
    #     ]
    # }
    # value_source 支持:
    #   "key"                        — 简单取值 data["key"]
    #   ("k1", "k2")                 — 多键传递给 transform_fn
    # transform_fn 可以是 None（直接使用原始值）或 callable
    PROMETHEUS_CONFIG = None

    @staticmethod
    def _is_class_defined_method(fn, cls):
        """
        检查 fn 是否是类 cls 中直接定义的方法（未绑定方法引用）。
        
        用于区分：
        - 模块级纯函数（如 io_type_to_str）→ 不需要 self
        - 类中定义的方法引用（如 self._fmt_xxx）→ 需要 self
        """
        if cls is None:
            return False
        # 检查函数是否直接定义在该类（而非基类）的 __dict__ 中
        for name, member in cls.__dict__.items():
            if member is fn:
                return True
        return False

    def _apply_transform(self, fn, args, col_cls):
        """
        调用转换函数，自动判断是否需要传入 self。
        
        如果 fn 是在 col_cls 类中直接定义的方法引用，则传入 self。
        否则作为普通函数调用。
        """
        if self._is_class_defined_method(fn, col_cls):
            return fn(self, *args)
        return fn(*args)

    # ==================== 数据提取与格式化 ====================

    def _extract_column_value(self, col_def, data):
        """
        根据列定义从data中提取值。
        
        统一处理CSV_COLUMNS和CONSOLE_FORMAT的列定义，支持以下格式:
          "key"                         -> data.get("key", "")
          ("key", fn)                   -> fn(data.get("key", ""))
          (("k1", "k2"), fn)           -> fn(data.get("k1"), data.get("k2"))

        fn 可以是：
        - 模块级纯函数（如 io_type_to_str）→ 直接调用 fn(*args)
        - 类中定义的方法引用（如 MyMonitor._fmt_xxx）→ 调用 fn(self, *args)
        """
        if isinstance(col_def, tuple) and len(col_def) >= 2 and callable(col_def[1]):
            keys = col_def[0]
            fn = col_def[1]
            if isinstance(keys, (tuple, list)):
                args = [data.get(k, "") for k in keys]
            else:
                args = [data.get(keys, "")]
            return self._apply_transform(fn, args, type(self))
        # 简单 key 映射: "key" 或 ("col", "key") 的第二项
        if isinstance(col_def, (list, tuple)) and len(col_def) >= 2:
            return data.get(col_def[1], "")
        return data.get(col_def, "")

    @staticmethod
    def _strip_numeric_format(fmt_str):
        """
        将格式字符串中的数字类型符降级为字符串格式。
        
        用于表头生成，避免字符串类型的表头文字触发数字格式化错误。
        如 {:<7.1f}% → {:<7}% 、 {:>8.1f} → {:>8}
        """
        return re.sub(
            r'\{([^}]*?)(?:\.[0-9]+)?[dfFeEgGn]([^}]*?)\}',
            r'{\1\2}',
            fmt_str
        )

    # ==================== CSV 格式化 ====================

    def get_csv_header(self):
        """
        获取CSV头部字段列表。
        
        Returns:
            List[str]: CSV头部字段列表（含 timestamp 和 time_str）
        """
        return ["timestamp", "time_str"] + self.monitor_csv_header()

    def monitor_csv_header(self):
        """
        获取监控器CSV头部字段。
        
        如果子类声明了 CSV_COLUMNS，自动从中提取列名。
        否则子类需重写此方法。
        
        Returns:
            List[str]: 监控器CSV头部字段列表
        """
        if self.CSV_COLUMNS:
            return [col[0] for col in self.CSV_COLUMNS]
        return []

    def format_for_csv(self, data):
        """
        将事件数据格式化为CSV行数据。
        
        Args:
            data: 原始事件数据

        Returns:
            Dict[str, Any]: CSV行数据字典
        """
        timestamp = data["timestamp"]
        return dict({
            "timestamp": timestamp,
            "time_str": DataProcessor.format_timestamp(timestamp)
        }, **self.monitor_csv_data(data))

    def monitor_csv_data(self, data):
        """
        将事件数据格式化为CSV行数据。
        
        如果子类声明了 CSV_COLUMNS，自动从中提取数据。
        否则子类需重写此方法。
        
        Args:
            data: 原始事件数据

        Returns:
            Dict[str, Any]: CSV行数据字典
        """
        if self.CSV_COLUMNS:
            return {col[0]: self._extract_csv_column(col, data) for col in self.CSV_COLUMNS}
        return {k: v for k, v in data.items() if k not in ["timestamp", "time_str"]}

    def _extract_csv_column(self, col, data):
        """按 CSV_COLUMNS 声明取值。

        支持：
          ("列名", "key")
          ("列名", "key", fn)
          ("列名", ("k1", "k2"), fn)
        不要把整条列定义交给 _extract_column_value：那个函数认的是控制台 key 规格。
        """
        if not isinstance(col, (tuple, list)) or len(col) < 2:
            return ""
        if len(col) >= 3 and callable(col[2]):
            keys = col[1]
            fn = col[2]
            if isinstance(keys, (tuple, list)):
                args = [data.get(k, "") for k in keys]
            else:
                args = [data.get(keys, "")]
            return self._apply_transform(fn, args, type(self))
        key = col[1]
        if isinstance(key, (tuple, list)):
            return ""
        return data.get(key, "")

    # ==================== 控制台格式化 ====================

    def get_console_header(self):
        """
        获取控制台输出的表头。
        
        基类自动拼接 TIME 前缀与监控器表头。
        
        Returns:
            str: 格式化后的控制台表头字符串
        """
        return "{:<22} {}".format("TIME", self.monitor_console_header())

    def monitor_console_header(self):
        """
        获取监控器控制台表头。
        
        如果 CONSOLE_FORMAT 为三元组 (fmt, keys, headers)，自动使用 headers 列表
        格式化为表头文字，数字格式自动降级为字符串格式。
        如果为二元组 (fmt, keys)，返回格式字符串。
        否则子类需重写此方法。
        
        Returns:
            str: 监控器控制台表头字符串
        """
        if self.CONSOLE_FORMAT:
            fmt_str = self.CONSOLE_FORMAT[0]
            # 三元组: (format_str, keys, headers)
            if len(self.CONSOLE_FORMAT) >= 3:
                headers = self.CONSOLE_FORMAT[2]
                header_fmt = self._strip_numeric_format(fmt_str)
                try:
                    return header_fmt.format(*headers)
                except (IndexError, KeyError):
                    return " | ".join(str(h) for h in headers)
            # 二元组格式: 返回格式字符串
            return fmt_str
        return ""

    def format_for_console(self, data):
        """
        将事件数据格式化为控制台输出行。
        
        自动拼接时间戳与监控器数据行。
        
        Args:
            data: 原始事件数据

        Returns:
            str: 格式化后的控制台输出字符串
        """
        timestamp = data["timestamp"]
        time_str = "[{}]".format(DataProcessor.format_timestamp(timestamp))
        return "{:<22} {}".format(time_str, self.monitor_console_data(data))

    def monitor_console_data(self, data):
        """
        将事件数据格式化为控制台数据行。
        
        如果子类声明了 CONSOLE_FORMAT，自动从中提取数据并格式化。
        否则子类需重写此方法。
        
        Args:
            data: 原始事件数据

        Returns:
            str: 格式化后的控制台数据字符串
        """
        if self.CONSOLE_FORMAT:
            fmt_str = self.CONSOLE_FORMAT[0]
            keys = self.CONSOLE_FORMAT[1]
            values = [self._extract_column_value(k, data) for k in keys]
            try:
                return fmt_str.format(*values)
            except (IndexError, KeyError):
                return " | ".join(str(v) for v in values)
        return ""

    # ==================== Prometheus 格式化 ====================

    def get_prometheus_config(self):
        """
        获取Prometheus指标配置

        Returns:
            dict: Prometheus配置字典，包含 labels 和 metrics
        """
        return self.PROMETHEUS_CONFIG or {}

    def extract_prometheus_labels(self, data):
        """
        从数据中提取Prometheus标签
        
        标签定义格式（与 CSV_COLUMNS 对应）:
          ("label_name", "data_key")                   — 简单映射
          ("label_name", "data_key", transform_fn)     — 带转换
          ("label_name", ("k1","k2"), transform_fn)    — 多键转换

        Args:
            data: 原始事件数据

        Returns:
            Dict[str, str]: 标签名到值的映射
        """
        config = self.PROMETHEUS_CONFIG
        if not config:
            return {}

        labels_config = config.get("labels", [])
        labels = {}
        for label_def in labels_config:
            label_name = label_def[0]
            if len(label_def) == 2:
                # 简单映射: ("label_name", "data_key")
                labels[label_name] = str(data.get(label_def[1], "") or "")
            else:
                # 带转换: ("label_name", "data_key", fn) 或 ("label_name", ("k1","k2"), fn)
                value = self._extract_column_value(label_def[1:], data)
                labels[label_name] = str(value) if value is not None else ""
        return labels

    def extract_prometheus_metrics(self, data):
        """
        从数据中提取Prometheus指标值
        
        指标定义格式:
          (metric_name, metric_type, help_text, value_source)
          (metric_name, metric_type, help_text, value_source, transform_fn)

        value_source 支持:
          "key"                        — 简单取值 data["key"]
          ("k1", "k2")                 — 多键传递给 transform_fn

        transform_fn:
          None                         — 直接使用原始值
          callable                     — fn(raw_value) 或 fn(k1_value, k2_value)

        Args:
            data: 原始事件数据

        Returns:
            Dict[str, float]: 指标名到数值的映射
        """
        config = self.PROMETHEUS_CONFIG
        if not config:
            return {}

        metrics_config = config.get("metrics", [])
        result = {}

        for metric_def in metrics_config:
            metric_name = metric_def[0]
            value_source = metric_def[3]
            transform_fn = metric_def[4] if len(metric_def) > 4 else None

            try:
                if isinstance(value_source, (tuple, list)):
                    raw_values = tuple(data.get(k, 0) for k in value_source)
                    if transform_fn is not None:
                        value = transform_fn(*raw_values)
                    else:
                        value = raw_values[0] if len(raw_values) == 1 else raw_values
                else:
                    raw_value = data.get(value_source, 0)
                    if transform_fn is not None:
                        value = transform_fn(raw_value)
                    else:
                        value = raw_value

                result[metric_name] = float(value) if value is not None else 0.0
            except (TypeError, ValueError, KeyError, IndexError):
                result[metric_name] = 0.0

        return result
