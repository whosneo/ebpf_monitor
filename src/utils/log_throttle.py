#!/usr/bin/env python
"""重复错误的 60 秒汇总。

第一次立即输出。同一 key 在窗口内只计数。窗口结束后的下一次输出，
或 flush_expired，先打一条 log_summary，再允许新的一行。
首条错误可以带栈；窗口内的重复错误不重复带栈。
"""

import logging
import sys
import threading
import time


def exc_info_tuple(error):
    """把已捕获异常变成 logger 接受的 exc_info 三元组。"""
    if error is None:
        return None
    return (type(error), error, getattr(error, "__traceback__", None))


def _caller_origin(frame):
    """把调用帧变成可保存的 (文件, 行号, 函数名)，不持有 frame。"""
    return (
        frame.f_code.co_filename,
        frame.f_lineno,
        frame.f_code.co_name,
    )


def _log_with_origin(logger, level, msg, args, exc_info=False, origin=None,
                     extra=None):
    """按调用方位置写日志。

    Python 3.7 的 Logger 没有 stacklevel；LogThrottle 直接调用 logger.log
    会让文件格式里的 %(lineno)d 指向 log_throttle.py。这里显式构造
    LogRecord，保留真正的调用方位置。测试里的 MagicMock logger 仍走
    logger.log，便于断言调用参数。
    """
    if logger is None:
        return
    if not isinstance(logger, logging.Logger):
        kwargs = {}
        if exc_info:
            kwargs["exc_info"] = exc_info
        if extra:
            kwargs["extra"] = extra
        logger.log(level, msg, *args, **kwargs)
        return

    if not logger.isEnabledFor(level):
        return
    if origin is None:
        origin = _caller_origin(sys._getframe(2))
    pathname, lineno, func = origin
    record = logger.makeRecord(
        logger.name,
        level,
        pathname,
        lineno,
        msg,
        args,
        exc_info,
        func=func,
        extra=extra,
    )
    logger.handle(record)


class LogThrottle(object):
    """按 key 限速。time_fn 便于单测冻结时间。"""

    def __init__(self, interval_s=60.0, time_fn=None):
        self.interval_s = float(interval_s)
        # 限速窗口用单调时钟，避免 NTP 回拨后长期不再过期。
        self._time = time_fn or time.monotonic
        self._windows = {}
        # OutputController 的 produce/consume 两个线程会共用同一个实例。
        self._lock = threading.RLock()

    def emit(self, logger, key, level, msg, *args, **kwargs):
        """发出或抑制一条日志。返回 True 表示这条 msg 已写出。"""
        if logger is None:
            return False
        exc_info = kwargs.pop("exc_info", False)
        category = kwargs.pop("category", None)
        extra = kwargs.pop("extra", None)
        origin = _caller_origin(sys._getframe(1))
        with self._lock:
            now = self._time()
            window = self._windows.get(key)
            if window is not None and (now - window["start"]) >= self.interval_s:
                self._emit_summary(logger, key, window)
                window = None
            if window is None:
                self._windows[key] = {
                    "start": now,
                    "suppressed": 0,
                    "level": level,
                    "category": category,
                    "logger": logger,
                    "origin": origin,
                }
                _log_with_origin(
                    logger, level, msg, args,
                    exc_info=exc_info, origin=origin, extra=extra,
                )
                return True
            window["suppressed"] += 1
            window["level"] = level
            if category:
                window["category"] = category
            return False

    def flush_expired(self, logger=None, now=None):
        """窗口已结束且有被抑制的行时，补一条 summary。不制造新的错误行。

        logger 可省略：窗口里保存了首次输出时的 logger。
        """
        with self._lock:
            now = self._time() if now is None else now
            expired = [
                key for key, window in self._windows.items()
                if (now - window["start"]) >= self.interval_s
            ]
            for key in expired:
                window = self._windows[key]
                if window["suppressed"]:
                    target = logger or window.get("logger")
                    if target is not None:
                        self._emit_summary(target, key, window)
                del self._windows[key]

    def _emit_summary(self, logger, key, window):
        suppressed = int(window.get("suppressed") or 0)
        if suppressed <= 0:
            return
        _log_with_origin(
            logger,
            window.get("level", logging.WARNING),
            "log_summary key=%s category=%s suppressed=%s window_s=%s",
            (
                key,
                window.get("category") or "-",
                suppressed,
                int(self.interval_s),
            ),
            origin=window.get("origin"),
        )
        window["suppressed"] = 0


def log_attach_results(logger, category, attached, failures):
    """一次 attach 循环：第一条失败带栈，其余 debug，最后一条汇总。

    failures: [(target, exception), ...]，保持发生顺序。
    探针个数有限时仍只打一条 warning 汇总，避免 kfunc 通配刷屏。
    """
    if logger is None or not failures:
        return
    origin = _caller_origin(sys._getframe(1))
    target, exc = failures[0]
    _log_with_origin(
        logger,
        logging.WARNING,
        "probe_attach_failed category=%s target=%s error=%s",
        (category, target, exc),
        exc_info=exc_info_tuple(exc),
        origin=origin,
    )
    for extra_target, extra_exc in failures[1:]:
        _log_with_origin(
            logger,
            logging.DEBUG,
            "probe_attach_failed category=%s target=%s error=%s",
            (category, extra_target, extra_exc),
            origin=origin,
        )
    _log_with_origin(
        logger,
        logging.WARNING,
        "probe_attach_summary category=%s attached=%s failed=%s",
        (category, int(attached), len(failures)),
        origin=origin,
    )
