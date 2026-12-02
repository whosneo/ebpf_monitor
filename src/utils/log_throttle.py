#!/usr/bin/env python
"""重复错误的 60 秒汇总。

第一次立即输出。同一 key 在窗口内只计数。窗口结束后的下一次输出，
或 flush_expired，先打一条 log_summary，再允许新的一行。
周期错误不要带栈；exc_info 只出现在窗口内真正发出的那一行。
"""

import logging
import time


def exc_info_tuple(error):
    """把已捕获异常变成 logger 接受的 exc_info 三元组。"""
    if error is None:
        return None
    return (type(error), error, getattr(error, "__traceback__", None))


class LogThrottle(object):
    """按 key 限速。time_fn 便于单测冻结时间。"""

    def __init__(self, interval_s=60.0, time_fn=None):
        self.interval_s = float(interval_s)
        self._time = time_fn or time.time
        self._windows = {}

    def emit(self, logger, key, level, msg, *args, **kwargs):
        """发出或抑制一条日志。返回 True 表示这条 msg 已写出。"""
        if logger is None:
            return False
        exc_info = kwargs.pop("exc_info", False)
        category = kwargs.pop("category", None)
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
            }
            logger.log(level, msg, *args, exc_info=exc_info)
            return True
        window["suppressed"] += 1
        window["level"] = level
        if category:
            window["category"] = category
        return False

    def flush_expired(self, logger, now=None):
        """窗口已结束且有被抑制的行时，补一条 summary。不制造新的错误行。"""
        if logger is None:
            return
        now = self._time() if now is None else now
        expired = []
        for key, window in self._windows.items():
            if window["suppressed"] and (now - window["start"]) >= self.interval_s:
                expired.append(key)
        for key in expired:
            self._emit_summary(logger, key, self._windows[key])
            del self._windows[key]

    def _emit_summary(self, logger, key, window):
        suppressed = int(window.get("suppressed") or 0)
        if suppressed <= 0:
            return
        logger.log(
            window.get("level", logging.WARNING),
            "log_summary key=%s category=%s suppressed=%s window_s=%s",
            key,
            window.get("category") or "-",
            suppressed,
            int(self.interval_s),
        )
        window["suppressed"] = 0


def log_attach_results(logger, category, attached, failures):
    """一次 attach 循环：第一条失败带栈，其余 debug，最后一条汇总。

    failures: [(target, exception), ...]，保持发生顺序。
    探针个数有限时仍只打一条 warning 汇总，避免 kfunc 通配刷屏。
    """
    if logger is None or not failures:
        return
    target, exc = failures[0]
    logger.warning(
        "probe_attach_failed category=%s target=%s error=%s",
        category, target, exc,
        exc_info=exc_info_tuple(exc),
    )
    for extra_target, extra_exc in failures[1:]:
        logger.debug(
            "probe_attach_failed category=%s target=%s error=%s",
            category, extra_target, extra_exc,
        )
    logger.warning(
        "probe_attach_summary category=%s attached=%s failed=%s",
        category, int(attached), len(failures),
    )
