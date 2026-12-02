#!/usr/bin/env python
"""日志配置、轮转上限和重复错误汇总。不依赖 BCC。"""

import logging
from pathlib import Path

import pytest

from src.utils.log_handlers import BoundedDailyFileHandler
from src.utils.log_manager import LogManager, prepare_log_config
from src.utils.log_throttle import LogThrottle, log_attach_results


class _Cfg(object):
    def __init__(self, level="INFO"):
        self.version = 1
        self.level = level
        self.formatters = {
            "detailed": {
                "format": "%(asctime)s [%(levelname)s] %(name)s:%(lineno)d %(message)s"
            },
            "simple": {
                "format": "%(asctime)s [%(levelname)s] %(name)s %(message)s"
            },
        }
        self.handlers = {
            "console": {
                "class": "logging.StreamHandler",
                "formatter": "simple",
                "stream": "ext://sys.stdout",
            },
            "file": {
                "class": "src.utils.log_handlers.BoundedDailyFileHandler",
                "formatter": "detailed",
                "filename": "monitor.log",
                "when": "D",
                "interval": 1,
                "backupCount": 14,
                "maxBytes": 52428800,
                "maxTotalBytes": 209715200,
                "encoding": "utf-8",
            },
        }
        self.loggers = {}


class _ConfigManager(object):
    def __init__(self, base, cfg):
        self._base = base
        self._cfg = cfg

    def get_base_dir(self):
        return self._base

    def get_app_name(self):
        return "ebpf_monitor"

    def get_log_config(self):
        return self._cfg


def _file_handler():
    found = [
        handler for handler in logging.getLogger().handlers
        if isinstance(handler, logging.FileHandler)
    ]
    assert len(found) == 1
    return found[0]


def _console_handler():
    found = [
        handler for handler in logging.getLogger().handlers
        if type(handler) is logging.StreamHandler
    ]
    assert found
    return found[0]


@pytest.fixture
def log_manager(tmp_path):
    root = logging.getLogger()
    saved_handlers = root.handlers[:]
    saved_level = root.level
    saved_instance = LogManager._instance
    LogManager._instance = None
    cfg = _Cfg()
    manager = LogManager(_ConfigManager(tmp_path, cfg), log_dir=str(tmp_path / "logs"))
    yield manager
    for handler in list(root.handlers):
        if isinstance(handler, logging.FileHandler):
            handler.close()
        root.removeHandler(handler)
    for handler in saved_handlers:
        root.addHandler(handler)
    root.setLevel(saved_level)
    LogManager._instance = saved_instance


def test_prepare_keeps_formatter_and_root_only_handlers(tmp_path):
    cfg = _Cfg(level="INFO")
    prepared = prepare_log_config(cfg, tmp_path / "logs", "ebpf_monitor")
    assert prepared["disable_existing_loggers"] is False
    assert prepared["handlers"]["file"]["formatter"] == "detailed"
    assert prepared["handlers"]["console"]["formatter"] == "simple"
    assert prepared["handlers"]["file"]["encoding"] == "utf-8"
    assert prepared["root"]["handlers"] == ["console", "file"]
    assert prepared["loggers"]["ebpf_monitor"]["handlers"] == []
    assert prepared["loggers"]["ebpf_monitor"]["propagate"] is True
    # 不把相对路径写回原配置对象
    assert cfg.handlers["file"]["filename"] == "monitor.log"


def test_info_file_is_detailed_and_emits_once(log_manager):
    root = logging.getLogger()
    namespace = logging.getLogger("ebpf_monitor")
    assert namespace.handlers == []
    assert namespace.propagate is True
    file_handler = _file_handler()
    assert "%(name)s" in file_handler.formatter._fmt
    assert "%(lineno)d" in file_handler.formatter._fmt
    assert file_handler.encoding == "utf-8"
    assert "%(name)s" in _console_handler().formatter._fmt
    assert "%(lineno)d" not in _console_handler().formatter._fmt

    logging.getLogger("UdpMonitor").info("class-once")
    namespace.info("ns-once")
    for handler in root.handlers:
        handler.flush()
    text = Path(log_manager.get_log_file_path()).read_text(encoding="utf-8")
    assert text.count("class-once") == 1
    assert text.count("ns-once") == 1
    assert "UdpMonitor" in text


def test_set_level_does_not_change_formatter(log_manager):
    file_handler = _file_handler()
    before = file_handler.formatter._fmt
    log_manager.set_level("DEBUG")
    assert logging.getLogger().level == logging.DEBUG
    assert file_handler.formatter._fmt == before
    logging.getLogger("verbose-check").debug("debug-visible")
    file_handler.flush()
    text = Path(log_manager.get_log_file_path()).read_text(encoding="utf-8")
    assert "debug-visible" in text
    assert "verbose-check" in text
    log_manager.set_level(logging.WARNING)
    assert logging.getLogger().level == logging.WARNING
    assert file_handler.formatter._fmt == before


def test_existing_logger_stays_enabled(tmp_path):
    root = logging.getLogger()
    saved_handlers = root.handlers[:]
    saved_level = root.level
    saved_instance = LogManager._instance
    LogManager._instance = None
    pre = logging.getLogger("third.party.keep")
    pre.disabled = False
    try:
        LogManager(_ConfigManager(tmp_path, _Cfg()), log_dir=str(tmp_path / "logs"))
        assert pre.disabled is False
        pre.warning("still-enabled")
        _file_handler().flush()
        text = (tmp_path / "logs" / "monitor.log").read_text(encoding="utf-8")
        assert "still-enabled" in text
    finally:
        for handler in list(root.handlers):
            if isinstance(handler, logging.FileHandler):
                handler.close()
            root.removeHandler(handler)
        for handler in saved_handlers:
            root.addHandler(handler)
        root.setLevel(saved_level)
        LogManager._instance = saved_instance


def test_yaml_logging_contract():
    for relative in (
        "config/monitor_config.yaml",
        "config/monitor_config.trading_server.yaml",
    ):
        text = Path(relative).read_text(encoding="utf-8")
        assert "disable_existing_loggers: false" in text
        assert "src.utils.log_handlers.BoundedDailyFileHandler" in text
        assert "encoding: utf-8" in text
        assert "backupCount: 14" in text
        assert "maxBytes: 52428800" in text
        assert "maxTotalBytes: 209715200" in text
        assert "%(name)s:%(lineno)d" in text
        assert "backupCount: 365" not in text


def test_size_rollover_keeps_previous_chunk(tmp_path):
    path = tmp_path / "monitor.log"
    handler = BoundedDailyFileHandler(
        str(path), when="D", backupCount=5, encoding="utf-8",
        maxBytes=50, maxTotalBytes=10 ** 9,
    )
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger = logging.getLogger("bounded-size-{}".format(id(path)))
    logger.handlers = [handler]
    logger.setLevel(logging.INFO)
    logger.propagate = False
    try:
        logger.info("A" * 30)
        logger.info("B" * 30)
        handler.flush()
    finally:
        handler.close()
        logger.handlers = []
    texts = [item.read_text(encoding="utf-8") for item in tmp_path.iterdir()]
    joined = "\n".join(texts)
    assert "A" * 30 in joined
    assert "B" * 30 in joined
    assert len(list(tmp_path.iterdir())) >= 2


def test_prune_respects_count_and_total_bytes(tmp_path):
    path = tmp_path / "monitor.log"
    path.write_text("active\n", encoding="utf-8")
    for index in range(4):
        rotated = tmp_path / "monitor.log.2020-01-0{}".format(index + 1)
        rotated.write_text("x" * 80, encoding="utf-8")
        stamp = 1000 + index
        import os
        os.utime(str(rotated), (stamp, stamp))
    handler = BoundedDailyFileHandler(
        str(path), when="D", backupCount=2, encoding="utf-8",
        maxBytes=0, maxTotalBytes=100,
    )
    try:
        handler._prune()
    finally:
        handler.close()
    remaining = [item for item in tmp_path.iterdir() if item.name != "monitor.log"]
    total = sum(item.stat().st_size for item in remaining)
    assert len(remaining) <= 2
    assert total <= 100
    assert path.read_text(encoding="utf-8") == "active\n"


def test_throttle_emits_summary_after_window():
    logger = logging.getLogger("throttle-unit")
    records = []

    class _Capture(logging.Handler):
        def emit(self, record):
            records.append(record.getMessage())

    handler = _Capture()
    logger.handlers = [handler]
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    now = [1000.0]
    throttle = LogThrottle(60.0, time_fn=lambda: now[0])
    assert throttle.emit(
        logger, "map_lookup_failed", logging.ERROR,
        "map_lookup_failed category=%s error=%s", "map_lookup_failed", "boom",
        category="map_lookup_failed",
    ) is True
    assert throttle.emit(
        logger, "map_lookup_failed", logging.ERROR,
        "map_lookup_failed category=%s error=%s", "map_lookup_failed", "boom",
        category="map_lookup_failed",
    ) is False
    assert len(records) == 1
    now[0] = 1060.0
    throttle.emit(
        logger, "map_lookup_failed", logging.ERROR,
        "map_lookup_failed category=%s error=%s", "map_lookup_failed", "again",
        category="map_lookup_failed",
    )
    assert any(line.startswith("log_summary ") for line in records)
    summary = [line for line in records if line.startswith("log_summary ")][0]
    assert "key=map_lookup_failed" in summary
    assert "category=map_lookup_failed" in summary
    assert "suppressed=1" in summary
    assert "window_s=60" in summary
    assert records[-1].endswith("again")
    logger.handlers = []


def test_flush_expired_summary_without_new_error():
    logger = logging.getLogger("throttle-flush")
    records = []

    class _Capture(logging.Handler):
        def emit(self, record):
            records.append(record.getMessage())

    handler = _Capture()
    logger.handlers = [handler]
    logger.setLevel(logging.INFO)
    logger.propagate = False
    now = [0.0]
    throttle = LogThrottle(60.0, time_fn=lambda: now[0])
    throttle.emit(logger, "collect_failed", logging.ERROR, "first", category="collect_failed")
    throttle.emit(logger, "collect_failed", logging.ERROR, "second", category="collect_failed")
    now[0] = 61.0
    throttle.flush_expired(logger)
    assert any("suppressed=1" in line for line in records)
    logger.handlers = []


def test_attach_summary_keeps_first_stack():
    logger = logging.Logger("attach-summary")
    logger.setLevel(logging.DEBUG)
    warnings = []
    debugs = []

    def warning(msg, *args, **kwargs):
        warnings.append((msg, args, kwargs.get("exc_info")))

    def debug(msg, *args, **kwargs):
        debugs.append((msg, args))

    logger.warning = warning
    logger.debug = debug
    caught = None
    try:
        raise RuntimeError("first")
    except RuntimeError as first:
        caught = first
        second = RuntimeError("second")
        log_attach_results(
            logger, "probe_attach_failed", 3,
            [("vfs_read", first), ("vfs_write", second)],
        )
    assert len(warnings) == 2
    assert warnings[0][0].startswith("probe_attach_failed")
    assert warnings[0][2][1] is caught
    assert warnings[1][0].startswith("probe_attach_summary")
    assert warnings[1][1] == ("probe_attach_failed", 3, 2)
    assert len(debugs) == 1
    assert debugs[0][1][1] == "vfs_write"
