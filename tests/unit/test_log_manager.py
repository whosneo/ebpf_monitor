#!/usr/bin/env python
"""日志配置、轮转上限和重复错误汇总。不依赖 BCC。"""

import logging
from pathlib import Path

import pytest

from src.utils.configs import LogConfig
from src.utils.log_handlers import BoundedDailyFileHandler
from src.utils.log_manager import LogManager, prepare_log_config
from src.utils.log_throttle import LogThrottle, log_attach_results


class _Cfg(object):
    def __init__(self, level="INFO", loggers=None):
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
        self.loggers = loggers or {}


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


def test_prepare_preserves_explicit_logger_levels(tmp_path):
    cfg = _Cfg(level="INFO", loggers={
        "Other": {
            "level": "ERROR",
            "handlers": [{"class": "logging.StreamHandler"}],
            "propagate": False,
        },
        "ebpf_monitor": {
            "level": "WARNING",
            "handlers": [],
            "propagate": False,
        },
    })
    prepared = prepare_log_config(cfg, tmp_path / "logs", "ebpf_monitor")
    assert prepared["loggers"]["Other"]["level"] == "ERROR"
    assert prepared["loggers"]["Other"]["handlers"] == []
    assert prepared["loggers"]["Other"]["propagate"] is True
    assert prepared["loggers"]["ebpf_monitor"]["level"] == "WARNING"
    assert prepared["loggers"]["ebpf_monitor"]["handlers"] == []


def test_log_manager_respects_configured_levels(tmp_path):
    root = logging.getLogger()
    saved_handlers = root.handlers[:]
    saved_level = root.level
    saved_instance = LogManager._instance
    LogManager._instance = None
    cfg = _Cfg(loggers={"Other": {"level": "ERROR"}})
    manager = LogManager(
        _ConfigManager(tmp_path, cfg), log_dir=str(tmp_path / "logs")
    )
    try:
        configured = manager.get_logger("Other")
        assert configured.level == logging.ERROR
        unconfigured = manager.get_logger("Unconfigured")
        assert unconfigured.level == logging.NOTSET
        manager.set_level("DEBUG")
        assert configured.level == logging.ERROR
        assert unconfigured.level == logging.NOTSET
        assert unconfigured.getEffectiveLevel() == logging.DEBUG
        assert logging.getLogger("ebpf_monitor").level == logging.NOTSET
    finally:
        for handler in list(root.handlers):
            if isinstance(handler, logging.FileHandler):
                handler.close()
            root.removeHandler(handler)
        for handler in saved_handlers:
            root.addHandler(handler)
        root.setLevel(saved_level)
        LogManager._instance = saved_instance


def test_log_config_validation_rejects_bad_handlers_and_levels():
    base = {
        "version": 1,
        "level": "INFO",
        "formatters": {"detailed": {"format": "%(message)s"}},
    }
    with pytest.raises(ValueError):
        LogConfig.validate(dict(base, handlers={}))
    with pytest.raises(ValueError):
        LogConfig.validate(dict(base, handlers={
            "file": {
                "class": "logging.FileHandler",
                "formatter": "missing",
                "filename": "monitor.log",
            }
        }))
    with pytest.raises(ValueError):
        LogConfig.validate(dict(
            base,
            handlers={"console": {"class": "logging.StreamHandler"}},
            loggers={"Other": {"level": "NOPE"}},
        ))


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


def test_log_manager_health_reports_file(log_manager):
    health = log_manager.get_health()
    assert health["file"].endswith("monitor.log")
    assert health["write_errors"] == 0
    assert health["prune_errors"] == 0
    assert health["handlers"]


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
        assert "when: midnight" in text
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


def test_prune_ignores_unrelated_prefix_files(tmp_path):
    path = tmp_path / "monitor.log"
    path.write_text("active\n", encoding="utf-8")
    old = tmp_path / "monitor.log.2020-01-01"
    old.write_text("x" * 80, encoding="utf-8")
    notes = tmp_path / "monitor.log.notes"
    notes.write_text("keep me", encoding="utf-8")
    dated_notes = tmp_path / "monitor.log.2020-01-01.notes"
    dated_notes.write_text("keep me too", encoding="utf-8")
    import os
    os.utime(str(old), (1000, 1000))
    os.utime(str(notes), (2000, 2000))
    os.utime(str(dated_notes), (2000, 2000))
    handler = BoundedDailyFileHandler(
        str(path), when="midnight", backupCount=10, encoding="utf-8",
        maxBytes=0, maxTotalBytes=50,
    )
    try:
        assert not old.exists()
        assert notes.exists()
        assert dated_notes.exists()
    finally:
        handler.close()


def test_init_prunes_old_rotated_files(tmp_path):
    path = tmp_path / "monitor.log"
    path.write_text("active\n", encoding="utf-8")
    for index in range(3):
        rotated = tmp_path / "monitor.log.2020-01-0{}".format(index + 1)
        rotated.write_text("old\n", encoding="utf-8")
    handler = BoundedDailyFileHandler(
        str(path), when="midnight", backupCount=1, encoding="utf-8",
        maxBytes=0, maxTotalBytes=0,
    )
    try:
        remaining = [
            item for item in tmp_path.iterdir()
            if item.name != "monitor.log"
        ]
        assert len(remaining) == 1
    finally:
        handler.close()


def test_throttle_records_caller_location():
    logger = logging.getLogger("throttle-origin")
    logger.handlers = []
    logger.setLevel(logging.ERROR)
    logger.propagate = False
    records = []

    class _Capture(logging.Handler):
        def emit(self, record):
            records.append(record)

    handler = _Capture()
    logger.addHandler(handler)
    throttle = LogThrottle(60.0, time_fn=lambda: 1000.0)

    def emit_it():
        throttle.emit(logger, "origin", logging.ERROR, "first")

    emit_it()
    assert records[0].funcName == "emit_it"
    assert records[0].pathname.endswith("test_log_manager.py")
    logger.handlers = []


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
    logger = logging.getLogger("attach-summary-unit")
    logger.handlers = []
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    records = []

    class _Capture(logging.Handler):
        def emit(self, record):
            records.append(record)

    handler = _Capture()
    logger.addHandler(handler)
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
    warnings = [r for r in records if r.levelno == logging.WARNING]
    debugs = [r for r in records if r.levelno == logging.DEBUG]
    assert len(warnings) == 2
    assert warnings[0].getMessage().startswith("probe_attach_failed")
    assert warnings[0].exc_info[1] is caught
    assert warnings[1].getMessage().startswith("probe_attach_summary")
    assert warnings[1].getMessage() == (
        "probe_attach_summary category=probe_attach_failed attached=3 failed=2"
    )
    assert len(debugs) == 1
    assert "vfs_write" in debugs[0].getMessage()
    # 日志行号应指向本测试，而不是 log_throttle.py。
    assert warnings[0].funcName == "test_attach_summary_keeps_first_stack"
    logger.handlers = []
