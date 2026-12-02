#!/usr/bin/env python
"""
日志管理器

负责把 yaml 里的 dictConfig 应用到标准库 logging。
文件 formatter 以配置为准，不随级别改成 simple。
handler 只挂在 root，命名空间 logger 只传播，避免一条记录写两遍。
"""

import copy
import logging
import logging.config
import threading
from pathlib import Path

from .log_handlers import BoundedDailyFileHandler


LEVEL_MAP = {
    "DEBUG": logging.DEBUG,
    "INFO": logging.INFO,
    "WARN": logging.WARNING,
    "WARNING": logging.WARNING,
    "ERROR": logging.ERROR,
    "FATAL": logging.CRITICAL,
    "CRITICAL": logging.CRITICAL,
}


def normalize_level(level, default=logging.INFO):
    """接受 logging 常量或级别名。未知值回落到 default。"""
    if isinstance(level, int):
        return level
    if isinstance(level, str):
        return LEVEL_MAP.get(level.upper(), default)
    return default


def prepare_log_config(config, log_dir, namespace):
    """生成 dictConfig 字典。不修改 config 上的原对象。

    - 不改 handler 已声明的 formatter
    - 带 filename 的 handler 补上绝对路径和 utf-8
    - disable_existing_loggers 固定为 false
    - handler 只挂 root；命名空间及其它 logger 传播、不自带 handler
    """
    log_dir = Path(log_dir)
    log_config = {}
    for key, value in config.__dict__.items():
        if key.startswith("_"):
            continue
        if isinstance(value, (dict, list)):
            log_config[key] = copy.deepcopy(value)
        else:
            log_config[key] = value

    handlers = log_config.get("handlers") or {}
    for handler in handlers.values():
        if not isinstance(handler, dict) or "filename" not in handler:
            continue
        filename = handler["filename"]
        path = Path(filename)
        if not path.is_absolute():
            handler["filename"] = str(log_dir / filename)
        handler.setdefault("encoding", "utf-8")

    level_name = str(getattr(config, "level", "INFO")).upper()
    if level_name not in LEVEL_MAP:
        level_name = "INFO"
    log_config["disable_existing_loggers"] = False
    log_config["root"] = {
        "level": level_name,
        "handlers": list(handlers.keys()),
    }

    loggers = log_config.get("loggers") or {}
    for name, logger_cfg in list(loggers.items()):
        if not isinstance(logger_cfg, dict):
            continue
        cleaned = dict(logger_cfg)
        cleaned["handlers"] = []
        cleaned["propagate"] = True
        loggers[name] = cleaned
    # 命名空间显式配置的级别优先；未配置时才跟随全局级别。
    namespace_cfg = loggers.get(namespace)
    if not isinstance(namespace_cfg, dict):
        namespace_cfg = {}
    namespace_cfg = dict(namespace_cfg)
    namespace_cfg["handlers"] = []
    namespace_cfg["propagate"] = True
    namespace_cfg.setdefault("level", level_name)
    loggers[namespace] = namespace_cfg
    log_config["loggers"] = loggers
    return log_config


class LogManager:
    """日志管理类，负责初始化日志系统并提供 logger。"""

    _instance = None
    _lock = threading.Lock()

    def __new__(cls, *args, **kwargs):
        """实现单例模式，确保全局唯一的 LogManager 实例"""
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    cls._instance = super(LogManager, cls).__new__(cls)
        return cls._instance

    def __init__(self, config_manager, log_dir="logs"):
        """初始化 LogManager"""
        if not hasattr(self, "_initialized"):
            self._initialized = False
            self._setup_log_manager(config_manager, log_dir)
            self._initialized = True

    def _setup_log_manager(self, config_manager, log_dir):
        """初始化日志系统，从配置中加载日志设置。"""
        self.loggers = {}
        self._configured_levels = {}
        self.config_manager = config_manager

        if Path(log_dir).is_absolute():
            self.log_dir = Path(log_dir)
        else:
            self.log_dir = self.config_manager.get_base_dir() / log_dir
        self.log_dir.mkdir(parents=True, exist_ok=True)

        self.namespace = self.config_manager.get_app_name()
        self._apply_config(self.config_manager.get_log_config())

        self.logger = self.get_logger(self)
        self.logger.info("日志管理器初始化完成")

    def _apply_config(self, config):
        """应用配置。只改级别和路径，不改 formatter。"""
        self.level = normalize_level(getattr(config, "level", "INFO"))
        # 显式配置了 level 的 logger 由 YAML 控制；其余 logger 保持 NOTSET，
        # 继承 root，避免 get_logger() 把每 logger 的配置又覆盖回全局级别。
        self._configured_levels = {}
        for name, logger_cfg in (getattr(config, "loggers", None) or {}).items():
            if isinstance(logger_cfg, dict) and logger_cfg.get("level") is not None:
                self._configured_levels[name] = normalize_level(
                    logger_cfg["level"], default=self.level
                )
        log_config = prepare_log_config(config, self.log_dir, self.namespace)
        logging.config.dictConfig(log_config)

    def get_logger(self, obj=None):
        """获取指定名称的 logger，或按对象类名获取。"""
        if isinstance(obj, str):
            name = obj
        elif obj:
            if isinstance(obj, type):
                name = obj.__name__
            else:
                name = obj.__class__.__name__
        else:
            name = self.namespace

        if obj != self and getattr(self, "logger", None) is not None:
            self.logger.debug("获取logger: %s", name)

        if name not in self.loggers:
            new_logger = logging.getLogger(name)
            # 显式配置的级别由 dictConfig 写入；这里只是重新应用一次，
            # 防止同名 logger 在配置前被外部创建。
            if name in self._configured_levels:
                new_logger.setLevel(self._configured_levels[name])
            self.loggers[name] = new_logger

        return self.loggers[name]

    def set_level(self, level):
        """只改全局级别，不改 formatter，也不覆盖 YAML 的 per-logger 级别。"""
        normalized = normalize_level(level, default=self.level)
        self.logger.debug("设置日志级别为: %s", normalized)
        self.level = normalized
        logging.getLogger().setLevel(normalized)
        namespace_logger = logging.getLogger(self.namespace)
        if self.namespace not in self._configured_levels:
            namespace_logger.setLevel(logging.NOTSET)
        for name, logger in self.loggers.items():
            if name in self._configured_levels:
                logger.setLevel(self._configured_levels[name])
            else:
                logger.setLevel(logging.NOTSET)
        self.logger.debug("设置日志级别完成")

    def get_health(self):
        """日志系统自身状态，供 health_snapshot 观察。"""
        write_errors = 0
        prune_errors = 0
        handlers = []
        try:
            for handler in logging.getLogger().handlers:
                if isinstance(handler, BoundedDailyFileHandler):
                    write_errors += int(getattr(handler, "io_error_count", 0) or 0)
                    prune_errors += int(getattr(handler, "prune_error_count", 0) or 0)
                    handlers.append({
                        "type": "bounded_file",
                        "path": getattr(handler, "baseFilename", None),
                        "write_errors": int(getattr(handler, "io_error_count", 0) or 0),
                        "prune_errors": int(getattr(handler, "prune_error_count", 0) or 0),
                    })
                elif isinstance(handler, logging.FileHandler):
                    handlers.append({
                        "type": type(handler).__name__,
                        "path": getattr(handler, "baseFilename", None),
                    })
        except Exception as error:
            logging.getLogger(__name__).debug(
                "log_health_failed error=%s", error
            )
        return {
            "file": str(self.get_log_file_path()),
            "write_errors": write_errors,
            "prune_errors": prune_errors,
            "handlers": handlers,
        }

    def get_log_file_path(self):
        """获取当前日志文件的路径。"""
        try:
            for owner in (logging.getLogger(), logging.getLogger(self.namespace)):
                for handler in owner.handlers:
                    if isinstance(handler, logging.FileHandler) and getattr(handler, "baseFilename", None):
                        return Path(handler.baseFilename)
        except Exception as error:
            logging.getLogger(__name__).debug(
                "从 logging 系统获取日志路径失败: %s", error
            )

        try:
            log_config = self.config_manager.get_log_config()
            filename = log_config.handlers.get("file", {}).get("filename", "monitor.log")
            return self.log_dir / filename
        except Exception:
            return self.log_dir / "monitor.log"
