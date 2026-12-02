#!/usr/bin/env python
"""按天轮转，并限制单文件与历史总大小。

TimedRotatingFileHandler 的同一天后缀会互相覆盖。单文件超限时改用
带时间戳的独立后缀，避免把上一块日志删掉。

轮转清理只认两种后缀：
  monitor.log.YYYY-MM-DD
  monitor.log.YYYY-MM-DD_HHMMSS.<pid>[.<n>]
目录里其它以 monitor.log. 开头的文件不能被当成日志删除。
"""

import logging
import logging.handlers
import os
import re
import sys
import time
from pathlib import Path


_ROTATED_SUFFIX_RE = re.compile(
    r"^(?:"
    r"\d{4}-\d{2}-\d{2}(?:\.(?:gz|bz2|xz|zip))?"
    r"|"
    r"\d{4}-\d{2}-\d{2}_\d{6}\.\d+(?:\.\d+)?"
    r")$"
)


def _is_rotated_name(name, base):
    if name == base or not name.startswith(base + "."):
        return False
    return bool(_ROTATED_SUFFIX_RE.match(name[len(base) + 1:]))


class BoundedDailyFileHandler(logging.handlers.TimedRotatingFileHandler):
    """按天轮转；单文件超过 maxBytes 时另存，不覆盖同一天的旧块。

    maxBytes / maxTotalBytes 为 0 表示不限制该项。maxTotalBytes 只计已轮转
    文件，不含正在写的 monitor.log。backupCount 限制已轮转文件个数。
    """

    # 日志写入/清理失败次数，供 LogManager.get_health() 暴露。
    io_error_count = 0
    prune_error_count = 0

    def __init__(self, filename, when="midnight", interval=1, backupCount=14,
                 encoding="utf-8", delay=False, utc=False, atTime=None,
                 maxBytes=0, maxTotalBytes=0):
        self.maxBytes = int(maxBytes or 0)
        self.maxTotalBytes = int(maxTotalBytes or 0)
        self._size_rollover = False
        super(BoundedDailyFileHandler, self).__init__(
            filename, when, interval, backupCount,
            encoding=encoding, delay=delay, utc=utc, atTime=atTime,
        )
        # 上次进程退出后可能留下超过 backupCount/maxTotalBytes 的旧块；
        # 不能等到下一次 rollover 才清理。
        self._prune()

    def shouldRollover(self, record):
        self._size_rollover = False
        if super(BoundedDailyFileHandler, self).shouldRollover(record):
            return 1
        if self.maxBytes <= 0:
            return 0
        if self.stream is None:
            self.stream = self._open()
        try:
            self.stream.seek(0, 2)
            size = self.stream.tell()
        except (OSError, ValueError):
            size = 0
        msg = self.format(record) + "\n"
        encoded = msg.encode(self.encoding or "utf-8", errors="replace")
        if size + len(encoded) >= self.maxBytes:
            self._size_rollover = True
            return 1
        return 0

    def handleError(self, record):
        type(self).io_error_count += 1
        logging.Handler.handleError(self, record)

    def doRollover(self):
        if self._size_rollover:
            self._size_rollover = False
            self._rollover_to_unique()
        else:
            super(BoundedDailyFileHandler, self).doRollover()
        self._prune()

    def _rollover_to_unique(self):
        if self.stream:
            self.stream.close()
            self.stream = None
        stamp = time.strftime("%Y-%m-%d_%H%M%S", time.localtime())
        base = "{}.{}.{}".format(self.baseFilename, stamp, os.getpid())
        candidate = base
        n = 0
        while os.path.exists(candidate):
            n += 1
            candidate = "{}.{}".format(base, n)
        self.rotate(self.baseFilename, candidate)
        if not self.delay:
            self.stream = self._open()

    def _rotated_files(self):
        directory = os.path.dirname(self.baseFilename) or "."
        base = os.path.basename(self.baseFilename)
        found = []
        try:
            names = os.listdir(directory)
        except OSError as error:
            type(self).prune_error_count += 1
            sys.stderr.write(
                "log_rotate_list_failed dir={} error={}\n".format(directory, error)
            )
            return found
        for name in names:
            if not _is_rotated_name(name, base):
                continue
            path = os.path.join(directory, name)
            try:
                if not os.path.isfile(path):
                    continue
                st = os.stat(path)
            except OSError:
                continue
            found.append((st.st_mtime, st.st_size, path))
        found.sort()
        return found

    def _prune(self):
        files = self._rotated_files()
        while files and self._over_limit(files):
            _mtime, _size, path = files.pop(0)
            try:
                os.remove(path)
            except OSError as error:
                type(self).prune_error_count += 1
                sys.stderr.write(
                    "log_rotate_delete_failed path={} error={}\n".format(path, error)
                )

    def _over_limit(self, files):
        if self.backupCount > 0 and len(files) > self.backupCount:
            return True
        if self.maxTotalBytes > 0:
            total = 0
            for _mtime, size, _path in files:
                total += size
            if total > self.maxTotalBytes:
                return True
        return False


def rotated_log_paths(log_path):
    """已轮转日志路径，供测试和运维查看。不含正在写的文件。"""
    path = Path(log_path)
    if not path.parent.is_dir():
        return []
    base = path.name
    found = []
    for name in os.listdir(str(path.parent)):
        if not _is_rotated_name(name, base):
            continue
        candidate = path.parent / name
        if candidate.is_file():
            found.append(candidate)
    return found
