#!/usr/bin/env python
"""
按进程名目标管理器（ProcessTargetManager）

统一进程名 → PID 集合解析，以及 BPF pid_allow map 的写新后删旧同步。
空目标列表语义：允许全部（用户态 should_include_* 返回 True；调用方不得启用内核过滤）。
"""

import logging
import os
import time

from .error_taxonomy import (
    COLLECT_FAILED,
    MAP_LOOKUP_FAILED,
    MAP_MISSING,
    TARGET_NOT_RUNNING,
)
from .log_throttle import LogThrottle


# 内核 TASK_COMM_LEN 为 16，comm 最多 15 有效字符 + NUL
COMM_MAX_LEN = 15

def truncate_comm(name):
    """将配置进程名截断到内核 comm 匹配长度。"""
    if name is None:
        return ""
    if isinstance(name, bytes):
        name = name.decode("utf-8", errors="replace")
    s = str(name).rstrip("\x00").strip()
    if len(s) > COMM_MAX_LEN:
        return s[:COMM_MAX_LEN]
    return s

def decode_comm(comm):
    """解码 BPF/key 中的 comm 字段为 str。"""
    if isinstance(comm, bytes):
        return comm.decode("utf-8", errors="replace").rstrip("\x00")
    if comm is None:
        return ""
    return str(comm).rstrip("\x00")

class ProcessTargetManager:
    """按进程名维护 PID 集合，并同步 pid_allow map。"""

    def __init__(self, process_names, logger, match_mode="comm", refresh_interval_s=5.0):
        self.logger = logger
        self.match_mode = match_mode or "comm"
        self.refresh_interval_s = float(refresh_interval_s)
        names = process_names or []
        self._target_comms = set()
        for n in names:
            t = truncate_comm(n)
            if t:
                self._target_comms.add(t)
        self._pids = set()
        self._last_refresh = 0.0
        self._log_throttle = LogThrottle(60.0)
        if self._target_comms:
            self.refresh()

    @property
    def targets_nonempty(self):
        return bool(self._target_comms)

    def get_target_comms(self):
        return list(self._target_comms)

    def should_include_comm(self, comm):
        """空目标列表 → True（全部允许）。"""
        if not self._target_comms:
            return True
        return truncate_comm(decode_comm(comm)) in self._target_comms

    def should_include_pid(self, pid):
        if not self._target_comms:
            return True
        self._maybe_refresh()
        return int(pid) in self._pids

    def get_pids(self):
        self._maybe_refresh()
        return list(self._pids)

    def _maybe_refresh(self):
        now = time.time()
        if now - self._last_refresh >= self.refresh_interval_s:
            self.refresh()

    def refresh(self):
        """扫描 /proc，更新 self._pids。"""
        self._log_throttle.flush_expired(self.logger)
        self._last_refresh = time.time()
        if not self._target_comms:
            self._pids = set()
            return
        pids = set()
        try:
            for entry in os.listdir("/proc"):
                if not entry.isdigit():
                    continue
                pid = int(entry)
                try:
                    if self.match_mode == "cmdline_basename":
                        path = "/proc/{}/cmdline".format(pid)
                        with open(path, "rb") as f:
                            raw = f.read()
                        if not raw:
                            continue
                        first = raw.split(b"\x00")[0]
                        base = os.path.basename(first.decode("utf-8", errors="replace"))
                        name = truncate_comm(base)
                    else:
                        path = "/proc/{}/comm".format(pid)
                        with open(path, "rb") as f:
                            name = truncate_comm(f.read())
                    if name in self._target_comms:
                        pids.add(pid)
                except (IOError, OSError, ValueError):
                    continue
        except (IOError, OSError) as e:
            self._log_throttle.emit(
                self.logger,
                "ptm_refresh",
                logging.WARNING,
                "process_target_refresh_failed category=%s error=%s",
                COLLECT_FAILED, e,
                category=COLLECT_FAILED,
                exc_info=True,
            )
        self._pids = pids

    def sync_pid_allow_map(self, bpf, map_name="pid_allow"):
        """
        写新后删旧同步 pid_allow（禁止 clear-first）。

        1. 对每个 pid in new_set: map[pid] = 1
        2. 枚举现有 keys；对 key not in new_set: delete
        3. 禁止先清空再写
        """
        if bpf is None:
            return
        self._maybe_refresh()
        new_set = set(self._pids) if self._target_comms else set()
        if self._target_comms and not new_set:
            # 过滤已开且一个 PID 都没有：内核会丢掉全部事件。只警告，不关过滤。
            self._log_throttle.emit(
                self.logger,
                "pid_filter_empty",
                logging.WARNING,
                "pid_filter_empty category=%s comms=%s pid_match_count=%s",
                TARGET_NOT_RUNNING,
                ",".join(sorted(self._target_comms)),
                0,
                category=TARGET_NOT_RUNNING,
            )
        try:
            table = bpf.get_table(map_name)
        except Exception as e:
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
            return

        # 1) 先写入新 PID
        for pid in new_set:
            try:
                # BCC map 通常支持 __setitem__；同时尝试 update
                key = self._as_key(table, pid)
                val = self._as_val(table, 1)
                if hasattr(table, "update"):
                    try:
                        table.update(key, val)
                        continue
                    except Exception as e:
                        if self.logger:
                            self.logger.debug(
                                "pid_allow update fallback pid=%s error=%s", pid, e
                            )
                table[key] = val
            except Exception as e:
                if self.logger:
                    self.logger.debug("pid_allow update pid=%s error=%s", pid, e)

        # 2) 再删除过期 PID
        try:
            existing = list(table.keys())
        except Exception as e:
            if self.logger:
                self.logger.debug("pid_allow list keys error=%s", e)
            existing = []
        for key in existing:
            try:
                pid = int(key.value) if hasattr(key, "value") else int(key)
            except Exception:
                try:
                    pid = int(key)
                except Exception:
                    continue
            if pid not in new_set:
                try:
                    if hasattr(table, "items") and hasattr(table, "__delitem__"):
                        del table[key]
                    elif hasattr(table, "pop"):
                        table.pop(key)
                    else:
                        del table[key]
                except Exception as e:
                    try:
                        table.delete(key)
                    except Exception as delete_error:
                        if self.logger:
                            self.logger.debug(
                                "pid_allow delete pid=%s error=%s delete_error=%s",
                                pid, e, delete_error,
                            )

    @staticmethod
    def _as_key(table, pid):
        """构造 table.Key 可用的 key。"""
        Key = getattr(table, "Key", None)
        if Key is not None:
            try:
                k = Key()
                if hasattr(k, "value"):
                    k.value = pid
                    return k
            except Exception:
                return pid
        return pid

    @staticmethod
    def _as_val(table, value):
        Leaf = getattr(table, "Leaf", None)
        if Leaf is not None:
            try:
                v = Leaf()
                if hasattr(v, "value"):
                    v.value = value
                    return v
            except Exception:
                return value
        return value

def sync_pid_allow_write_then_delete(table, new_pids, ops_log=None):
    """
    纯算法辅助：对 mock map 执行写新后删旧，记录操作序。

    ops_log 追加 "update:<pid>" / "delete:<pid>"。
    用于单测验证禁止先清空再写入。
    """
    if ops_log is None:
        ops_log = []
    new_set = set(int(p) for p in new_pids)
    # 先写新
    for pid in sorted(new_set):
        table[pid] = 1
        ops_log.append("update:{}".format(pid))
    # 再删旧
    for key in list(table.keys()):
        pid = int(key)
        if pid not in new_set:
            del table[key]
            ops_log.append("delete:{}".format(pid))
    return ops_log
