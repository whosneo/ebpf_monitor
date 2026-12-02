#!/usr/bin/env python
"""
运行环境检查器

提供统一的内核版本、eBPF 支持与运行环境检查。
集中管理环境检查逻辑，避免代码重复。
"""

import ctypes
import errno
import os
import platform
import subprocess
import sys

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    # noinspection PyUnusedImports
    pass

# x86_64 eBPF 系统调用号
SYS_bpf = 321

class CapabilityChecker:
    """
    运行环境检查器

    提供统一的内核版本、eBPF 支持与运行环境检查。
    不再使用单例模式，通过依赖注入获取所需组件。
    """

    def __init__(self, context):
        """
        初始化运行环境检查器
        
        Args:
            context: 应用上下文，提供所需的依赖组件
        """
        self.context = context
        self.logger = context.get_logger(self)

        # 解析内核信息
        self.kernel_version = self._get_kernel_version()
        self.kernel_release = platform.uname().release
        self.architecture = self._get_architecture()

        # 缓存检查结果
        self._ebpf_support_cache = None
        self._capabilities_cache = None

    def _get_kernel_version(self):
        """
        获取内核版本

        Returns:
            Tuple[int, int, int]: (major, minor, patch) 版本号
        """
        try:
            kernel_release = platform.uname().release
            # 解析版本号，处理像 "4.19.90-52.44.v2207.ky10.x86_64" 这样的版本
            version_parts = kernel_release.split(".")

            major = int(version_parts[0]) if len(version_parts) > 0 and version_parts[0].isdigit() else 0
            minor = int(version_parts[1]) if len(version_parts) > 1 and version_parts[1].isdigit() else 0

            # 处理patch版本，可能包含非数字字符
            patch = 0
            if len(version_parts) > 2:
                patch_str = version_parts[2].split('-')[0]  # 移除后续的发行版信息
                if patch_str.isdigit():
                    patch = int(patch_str)

            self.logger.debug("解析内核版本: {} -> ({}, {}, {})".format(kernel_release, major, minor, patch))
            return major, minor, patch

        except Exception as e:
            self.logger.error("kernel_parse_failed error=%s", e, exc_info=True)
            return 0, 0, 0

    @staticmethod
    def _get_architecture():
        """获取系统架构"""
        return platform.machine()

    def check_minimum_kernel_version(self):
        """检查是否满足 Kylin 目标内核 4.19。"""
        if self.kernel_version >= (4, 19, 0):
            return True
        self.logger.warning(
            "内核版本 {}.{} 低于 Kylin 目标 4.19".format(
                self.kernel_version[0], self.kernel_version[1]
            )
        )
        return False

    def check_ebpf_syscall_support(self):
        """
        检查eBPF系统调用支持

        Returns:
            bool: 是否支持eBPF系统调用
        """
        try:
            # 加载libc
            libc = ctypes.CDLL(None)

            # 尝试调用bpf系统调用
            # 使用BPF_PROG_LOAD命令进行测试，这是一个基础的eBPF操作
            libc.syscall(SYS_bpf, 0, 0, 0)

            self.logger.debug("eBPF系统调用支持检查通过")
            return True

        except OSError as e:
            if e.errno == errno.ENOSYS:
                self.logger.error("eBPF系统调用不支持 (ENOSYS)")
            else:
                self.logger.error(
                    "ebpf_syscall_check_failed error=%s", e, exc_info=True
                )
            return False
        except Exception as e:
            self.logger.error(
                "ebpf_syscall_check_failed error=%s", e, exc_info=True
            )
            return False

    def check_ebpf_filesystem(self):
        """
        检查eBPF文件系统支持

        Returns:
            bool: 是否支持eBPF文件系统
        """
        bpf_fs_path = "/sys/fs/bpf"

        if os.path.exists(bpf_fs_path) and os.path.isdir(bpf_fs_path):
            self.logger.debug("eBPF文件系统已挂载")
            return True
        else:
            self.logger.warning("eBPF文件系统未挂载或不可访问")
            return False

    def check_bpftool_availability(self):
        """
        检查bpftool工具可用性

        Returns:
            bool: bpftool是否可用
        """
        try:
            result = subprocess.run(
                ["bpftool", "--version"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=5,
                check=False,
            )
            if result.returncode == 0:
                version_info = result.stdout.decode("utf-8", "replace").strip()
                self.logger.debug("bpftool可用: {}".format(version_info))
                return True
            self.logger.debug("bpftool命令执行失败")
            return False
        except FileNotFoundError:
            self.logger.debug("bpftool未安装")
            return False
        except subprocess.TimeoutExpired:
            self.logger.warning("bpftool检查超时")
            return False
        except OSError as error:
            self.logger.warning("bpftool检查异常: {}".format(error))
            return False

    def check_kernel_headers(self):
        """
        检查 BCC 编译 eBPF 所需的内核头文件是否可用。

        BCC 需要 /lib/modules/$(uname -r)/build 指向有效的头文件树，
        缺失时所有监控器会以 "Failed to compile BPF module" 失败。

        Returns:
            bool: 内核头文件是否可用
        """
        release = self.kernel_release
        build_link = "/lib/modules/{}/build".format(release)
        if not os.path.exists(build_link):
            self.logger.error(
                "内核头文件不可用: {} 不存在。"
                "请安装 linux-headers-{}（或启用 CONFIG_IKHEADERS）。"
                "BCC 编译 eBPF 需要该路径。".format(build_link, release)
            )
            return False
        # 常见 include 根：相对 build 链接或 common headers
        include_candidates = [
            os.path.join(build_link, "include"),
            os.path.join(os.path.dirname(os.path.realpath(build_link)),
                         "include"),
        ]
        for inc in include_candidates:
            if os.path.isdir(inc):
                self.logger.debug("内核头文件检查通过: {}".format(inc))
                return True
        self.logger.error(
            "内核头文件路径存在但缺少 include 目录: {}。"
            "请安装匹配运行内核的 linux-headers 包。".format(build_link)
        )
        return False

    @staticmethod
    def check_root_privileges():
        """检查是否具备 root 或 CAP_SYS_ADMIN。"""
        if os.geteuid() == 0:
            return True
        try:
            with open("/proc/self/status", "r") as handle:
                for line in handle:
                    if line.startswith("CapEff:"):
                        caps = int(line.split()[1], 16)
                        return bool(caps & (1 << 21))
        except (OSError, ValueError, IndexError):
            return False
        return False

    @staticmethod
    def check_linux_platform():
        """
        检查当前系统是否为 Linux。

        Returns:
            bool: 是否为 Linux 系统
        """
        if sys.platform.startswith('linux'):
            return True
        else:
            return False

    def check_ebpf_support(self):
        """
        综合检查eBPF支持

        Returns:
            bool: 是否支持eBPF
        """
        if self._ebpf_support_cache is not None:
            return self._ebpf_support_cache

        checks = [
            ("内核版本", self.check_minimum_kernel_version()),
            ("eBPF系统调用", self.check_ebpf_syscall_support()),
            ("eBPF文件系统", self.check_ebpf_filesystem()),
        ]

        all_passed = True
        for check_name, result in checks:
            if not result:
                self.logger.error("eBPF支持检查失败: {}".format(check_name))
                all_passed = False
            else:
                self.logger.debug("eBPF支持检查通过: {}".format(check_name))

        self._ebpf_support_cache = all_passed
        return all_passed

    def get_available_capabilities(self):
        """
        获取可用的内核功能

        Returns:
            Dict[str, bool]: 功能名称到可用性的映射
        """
        if self._capabilities_cache is not None:
            return self._capabilities_cache

        capabilities = {
            "kprobes": self._check_kprobe_support(),
            "tracepoints": self._check_tracepoint_support(),
            "perf_events": self._check_perf_event_support(),
            "bpf_syscall": self.check_ebpf_syscall_support(),
            "bpf_filesystem": self.check_ebpf_filesystem(),
            "bpftool": self.check_bpftool_availability(),
        }

        self._capabilities_cache = capabilities
        return capabilities

    @staticmethod
    def _check_kprobe_support():
        """检查kprobe支持"""
        kprobe_path = "/sys/kernel/debug/tracing/kprobe_events"
        alt_kprobe_path = "/sys/kernel/tracing/kprobe_events"

        return os.path.exists(kprobe_path) or os.path.exists(alt_kprobe_path)

    @staticmethod
    def _check_tracepoint_support():
        """检查tracepoint支持"""
        tracepoint_path = "/sys/kernel/debug/tracing/events"
        alt_tracepoint_path = "/sys/kernel/tracing/events"

        return os.path.exists(tracepoint_path) or os.path.exists(alt_tracepoint_path)

    @staticmethod
    def _check_perf_event_support():
        """检查perf event支持"""
        perf_path = "/proc/sys/kernel/perf_event_paranoid"
        return os.path.exists(perf_path)

    def validate_environment(self):
        """
        验证完整的运行环境

        Returns:
            bool: 环境是否有效
        """
        self.logger.info("开始运行环境检查")

        # 检查操作系统（最先检查）
        if not self.check_linux_platform():
            self.logger.error(
                "eBPF 监控工具仅支持 Linux 系统，当前系统: {}".format(sys.platform)
            )
            return False

        # 检查权限
        if not self.check_root_privileges():
            self.logger.error("需要root权限运行eBPF程序")
            return False

        # 检查eBPF支持
        if not self.check_ebpf_support():
            self.logger.error("系统不支持eBPF功能")
            return False

        # BCC 编译需要内核头文件；缺失时给出明确诊断（而非含糊的 compile 失败）
        if not self.check_kernel_headers():
            self.logger.error(
                "内核开发头文件缺失，无法编译/加载 eBPF 程序。"
                "安装: apt install linux-headers-$(uname -r) "
                "（或发行版等价包）"
            )
            return False

        self.logger.info("运行环境检查通过")
        return True

    def get_system_info(self):
        """
        获取系统信息摘要

        Returns:
            Dict: 系统信息
        """
        return {
            "kernel_version": self.kernel_version,
            "kernel_release": self.kernel_release,
            "architecture": self.architecture,
            "ebpf_support": self.check_ebpf_support(),
            "root_privileges": self.check_root_privileges(),
            "capabilities": self.get_available_capabilities(),
        }
