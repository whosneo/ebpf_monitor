#!/usr/bin/env python
"""
监控器上下文 - 封装监控器运行所需的所有依赖和配置
"""


class MonitorContext:
    """
    监控器上下文 - 纯数据容器,无业务逻辑
    
    封装BaseMonitor运行所需的所有依赖:
    - logger: 日志记录器
    - output_controller: 输出控制器
    - ebpf_file_path: eBPF程序文件路径
    - compile_flags: eBPF编译标志
    - ignore_enabled: 显式选择监控器时忽略配置里的 enabled
    
    优势:
    - 减少BaseMonitor构造函数参数
    - 集中管理依赖,易于扩展
    - 易于测试(可整体mock)
    """

    ignore_enabled = False

    def __init__(self, logger, output_controller, ebpf_file_path, compile_flags,
                 ignore_enabled=False):
        """
        初始化监控器上下文
        
        Args:
            logger: 日志记录器
            output_controller: 输出控制器
            ebpf_file_path: eBPF程序文件路径
            compile_flags: eBPF编译标志列表
            ignore_enabled: 忽略配置里的 enabled（-m 显式选择时使用）
        """
        self.logger = logger
        self.output_controller = output_controller
        self.ebpf_file_path = ebpf_file_path
        self.compile_flags = compile_flags
        self.ignore_enabled = ignore_enabled is True

    def __repr__(self):
        """字符串表示"""
        return "MonitorContext(ebpf_file={}, compile_flags_count={}, ignore_enabled={})".format(
            self.ebpf_file_path.name if self.ebpf_file_path else None,
            len(self.compile_flags),
            self.ignore_enabled,
        )
