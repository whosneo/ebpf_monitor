#!/usr/bin/env python
"""
eBPF性能监控工具 - 主程序入口

集成所有监控模块，提供完整的系统性能监控解决方案。
支持内存、中断、系统调用、IO等多维度监控。

使用方法:
    python3 main.py [options]

示例:
    python3 main.py -c config/monitor_config.yaml
    python3 main.py --verbose
"""

# 标准库导入
import argparse
import logging
import os
import sys
import time

# 本地模块导入
from src.utils.application_context import ApplicationContext
from src.utils.error_taxonomy import STARTUP_FAILED

# 必要目录
REQUIRED_DIRS = ["src", "src/ebpf", "src/monitors", "src/utils", "config", "logs", "temp", "output"]

def get_version_info():
    """获取版本信息，支持多种来源的容错处理

    总是返回一个字符串，避免 argparse 在创建 parser 时拿到 None。
    """
    try:
        # 优先从配置文件获取
        from src.utils.config_manager import ConfigManager
        config_manager = ConfigManager()
        app_config = config_manager.get_app_config()
        if getattr(app_config, 'version', None):
            return "eBPF监控工具 v{}".format(app_config.version)
    except Exception:
        # 忽略并使用回退版本
        pass
    # 明确的回退值，确保返回字符串
    return "eBPF监控工具 v1.0.0"

def parse_arguments():
    """解析命令行参数"""
    parser = argparse.ArgumentParser(
        description="eBPF性能监控工具",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例用法:
  %(prog)s                          # 使用默认配置启动
  %(prog)s -c custom.yaml           # 使用自定义配置文件
  %(prog)s -m exec                  # 使用指定监控器
  %(prog)s --daemon                 # 后台运行模式
  %(prog)s --verbose                # 详细输出模式
  %(prog)s --version                # 显示版本信息
        """
    )
    parser.add_argument(
        "-c",
        "--config",
        type=str,
        default="config/monitor_config.yaml",
        help="配置文件路径",
    )
    parser.add_argument(
        "-m",
        "--monitors",
        type=str,
        help="监控器列表，用逗号分隔 (例如: exec,kfunc,syscall,open,bio,interrupt,memory)",
    )
    parser.add_argument(
        "-d",
        "--daemon",
        action="store_true",
        help="后台运行模式（非交互式）",
    )
    parser.add_argument(
        "--daemon-status",
        action="store_true",
        help="查询守护进程运行状态",
    )
    parser.add_argument(
        "--daemon-stop",
        action="store_true",
        help="停止运行中的守护进程",
    )
    # 使用 -V 作为短选项，保留 -v 给 verbose
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=get_version_info(),
        help="显示版本信息",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="详细输出模式",
    )
    return parser.parse_args()

def handle_daemon_commands(args, context):
    """
    处理守护进程相关命令（查询状态、停止）
    
    如果处理了命令则退出程序，否则继续执行。
    
    Args:
        args: 命令行参数
        context: 应用上下文
    """
    if args.daemon_status:
        if context.daemon_manager.is_running():
            pid = context.daemon_manager.get_daemon_pid()
            print("守护进程正在运行，PID: {}".format(pid))
        else:
            print("守护进程未运行")
        sys.exit(0)

    if args.daemon_stop:
        if context.daemon_manager.stop_daemon():
            print("守护进程停止成功")
            sys.exit(0)
        else:
            # 注意：这里使用sys.stderr是为了与用户交互，与上面的print保持输出一致性
            sys.stderr.write("守护进程停止失败\n")
            sys.exit(1)

def validate_selected_monitors(args, monitor_registry, logger):
    """
    解析并验证用户指定的监控器列表
    
    Args:
        args: 命令行参数
        monitor_registry: 监控器注册表
        logger: 日志记录器
        
    Returns:
        选定的监控器名称列表，空列表表示使用所有已注册的监控器
    """
    if not args.monitors:
        return []

    selected = [m.strip() for m in args.monitors.split(",")]
    available = monitor_registry.get_monitor_names()
    for monitor in selected:
        if monitor not in available:
            logger.error("错误: 未知监控器 '{}'".format(monitor))
            logger.error("可用监控器: {}".format(', '.join(available)))
            sys.exit(1)
    return selected

def run_monitoring(args, context, selected_monitors):
    """
    运行监控主循环
    
    负责创建监控器实例、加载eBPF程序、启动监控、运行主循环和清理资源。
    
    Args:
        args: 命令行参数
        context: 应用上下文
        selected_monitors: 选定的监控器列表
    """
    logger = context.get_logger()

    # 解析并验证监控配置；显式 -m 时按指定列表覆盖 enabled
    context.config_manager.parse_validate_monitors_config(selected_monitors)

    ebpf_monitor = None
    try:
        ebpf_monitor = context.get_ebpf_monitor(selected_monitors)

        if not ebpf_monitor.load():
            logger.error("加载监控器失败")
            sys.exit(1)

        # 在daemon模式下，设置eBPF监控器实例到daemon管理器
        if args.daemon:
            context.daemon_manager.set_ebpf_monitor(ebpf_monitor)

        # 启动监控
        if not ebpf_monitor.start():
            logger.error("启动失败")
            sys.exit(1)

        try:
            while ebpf_monitor.is_running():
                # 检查守护进程关闭请求
                if args.daemon and context.daemon_manager.shutdown_requested.is_set():
                    logger.info("收到守护进程关闭信号")
                    break
                time.sleep(1)
        except KeyboardInterrupt:
            print("")
            logger.info("收到用户中断信号，正在关闭监控工具...")
        except Exception as e:
            logger.error("monitor_loop_failed error=%s", e, exc_info=True)
        finally:
            # 守护进程模式：由perform_shutdown()统一管理关闭流程
            # 普通模式：直接调用stop()
            if args.daemon:
                context.daemon_manager.perform_shutdown()
            else:
                ebpf_monitor.stop()

    except Exception as e:
        logger.error("monitor_run_failed error=%s", e, exc_info=True)
        sys.exit(1)
    finally:
        # 清理资源
        if ebpf_monitor is not None:
            ebpf_monitor.cleanup()

def _bootstrap_logging():
    """日志配置不可用时的最后兜底：至少让启动失败出现在 stderr。"""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s %(message)s",
        stream=sys.stderr,
    )

def main():
    """主函数。日志初始化失败或 daemon 化后的未捕获异常都要留下记录。"""
    # 解析命令行参数
    args = parse_arguments()

    # 1.初始化应用上下文
    try:
        context = ApplicationContext(args.config)
    except Exception as e:
        _bootstrap_logging()
        logging.getLogger("ebpf_monitor").exception(
            "startup_failed category=%s error=%s", STARTUP_FAILED, e
        )
        return 1
    logger = context.get_logger()
    logger.info("应用上下文初始化完成")

    try:
        # 检查必要目录（基于项目根目录的绝对路径）
        base_dir = context.config_manager.get_base_dir()
        for dir_name in REQUIRED_DIRS:
            dir_path = base_dir / dir_name
            if not dir_path.exists():
                logger.error("缺少必要的目录: {}".format(dir_path))
                return 1

        # 处理守护进程相关命令
        handle_daemon_commands(args, context)

        # 设置日志级别（如果 verbose）
        if args.verbose:
            logger.info("设置日志级别为DEBUG")
            context.log_manager.set_level(logging.DEBUG)
            logger.debug("日志级别已设置为DEBUG")

        # 2.检查运行环境
        checker = context.get_capability_checker()
        logger.info("系统信息: {}".format(checker.get_system_info()))
        if not checker.validate_environment():
            logger.error("环境验证失败")
            return 1

        # 3.初始化监控器注册表（预先创建，避免在eBPFMonitor中重复创建）
        monitor_registry = context.get_monitor_registry()
        logger.info("监控器注册表初始化完成")

        # 处理daemon模式 - 在创建监控器之前进行daemon化
        if args.daemon:
            logger.info("启动守护进程模式...")
            if not context.daemon_manager.daemonize():
                logger.error("守护进程化失败")
                return 1
            # daemonize()成功返回意味着当前是子进程，父进程已退出
            logger.info("守护进程化成功，PID: {}".format(os.getpid()))

        # 4.解析并验证监控器选择
        selected_monitors = validate_selected_monitors(args, monitor_registry, logger)

        # 5.运行监控
        run_monitoring(args, context, selected_monitors)
        return 0
    except SystemExit:
        raise
    except Exception as e:
        logger.error(
            "startup_failed category=%s error=%s",
            STARTUP_FAILED, e,
            exc_info=True,
        )
        return 1

if __name__ == "__main__":
    sys.exit(main())
