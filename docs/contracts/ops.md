# 运维探针契约

`tools/ops` 只做只读预检与单监控器冒烟，不修改配置、不清理 CSV、不重启进程。入口：

```bash
python3 tools/ops/cli.py doctor [--config PATH] [--json]
python3 tools/ops/cli.py smoke --monitor NAME [--seconds 5] [--json]
```

## 退出码（唯一约定）

| 退出码 | 含义 | 典型场景 |
|---|---|---|
| 0 | 通过 | 所有检查 ok，或仅有 warn |
| 1 | 代码/配置失败 | 配置非法、监控器未注册、加载/采集失败 |
| 2 | 用法错误 | 未知子命令、缺少必填参数 |
| 3 | 环境/硬件不可用 | 非 root 且无 CAP_SYS_ADMIN、缺 BCC、缺内核头文件、缺 tracefs、硬件/符号未提供 |

`3` 不是通过，也不是代码失败；调用方必须区分并记录。环境缺 BCC、root 权限或内核头文件时，`doctor` 与 `smoke` 预期返回 `3`；不得把环境不可用当成内核路径已验证。

`make doctor` / `make test-kernel` 只便于人工调用；make 会把失败 recipe 折叠为退出码 2，脚本判定请直接调用 `python3 tools/ops/cli.py` 获取 0/1/2/3。

## 固定类别

`doctor` 与 `smoke` 输出的 `category` 是脚本可判定的稳定字符串：

- 权限/内核：`permission_denied`、`kernel_unsupported`、`kernel_old`、`arch_unsupported`
- 编译/加载：`headers_missing`、`bcc_import_failed`、`tracefs_missing`、`kallsyms_unreadable`
- 配置/目标：`config_invalid`、`target_not_running`、`target_not_configured`、`symbol_placeholder`、`uprobe_symbol_missing`
- 监控器：`monitor_unknown`、`monitor_not_active`、`monitor_load_failed`、`monitor_start_failed`、`monitor_not_running`、`no_success`、`collect_failed`
- 输出：`output_missing`、`output_unwritable`

新增类别必须同时更新本表、`tools/ops` 与相关测试；不要把自由文本塞进 `category`。
