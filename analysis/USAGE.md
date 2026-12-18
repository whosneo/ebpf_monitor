# 离线分析用法

本文件只描述当前脚本参数。多机横向对比、`--compare`、`--servers` 都没有实现。

## 目录

```
analysis/
├── preprocess_data.sh
├── analyzer.py
├── data_utils.py
├── collect_nic_metrics.py
├── daily_data/<hostname>/    # 预处理输出，不入库
└── reports/<hostname>/       # 分析报告，不入库
```

运行时 CSV 在仓库根目录的 `output/`，不是 `analysis/output/`。

## 预处理

在有 `output/<主机名>/*.csv` 的机器上：

```bash
cd analysis
./preprocess_data.sh 2025-11-03
./preprocess_data.sh 2025-11-01 2025-11-03
./preprocess_data.sh -o /path/to/output -d /path/to/daily_data --hostname server1 2025-11-03
./preprocess_data.sh -t exec 2025-11-03
```

| 参数 | 说明 | 默认 |
|---|---|---|
| 日期 | `YYYY-MM-DD`，必需 | - |
| 结束日期 | 可选 | 等于开始日期 |
| `-o, --output-dir` | 原始 CSV 目录 | `../output` |
| `-d, --daily-dir` | 日文件目录 | `./daily_data` |
| `--hostname` | 主机子目录 | 自动检测 |
| `-t, --type` | 只处理一个监控器前缀 | 全部 |
| `-v, --verbose` | 详细输出 | 关闭 |

日文件名是 `<monitor>_<YYYYMMDD>.csv`。

预处理按文件名前缀识别类型。当前识别 exec、syscall、bio、interrupt、kfunc、func、open、page_fault、context_switch、nic、udp、process_trade、ufunc。`func` 是历史前缀。shm 不识别。

## 单机分析

```bash
cd analysis
python3 analyzer.py --date 20251103 --type exec
python3 analyzer.py --date 20251103 --type nic --hostname server1 \
    --daily-dir /path/to/daily_data --reports-dir /path/to/reports
```

| 参数 | 说明 | 默认 |
|---|---|---|
| `--date` | `YYYYMMDD`，必需 | - |
| `--type` | 见下表 | `all` |
| `--daily-dir` | 预处理目录 | `./daily_data` |
| `--reports-dir` | 报告目录 | `./reports` |
| `--hostname` | 主机子目录 | 当前主机名 |

`--type` 可选项：`exec`、`bio`、`kfunc`、`open`、`syscall`、`interrupt`、`page_fault`、`nic`、`udp`、`process_trade`、`ufunc`、`all`。

`all` 遍历 `monitor_types` 并调用对应 `analyze_*`。context_switch、shm 不会被分析。`analyze_udp` 按方向用 call_total_ns 除以 latency_sample_count 计算平均调用耗时，包含阻塞等待。旧 CSV 单列，接收字节和配对延迟仅供回溯。`analyze_process_trade` 把 IPC 的 error/min/max 当成填充 0。`analyze_ufunc` 不是 uprobe 附着证据。

报告路径：`reports/<hostname>/<type>_<YYYYMMDD>.txt`。

## 网卡辅助采集

```bash
cd analysis
python3 collect_nic_metrics.py --product SWIFT-2200N -i eth0 -o ./nic_metrics
```

这只采集当前机器的 ethtool/sysfs 等指标并打上产品名。没有 SWIFT-2200N 时，输出不是该网卡的证据。
