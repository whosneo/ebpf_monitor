# 离线分析

消费运行时 CSV，不做 eBPF 加载。依赖见 `requirements.txt` 与 `docs/FACTS.md`。分析工具与监控器一样在 Python 3.7.9 上使用；不要按 pandas 2.x 安装。

## 现有入口

- `preprocess_data.sh`：把 `output/` 里的 CSV 按日期拆到 `daily_data/<主机名>/`。
- `analyzer.py`：读取拆分后的日文件并写文本报告。
- `data_utils.py`：CSV 读取与清理。
- `collect_nic_metrics.py`：采集 ethtool/sysfs 等主机侧网卡指标。`--product SWIFT-2200N` 只打标记，不证明机器上有该网卡。

没有 `visualizer.py`、`split_data.sh`，也没有多机 `--compare`。

## analyzer 实际能力

有 `analyze_*` 且 `--type` 接受的类型：

- exec
- bio
- kfunc
- open
- syscall
- interrupt
- page_fault
- nic（报文数、字节、延迟、`queue_events` 汇总）
- udp（按方向汇总成功调用、返回字节、调用耗时，历史数据单列）
- process_trade（syscall / ipc 分开；IPC 的 error/min/max 是填充 0）
- ufunc（按函数汇总次数与延迟；不是 uprobe 附着证据）

context_switch、shm 不在列表中。`--type all` 只遍历上面这些已有方法的类型。

列名以各监控器的 `CSV_COLUMNS` 为准，并带有 `timestamp`、`time_str`。不要用本文旧版字段表。

## 用法

```bash
cd analysis
./preprocess_data.sh 2025-11-03
python3 analyzer.py --date 20251103 --type exec
```

`analyzer.py` 参数：

- `--date`：YYYYMMDD，必需
- `--type`：上面 11 个类型之一，或 `all`。默认 `all`
- `--daily-dir`：默认 `./daily_data`
- `--reports-dir`：默认 `./reports`
- `--hostname`：默认当前主机名

报告写到 `reports/<主机名>/<类型>_<日期>.txt`。没有 `--output-dir`。

预处理参数以 `./preprocess_data.sh --help` 为准：`-o/--output-dir`、`-d/--daily-dir`、`--hostname`、`-t/--type`、`-v`。
