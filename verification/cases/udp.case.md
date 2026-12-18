# UDP 回环数据准确性

在 Kylin 4.19.90、Python 3.7.9、系统 BCC、分析依赖齐全且可 sudo 的环境，从仓库根目录执行。需要 IPv4 回环和可探测的 udp_sendmsg、udp_recvmsg，无需交易 binary 或专用网卡。

```bash
sudo python3 tools/ops/cli.py doctor
sudo python3 tools/ops/cli.py smoke --monitor udp --seconds 3
make test UDP_ACCURACY=1
```

doctor 环境不可用时记录原因和退出码 3。smoke 只验证加载与采集循环。专项入口为 `sudo python3 -m tools.ops.udp_accuracy`，可单独检查退出码。它按测试进程名配置 PID 过滤，使用独立临时目录，输出目录路径见末行。

- 非目标子进程收发 20 次、每次 77 字节后，统计表应为空。
- 目标进程回环 10000 次、每次 100 字节。收发各 10000 个成功调用、1000000 字节、10000 个耗时样本。非阻塞空读不增加计数，配对表无残留。
- 流量停止后先读取 map 快照，再调用生产采集函数、输出控制器、预处理与分析器。逐方向核对应用与 map 的次数和字节，以及 CSV 与报告的样本和总耗时。
- 单独检查零长度收发各计一次、零字节。另一次加载设置 min_packet_size 为 64，发送 7 个 63 字节和 3 个 64 字节报文，各方向只计 3 次、192 字节。

保存 counts.json、raw/loopback/udp_*.csv、daily/loopback/udp_*.csv、reports/loopback/udp_*.txt、logs/monitor.log 和 min64/。交易机复验按 verification/README.md 另存 manifest.json 和命令输出。回环结果不证明持续并发期间无丢计，也不证明真实交易链路延迟或硬件性能。
