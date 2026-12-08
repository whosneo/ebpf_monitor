# nic spike 记录

**观察日期**：2026-07-03  
**文档对齐**：2026-12-08

本文件不是 SWIFT-2200N 真机验收。2026-07-03 的观察来自虚拟/普通网卡。`nic.py` / `nic.c` 后来已接入主流程，但 driver 符号仍是占位，本文件没有该网卡的量化数据。当前缺口见 `docs/ROADMAP.md` 目标 B。

## 已完成的最小 spike 代码

- `src/ebpf/nic.c`（本目录同级）
  - 统计聚合模式（BPF_HASH nic_stats + 原子更新）
  - 通用探针：
    - kprobe__dev_hard_start_xmit / dev_queue_xmit （TX）
    - kprobe__netif_rx + kprobe__napi_poll （RX）
  - 维度：(comm, direction) -> count, bytes, latency (配对 ns), queue_events（软件侧占位）
  - Kylin 4.19（lookup/update 模式）
  - 占位注释：SWIFT-2200N driver specific 符号待真实硬件填充

- 配套辅助工具（已就绪）：
  - `analysis/collect_nic_metrics.py --product SWIFT-2200N`
    - 采集 ring、channels、ethtool stats、sysfs queues/BQL/softnet_stat、PCI 识别
    - SWIFT_2200N_FOCUS_METRICS 已定义（重点 correlate 字段）

## 推荐输出模式

**强烈推荐：统计聚合模式（已实现）**

理由（基于设计与类似 udp 经验）：
- 低延时卡（<2us 路径）下每秒报文量可能极大（10G+ 线速、小包）。
- 事件模式（perf buffer）容易丢数据、CPU 抖动。
- 聚合后按 interval 输出，数据量低于逐包事件。输出通路是 CSV，不是 Prometheus。
- 队列深度/缓冲趋势适合定期采样。

这次 spike 没有改成事件模式。当前 `nic` 仍是统计聚合。

## 如何在真实 SWIFT-2200N 硬件上运行验证

1. 确保环境：
   - 安装 SWIFT-2200N 驱动（中科驭数提供标准驱动）
   - 加载对应 iface（lspci -nn 应看到 1f47:xxxx）
   - Kylin 系统 Python 3.7 与系统包 `python3-bpfcc`。不要 `pip install bcc`。

2. 采集基线（硬件指标）：
   ```bash
   cd analysis
   python collect_nic_metrics.py --product SWIFT-2200N -i eth0,eth1 -o ./nic_metrics
   ```

3. 加载现有监控器（driver 符号仍是占位，不能把这次加载写成硬件通过）：
   ```bash
   sudo python3 main.py -m nic
   ```
   下文的手动 BCC 片段是 2026-07-03 spike 时的加载示例，不是当前推荐入口。

4. 量化数据量：
   - 观察：
     - 每秒事件原始量（无聚合）
     - 聚合后每 interval 输出行数 / 大小
     - CPU 影响（top / perf）
     - 延迟影响（与已知交易路径对比）
   - 记录：`output/` CSV + nic_metrics json

5. Driver specific 增强（真实卡上）：
   ```bash
   # 加载驱动后
   grep -E 'yusur|kpu|swft|nic_poll|ring' /proc/kallsyms | head -20
   # 或 objdump -t /lib/modules/.../yusur_*.ko
   ```
   把发现的符号加到 nic.c 的 kprobe__ 中（e.g. kprobe__yusur_rx_poll）。

6. 产生输出：
   - CSV（nic_stats 表 pop）
   - 分析：用 analyzer 后续增强 + 手动对比 collect 结果

## 示例快速验证 Python 片段（spike 用，生产用正式 NicMonitor）

```python
# 临时 spike_harness.py （不依赖完整框架）
from bcc import BPF
import time, json

b = BPF(src_file="src/ebpf/nic.c")  # 或 text=...
stats = b.get_table("nic_stats")

print("Running NIC spike... Ctrl-C stop")
try:
    while True:
        time.sleep(2)
        data = []
        for k, v in stats.items():
            data.append({
                "comm": k.comm.decode('utf-8', 'replace').strip('\x00'),
                "dir": "TX" if k.direction == 1 else "RX",
                "count": v.count,
                "bytes": v.total_bytes,
                "avg_lat_us": (v.total_ns / v.count / 1000.0) if v.count > 0 else 0,
                "queue_events": v.queue_events,
            })
            # pop to clear
            stats.pop(k)
        if data:
            print(json.dumps(data, indent=2))
except KeyboardInterrupt:
    pass
```

下面的片段没有单独落成仓库文件。当前入口是 `sudo python3 main.py -m nic`，不是这个临时脚本。

## 模拟 / 预期结果（虚拟环境观察 + 真实卡预期）

**虚拟/普通网卡环境**（2026-07-03 的观察，不是当前交易机结果）：
- 包率低，聚合输出每周期 <10 行。
- queue_events 主要来自 dev_queue_xmit / napi 占位。
- 使用 `--product SWIFT-2200N` 运行 collect_nic_metrics 成功打标并采集 sysctl/softnet/queues 等（见 output 或终端输出）。真实 SWIFT-2200N 上 ring/channels/ethtool 将更丰富。

下面这些数字没有在 SWIFT-2200N 上测过，不能当结果引用：当时估计小包路径计数可能很高，聚合后行数未知，硬件队列深度未采集，旁路流量是否可见也未验证。`nic_stats` 的 `max_entries` 仍是代码里的 10240，没有高频压测数据。

## 这份记录能证明什么

- 2026-07-03 在虚拟/普通网卡上，统计聚合输出量很小，`queue_events` 来自软件侧占位探针。
- 当前代码已有 `src/monitors/nic.py`、`src/ebpf/nic.c`、配置节和 `analyze_nic` 基础汇总。
- 不能证明 SWIFT-2200N 的队列深度、ring 或 driver 符号可用。那部分仍缺量化证据。
