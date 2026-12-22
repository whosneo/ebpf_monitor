# 环境与依赖事实（唯一入口）

本表是运行时、分析工具与验证环境的版本事实和精确版本唯一入口。README、AGENTS 与用户文档只引用本表，不重复精确版本。

## 当前事实

| 组件 | 当前事实 | 声明位置 | 验证状态 |
|---|---|---|---|
| runtime-python | **3.7.9**（Kylin 验证环境） | `AGENTS.md`、README badge | Kylin 3.7.9 unit |
| analysis-python | **3.7.9**（Kylin 验证环境） | `analysis/requirements.txt` | Kylin 3.7.9 |
| ci-python | **3.7.9**（GitHub Actions `python:3.7.9` 容器，与 Kylin 同版本） | `.github/workflows/ci.yml` | CI |
| bcc | Kylin 已安装 **bcc / bcc-devel / bcc-tools 0.15.0-1.p09.01.ky10** 与 **python3-bpfcc 0.15.0-1.p09.01.ky10**；Python 模块名为 `bpfcc`（`import bcc` 不可用） | 系统包 `bcc`、`python3-bpfcc` | Kylin `import bpfcc`、`sudo python3 main.py -m udp` / `-m nic` 通过 |
| kernel | **4.19.90**（Kylin V10 SP3）；Kylin 具备内核头文件与 BCC，可运行单监控器内核 smoke；交易机专属硬件/进程/符号仍由目标机验证 | README badge | Kylin smoke + 交易机专属项 |
| PyYAML | **>=6**；Kylin 实际 6.0.1 | `requirements.txt` | Kylin 3.7.9 |
| psutil | 运行时 **>=5.4,<6**；Kylin 5.4.3 | `requirements.txt` | Kylin 3.7.9 |
| pytest | **7.x** | `requirements-dev.txt` | Kylin 7.4.4 |
| pandas | **>=1.3,<2**；Kylin 1.3.5 | `analysis/requirements.txt` | Kylin 3.7.9 + CI 3.7.9 |
| numpy | **>=1.21,<1.22**；Kylin 1.21.6 | `analysis/requirements.txt` | Kylin 3.7.9 + CI 3.7.9 |
| matplotlib | **>=3.5,<3.6**；Kylin 3.5.3 | `analysis/requirements.txt` | Kylin 3.7.9 + CI 3.7.9 |
| seaborn | **>=0.11,<0.13**；Kylin 0.12.2 | `analysis/requirements.txt` | Kylin 3.7.9 + CI 3.7.9 |
| ruff | **0.17.6**；py37 语法/未定义名检查 | `requirements-lint.txt` | Kylin `make py-check` |
| vermin | **1.9.2**；`-t=3.7-` 守 Python 3.7 语法下限 | `requirements-lint.txt` | Kylin `make py-check` |
| prometheus | `prom/prometheus:v2.51.0` | `docker-compose.yml` | 未在 Kylin 验证 |
| grafana | `grafana/grafana:10.4.0` | `docker-compose.yml` | 未在 Kylin 验证 |

`config/prometheus.yml` 的 `ebpf_monitor` job 指向 `host.docker.internal:9200`。本程序不监听该端口，所以上表两行镜像即使启动，也抓不到监控进程。

## Kylin smoke 矩阵（2026-12-09）

在 Kylin 4.19.90 / Python 3.7.9 上用默认 `config/monitor_config.yaml`（仅 udp、process_trade 为 `enabled: true`），对 13 个 active 监控器逐个执行 `sudo python3 tools/ops/cli.py smoke --monitor <name> --seconds 3 --skip-preflight`：

- 12 个退出码 0：exec、open、bio、syscall、kfunc、interrupt、page_fault、context_switch、udp、shm、process_trade、nic。
- ufunc 退出码 3（`target_not_configured`）：未配置 targets，按设计软等待，不能算 smoke 成功。
- `-m` 显式选择会忽略 yaml 的 `enabled: false`，所以默认关闭的监控器也能单独 smoke；不传 `-m` 时仍只启动 yaml 中 enabled 的监控器。

## 依赖锁定

- `requirements.txt`：Kylin Python 3.7.9 的运行时依赖范围；`bcc` 由系统包提供，不从 PyPI 锁定。
- BCC 的 Python 绑定只能由系统包提供：Kylin 安装 `bcc`/`python3-bpfcc`，导入模块名是 `bpfcc`。PyPI 上名为 `bcc` 的包是无关的 N-dim BCC lattice 项目，不提供 BPF；PyPI 也没有 `bpfcc`。禁止用 `pip install bcc` 代替系统包。
- `requirements-dev.txt`：测试依赖；通过 `-r` 引入 `requirements.txt` 与 `analysis/requirements.txt`，不重复声明版本。Kylin 与 CI `python:3.7.9` 都安装此文件。
- `requirements-kylin-py37.lock`：在 Kylin Python 3.7.9 上实际验证过的运行时/测试精确版本；分析依赖通过 `-r analysis/requirements-kylin-py37.lock` 引入。
- `analysis/requirements.txt`：分析工具依赖范围；`analysis/requirements-kylin-py37.lock` 是 Kylin 验证过的精确版本。

任何新增依赖必须先登记到本表，再改声明文件。`make py-check` 使用 `vermin -t=3.7-` 检查 Python 3.7 语法下限。
