# 兼容性与依赖事实（唯一入口）

本表是运行时、分析工具与验证环境的兼容性事实和精确版本唯一入口。README、AGENTS 与用户文档只引用本表，不重复精确版本。

## 当前事实

| 组件 | 当前事实 | 声明位置 | 验证状态 |
|---|---|---|---|
| runtime-python | 代码目标 **2.7 与 3.7+**；验证环境 3.7.9 | `AGENTS.md`、README badge | Kylin 3.7.9 unit |
| analysis-python | **3.7+**；验证环境 3.7.9 | `analysis/requirements.txt` | Kylin 3.7.9 |
| bcc | **>=0.18**；Kylin 未安装，由交易机提供 | `requirements.txt` | 交易机真机 |
| kernel | **3.10+**；Kylin 4.19.90 只验证 unit；6.x 兼容修复见 git 历史 | README badge | 交易机真机 |
| PyYAML | Python 2.7 用 **>=3.13,<6**；Python 3.7+ 用 **>=6**；Kylin 实际 6.0.1 | `requirements.txt` | Kylin 3.7.9 |
| psutil | 运行时 **>=5.4,<6**；Kylin 5.4.3 | `requirements.txt` | Kylin 3.7.9 |
| pytest | Python 3.7+ 用 **7.x**；Python 2.7 用 **4.6.x** | `requirements-dev.txt` | Kylin 7.4.4 |
| pandas | **>=1.3,<2**；Kylin 1.3.5 | `analysis/requirements.txt` | Kylin 3.7.9 |
| numpy | **>=1.21,<1.22**；Kylin 1.21.6 | `analysis/requirements.txt` | Kylin 3.7.9 |
| matplotlib | **>=3.5,<3.6**；Kylin 3.5.3 | `analysis/requirements.txt` | Kylin 3.7.9 |
| seaborn | **>=0.11,<0.13**；Kylin 0.12.2 | `analysis/requirements.txt` | Kylin 3.7.9 |
| ruff | **0.17.6**；py37 语法/未定义名检查 | `requirements-lint.txt` | Kylin `make py-check` |
| vermin | **1.9.2**；`-t=2.7-` 守 Python 2.7 语法 | `requirements-lint.txt` | Kylin `make py-check` |
| basedpyright | **>=1.40**；需 Python 3.10+，Kylin 3.7 不可用 | `requirements-lint.txt`、`pyproject.toml` | 尚未进入门禁 |
| prometheus | `prom/prometheus:v2.51.0` | `docker-compose.yml` | 未在 Kylin 验证 |
| grafana | `grafana/grafana:10.4.0` | `docker-compose.yml` | 未在 Kylin 验证 |

## 依赖锁定

- `requirements.txt`：运行时依赖范围，优先保证 Python 2.7 与 3.7+ 都可安装；`bcc` 由系统包提供，不从 PyPI 锁定。
- `requirements-dev.txt`：测试依赖，按 Python 版本用 marker 选择 pytest。
- `requirements-kylin-py37.lock`：在 Kylin Python 3.7.9 上实际验证过的运行时/测试精确版本。它是验证环境锁，**不是 Python 2.7 安装集**。
- `analysis/requirements.txt`：分析工具依赖范围；`analysis/requirements-kylin-py37.lock` 是 Kylin 验证过的精确版本。

Python 2.7 部署在 Python 2.7 下使用 `requirements.txt` 的 `<6` PyYAML 分支；不要把 Kylin 的 6.0.1 锁文件复制到 Python 2.7 环境。任何新增依赖必须先登记到本表，再改声明文件。

`make py-check` 的 vermin 排除项 `typing`、`pathlib`、`enum`、`abc.ABC` 只对应 `src/utils/py2_compat.py` 的显式 fallback；扩大排除范围必须单独说明，不能用来掩盖 py3 专属语法。
