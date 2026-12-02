# eBPF 监控系统 — Agent 指南

面向在本仓库中编码的 agent。人读说明见 `README.md` 与 `docs/`，监控器事实以 `docs/contracts/monitors.md` 为准。

## 项目事实

- 本仓库是 **eBPF + BCC** 监控系统：Python 监控器 + `src/ebpf/*.c`，通过 kprobe/tracepoint 采集，`ufunc` 额外允许 BCC uprobe。
- 目标环境固定为 **Kylin V10 SP3 / Python 3.7.9 / 内核 4.19.90 / x86_64**；离线分析工具同样在 Python 3.7.9 运行。不增加跨发行版或旧版本分支。
- 当前 **13 个 active 监控器**与 **7 个 experimental 监控器**。注册名、C 文件、map、配置、测试与 analyzer 支持的唯一事实表是 `docs/contracts/monitors.md`；README/ROADMAP/ARCHITECTURE 只引用，不维护第二份清单。
- 硬约束：不迁移 CO-RE / libbpf；BCC attach 路径不变。见 `docs/adr/0001-documentation-strategy-and-core-constraints.md`。

## 执行策略

- 默认自主推进：读取文件、编辑目标文件、运行远端验证、修复本次任务产生的问题，不需要逐步请示。
- 只有以下情况暂停提问：答案会实质改变范围、公开契约、验收标准、安全边界，或需要不可逆操作；或者流程到达明确的人工批准。
- 低风险、可逆、可由仓库事实约束的歧义，采用最小惊讶假设并在交付说明中记录。
- 不要把“静态检查通过”说成“已运行验证”；证据以远端退出码和输出为准。

## 验证：禁止在本机执行仓库代码

**硬约束**：不得在本机运行会执行仓库代码的命令，包括但不限于 `python main.py`、`python -m pytest`、`make`、`tools/ops`、`sudo python …`。本机只做读取、搜索、`git` 与编辑。

所有需要执行代码的验证，必须把代码复制到 **kylin 虚拟机**执行：

```bash
# 同步到 Kylin 唯一目标 ~/ebpf（rsync 已安装；--delete 清理远端陈旧代码）
# 以下目录是 Kylin 真机证据，不同步、不删除：
#   logs/ reports/ output/ temp/ .kilo/ analysis/reports/ analysis/daily_data/
rsync -a --delete \
  --exclude='.git' --exclude='.venv' --exclude='.pytest_cache' --exclude='__pycache__' \
  --exclude='logs/' --exclude='reports/' --exclude='output/' --exclude='temp/' --exclude='.kilo/' \
  --exclude='analysis/reports/' --exclude='analysis/daily_data/' \
  ./ kylin:~/ebpf/

# 单元测试（Kylin 为 Python 3.7.9，带 BCC；conftest 仍 mock BCC 以便测试无 root 依赖）
ssh kylin 'cd ~/ebpf && python3 -m pytest tests/ -q'

# 工具/契约检查
ssh kylin 'cd ~/ebpf && python3 tools/factcheck/check.py && python3 tools/sourcecheck/check.py'

# 内核路径 smoke（Kylin 已安装 BCC、内核头文件，可非交互 sudo；15 秒后 SIGINT 正常收尾）
ssh kylin 'cd ~/ebpf && sudo timeout -s INT 15s python3 main.py -m udp'
```

- Kylin 可用于单元测试、契约检查、静态工具和 **BCC 内核 smoke**；unit 结果本身仍不能代替内核路径证据，以 `sudo python3 main.py -m ...` 或 `tools/ops` 的退出码/日志为准。
- 交易机专属能力（真实网卡、交易进程、ufunc binary/符号、硬件延迟）仍需在目标交易机执行，并按 `verification/cases/` 记录证据；无环境时记录失败原因并返回环境不可用，不得假装通过。
- 默认验证入口是 `make test`（在 Kylin 执行）；完整命令见 `Makefile`。任何新增检查必须接入同一条入口，CI 只复跑该入口，不另写一套逻辑。

## 提交

- 使用 **Conventional Commits + 中文摘要**：`<type>(<scope>): <中文一句>`，例如 `feat(monitors): 增加 fdcount 监控器`。
- **一个 commit 只包含同一个理由引入或回退的改动**；禁止把无关修复、格式化、文档更新混进同一个 commit。
- 需要补充说明时，标题后空一行，使用 `-` 列表；不得在标题中塞入第二件事。
- 类型使用 `feat`、`fix`、`docs`、`test`、`build`、`refactor`、`chore`；scope 用目录或组件名（`monitors`、`ops`、`agents`、`factcheck` 等）。
- 提交前确认工作树只包含本 commit 的内容；`git status --short` 必须与预期一致。

## 测试与验证

- 单元测试优先：pytest + mock BCC，不依赖真机 eBPF / root 才能绿。
- `tests/unit/test_<name>_monitor.py` 必须 import `src.monitors.<name>` 的生产类；禁止在测试文件里复制监控器实现或重新 `@register_monitor`。
- 新增监控器必须同时更新 `docs/contracts/monitors.md`、配置节、C 文件（或明确标为 experimental）与单测；否则 `tools/factcheck` 失败。
- 稳定性、watchdog、health、CSV retention 测控制路径与状态行为，不测真实 probe 附着。
- 不得为了让测试变绿而修改测试掩盖实现缺陷；失败先定位类别（配置/环境/代码/硬件），再修根因。

## 改哪里读哪份

| 工作面 | 必读 |
|--------|------|
| 监控器契约、factcheck | `docs/contracts/monitors.md`、`tools/factcheck/` |
| Python 监控器 | `src/monitors/AGENTS.md` |
| eBPF C | `src/ebpf/AGENTS.md` |
| 离线分析 | `analysis/AGENTS.md` |
| 测试 | `tests/AGENTS.md` |
| 错误分类与健康契约 | `docs/contracts/errors.md` |
| 环境与依赖事实 | `docs/FACTS.md` |
| 运行、配置、分析入口 | `docs/USER_GUIDE.md` |
| 领域用词 | `CONTEXT.md` |

## 文档义务（Strict）

- **新监控器或行为/配置语义变化** → 更新 `docs/contracts/monitors.md` 与 `docs/ROADMAP.md`「当前真实状态」；架构叙事变了再改 `docs/ARCHITECTURE.md`。
- **策略、硬约束、不可逆架构取舍** → 新增或修订 ADR。
- **纯 bugfix / 仅测试 / 无用户可见语义变化** → 不强制改 docs；但不得留下与代码不一致的事实。
- 文档只写**当前真实事实**或有明确验收标准的短期目标；禁止未来愿景、长期规划、业界最佳实践空谈。

## 领域词表

术语以 `CONTEXT.md` 为准。尤其：**kfunc**（内核 kprobe）与 **ufunc**（用户态 uprobe）不得混称；代码注册名与领域名均为 `kfunc`。
