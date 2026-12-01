# 单一命令入口。所有会执行仓库代码的目标必须在 Kylin 虚拟机运行：
#   ssh kylin 'cd ~/ebpf_monitor_verify && make check'
# 本机只允许 git/grep/读取；详见 AGENTS.md「验证」。

PYTHON ?= python3
RUFF ?= ruff
VERMIN ?= vermin
DURATION ?= 5
MONITOR ?=

.PHONY: setup py-check typecheck lint factcheck sourcecheck test test-tools check doctor smoke test-kernel

setup:
	$(PYTHON) -m venv .venv
	.venv/bin/python -m pip install --upgrade pip
	.venv/bin/python -m pip install -r requirements-dev.txt -r requirements-lint.txt

# Ruff 只做 py37 语法/未定义名；vermin 守 Python 2.7 语法兼容。
# 排除项对应 src/utils/py2_compat.py 的显式 fallback（typing/pathlib/enum/abc.ABC）。
py-check:
	$(RUFF) check .
	$(VERMIN) -t=2.7- --no-tips --exclude typing --exclude pathlib --exclude enum --exclude abc.ABC --violations src main.py

# basedpyright 需要 Python 3.10+；Kylin 3.7 不执行。配置见 pyproject.toml。
typecheck:
	basedpyright

lint: py-check
	$(PYTHON) -m compileall -q src main.py tools
	$(PYTHON) tools/factcheck/check.py
	$(PYTHON) tools/sourcecheck/check.py

factcheck:
	$(PYTHON) tools/factcheck/check.py

sourcecheck:
	$(PYTHON) tools/sourcecheck/check.py

test:
	$(PYTHON) -m pytest tests/ -q

test-tools:
	$(PYTHON) -m unittest discover -s tools/factcheck/tests -q
	$(PYTHON) -m unittest discover -s tools/sourcecheck/tests -q
	$(PYTHON) -m unittest discover -s tools/ops/tests -q

check: lint test test-tools

doctor:
	$(PYTHON) tools/ops/cli.py doctor

smoke:
	@test -n "$(MONITOR)" || (echo "usage: make smoke MONITOR=<name> [DURATION=5]" >&2; exit 2)
	$(PYTHON) tools/ops/cli.py smoke --monitor $(MONITOR) --seconds $(DURATION)

test-kernel: doctor
	@if [ -n "$(MONITOR)" ]; then \
		$(PYTHON) tools/ops/cli.py smoke --monitor $(MONITOR) --seconds $(DURATION); \
	fi
