#!/usr/bin/env python3
"""监控器契约与仓库事实的一致性检查。

唯一事实表是 docs/contracts/monitors.md；本脚本只读仓库文件，不联网、不导入
bcc、不执行监控器。任何注册名、C 文件、map、配置节、测试文件、analyzer 支持
或文档计数与契约不一致，都以非零退出。
"""

import argparse
import json
import re
import sys
from pathlib import Path

CONTRACT_PATH = "docs/contracts/monitors.md"
REGISTRY_GLOB = "src/monitors/*.py"
C_GLOB = "src/ebpf/*.c"
CONFIG_PATH = "config/monitor_config.yaml"
ANALYZER_PATH = "analysis/analyzer.py"
DOC_COUNT_FILES = (
    "README.md",
    "docs/ROADMAP.md",
    "docs/ARCHITECTURE.md",
    "docs/USER_GUIDE.md",
    "docs/design/trading-server-stability-and-process-targeting.md",
)
FACTS_PATH = "docs/FACTS.md"
FACT_ROWS = (
    "runtime-python",
    "analysis-python",
    "bcc",
    "kernel",
    "PyYAML",
    "psutil",
    "pytest",
    "pandas",
    "numpy",
    "matplotlib",
    "seaborn",
    "ruff",
    "vermin",
)
REQUIRED_PACKAGES = {
    "requirements.txt": ("PyYAML", "psutil"),
    "requirements-dev.txt": ("PyYAML", "psutil", "pytest"),
    "requirements-lint.txt": ("ruff", "vermin"),
    "analysis/requirements.txt": ("pandas", "numpy", "matplotlib", "seaborn"),
}
HEADER = (
    "monitor",
    "status",
    "mode",
    "c_file",
    "maps",
    "config",
    "test_file",
    "analyzer",
    "notes",
)
VALID_STATUS = {"active", "experimental"}
VALID_MODE = {"statistical", "event"}


def _read(root, relative):
    path = root / relative
    try:
        return path.read_text(encoding="utf-8")
    except OSError:
        return None


def _cells(line):
    text = line.strip()
    if not text.startswith("|") or not text.endswith("|"):
        return []
    return [cell.strip() for cell in text[1:-1].split("|")]


def _is_separator(cells):
    return bool(cells) and all(re.fullmatch(r":?-{3,}:?", cell) for cell in cells)


def parse_contract(root):
    text = _read(root, CONTRACT_PATH)
    if text is None:
        return [], ["{}: 缺少监控器契约".format(CONTRACT_PATH)]
    lines = text.splitlines()
    header_at = None
    for index, line in enumerate(lines):
        if _cells(line) == list(HEADER):
            header_at = index
            break
    if header_at is None:
        return [], ["{}: 表头必须是 {}".format(CONTRACT_PATH, " | ".join(HEADER))]
    rows = []
    problems = []
    for line in lines[header_at + 1:]:
        if not line.strip().startswith("|"):
            break
        cells = _cells(line)
        if _is_separator(cells):
            continue
        if len(cells) != len(HEADER):
            problems.append("{}: 列数不是 {}：{}".format(CONTRACT_PATH, len(HEADER), line.strip()))
            continue
        row = dict(zip(HEADER, cells))
        name = row["monitor"]
        if name in [item["monitor"] for item in rows]:
            problems.append("{}: 监控器 {} 重复".format(CONTRACT_PATH, name))
            continue
        if row["status"] not in VALID_STATUS:
            problems.append("{}: {} 的 status 非法：{}".format(CONTRACT_PATH, name, row["status"]))
        if row["mode"] not in VALID_MODE:
            problems.append("{}: {} 的 mode 非法：{}".format(CONTRACT_PATH, name, row["mode"]))
        if row["config"] not in ("yes", "missing"):
            problems.append("{}: {} 的 config 必须是 yes/missing".format(CONTRACT_PATH, name))
        if row["analyzer"] not in ("yes", "no"):
            problems.append("{}: {} 的 analyzer 必须是 yes/no".format(CONTRACT_PATH, name))
        rows.append(row)
    if not rows:
        problems.append("{}: 契约表没有数据行".format(CONTRACT_PATH))
    return rows, problems


def parse_registry(root):
    monitors = {}
    problems = []
    for path in sorted((root / "src/monitors").glob("*.py")):
        text = path.read_text(encoding="utf-8")
        names = re.findall(r'@register_monitor\("([^"]+)"\)', text)
        for name in names:
            if name in monitors:
                problems.append("src/monitors: 注册名 {} 重复（{} 与 {}）".format(
                    name, monitors[name]["module"], path.stem))
                continue
            maps = set()
            for block in re.findall(r"STATS_TABLES\s*=\s*\[(.*?)\]", text, re.S):
                for match in re.finditer(r'\(\s*["\']([a-z0-9_]+)["\']\s*,', block):
                    maps.add(match.group(1))
            for match in re.finditer(
                    r'tables\.append\(\s*\(\s*["\']([a-z0-9_]+)["\']\s*,', text):
                maps.add(match.group(1))
            event = "MonitorMode.EVENT" in text
            if not maps and not event:
                maps.add("{}_stats".format(name))
            monitors[name] = {
                "module": path.stem,
                "maps": maps,
                "event": event,
            }
    return monitors, problems


def parse_c_maps(root):
    maps = {}
    for path in sorted((root / "src/ebpf").glob("*.c")):
        text = path.read_text(encoding="utf-8")
        found = set(re.findall(
            r"BPF_(?:HASH|ARRAY|PERCPU_ARRAY|PERCPU_HASH|HISTOGRAM|PERF_OUTPUT|STACK_TRACE)\(\s*([a-zA-Z0-9_]+)",
            text,
        ))
        # BCC 0.15 declares per-CPU hashes via BPF_TABLE(type, key, leaf, name, size).
        found.update(re.findall(
            r'\bBPF_TABLE\(\s*"percpu_hash"\s*,[^,()]+,[^,()]+,\s*([a-zA-Z0-9_]+)\s*,',
            text,
        ))
        maps[path.name] = found
    return maps


def parse_config_sections(root):
    text = _read(root, CONFIG_PATH)
    if text is None:
        return set()
    lines = text.splitlines()
    try:
        start = lines.index("monitors:")
    except ValueError:
        return set()
    sections = set()
    for line in lines[start + 1:]:
        if not line.strip():
            continue
        if not line.startswith(" "):
            break
        match = re.match(r"^  ([a-z0-9_]+):\s*$", line)
        if match:
            sections.add(match.group(1))
    return sections


def parse_analyzer_types(root):
    text = _read(root, ANALYZER_PATH)
    if text is None:
        return set()
    match = re.search(r"monitor_types\s*=\s*\[(.*?)\]", text, re.S)
    if not match:
        return set()
    found = set(re.findall(r'"([a-z0-9_]+)"', match.group(1)))
    found.update(re.findall(r"'([a-z0-9_]+)'", match.group(1)))
    return found


def _map_set(value):
    if not value or value == "-":
        return set()
    return set(part.strip() for part in value.split(",") if part.strip())


def check_dependencies(root):
    """FACTS 表与声明文件的最低一致性；不联网、不探测宿主。"""
    problems = []
    facts = _read(root, FACTS_PATH)
    if facts is None:
        return ["{}: 缺少环境事实入口".format(FACTS_PATH)]
    for name in FACT_ROWS:
        if not re.search(r"^\|\s*{}\s*\|".format(re.escape(name)), facts, re.M):
            problems.append("{}: 缺少组件行 {}".format(FACTS_PATH, name))
    for relative, packages in REQUIRED_PACKAGES.items():
        text = _read(root, relative)
        if text is None:
            problems.append("{}: 缺少依赖声明".format(relative))
            continue
        for package in packages:
            if not re.search(r"(?m)^\s*{}\b".format(re.escape(package)), text):
                problems.append("{}: 缺少 {}".format(relative, package))
    return problems


def check(root):
    rows, problems = parse_contract(root)
    registry, registry_problems = parse_registry(root)
    problems.extend(registry_problems)
    c_maps = parse_c_maps(root)
    config_sections = parse_config_sections(root)
    analyzer_types = parse_analyzer_types(root)
    contract_names = set(row["monitor"] for row in rows)
    active_count = sum(1 for row in rows if row["status"] == "active")

    for name in sorted(contract_names - set(registry)):
        problems.append("契约表有 {}，但代码未注册".format(name))
    for name in sorted(set(registry) - contract_names):
        problems.append("代码注册了 {}，但契约表没有".format(name))

    for row in rows:
        name = row["monitor"]
        info = registry.get(name)
        if info is None:
            continue
        expected_maps = _map_set(row["maps"])
        if info["maps"] != expected_maps:
            problems.append("{}: 契约 map {} 与代码 map {} 不一致".format(
                name, sorted(expected_maps), sorted(info["maps"])))
        if row["status"] == "active":
            if row["c_file"] == "-" or not (root / row["c_file"]).is_file():
                problems.append("{}: active 监控器缺少 C 文件 {}".format(name, row["c_file"]))
            if row["config"] != "yes" or name not in config_sections:
                problems.append("{}: active 监控器未接入配置节".format(name))
        elif row["c_file"] != "-" and not (root / row["c_file"]).is_file():
            problems.append("{}: 契约 C 文件不存在 {}".format(name, row["c_file"]))
        if row["status"] == "active" and row["config"] == "yes" and name not in config_sections:
            problems.append("{}: 契约标记已配置，但 YAML 无该节".format(name))
        if row["test_file"] != "-" and not (root / row["test_file"]).is_file():
            problems.append("{}: 契约测试文件不存在 {}".format(name, row["test_file"]))
        analyzer_expected = row["analyzer"] == "yes"
        if analyzer_expected != (name in analyzer_types):
            problems.append("{}: 契约 analyzer={} 与 analyzer.monitor_types 不一致".format(
                name, row["analyzer"]))
        c_file = row["c_file"]
        if c_file != "-":
            c_name = Path(c_file).name
            if c_name not in c_maps:
                problems.append("{}: C 文件 {} 不在 src/ebpf 扫描结果中".format(name, c_file))
            elif row["status"] == "active":
                missing = expected_maps - c_maps[c_name]
                if missing:
                    problems.append("{}: C 文件缺 map {}".format(name, sorted(missing)))

    if (root / FACTS_PATH).is_file():
        problems.extend(check_dependencies(root))

    pattern = re.compile(r"(\d+)\s*个\s*(?:active\s*)?监控器")
    for relative in DOC_COUNT_FILES:
        text = _read(root, relative)
        if text is None:
            problems.append("{}: 文档不存在".format(relative))
            continue
        for value in pattern.findall(text):
            if int(value) != active_count:
                problems.append("{}: 监控器计数 {} 与 active {} 不一致".format(
                    relative, value, active_count))

    return {
        "active": active_count,
        "experimental": len(rows) - active_count,
        "registered": len(registry),
        "problems": problems,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description="监控器契约事实检查")
    parser.add_argument("--root", default=str(Path(__file__).resolve().parents[2]))
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    result = check(Path(args.root))
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print("factcheck: active={} experimental={} registered={}".format(
            result["active"], result["experimental"], result["registered"]))
        for problem in result["problems"]:
            print("FAIL: {}".format(problem))
    return 1 if result["problems"] else 0


if __name__ == "__main__":
    sys.exit(main())
