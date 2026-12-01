#!/usr/bin/env python3
"""运维探针入口：doctor / smoke。"""

import argparse
import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tools.ops import doctor, smoke
from tools.ops.common import EXIT_USAGE, format_report, project_root


def _parser():
    parser = argparse.ArgumentParser(description="eBPF 监控运维探针")
    sub = parser.add_subparsers(dest="command")

    doctor_parser = sub.add_parser("doctor", help="只读环境预检")
    doctor_parser.add_argument("--root", default=str(project_root()))
    doctor_parser.add_argument("--config", default=None)
    doctor_parser.add_argument("--json", action="store_true")

    smoke_parser = sub.add_parser("smoke", help="单监控器加载/采集冒烟")
    smoke_parser.add_argument("--root", default=str(project_root()))
    smoke_parser.add_argument("--config", default=None)
    smoke_parser.add_argument("--monitor", required=True)
    smoke_parser.add_argument("--seconds", type=float, default=5.0)
    smoke_parser.add_argument("--json", action="store_true")
    smoke_parser.add_argument("--skip-preflight", action="store_true")
    return parser


def main(argv=None):
    parser = _parser()
    args = parser.parse_args(argv)
    if args.command == "doctor":
        report = doctor.run(root=args.root, config_path=args.config)
        return format_report(report, as_json=args.json)
    if args.command == "smoke":
        report = smoke.run(
            root=args.root,
            monitor=args.monitor,
            seconds=args.seconds,
            config_path=args.config,
            preflight=not args.skip_preflight,
        )
        return format_report(report, as_json=args.json)
    parser.print_usage(sys.stderr)
    return EXIT_USAGE


if __name__ == "__main__":
    sys.exit(main())
