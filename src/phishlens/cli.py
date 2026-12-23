import argparse
import json
import sys
from pathlib import Path
from . import __version__
from .analyzer import analyze

def main(argv=None):
    parser = argparse.ArgumentParser(prog="phishlens", description="Offline email security triage")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)
    cmd = sub.add_parser("analyze", help="Inspect an .eml file locally")
    cmd.add_argument("email", type=Path)
    cmd.add_argument("--json", type=Path, metavar="FILE", help="Write a JSON report")
    args = parser.parse_args(argv)
    try:
        if args.json and args.json.resolve() == args.email.resolve():
            raise ValueError("report path must differ from input email")
        report = analyze(args.email)
        if args.json:
            args.json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"Risk: {report['risk'].upper()} ({report['risk_score']}/100) | URL count: {len(report['urls'])}")
        for finding in report["findings"]:
            print(f"+{finding['weight']:2} {finding['code']}: {finding['detail']}")
        print(report["authentication_note"])
        print(report["note"])
        return 0
    except (OSError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2
