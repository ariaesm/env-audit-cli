"""Command-line entry point for env-audit."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from env_audit.scanner import run_audit


def main() -> None:
    parser = argparse.ArgumentParser(description="Audit .env drift and secret leaks.")
    parser.add_argument("path", nargs="?", default=".", help="Project root directory")
    parser.add_argument("--env", default=".env", help="Env file name (default: .env)")
    parser.add_argument("--example", default=".env.example", help="Example env file (default: .env.example)")
    parser.add_argument("--json", action="store_true", help="Output JSON report")
    parser.add_argument("--strict", action="store_true", help="Exit 1 on any issue")
    args = parser.parse_args()

    report = run_audit(Path(args.path), args.env, args.example)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"ENV keys: {report['env_count']} | Example keys: {report['example_count']} | Code refs: {report['code_ref_count']}")
        print(f"Missing in {args.env}: {report['missing_in_env'] or 'None'}")
        print(f"Undocumented in {args.example}: {report['undocumented_in_example'] or 'None'}")
        print(f"Potential secret leaks: {len(report['secret_leaks'])}")

    has_issues = bool(report["missing_in_env"] or report["secret_leaks"])
    sys.exit(1 if (args.strict and has_issues) else 0)


if __name__ == "__main__":
    main()
