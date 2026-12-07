"""Command-line reports. Escape untrusted paths even in human-readable output."""

import argparse
import json
import sys
import zipfile

from .audit import Limits, audit


def _nonnegative(value):
    try:
        number = int(value)
        if number < 0:
            raise ValueError
        return number
    except ValueError:
        raise argparse.ArgumentTypeError("expected a nonnegative integer") from None


def main(argv=None):
    parser = argparse.ArgumentParser(description="Inspect ZIP path metadata without extracting files.")
    parser.add_argument("archive", help="ZIP archive path")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    defaults = Limits()
    for option in ("max_members", "max_member_bytes", "max_total_bytes",
                   "max_path_bytes", "max_component_bytes", "max_depth"):
        parser.add_argument("--" + option.replace("_", "-"), type=_nonnegative, default=getattr(defaults, option))
    parser.add_argument("--max-ratio", type=float, default=defaults.max_ratio)
    args = parser.parse_args(argv)
    try:
        limits = Limits(max_members=args.max_members, max_member_bytes=args.max_member_bytes,
                        max_total_bytes=args.max_total_bytes, max_ratio=args.max_ratio,
                        max_path_bytes=args.max_path_bytes,
                        max_component_bytes=args.max_component_bytes, max_depth=args.max_depth)
    except ValueError as error:
        parser.error(str(error))
    try:
        report = audit(args.archive, limits)
    except (OSError, zipfile.BadZipFile, zipfile.LargeZipFile, UnicodeError, ValueError, NotImplementedError) as error:
        if args.format == "json":
            print(json.dumps({"schema_version": 1, "archive": args.archive, "status": "error", "error": str(error)}, sort_keys=True))
        else:
            print(f"ERROR {json.dumps(args.archive)}: {json.dumps(str(error))}", file=sys.stderr)
        return 2
    if args.format == "json":
        print(json.dumps(report, sort_keys=True, indent=2))
    else:
        summary = report["summary"]
        print(f"{report['status'].upper()} {json.dumps(report['archive'])}: "
              f"{summary['members']} members, {summary['declared_bytes']} declared bytes, "
              f"{summary['findings']} findings")
        for finding in report["findings"]:
            member = f"member {finding['member']} {json.dumps(finding['name'])}" if finding["member"] else "archive"
            related = f" (related member {finding['related_member']})" if "related_member" in finding else ""
            print(f"  {finding['code']}: {member}: {finding['message']}{related}")
    return 1 if report["findings"] else 0
