# Raqib - personal data discovery and compliance scanner
# Copyright (c) 2026 Riyadh Alotaibi (https://github.com/RiyadhAlotaibi)
# Licensed under the MIT License. See LICENSE in the project root.

"""Command line: scan, demo, mask, serve."""

from __future__ import annotations

import argparse
import json
import os
import sys

from raqib import __version__

SEV_ORDER = ["low", "medium", "high", "critical"]
_COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
G, T, Y, R, D, B, X = (("\033[92m", "\033[36m", "\033[93m", "\033[91m", "\033[2m", "\033[1m", "\033[0m")
                       if _COLOR else ("",) * 7)
SEV_COLOR = {"critical": R, "high": Y, "medium": T, "low": D}


def print_summary(result: dict) -> None:
    s, a = result["summary"], result["assessment"]
    print(f"\n{B}{G}RAQIB{X} {D}v{result['version']}, {result['duration_ms']} ms{X}")
    for src in result["sources"]:
        status = f"{R}{src['error']}{X}" if src["error"] else f"{src['datasets']} datasets"
        print(f"  {D}source{X} {src['name']}  {status}")
    print(f"\n  Score {B}{a['score']}/100{X}  grade {B}{a['grade']}{X}")
    print(f"  {s['pii_columns']} personal data columns in {s['pii_datasets']} of {s['datasets']} datasets, "
          f"about {s['records_with_pii']:,} records\n")
    for key, inv in result["inventory"].items():
        cols = f"{inv['columns']} column{'s' if inv['columns'] != 1 else ''}"
        print(f"  {inv['label']:<28} {cols:>11}  {inv['records']:>8,} records")
    print()
    for fw, v in a["frameworks"].items():
        print(f"  {fw:<8} {v['coverage']:>3}% of automated controls pass  ({v['fail']} failing, {v['manual']} manual)")
    print()
    for f in result["findings"]:
        c = SEV_COLOR[f["severity"]]
        print(f"  {c}{f['severity'].upper():<8}{X} {B}{f['title']}{X}  {D}{', '.join(f['controls'])}{X}")
        for e in f["evidence"][:3]:
            print(f"           {D}{e}{X}")
        print(f"           {G}fix:{X} {f['fix']}")
    if not result["findings"]:
        print(f"  {G}No findings.{X}")
    print()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="raqib", description="Find personal data and measure PDPL / NCA ECC / PCI DSS compliance.")
    parser.add_argument("--version", action="version",
                        version=f"raqib {__version__} (c) 2026 Riyadh Alotaibi, MIT License")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_scan = sub.add_parser("scan", help="scan databases, SQLite files, exports and log folders")
    p_scan.add_argument("targets", nargs="+", help="database URL, .db file, data file or folder")
    p_scan.add_argument("--sample", type=int, default=500, help="rows sampled per table (default 500)")
    p_scan.add_argument("--retention-years", type=int, default=5)
    p_scan.add_argument("--json", metavar="FILE", help="write the full result as JSON ('-' for stdout)")
    p_scan.add_argument("--html", metavar="FILE", help="write a standalone HTML report")
    p_scan.add_argument("--fail-on", choices=SEV_ORDER, help="exit with code 2 if a finding at this severity or above exists (for CI)")

    p_demo = sub.add_parser("demo", help="create fake demo data for a fictional company and scan it")
    p_demo.add_argument("--out", default="raqib-demo")
    p_demo.add_argument("--html", metavar="FILE")

    p_mask = sub.add_parser("mask", help="write a masked copy of a SQLite database for dev and testing")
    p_mask.add_argument("source")
    p_mask.add_argument("output")
    p_mask.add_argument("--secret", help="masking key; the same key gives the same fake values (default: random)")

    p_serve = sub.add_parser("serve", help="start the dashboard")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8000)

    args = parser.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):  # Arabic text must print on any console code page
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")

    if args.cmd in {"scan", "demo"}:
        from raqib.report import write_html
        from raqib.scanner import scan

        if args.cmd == "demo":
            from raqib.demo import build_demo
            paths = build_demo(args.out)
            targets = [str(paths["database"]), str(paths["files"])]
            print(f"{D}Demo data for a fictional company written to {args.out}/ (all values are fake){X}")
            result = scan(targets)
        else:
            result = scan(args.targets, args.sample, args.retention_years)
        if getattr(args, "json", None) == "-":
            print(json.dumps(result, indent=2, ensure_ascii=False))
        else:
            print_summary(result)
            if getattr(args, "json", None):
                with open(args.json, "w", encoding="utf-8") as fh:
                    json.dump(result, fh, indent=2, ensure_ascii=False)
                print(f"  JSON written to {args.json}")
        if args.html:
            write_html(result, args.html)
            print(f"  HTML report written to {args.html}")
        if getattr(args, "fail_on", None):
            limit = SEV_ORDER.index(args.fail_on)
            if any(SEV_ORDER.index(f["severity"]) >= limit for f in result["findings"]):
                return 2
        return 0

    if args.cmd == "mask":
        from raqib.mask import mask_sqlite
        out = mask_sqlite(args.source, args.output, args.secret)
        print(f"Masked {out['columns']} columns into {out['output']}")
        for table, cols in out["masked"].items():
            print(f"  {table}: {', '.join(cols)}")
        return 0

    if args.cmd == "serve":
        import uvicorn
        if args.host not in {"127.0.0.1", "localhost", "::1"}:
            print(f"{Y}Warning: the dashboard is reachable from other machines. Scans still need RAQIB_ALLOW_REMOTE=1.{X}")
        print(f"Raqib dashboard on http://{args.host}:{args.port}")
        uvicorn.run("raqib.api:app", host=args.host, port=args.port, log_level="warning")
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
