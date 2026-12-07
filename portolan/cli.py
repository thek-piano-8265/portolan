"""portolan command line.

  portolan scan <src>       find what will break when <src> is built for QNX 8.0
  portolan init-port <src>  write a qnx-ports style build directory + porting plan
  portolan rules            list the rule set
"""
from __future__ import annotations

import argparse
import os
import sys

from . import __version__, kb, report
from .genport import generate
from .project import scan


def _scan(args):
    res = scan(args.path, exclude=args.exclude, min_severity=args.min_severity)
    target = args.sdp or (os.environ.get("QNX_TARGET") if args.sdp_env else None)
    if target:
        from .sdp import SDP
        SDP(target).apply(res.findings)
    return res


def main(argv=None):
    ap = argparse.ArgumentParser(prog="portolan", description="QNX 8.0 porting scanner and build-file generator")
    ap.add_argument("--version", action="version", version=f"portolan {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p):
        p.add_argument("path")
        p.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="skip paths (repeatable)")
        p.add_argument("--min-severity", choices=[kb.ERROR, kb.WARN, kb.INFO], default=kb.INFO)
        p.add_argument("--sdp", metavar="QNX_TARGET", help="verify findings against an installed SDP 8.0 target dir")
        p.add_argument("--sdp-env", action="store_true", help="use $QNX_TARGET from qnxsdp-env.sh")

    p = sub.add_parser("scan", help="scan a source tree")
    common(p)
    p.add_argument("--format", choices=["text", "md", "json", "sarif"], default="text")
    p.add_argument("-o", "--output")
    p.add_argument("--color", choices=["auto", "always", "never"], default="auto")
    p.add_argument("--no-fail", action="store_true", help="exit 0 even when errors are found")

    p = sub.add_parser("init-port", help="generate qnx-ports style build files + PORTING_PLAN.md")
    common(p)
    p.add_argument("--name")
    p.add_argument("--out", help="output directory (default ./qnx-port-<name>)")
    p.add_argument("--upstream", default="<upstream-url>")

    p = sub.add_parser("rules", help="list rules")

    args = ap.parse_args(argv)
    if args.cmd == "rules":
        print(report.rules_table())
        return 0

    res = _scan(args)
    if args.cmd == "scan":
        if args.format == "text":
            color = {"auto": None, "always": True, "never": False}[args.color]
            out = report.text(res, color=color)
        else:
            out = {"md": report.markdown, "json": report.as_json, "sarif": report.sarif}[args.format](res)
        if args.output:
            with open(args.output, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(out + "\n")
            print(f"wrote {args.output}")
        else:
            sys.stdout.write(out + "\n")
        return 1 if res.counts().get(kb.ERROR) and not args.no_fail else 0

    name = args.name or os.path.basename(os.path.abspath(args.path))
    out = args.out or f"qnx-port-{name}"
    used = {f.rule for f in res.findings}
    libs = [l for l, rid in (("socket", "QNX-B205"), ("fsnotify", "QNX-B206")) if rid in used]
    written = generate(out, name, res.build_system, upstream=args.upstream,
                       plan_md=report.markdown(res, title=name), extra_libs=libs)
    print(report.text(res, color=False, limit=12))
    print(f"\nwrote {len(written)} files to {out}/: " + ", ".join(written))
    return 0


if __name__ == "__main__":
    sys.exit(main())
