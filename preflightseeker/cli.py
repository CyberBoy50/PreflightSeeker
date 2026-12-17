import argparse
import sys
from . import __version__
from .rules import RULES
from .scanner import scan, redact, report

def _read(path):
    if path in (None, "-"):
        return sys.stdin.read()
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()

def main(argv=None):
    p = argparse.ArgumentParser(prog="preflightseeker",
        description="Check a prompt/file for secrets before sending it to any AI tool.")
    p.add_argument("--version", action="version", version=f"PreflightSeeker {__version__}")
    sub = p.add_subparsers(dest="cmd")

    s = sub.add_parser("scan", help="report secrets in a file (or stdin with -)")
    s.add_argument("file", nargs="?", default="-")

    c = sub.add_parser("check", help="exit 2 if secrets found (for scripts/CI), else 0")
    c.add_argument("file", nargs="?", default="-")

    r = sub.add_parser("redact", help="print the text with secrets replaced by [REDACTED:PF-xxx]")
    r.add_argument("file", nargs="?", default="-")
    r.add_argument("-o", "--output", help="write redacted text to this file instead of stdout")

    sub.add_parser("rules", help="list all numbered rules")

    x = sub.add_parser("proxy", help="localhost proxy that redacts/blocks before forwarding")
    x.add_argument("--upstream", required=True, help="e.g. https://api.openai.com")
    x.add_argument("--host", default="127.0.0.1")
    x.add_argument("--port", type=int, default=8787)
    x.add_argument("--mode", choices=["redact", "block"], default="redact")

    args = p.parse_args(argv)
    if args.cmd is None:
        p.print_help()
        return 0
    if args.cmd == "rules":
        for rule in RULES:
            print(f"{rule.id}  {rule.name}  [{rule.severity}]")
            print(f"        {rule.evidence}")
        return 0
    if args.cmd == "proxy":
        from .proxy import serve
        return serve(args.upstream, args.host, args.port, args.mode)

    text = _read(args.file)
    findings = scan(text)
    if args.cmd == "scan":
        print(report(findings))
        return 2 if findings else 0
    if args.cmd == "check":
        print(report(findings))
        return 2 if findings else 0
    if args.cmd == "redact":
        cleaned = redact(text, findings)
        if args.output:
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(cleaned)
            print(f"Wrote redacted copy to {args.output} ({len(findings)} item(s) redacted).")
        else:
            sys.stdout.write(cleaned)
            if not cleaned.endswith("\n"):
                sys.stdout.write("\n")
        return 0
    return 0

if __name__ == "__main__":
    sys.exit(main())
