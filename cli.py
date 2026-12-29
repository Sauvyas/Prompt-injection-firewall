"""Command line: pifw demo | scan | pin | audit | serve"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import AuditLog, Detector, Firewall, Policy
from .audit import verify
from .pinning import check, pin


def _key() -> bytes | None:
    value = os.environ.get("PIFW_AUDIT_KEY")
    return value.encode() if value else None


def cmd_demo(_: argparse.Namespace) -> int:
    from .demo import main
    main()
    return 0


def cmd_scan(a: argparse.Namespace) -> int:
    text = sys.stdin.read() if a.file == "-" else Path(a.file).read_text(encoding="utf-8", errors="replace")
    det = Detector(use_classifier=a.classifier).scan(text)
    if a.json:
        print(json.dumps({"score": round(det.score, 3), "findings": [f.to_dict() for f in det.findings]},
                         indent=2, ensure_ascii=False))
    else:
        print(f"score {det.score:.2f}" + ("" if det.findings else "  (nothing found, which is not proof of safety)"))
        for f in det.findings:
            print(f"  {f.score:.2f}  {f.id:<28}{f.message}\n        [{f.view}] {f.evidence[:110]!r}")
    return 1 if det.score >= a.threshold else 0


def cmd_pin(a: argparse.Namespace) -> int:
    raw = json.loads(Path(a.tools).read_text(encoding="utf-8"))
    tools = raw["tools"] if isinstance(raw, dict) else raw
    report = check(tools, a.lock)
    for label in ("added", "changed", "removed"):
        for name in getattr(report, label):
            print(f"{label:<9}{name}")
    for name, hits in report.suspicious.items():
        print(f"SUSPECT  {name}: " + "; ".join(hits))
    if a.update:
        if report.suspicious and not a.force:
            print("Not pinned: a definition looks like an injection. Read it, then use --force if it is safe.")
            return 1
        pin(tools, a.lock)
        print(f"pinned {len(tools)} tools to {a.lock}")
        return 0
    print("ok" if report.ok else "Tool definitions do not match the lockfile.")
    return 0 if report.ok else 1


def cmd_audit(a: argparse.Namespace) -> int:
    ok, count, last = verify(a.log, _key())
    print(f"{'intact' if ok else 'BROKEN'}: {count} good records, last hash {last[:16]}...")
    return 0 if ok else 1


def cmd_serve(a: argparse.Namespace) -> int:
    from .gateway import make_server
    fw = Firewall(Policy.load(a.policy), audit=AuditLog(a.audit, _key()))
    server = make_server(fw, a.upstream, a.host, a.port)
    print(f"listening on http://{a.host}:{a.port}/v1/chat/completions -> {a.upstream}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="pifw", description="Prompt Injection Firewall")
    sub = ap.add_subparsers(required=True)

    sub.add_parser("demo", help="watch four attacks on a hijacked agent").set_defaults(run=cmd_demo)

    p = sub.add_parser("scan", help="scan a file, or - for stdin; exit code 1 if flagged")
    p.add_argument("file")
    p.add_argument("--json", action="store_true")
    p.add_argument("--classifier", action="store_true", help="also use the statistical model (more false alarms)")
    p.add_argument("--threshold", type=float, default=0.5)
    p.set_defaults(run=cmd_scan)

    p = sub.add_parser("pin", help="check MCP tool definitions against a lockfile")
    p.add_argument("tools", help="JSON from an MCP tools/list call")
    p.add_argument("--lock", default="tools.lock.json")
    p.add_argument("--update", action="store_true", help="accept the current definitions")
    p.add_argument("--force", action="store_true")
    p.set_defaults(run=cmd_pin)

    p = sub.add_parser("audit", help="verify an audit log (set PIFW_AUDIT_KEY if it is keyed)")
    p.add_argument("log")
    p.set_defaults(run=cmd_audit)

    p = sub.add_parser("serve", help="run the HTTP gateway")
    p.add_argument("--policy", required=True)
    p.add_argument("--upstream", required=True, help="base URL ending in /v1")
    p.add_argument("--audit", default="audit.jsonl")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8088)
    p.set_defaults(run=cmd_serve)

    a = ap.parse_args(argv)
    return a.run(a)


if __name__ == "__main__":
    sys.exit(main())
