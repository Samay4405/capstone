"""python -m av.cli analyze message.eml [--llm groq] [--online] [--blocklist file.txt] [--json]
   python -m av.cli analyze-mbox file.mbox [--limit N]"""
from __future__ import annotations
import argparse
import mailbox
from email import policy
from .explain.trail import render_json, render_markdown
from .investigate.debate import DebateInvestigator
from .investigate.extract import parse_bytes, parse_message
from .investigate.tools.base import ToolContext
from .llm import make_client
from .pipeline import Pipeline


def build_ctx(online: bool, blocklist: str | None) -> ToolContext:
    ctx = ToolContext(online=online)
    if blocklist:
        ctx.blocklist = {l.strip().lower().replace("http://", "").replace("https://", "").split("/")[0]
                         for l in open(blocklist, encoding="utf-8", errors="ignore") if l.strip() and not l.startswith("#")}
    if online:
        from .investigate.tools.online_tools import DnsPythonResolver, PythonWhois, VirusTotalIntel, UrlhausIntel
        ctx.resolver, ctx.whois, ctx.intel = DnsPythonResolver(), PythonWhois(), [VirusTotalIntel(), UrlhausIntel()]
    return ctx


def main(argv=None):
    ap = argparse.ArgumentParser(prog="av")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("analyze", "analyze-mbox"):
        s = sub.add_parser(name)
        s.add_argument("path")
        s.add_argument("--llm", default=None)
        s.add_argument("--online", action="store_true")
        s.add_argument("--blocklist")
        s.add_argument("--detector", help="path to a saved TfidfDetector (.joblib)")
        s.add_argument("--json", action="store_true")
        s.add_argument("--limit", type=int, default=5)
    a = ap.parse_args(argv)
    det = None
    if a.detector:
        from .detect.tfidf import TfidfDetector
        det = TfidfDetector.load(a.detector)
    pipe = Pipeline(det, DebateInvestigator(make_client(a.llm), build_ctx(a.online, a.blocklist)))
    if a.cmd == "analyze":
        case = pipe.analyze(parse_bytes(open(a.path, "rb").read()))
        print(render_json(case) if a.json else render_markdown(case))
    else:
        for i, msg in enumerate(mailbox.mbox(a.path, factory=lambda f: __import__("email").message_from_binary_file(f, policy=policy.default))):
            if i >= a.limit:
                break
            case = pipe.analyze(parse_message(msg))
            print(f"{i}: {case.final_verdict:10s} conf={case.final_confidence:.2f} | {case.email.from_display[:30]!r} | {case.email.subject[:60]!r}")


if __name__ == "__main__":
    main()
