"""Explain stage (owner: Samay; minimal reference renderer so the pipeline is auditable end-to-end)."""
from __future__ import annotations
import json
import time


def render_json(case) -> str:
    return json.dumps(case.to_dict(), indent=2, default=str)


def render_markdown(case) -> str:
    e = case.email
    L = [f"# Case {case.case_id}", "",
         f"**Final verdict: {case.final_verdict.upper()}**  (confidence {case.final_confidence:.2f})", "",
         "## Message", f"- From: {e.from_display} <{e.from_addr}>", f"- Subject: {e.subject}",
         f"- SPF/DKIM/DMARC: {e.spf}/{e.dkim}/{e.dmarc}" if e.has_headers else "- Headers: not available (body-only input)",
         f"- Links: {', '.join(sorted({l.host for l in e.links})[:6]) or 'none'}", ""]
    for name, st in case.stages.items():
        L += [f"## Stage: {name}", f"- verdict: {st.verdict}  score: {st.score}"]
        if st.data:
            L.append(f"- details: {json.dumps(st.data, default=str)}")
        if st.error:
            L.append(f"- error: {st.error}")
        if st.evidence:
            L += ["", "| id | source | signal | weight | finding |", "|---|---|---|---|---|"]
            for ev in st.evidence:
                L.append(f"| {ev.id} | {ev.source} | {ev.signal} | {ev.weight:+.2f} | {ev.description if ev.available else '(not available) ' + ev.description} |")
        if st.transcript:
            L += ["", "**Transcript**"]
            for t in st.transcript:
                cites = f" cites {t.get('cited')}" if t.get("cited") else ""
                L.append(f"- *{t.get('role')}* ({t.get('source', '')}){cites}: {t.get('text')}")
        L.append("")
    L += ["## Timeline"] + [f"- {t}" for t in case.timeline]
    return "\n".join(L)
