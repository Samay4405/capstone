"""Prosecution / Defense / Judge agents.

Grounding rules (anti-hallucination):
  * agents may only cite evidence ids that exist in the case file; invalid citations are dropped and logged
  * a judge verdict that cites no valid evidence is replaced by the deterministic rule verdict
  * unavailable evidence (tool could not run) is shown to agents as 'not available', never as a finding
Every agent has a rule-based implementation, so the pipeline is reproducible with no API key.
"""
from __future__ import annotations
import json
import re
from ..llm import LLMUnavailable
from ..schemas import PHISHING, LEGITIMATE, UNCERTAIN
from .evidence import risk_score, verdict_from_risk

PROSECUTOR = ("You are the PROSECUTION in a phishing investigation. Argue, using ONLY the evidence table, that the email is "
              "phishing. Cite evidence ids. Do not invent facts. Reply as JSON: {\"argument\": str, \"cited_evidence\": [ids]}")
DEFENDER = ("You are the DEFENSE in a phishing investigation. Argue, using ONLY the evidence table, that the email may be "
            "legitimate, and point out weak or missing evidence. Cite evidence ids. Do not invent facts. "
            "Reply as JSON: {\"argument\": str, \"cited_evidence\": [ids]}")
JUDGE = ("You are the JUDGE. Weigh the prosecution and defense using ONLY the evidence table. Verdict must be one of "
         "phishing | legitimate | uncertain. Reply as JSON: {\"verdict\": str, \"confidence\": 0-1, \"cited_evidence\": [ids], \"rationale\": str}")


def brief(parsed, evidence, detect_score=None) -> str:
    rows = [f"{e.id} | {e.source} | {e.signal} | weight {e.weight:+.2f} | {e.description}" for e in evidence if e.available]
    miss = [f"{e.signal} ({e.source})" for e in evidence if not e.available]
    head = (f"From: {parsed.from_display} <{parsed.from_addr}>\nSubject: {parsed.subject}\n"
            f"Links: {[l.host for l in parsed.links][:6]}\nBody excerpt: {parsed.text[:300]}\n")
    if detect_score is not None:
        head += f"Content classifier phishing probability: {detect_score:.2f}\n"
    return head + "EVIDENCE:\n" + ("\n".join(rows) or "(none)") + ("\nNOT AVAILABLE: " + ", ".join(miss) if miss else "")


def _json(text: str):
    m = re.search(r"\{.*\}", text or "", re.S)
    if not m:
        return None
    try:
        return json.loads(m.group(0))
    except json.JSONDecodeError:
        return None


def _valid(ids, evidence):
    have = {e.id for e in evidence if e.available}
    good = [i for i in (ids or []) if i in have]
    return good, [i for i in (ids or []) if i not in have]


def _rule_side(role, evidence):
    pos = sorted([e for e in evidence if e.available and e.weight > 0], key=lambda e: -e.weight)[:3]
    neg = sorted([e for e in evidence if e.available and e.weight < 0], key=lambda e: e.weight)[:3]
    miss = [e.signal for e in evidence if not e.available]
    if role == "prosecution":
        txt = "Suspicious indicators: " + ("; ".join(f"{e.description} [{e.id}]" for e in pos) or "none found")
        return txt, [e.id for e in pos]
    txt = "Reassuring indicators: " + ("; ".join(f"{e.description} [{e.id}]" for e in neg) or "none found")
    if miss:
        txt += ". Missing evidence (could not be checked): " + ", ".join(miss)
    return txt, [e.id for e in neg]


def run_side(role, llm, parsed, evidence, detect_score, prior_turns):
    system = PROSECUTOR if role == "prosecution" else DEFENDER
    prompt = brief(parsed, evidence, detect_score)
    if prior_turns:
        prompt += "\nPRIOR ARGUMENTS:\n" + "\n".join(f"[{t['role']}] {t['text']}" for t in prior_turns)
    try:
        j = _json(llm.complete(system, prompt))
        if j and "argument" in j:
            good, bad = _valid(j.get("cited_evidence"), evidence)
            return {"role": role, "text": str(j["argument"]), "cited": good, "invalid_citations": bad, "source": llm.name}
    except LLMUnavailable:
        pass
    except Exception as e:                                   # network / parse errors: degrade, but say so
        txt, ids = _rule_side(role, evidence)
        return {"role": role, "text": txt, "cited": ids, "invalid_citations": [], "source": f"rules (llm error: {type(e).__name__})"}
    txt, ids = _rule_side(role, evidence)
    return {"role": role, "text": txt, "cited": ids, "invalid_citations": [], "source": "rules"}


def run_judge(llm, parsed, evidence, detect_score, turns):
    risk = risk_score(evidence)
    rule = {"verdict": verdict_from_risk(risk), "confidence": round(abs(risk - 0.5) * 2, 2)}
    prompt = brief(parsed, evidence, detect_score) + "\nDEBATE:\n" + "\n".join(f"[{t['role']}] {t['text']}" for t in turns)
    try:
        j = _json(llm.complete(JUDGE, prompt))
        if j and j.get("verdict") in (PHISHING, LEGITIMATE, UNCERTAIN):
            good, bad = _valid(j.get("cited_evidence"), evidence)
            if good:
                return {"role": "judge", "text": str(j.get("rationale", "")), "verdict": j["verdict"],
                        "confidence": float(j.get("confidence", rule["confidence"])), "cited": good,
                        "invalid_citations": bad, "rule_verdict": rule["verdict"], "source": llm.name}
    except LLMUnavailable:
        pass
    except Exception:
        pass
    pos = [e for e in evidence if e.available and e.weight > 0]
    neg = [e for e in evidence if e.available and e.weight < 0]
    text = (f"Weighted evidence risk = {risk:.2f} ({len(pos)} suspicious vs {len(neg)} reassuring indicators). "
            f"Verdict by rule: {rule['verdict']}.")
    return {"role": "judge", "text": text, "verdict": rule["verdict"], "confidence": rule["confidence"],
            "cited": [e.id for e in sorted(pos + neg, key=lambda e: -abs(e.weight))[:4]], "invalid_citations": [],
            "rule_verdict": rule["verdict"], "source": "rules"}
