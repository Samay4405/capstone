import json
from av.investigate.debate import DebateInvestigator
from av.investigate.extract import parse_text
from av.llm import LLMUnavailable, OfflineClient
from tests import fixtures as F


class ScriptedLLM:
    name = "scripted"
    def __init__(self, replies): self.replies, self.i = replies, 0
    def complete(self, system, prompt, **kw):
        r = self.replies[min(self.i, len(self.replies) - 1)]; self.i += 1
        if isinstance(r, Exception): raise r
        return r


def test_offline_runs_and_is_deterministic():
    p = parse_text(F.PHISH_DOCUSIGN)
    a = DebateInvestigator(OfflineClient()).investigate(p); b = DebateInvestigator(OfflineClient()).investigate(p)
    assert a.verdict == b.verdict == "phishing" and [t["source"] for t in a.transcript] == ["rules"] * 3


def test_invalid_citations_are_dropped_and_logged():
    llm = ScriptedLLM([json.dumps({"argument": "bad", "cited_evidence": ["E01", "E99"]}),
                       json.dumps({"argument": "ok", "cited_evidence": ["E01"]}),
                       json.dumps({"verdict": "phishing", "confidence": 0.9, "cited_evidence": ["E01", "E77"], "rationale": "r"})])
    res = DebateInvestigator(llm).investigate(parse_text(F.PHISH_DOCUSIGN))
    pros = res.transcript[0]
    assert "E99" not in pros["cited"] and pros["invalid_citations"] == ["E99"]
    assert res.transcript[-1]["invalid_citations"] == ["E77"]


def test_judge_with_no_valid_citation_falls_back_to_rules():
    llm = ScriptedLLM(["{}", "{}", json.dumps({"verdict": "legitimate", "confidence": 0.99, "cited_evidence": ["E99"], "rationale": "x"})])
    res = DebateInvestigator(llm).investigate(parse_text(F.PHISH_DOCUSIGN))
    assert res.transcript[-1]["source"] == "rules" and res.verdict == "phishing"


def test_llm_errors_degrade_to_rules_not_crash():
    res = DebateInvestigator(ScriptedLLM([RuntimeError("429")])).investigate(parse_text(F.LEGIT_NETFLIX))
    assert res.verdict == "legitimate"


def test_garbage_llm_output_degrades():
    res = DebateInvestigator(ScriptedLLM(["I think it is phishing!"])).investigate(parse_text(F.PHISH_STORAGE))
    assert res.transcript[-1]["source"] == "rules"


def test_unavailable_evidence_is_never_cited():
    res = DebateInvestigator(OfflineClient()).investigate(parse_text(F.OLD_NO_AUTH))
    ids_ok = {e.id for e in res.evidence if e.available}
    assert all(set(t["cited"]) <= ids_ok for t in res.transcript)
