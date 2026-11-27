from av.detect.tfidf import TfidfDetector
from av.investigate.extract import parse_text, from_body_only
from av.pipeline import Pipeline
from av.redteam.harness import evaluate_robustness
from av.explain.trail import render_markdown, render_json
from tests import fixtures as F


class FakeDetector:
    name = "fake"
    def __init__(self, p): self.p = p
    def predict_proba(self, texts): return [self.p] * len(texts)


def test_end_to_end_phishing_triggers_unmask_stub():
    case = Pipeline(FakeDetector(0.95)).analyze(parse_text(F.PHISH_DOCUSIGN))
    assert case.final_verdict == "phishing" and case.stages["unmask"].data["status"] == "not_run"
    assert {"detect", "investigate", "unmask"} <= set(case.stages)


def test_legit_does_not_trigger_unmask():
    case = Pipeline(FakeDetector(0.1)).analyze(parse_text(F.LEGIT_NETFLIX))
    assert case.final_verdict == "legitimate" and "unmask" not in case.stages


def test_low_detector_score_skips_investigate_when_gated():
    case = Pipeline(FakeDetector(0.05), always_investigate=False).analyze(parse_text(F.PHISH_DOCUSIGN))
    assert "investigate" not in case.stages and case.final_verdict == "legitimate"


def test_body_only_input_still_runs():
    case = Pipeline().analyze(from_body_only("Click http://x.glitch.me/login to verify"))
    assert "investigate" in case.stages


def test_reports_render():
    case = Pipeline().analyze(parse_text(F.PHISH_STORAGE))
    assert "Final verdict" in render_markdown(case) and '"case_id"' in render_json(case)


def test_redteam_harness_counts():
    r = evaluate_robustness(Pipeline(FakeDetector(0.9)), {"g": [parse_text(F.PHISH_DOCUSIGN), parse_text(F.PHISH_FREEHOST)]})
    assert r["g"] == {"n": 2, "detect_rate": 1.0, "final_rate": 1.0}


def test_tfidf_detector_roundtrip(tmp_path):
    d = TfidfDetector().fit(["verify your account password now", "click to claim prize", "meeting notes attached", "lunch at noon tomorrow"] * 3, [1, 1, 0, 0] * 3)
    d.save(tmp_path / "m.joblib")
    d2 = TfidfDetector.load(tmp_path / "m.joblib")
    assert d2.predict_proba(["verify your password"])[0] > d2.predict_proba(["lunch notes tomorrow"])[0]


def test_authenticated_phishing_is_uncertain_and_escalates_to_unmask():
    """Attacker-owned domain passing SPF/DKIM/DMARC: header tools cannot condemn it, so it must not be auto-cleared."""
    case = Pipeline(FakeDetector(0.9)).analyze(parse_text(F.PHISH_STORAGE))
    assert case.final_verdict in ("phishing", "uncertain") and "unmask" in case.stages
