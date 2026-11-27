"""Red-team harness (owner: team). Evaluation only: it measures how the pipeline behaves on adversarial samples that the team
supplies/curates. It deliberately does NOT generate evasion content."""
from __future__ import annotations
from ..schemas import PHISHING


def evaluate_robustness(pipeline, groups: dict) -> dict:
    """groups: {'name': [ParsedEmail, ...]} of KNOWN-phishing samples (e.g. paraphrased, translated, header-stripped variants).
    Returns per-group detection rate at the Detect stage and at the final (post-Investigate) verdict."""
    out = {}
    for name, samples in groups.items():
        det = fin = 0
        for p in samples:
            case = pipeline.analyze(p)
            d = case.stages.get("detect")
            det += int(bool(d and d.verdict == PHISHING))
            fin += int(case.final_verdict == PHISHING)
        n = max(len(samples), 1)
        out[name] = {"n": len(samples), "detect_rate": round(det / n, 3), "final_rate": round(fin / n, 3)}
    return out
