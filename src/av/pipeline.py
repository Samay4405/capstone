"""Orchestrator: Detect -> Investigate -> Unmask -> Explain. Each stage is optional and swappable (see schemas.py)."""
from __future__ import annotations
import time
from .investigate.debate import DebateInvestigator
from .schemas import CaseFile, StageResult, PHISHING, LEGITIMATE, UNCERTAIN
from .unmask.base import NotRunUnmasker


class Pipeline:
    def __init__(self, detector=None, investigator=None, unmasker=None, flag_threshold=0.5, always_investigate=True):
        self.detector, self.investigator = detector, investigator or DebateInvestigator()
        self.unmasker, self.flag_threshold, self.always = unmasker or NotRunUnmasker(), flag_threshold, always_investigate

    def _log(self, case, msg):
        case.timeline.append(f"{time.strftime('%H:%M:%S')} {msg}")

    def analyze(self, parsed) -> CaseFile:
        case = CaseFile(email=parsed)
        score = None
        if self.detector is not None:
            text = f"{parsed.subject}\n{parsed.text}"
            score = float(self.detector.predict_proba([text])[0])
            v = PHISHING if score >= self.flag_threshold else LEGITIMATE
            case.stages["detect"] = StageResult("detect", v, round(score, 4), data={"model": self.detector.name})
            self._log(case, f"detect: {v} (p={score:.2f})")
        if self.always or score is None or score >= self.flag_threshold:
            res = self.investigator.investigate(parsed, score)
            case.stages["investigate"] = res
            self._log(case, f"investigate: {res.verdict} (risk={res.score}, judge={res.data.get('judge_source')})")
            case.final_verdict, case.final_confidence = res.verdict, float(res.data.get("confidence", 0.0))
            if res.verdict in (PHISHING, UNCERTAIN):
                u = self.unmasker.engage(case)
                case.stages["unmask"] = u
                self._log(case, f"unmask: {u.verdict}")
        else:
            case.final_verdict, case.final_confidence = LEGITIMATE, round(1 - score, 3)
            self._log(case, "investigate skipped: detector score below flag threshold")
        return case
