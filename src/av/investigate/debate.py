"""Investigate stage: collect OSINT evidence -> prosecution/defense debate -> judge verdict."""
from __future__ import annotations
from ..llm import make_client
from ..schemas import StageResult
from .agents import run_side, run_judge
from .evidence import collect_evidence, risk_score
from .tools.base import ToolContext


class DebateInvestigator:
    stage = "investigate"

    def __init__(self, llm=None, ctx: ToolContext | None = None, rounds: int = 1, disabled_tools: set | None = None):
        self.llm, self.ctx, self.rounds, self.disabled = llm or make_client(), ctx or ToolContext(), rounds, disabled_tools

    def investigate(self, parsed, detect_score=None) -> StageResult:
        evidence = collect_evidence(parsed, self.ctx, self.disabled)
        turns = []
        for _ in range(self.rounds):
            turns.append(run_side("prosecution", self.llm, parsed, evidence, detect_score, turns))
            turns.append(run_side("defense", self.llm, parsed, evidence, detect_score, turns))
        judge = run_judge(self.llm, parsed, evidence, detect_score, turns)
        turns.append(judge)
        return StageResult(
            stage=self.stage, verdict=judge["verdict"], score=round(risk_score(evidence), 4), evidence=evidence, transcript=turns,
            data={"confidence": judge["confidence"], "judge_source": judge["source"], "rule_verdict": judge["rule_verdict"],
                  "llm": getattr(self.llm, "name", "offline"), "online_tools": self.ctx.online})
