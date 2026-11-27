"""Unmask stage interface (owner: Samay): sandboxed counter-agent that engages the suspected sender and estimates whether
the sender is an LLM bot (latency / coherence / personalization signals). Not implemented here: the contract is.

Contract: engage(case) -> StageResult(stage='unmask', verdict in {'bot','human','unknown'}, score in [0,1],
          evidence=[Evidence...], transcript=[{'role','text','latency_s'}...])
SAFETY: implementations must only talk to infrastructure the team controls (local mock phishing sandbox / scripted responders),
never to real attacker infrastructure."""
from __future__ import annotations
from typing import Protocol
from ..schemas import CaseFile, StageResult


class Unmasker(Protocol):
    def engage(self, case: CaseFile) -> StageResult: ...


class NotRunUnmasker:
    def engage(self, case: CaseFile) -> StageResult:
        return StageResult(stage="unmask", verdict="unknown", data={"status": "not_run", "reason": "no Unmask module configured"})
