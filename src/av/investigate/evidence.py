"""Run all tools, assign stable ids, score."""
from __future__ import annotations
import math
from ..knowledge import K, B, T_PHISH, T_LEGIT
from ..schemas import PHISHING, LEGITIMATE, UNCERTAIN
from .tools import header_tools, lexical_tools, online_tools
from .tools.base import ToolContext

TOOLS = (header_tools.run, lexical_tools.run, online_tools.run)


def collect_evidence(parsed, ctx: ToolContext | None = None, disabled: set | None = None) -> list:
    """`disabled` is a set of tool sources ('headers','lexical',...) for ablation studies."""
    ctx = ctx or ToolContext()
    out = []
    for tool in TOOLS:
        out.extend(tool(parsed, ctx))
    out = [e for e in out if not disabled or e.source not in disabled]
    for i, e in enumerate(out, 1):
        e.id = f"E{i:02d}"
    return out


def risk_score(evidence) -> float:
    s = sum(e.weight for e in evidence if e.available)
    return 1 / (1 + math.exp(-(K * s - B)))


def verdict_from_risk(r: float) -> str:
    return PHISHING if r >= T_PHISH else LEGITIMATE if r <= T_LEGIT else UNCERTAIN
