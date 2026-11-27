"""Shared data contracts between the four stages. Every stage reads a CaseFile and writes a StageResult.

This file IS the interface agreement between team members:
  Detect   (Hritvi)   : ParsedEmail -> DetectResult           (stored as StageResult 'detect')
  Investigate (Mrinmayee): ParsedEmail + evidence -> StageResult 'investigate'
  Unmask   (Samay)    : CaseFile -> StageResult 'unmask'
  Explain  (Samay)    : CaseFile -> report (markdown / JSON)
"""
from __future__ import annotations
import time
import uuid
from dataclasses import dataclass, field, asdict
from typing import Any, Optional

PHISHING, LEGITIMATE, UNCERTAIN = "phishing", "legitimate", "uncertain"


@dataclass
class Link:
    text: str
    href: str
    host: str


@dataclass
class ParsedEmail:
    subject: str = ""
    from_display: str = ""
    from_addr: str = ""
    from_domain: str = ""
    return_path: str = ""
    return_path_domain: str = ""
    reply_to: str = ""
    reply_to_domain: str = ""
    to_addr: str = ""
    to_domain: str = ""
    date: str = ""
    message_id: str = ""
    spf: str = "unknown"          # pass | fail | softfail | neutral | none (checked, no result) | unknown (never recorded)
    dkim: str = "unknown"
    dmarc: str = "unknown"
    dkim_domains: list = field(default_factory=list)
    dmarc_policy: str = ""
    links: list = field(default_factory=list)          # list[Link]
    text: str = ""
    attachments: list = field(default_factory=list)    # file names
    has_headers: bool = True      # False for body-only corpora (e.g. PhishFuzzer): header tools then abstain


@dataclass
class Evidence:
    id: str
    source: str            # headers | lexical | dns | whois | intel
    signal: str
    value: Any
    weight: float          # >0 suspicious, <0 reassuring (heuristic prior, tunable in knowledge.py)
    description: str
    available: bool = True  # False = tool could not run (offline / no API key): never counted as evidence


@dataclass
class StageResult:
    stage: str
    verdict: Optional[str] = None
    score: Optional[float] = None
    evidence: list = field(default_factory=list)       # list[Evidence]
    data: dict = field(default_factory=dict)
    transcript: list = field(default_factory=list)     # debate turns / chat turns
    error: Optional[str] = None


@dataclass
class CaseFile:
    email: ParsedEmail
    case_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    created: float = field(default_factory=time.time)
    stages: dict = field(default_factory=dict)          # stage name -> StageResult
    final_verdict: str = UNCERTAIN
    final_confidence: float = 0.0
    timeline: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)
