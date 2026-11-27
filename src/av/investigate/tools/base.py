"""Tool contract: a tool is a function (ParsedEmail, ToolContext) -> list[Evidence] (ids are assigned by the aggregator).
Offline tools use only the message. Online tools use injectable clients so they can be unit-tested without a network."""
from __future__ import annotations
from dataclasses import dataclass, field
from typing import Optional, Protocol
from ...schemas import Evidence
from ...knowledge import W


class Resolver(Protocol):
    def txt(self, name: str) -> Optional[list]: ...     # None = lookup failed, [] = no records
    def has_mx(self, name: str) -> Optional[bool]: ...


class WhoisClient(Protocol):
    def age_days(self, domain: str) -> Optional[int]: ...


class IntelClient(Protocol):
    def lookup(self, domain: str) -> list: ...           # list[Evidence-like dicts]


@dataclass
class ToolContext:
    online: bool = False
    resolver: Optional[Resolver] = None
    whois: Optional[WhoisClient] = None
    intel: list = field(default_factory=list)            # list[IntelClient]
    blocklist: set = field(default_factory=set)          # registered domains / hosts from OpenPhish, Phishing.Database, ...


def ev(source, signal, value, description, weight=None, available=True) -> Evidence:
    return Evidence(id="", source=source, signal=signal, value=value,
                    weight=W.get(signal, 0.0) if weight is None else weight, description=description, available=available)
