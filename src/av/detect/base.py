"""Detect stage interface (owner: Hritvi). Any model that implements `predict_proba_text` can be dropped in."""
from __future__ import annotations
import re
from typing import Protocol, Sequence


class Detector(Protocol):
    name: str
    def predict_proba(self, texts: Sequence[str]) -> list: ...      # P(phishing) per text


_year = re.compile(r"\b(19|20)\d{2}\b")
_url = re.compile(r"https?://\S+")
_mail = re.compile(r"\S+@\S+")


def mask_text(t: str) -> str:
    """Same masking as the data pipeline: removes era/identity shortcuts (years, URLs, addresses)."""
    return _year.sub(" <YEAR> ", _mail.sub(" <EMAIL> ", _url.sub(" <URL> ", t or "")))
