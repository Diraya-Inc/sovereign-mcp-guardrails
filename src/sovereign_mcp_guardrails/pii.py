"""Deterministic PII redaction for regulated enterprise AI pipelines."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any


def _luhn_valid(digits: str) -> bool:
    if not digits.isdigit():
        return False
    total = 0
    reverse = digits[::-1]
    for idx, ch in enumerate(reverse):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


@dataclass(frozen=True)
class RedactionResult:
    text: str
    counts: dict[str, int] = field(default_factory=dict)

    @property
    def total_redacted(self) -> int:
        return sum(self.counts.values())


class PiiRedactor:
    """Regex and checksum redactor for Canadian, GCC, and international PII.

    Runs strictly in-memory with zero external network calls so prompts and logs
    remain inside your private VPC or air-gapped on-premise environment.
    """

    _EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
    _IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")
    _CA_SIN_RE = re.compile(r"\b(\d{3})[-\s]?(\d{3})[-\s]?(\d{3})\b")
    _SA_ID_RE = re.compile(r"\b([12]\d{9})\b")
    _CARD_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
    _PHONE_RE = re.compile(r"(?<!\w)(?:\+?\d{1,3}[-\s.]?)?(?:\(\d{2,4}\)|\d{2,4})[-\s.]\d{3,4}[-\s.]\d{4}(?!\w)")

    def redact_text(self, text: str) -> RedactionResult:
        counts: dict[str, int] = {}
        out = text

        def _bump(label: str) -> str:
            counts[label] = counts.get(label, 0) + 1
            return f"[REDACTED_{label}]"

        out = self._EMAIL_RE.sub(lambda _: _bump("EMAIL"), out)
        out = self._IBAN_RE.sub(lambda _: _bump("IBAN"), out)

        def _sub_card(match: re.Match[str]) -> str:
            digits = re.sub(r"\D", "", match.group(0))
            if 13 <= len(digits) <= 19 and _luhn_valid(digits):
                return _bump("PAYMENT_CARD")
            return match.group(0)

        out = self._CARD_RE.sub(_sub_card, out)

        def _sub_sin(match: re.Match[str]) -> str:
            digits = "".join(match.groups())
            if _luhn_valid(digits):
                return _bump("CA_SIN")
            return match.group(0)

        out = self._CA_SIN_RE.sub(_sub_sin, out)
        out = self._SA_ID_RE.sub(lambda _: _bump("SA_NATIONAL_ID"), out)
        out = self._PHONE_RE.sub(lambda _: _bump("PHONE"), out)

        return RedactionResult(text=out, counts=counts)

    def redact_payload(self, value: Any) -> tuple[Any, dict[str, int]]:
        """Recursively redact strings inside dicts, lists, and tuples."""
        totals: dict[str, int] = {}

        def _walk(obj: Any) -> Any:
            if isinstance(obj, str):
                res = self.redact_text(obj)
                for k, v in res.counts.items():
                    totals[k] = totals.get(k, 0) + v
                return res.text
            if isinstance(obj, dict):
                return {k: _walk(v) for k, v in obj.items()}
            if isinstance(obj, list):
                return [_walk(v) for v in obj]
            if isinstance(obj, tuple):
                return tuple(_walk(v) for v in obj)
            return obj

        return _walk(value), totals
