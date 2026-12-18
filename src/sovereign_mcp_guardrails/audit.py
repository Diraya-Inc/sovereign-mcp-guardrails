"""Tamper-evident SHA-256 hash-chained audit trail for AI agent actions."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


GENESIS_HASH = "0" * 64


@dataclass(frozen=True)
class AuditEvent:
    timestamp: str
    actor_id: str
    roles: list[str]
    jurisdiction: str
    tool_name: str
    action: str
    decision: str
    reason: str
    redacted_args: dict[str, Any]
    prev_hash: str
    event_hash: str


class AuditTrail:
    """Append-only JSONL audit log where each record hashes the previous record."""

    def __init__(self, log_path: str | Path | None = None) -> None:
        self.log_path = Path(log_path) if log_path else None
        self._events: list[AuditEvent] = []
        if self.log_path and self.log_path.exists():
            self._load_existing()

    def _load_existing(self) -> None:
        assert self.log_path is not None
        for line in self.log_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            data = json.loads(line)
            self._events.append(AuditEvent(**data))

    @property
    def events(self) -> list[AuditEvent]:
        return list(self._events)

    @staticmethod
    def _compute_hash(payload: dict[str, Any]) -> str:
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def record(
        self,
        *,
        actor_id: str,
        roles: list[str],
        jurisdiction: str,
        tool_name: str,
        action: str,
        decision: str,
        reason: str,
        redacted_args: dict[str, Any],
    ) -> AuditEvent:
        prev_hash = self._events[-1].event_hash if self._events else GENESIS_HASH
        body = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "actor_id": actor_id,
            "roles": sorted(roles),
            "jurisdiction": jurisdiction,
            "tool_name": tool_name,
            "action": action,
            "decision": decision,
            "reason": reason,
            "redacted_args": redacted_args,
            "prev_hash": prev_hash,
        }
        event_hash = self._compute_hash(body)
        event = AuditEvent(**body, event_hash=event_hash)
        self._events.append(event)
        if self.log_path:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(asdict(event), ensure_ascii=True) + "\n")
        return event

    def verify_chain(self) -> bool:
        """Return True only if every hash link in the log is intact."""
        expected_prev = GENESIS_HASH
        for event in self._events:
            if event.prev_hash != expected_prev:
                return False
            body = asdict(event)
            recorded_hash = body.pop("event_hash")
            if self._compute_hash(body) != recorded_hash:
                return False
            expected_prev = recorded_hash
        return True
