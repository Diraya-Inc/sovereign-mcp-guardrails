"""Deterministic RBAC, jurisdiction, and human-in-the-loop MCP policy engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

from .audit import AuditTrail
from .pii import PiiRedactor


class AccessDeniedError(PermissionError):
    """Raised when an agent or caller violates RBAC or jurisdiction policy."""


class ApprovalRequiredError(RuntimeError):
    """Raised when a sensitive write requires explicit human approval."""


@dataclass(frozen=True)
class ToolPolicy:
    name: str
    allowed_roles: set[str]
    allowed_jurisdictions: set[str] = field(default_factory=lambda: {"CA", "SA", "QA", "DZ"})
    is_write: bool = False
    require_human_approval: bool = False
    amount_field: str | None = None
    max_auto_amount: float | None = None


@dataclass(frozen=True)
class ToolDecision:
    allowed: bool
    decision: str
    reason: str
    redacted_args: dict[str, Any]
    redaction_counts: dict[str, int]


class PolicyGate:
    """Enforces deterministic security policies outside the LLM prompt layer."""

    def __init__(
        self,
        policies: list[ToolPolicy],
        *,
        audit_trail: AuditTrail | None = None,
        redactor: PiiRedactor | None = None,
        approval_callback: Callable[[str, str, dict[str, Any]], bool] | None = None,
    ) -> None:
        self._policies = {p.name: p for p in policies}
        self.audit = audit_trail or AuditTrail()
        self.redactor = redactor or PiiRedactor()
        self.approval_callback = approval_callback

    def evaluate(
        self,
        *,
        tool_name: str,
        actor_id: str,
        roles: list[str],
        jurisdiction: str,
        args: dict[str, Any],
    ) -> ToolDecision:
        redacted_args, redaction_counts = self.redactor.redact_payload(args)
        policy = self._policies.get(tool_name)
        action = "write" if (policy and policy.is_write) else "read"

        if policy is None:
            reason = f"Unknown or unregistered MCP tool: {tool_name}"
            self.audit.record(
                actor_id=actor_id,
                roles=roles,
                jurisdiction=jurisdiction,
                tool_name=tool_name,
                action=action,
                decision="DENIED",
                reason=reason,
                redacted_args=redacted_args,
            )
            return ToolDecision(False, "DENIED", reason, redacted_args, redaction_counts)

        if jurisdiction not in policy.allowed_jurisdictions:
            reason = f"Jurisdiction {jurisdiction!r} is not permitted for tool {tool_name!r}"
            self.audit.record(
                actor_id=actor_id,
                roles=roles,
                jurisdiction=jurisdiction,
                tool_name=tool_name,
                action=action,
                decision="DENIED",
                reason=reason,
                redacted_args=redacted_args,
            )
            return ToolDecision(False, "DENIED", reason, redacted_args, redaction_counts)

        if not (set(roles) & policy.allowed_roles):
            reason = f"Actor {actor_id!r} lacks required role for tool {tool_name!r}"
            self.audit.record(
                actor_id=actor_id,
                roles=roles,
                jurisdiction=jurisdiction,
                tool_name=tool_name,
                action=action,
                decision="DENIED",
                reason=reason,
                redacted_args=redacted_args,
            )
            return ToolDecision(False, "DENIED", reason, redacted_args, redaction_counts)

        needs_approval = policy.require_human_approval
        if (
            not needs_approval
            and policy.amount_field
            and policy.max_auto_amount is not None
            and policy.amount_field in args
        ):
            try:
                amount = float(args[policy.amount_field])
                if amount > policy.max_auto_amount:
                    needs_approval = True
            except (TypeError, ValueError):
                needs_approval = True

        if needs_approval:
            approved = bool(self.approval_callback and self.approval_callback(actor_id, tool_name, redacted_args))
            decision_label = "APPROVED_BY_HUMAN" if approved else "PENDING_APPROVAL"
            reason = "Explicit human approval granted" if approved else "Human approval gate required before execution"
            self.audit.record(
                actor_id=actor_id,
                roles=roles,
                jurisdiction=jurisdiction,
                tool_name=tool_name,
                action=action,
                decision=decision_label,
                reason=reason,
                redacted_args=redacted_args,
            )
            return ToolDecision(approved, decision_label, reason, redacted_args, redaction_counts)

        self.audit.record(
            actor_id=actor_id,
            roles=roles,
            jurisdiction=jurisdiction,
            tool_name=tool_name,
            action=action,
            decision="ALLOWED",
            reason="Passed deterministic RBAC and jurisdiction policy",
            redacted_args=redacted_args,
        )
        return ToolDecision(True, "ALLOWED", "Passed deterministic RBAC and jurisdiction policy", redacted_args, redaction_counts)

    def execute(
        self,
        *,
        tool_name: str,
        actor_id: str,
        roles: list[str],
        jurisdiction: str,
        args: dict[str, Any],
        handler: Callable[[dict[str, Any]], Any],
    ) -> Any:
        decision = self.evaluate(
            tool_name=tool_name,
            actor_id=actor_id,
            roles=roles,
            jurisdiction=jurisdiction,
            args=args,
        )
        if decision.decision == "DENIED":
            raise AccessDeniedError(decision.reason)
        if decision.decision == "PENDING_APPROVAL":
            raise ApprovalRequiredError(decision.reason)
        return handler(args)
