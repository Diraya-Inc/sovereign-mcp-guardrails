"""Unit tests for sovereign_mcp_guardrails."""

import tempfile
import unittest
from pathlib import Path

from sovereign_mcp_guardrails import (
    AccessDeniedError,
    ApprovalRequiredError,
    AuditTrail,
    PiiRedactor,
    PolicyGate,
    ToolPolicy,
)


class TestSovereignMcpGuardrails(unittest.TestCase):
    def test_pii_redaction_canadian_and_saudi(self) -> None:
        redactor = PiiRedactor()
        # 046 454 286 is a standard synthetic Luhn-valid Canadian SIN test number
        sample = (
            "Contact jane.doe@example.ca or +1 613-555-0199. "
            "SIN: 046-454-286. Saudi ID: 1098765432. IBAN: SA0380000000608010167519."
        )
        res = redactor.redact_text(sample)
        self.assertNotIn("jane.doe@example.ca", res.text)
        self.assertNotIn("046-454-286", res.text)
        self.assertNotIn("1098765432", res.text)
        self.assertNotIn("SA0380000000608010167519", res.text)
        self.assertEqual(res.counts.get("EMAIL"), 1)
        self.assertEqual(res.counts.get("CA_SIN"), 1)
        self.assertEqual(res.counts.get("SA_NATIONAL_ID"), 1)
        self.assertEqual(res.counts.get("IBAN"), 1)

    def test_rbac_and_jurisdiction_enforcement(self) -> None:
        gate = PolicyGate(
            policies=[
                ToolPolicy(
                    name="erp.post_journal",
                    allowed_roles={"finance_controller"},
                    allowed_jurisdictions={"CA", "SA"},
                    is_write=True,
                )
            ]
        )
        with self.assertRaises(AccessDeniedError):
            gate.execute(
                tool_name="erp.post_journal",
                actor_id="intern@company.ca",
                roles=["viewer"],
                jurisdiction="CA",
                args={"entry_id": "JE-1"},
                handler=lambda a: a,
            )

        with self.assertRaises(AccessDeniedError):
            gate.execute(
                tool_name="erp.post_journal",
                actor_id="cfo@company.ca",
                roles=["finance_controller"],
                jurisdiction="US",
                args={"entry_id": "JE-2"},
                handler=lambda a: a,
            )

        self.assertTrue(gate.audit.verify_chain())
        self.assertEqual(len(gate.audit.events), 2)

    def test_human_approval_gate_threshold(self) -> None:
        approvals: list[str] = []

        gate = PolicyGate(
            policies=[
                ToolPolicy(
                    name="erp.approve_po",
                    allowed_roles={"procurement_lead"},
                    allowed_jurisdictions={"CA"},
                    is_write=True,
                    amount_field="amount",
                    max_auto_amount=1000.0,
                )
            ]
        )

        # Below threshold succeeds directly
        out = gate.execute(
            tool_name="erp.approve_po",
            actor_id="lead@company.ca",
            roles=["procurement_lead"],
            jurisdiction="CA",
            args={"po": "PO-1", "amount": 500.0},
            handler=lambda a: {"ok": True, "po": a["po"]},
        )
        self.assertEqual(out["ok"], True)

        # Above threshold raises ApprovalRequiredError when no approval callback grants sign-off
        with self.assertRaises(ApprovalRequiredError):
            gate.execute(
                tool_name="erp.approve_po",
                actor_id="lead@company.ca",
                roles=["procurement_lead"],
                jurisdiction="CA",
                args={"po": "PO-2", "amount": 25000.0},
                handler=lambda a: {"ok": True},
            )

        # With human approval callback granted
        approved_gate = PolicyGate(
            policies=[
                ToolPolicy(
                    name="erp.approve_po",
                    allowed_roles={"procurement_lead"},
                    allowed_jurisdictions={"CA"},
                    is_write=True,
                    require_human_approval=True,
                )
            ],
            approval_callback=lambda actor, tool, args: (approvals.append(tool) or True),
        )
        res = approved_gate.execute(
            tool_name="erp.approve_po",
            actor_id="lead@company.ca",
            roles=["procurement_lead"],
            jurisdiction="CA",
            args={"po": "PO-3", "amount": 25000.0},
            handler=lambda a: {"approved": True},
        )
        self.assertTrue(res["approved"])
        self.assertEqual(approvals, ["erp.approve_po"])
        self.assertEqual(approved_gate.audit.events[-1].decision, "APPROVED_BY_HUMAN")

    def test_hash_chained_audit_log_detects_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_file = Path(tmp) / "audit.jsonl"
            trail = AuditTrail(log_file)
            trail.record(
                actor_id="u1",
                roles=["admin"],
                jurisdiction="CA",
                tool_name="t1",
                action="read",
                decision="ALLOWED",
                reason="ok",
                redacted_args={"k": "v1"},
            )
            trail.record(
                actor_id="u2",
                roles=["admin"],
                jurisdiction="SA",
                tool_name="t2",
                action="write",
                decision="APPROVED_BY_HUMAN",
                reason="ok",
                redacted_args={"k": "v2"},
            )
            self.assertTrue(AuditTrail(log_file).verify_chain())

            # Tamper with persisted file
            tampered = log_file.read_text(encoding="utf-8").replace('"v1"', '"hacked"')
            log_file.write_text(tampered, encoding="utf-8")
            self.assertFalse(AuditTrail(log_file).verify_chain())


if __name__ == "__main__":
    unittest.main()
