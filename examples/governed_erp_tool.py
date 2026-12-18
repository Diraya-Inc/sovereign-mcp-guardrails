"""Example: Governing an ERP invoice posting MCP tool with RBAC, PII redaction, and HITL."""

from sovereign_mcp_guardrails import (
    ApprovalRequiredError,
    AuditTrail,
    PolicyGate,
    ToolPolicy,
)


def post_erp_invoice(args: dict) -> dict:
    return {"status": "posted", "invoice_id": args["invoice_id"], "amount": args["amount"]}


def main() -> None:
    audit = AuditTrail()
    gate = PolicyGate(
        policies=[
            ToolPolicy(
                name="erp.read_purchase_order",
                allowed_roles={"procurement_analyst", "finance_manager"},
                allowed_jurisdictions={"CA", "SA"},
                is_write=False,
            ),
            ToolPolicy(
                name="erp.post_invoice",
                allowed_roles={"finance_manager"},
                allowed_jurisdictions={"CA", "SA"},
                is_write=True,
                amount_field="amount",
                max_auto_amount=5000.0,
            ),
        ],
        audit_trail=audit,
    )

    # 1. Small read allowed automatically (with PII scrubbed in audit log)
    decision = gate.evaluate(
        tool_name="erp.read_purchase_order",
        actor_id="analyst@enterprise.ca",
        roles=["procurement_analyst"],
        jurisdiction="CA",
        args={"po_id": "PO-2026-441", "contact_email": "vendor@supplier.ca"},
    )
    print("Read decision:", decision.decision, "| Redacted audit args:", decision.redacted_args)

    # 2. High-value ERP write pauses for human approval
    try:
        gate.execute(
            tool_name="erp.post_invoice",
            actor_id="controller@enterprise.sa",
            roles=["finance_manager"],
            jurisdiction="SA",
            args={"invoice_id": "INV-9921", "amount": 24500.0, "vendor_iban": "SA0380000000608010167519"},
            handler=post_erp_invoice,
        )
    except ApprovalRequiredError as exc:
        print("Write blocked safely:", exc)

    print("Audit chain valid:", audit.verify_chain(), "| Total events:", len(audit.events))


if __name__ == "__main__":
    main()
