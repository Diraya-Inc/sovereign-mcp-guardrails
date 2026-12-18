# Sovereign MCP Guardrails

**Zero-dependency deterministic security guardrails for enterprise Model Context Protocol (MCP) tools and AI agents.**

Built by [Diraya Inc.](https://diraya.ca/) (Kanata North Tech Park, Ottawa, Canada) for regulated deployments operating under **PIPEDA**, **Quebec Law 25**, **Saudi PDPL**, **Qatar Law No. 13/2016**, and **Algeria Law 18-07**.

## Why Deterministic Guardrails Matter

Prompt instructions alone are advisory. In production ERP, CRM, procurement, and regulatory workflows, tool authorization, data residency checks, PII redaction, and financial write approvals must execute in deterministic code outside the language model.

```text
[LLM / Agent] -> [PolicyGate] -> RBAC + Jurisdiction Check
                      |
                      +-> PiiRedactor (In-memory, zero egress)
                      |
                      +-> Human-in-the-Loop Gate (Sensitive ERP/Finance writes)
                      |
                      +-> AuditTrail (SHA-256 hash-chained JSONL)
                      |
                      +-> [Enterprise ERP / CRM / Tool Handler]
```

## Features

- **Zero External Dependencies:** Pure Python 3.10+ standard library; runs cleanly inside private VPCs and air-gapped on-premise environments with zero outbound network calls.
- **Deterministic RBAC & Jurisdiction Enforcement:** Reject unregistered tools, unauthorized roles, or disallowed residency regions (`CA`, `SA`, `QA`, `DZ`) before handler execution.
- **In-Memory PII Redaction:** Masks emails, IBANs, Luhn-validated payment cards, Luhn-validated Canadian SINs, Saudi National ID / Iqama patterns, and phone numbers before audit logging.
- **Human-in-the-Loop (HITL) Approval Gates:** Enforce mandatory human sign-off on sensitive writes or transactions exceeding configurable monetary thresholds.
- **Tamper-Evident Audit Trail:** Append-only JSONL log with SHA-256 hash chaining and built-in `verify_chain()` integrity checking.

## Quickstart

```bash
git clone https://github.com/Diraya-Inc/sovereign-mcp-guardrails.git
cd sovereign-mcp-guardrails
PYTHONPATH=src python3 examples/governed_erp_tool.py
```

### Run Unit Tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## Usage Example

```python
from sovereign_mcp_guardrails import AuditTrail, PolicyGate, ToolPolicy

audit = AuditTrail("audit.jsonl")
gate = PolicyGate(
    policies=[
        ToolPolicy(
            name="erp.post_invoice",
            allowed_roles={"finance_manager"},
            allowed_jurisdictions={"CA", "SA"},
            is_write=True,
            amount_field="amount",
            max_auto_amount=5000.0,
        )
    ],
    audit_trail=audit,
)

decision = gate.evaluate(
    tool_name="erp.post_invoice",
    actor_id="controller@enterprise.ca",
    roles=["finance_manager"],
    jurisdiction="CA",
    args={"invoice_id": "INV-1042", "amount": 18000.0},
)
print(decision.decision)  # PENDING_APPROVAL
print(audit.verify_chain())  # True
```

## About Diraya Inc.

Diraya Inc. is an enterprise software architecture and sovereign AI engineering firm headquartered in Kanata North Tech Park, Ottawa, Canada. We build production-grade agentic software, autonomous ERP and CRM systems, and private-cloud or on-premise AI deployments with strict in-country data residency across Canada, Saudi Arabia, Qatar, and Algeria.

- **Website:** [diraya.ca](https://diraya.ca/)
- **Sovereign AI & Government Tenders:** [diraya.ca/sovereign-ai](https://diraya.ca/sovereign-ai/)
- **Security & Data Residency:** [diraya.ca/security](https://diraya.ca/security/)
- **Research & Engineering Blog:** [diraya.ca/blog](https://diraya.ca/blog/)
- **Clutch (5.0/5 Verified):** [clutch.co/profile/diraya](https://clutch.co/profile/diraya)
- **License:** MIT
