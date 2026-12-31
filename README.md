# risk-tiered-hitl-mcp

[![Glama MCP Server](https://glama.ai/mcp/servers/vinailead/risk-tiered-hitl-mcp/badges/score.svg)](https://glama.ai/mcp/servers/vinailead/risk-tiered-hitl-mcp)

Zero-dependency Python library and stdio **MCP server** enforcing risk-tiered Human-in-the-Loop (HITL) locks and a hash-chained audit trail.

## Tiers
- `TIER_0_READ` — auto-allowed
- `TIER_1_DRAFT` — queued as a draft for review
- `TIER_2_WRITE_HITL` — blocked until an operator approves and mints a **single-use** token
- **Unknown tools fail closed** to `TIER_2_WRITE_HITL`

## Policy JSON example
```json
{
  "search_docs": "TIER_0_READ",
  "draft_reply": "TIER_1_DRAFT",
  "send_email": "TIER_2_WRITE_HITL"
}
```

## Usage
```bash
HITL_POLICY_FILE=./policy.json python3 mcp_server.py
```

## Run tests
```bash
python3 -m unittest discover -s tests
```

## Scope & Limitations
State is stored **in memory** per server process. For multi-replica production deployments, back `HITLGate` with a durable database store and authenticate operator approval calls out-of-band.

## License
MIT
