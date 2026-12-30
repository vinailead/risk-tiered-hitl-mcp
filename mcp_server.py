#!/usr/bin/env python3
"""Minimal zero-dependency stdio MCP server exposing risk-tiered HITL gate tools."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any, Dict

from hitl_gate import HITLGate, RiskTier

SERVER_INFO = {"name": "risk-tiered-hitl-mcp", "version": "0.1.0"}

TOOLS = [
    {
        "name": "hitl_evaluate",
        "description": "Evaluate whether a tool call is allowed (TIER_0_READ), queued as draft (TIER_1_DRAFT), or blocked pending human approval (TIER_2_WRITE_HITL / unknown tools).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tool_name": {"type": "string"},
                "summary": {"type": "string"},
                "approval_token": {"type": "string"},
            },
            "required": ["tool_name"],
        },
    },
    {
        "name": "hitl_approve",
        "description": "Approve a pending action and mint a single-use approval token.",
        "inputSchema": {
            "type": "object",
            "properties": {"action_id": {"type": "string"}},
            "required": ["action_id"],
        },
    },
    {
        "name": "hitl_deny",
        "description": "Deny a pending action with an optional reason.",
        "inputSchema": {
            "type": "object",
            "properties": {"action_id": {"type": "string"}, "reason": {"type": "string"}},
            "required": ["action_id"],
        },
    },
    {
        "name": "hitl_pending",
        "description": "List all actions awaiting human review.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "hitl_audit_log",
        "description": "Return the hash-chained audit trail.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def _load_policy() -> Dict[str, RiskTier]:
    path_raw = os.environ.get("HITL_POLICY_FILE")
    if not path_raw:
        return {}
    data = json.loads(Path(path_raw).read_text(encoding="utf-8"))
    return {str(k): RiskTier(str(v)) for k, v in data.items()}


def handle_tool(gate: HITLGate, name: str, args: Dict[str, Any]) -> Any:
    if name == "hitl_evaluate":
        tok = args.get("approval_token")
        if tok is not None and not isinstance(tok, str):
            raise ValueError("approval_token must be a string")
        return gate.evaluate(
            tool_name=str(args["tool_name"]),
            summary=str(args.get("summary", "")),
            approval_token=tok,
        )
    if name == "hitl_approve":
        return gate.approve(str(args["action_id"]))
    if name == "hitl_deny":
        return gate.deny(str(args["action_id"]), reason=str(args.get("reason", "")))
    if name == "hitl_pending":
        return {"pending": gate.pending()}
    if name == "hitl_audit_log":
        return {"events": gate.audit_log()}
    raise ValueError(f"Unknown tool: {name}")


def _send(obj: dict) -> None:
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()


def main() -> int:
    gate = HITLGate(policy=_load_policy())
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            _send({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}})
            continue
        if not isinstance(msg, dict):
            _send({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid request"}})
            continue
        mid = msg.get("id")
        method = msg.get("method")

        if method == "initialize":
            _send({
                "jsonrpc": "2.0",
                "id": mid,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "serverInfo": SERVER_INFO,
                    "capabilities": {"tools": {}},
                },
            })
        elif method == "tools/list":
            _send({"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}})
        elif method == "tools/call":
            params = msg.get("params", {})
            tname = params.get("name", "")
            targs = params.get("arguments", {}) or {}
            try:
                payload = handle_tool(gate, tname, targs)
                _send({
                    "jsonrpc": "2.0",
                    "id": mid,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(payload)}],
                        "isError": False,
                    },
                })
            except (KeyError, ValueError) as exc:
                _send({
                    "jsonrpc": "2.0",
                    "id": mid,
                    "result": {
                        "content": [{"type": "text", "text": str(exc)}],
                        "isError": True,
                    },
                })
        elif mid is not None:
            _send({
                "jsonrpc": "2.0",
                "id": mid,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            })
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
