"""Risk-tiered Human-in-the-Loop (HITL) gate for MCP tools and autonomous agents."""

from __future__ import annotations

import hashlib
import json
import secrets
import time
from dataclasses import asdict, dataclass, field
from enum import Enum
from threading import Lock
from typing import Any, Dict, List


class RiskTier(str, Enum):
    TIER_0_READ = "TIER_0_READ"
    TIER_1_DRAFT = "TIER_1_DRAFT"
    TIER_2_WRITE_HITL = "TIER_2_WRITE_HITL"


@dataclass
class PendingAction:
    action_id: str
    tool_name: str
    tier: str
    summary: str
    created_at: float
    status: str = "pending"  # pending | approved | denied | consumed
    approval_token: str | None = None


@dataclass
class AuditEvent:
    timestamp: float
    event: str
    tool_name: str
    tier: str
    action_id: str | None
    detail: str
    prev_hash: str
    entry_hash: str


class HITLGate:
    """Enforces TIER_0_READ / TIER_1_DRAFT / TIER_2_WRITE_HITL locks with hash-chained audit trail.

    Unknown tools fail closed to TIER_2_WRITE_HITL.
    """

    def __init__(self, policy: Dict[str, RiskTier] | None = None) -> None:
        self._policy: Dict[str, RiskTier] = dict(policy or {})
        self._pending: Dict[str, PendingAction] = {}
        self._audit: List[AuditEvent] = []
        self._lock = Lock()

    def _tier_for(self, tool_name: str) -> RiskTier:
        # Fail closed: any unclassified tool requires human approval.
        return self._policy.get(tool_name, RiskTier.TIER_2_WRITE_HITL)

    def _record_locked(self, event: str, tool_name: str, tier: RiskTier, action_id: str | None, detail: str) -> AuditEvent:
        prev = self._audit[-1].entry_hash if self._audit else "GENESIS"
        ts = time.time()
        payload = json.dumps(
            {"ts": ts, "event": event, "tool": tool_name, "tier": tier.value, "action_id": action_id, "detail": detail, "prev": prev},
            sort_keys=True,
        )
        digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        entry = AuditEvent(
            timestamp=ts,
            event=event,
            tool_name=tool_name,
            tier=tier.value,
            action_id=action_id,
            detail=detail,
            prev_hash=prev,
            entry_hash=digest,
        )
        self._audit.append(entry)
        return entry

    def evaluate(self, tool_name: str, summary: str = "", approval_token: str | None = None) -> dict:
        with self._lock:
            tier = self._tier_for(tool_name)

            if tier is RiskTier.TIER_0_READ:
                self._record_locked("allow", tool_name, tier, None, summary or "read-only auto-allowed")
                return {"decision": "allow", "tier": tier.value, "action_id": None}

            if tier is RiskTier.TIER_1_DRAFT:
                aid = f"draft_{secrets.token_hex(6)}"
                self._pending[aid] = PendingAction(
                    action_id=aid,
                    tool_name=tool_name,
                    tier=tier.value,
                    summary=summary,
                    created_at=time.time(),
                    status="pending",
                )
                self._record_locked("draft_queued", tool_name, tier, aid, summary or "queued as draft")
                return {"decision": "draft_queued", "tier": tier.value, "action_id": aid}

            # TIER_2_WRITE_HITL: check for valid single-use approval token matching this tool.
            if approval_token:
                for action in self._pending.values():
                    if (
                        action.status == "approved"
                        and action.tool_name == tool_name
                        and action.approval_token
                        and secrets.compare_digest(action.approval_token, approval_token)
                    ):
                        action.status = "consumed"
                        action.approval_token = None
                        self._record_locked("allow_approved", tool_name, tier, action.action_id, "single-use token consumed")
                        return {"decision": "allow", "tier": tier.value, "action_id": action.action_id}
                self._record_locked("deny_invalid_token", tool_name, tier, None, "invalid or reused token")
                return {"decision": "deny", "tier": tier.value, "reason": "invalid_or_used_token"}

            aid = f"hitl_{secrets.token_hex(6)}"
            self._pending[aid] = PendingAction(
                action_id=aid,
                tool_name=tool_name,
                tier=tier.value,
                summary=summary,
                created_at=time.time(),
                status="pending",
            )
            self._record_locked("blocked_pending_hitl", tool_name, tier, aid, summary or "awaiting human approval")
            return {"decision": "require_approval", "tier": tier.value, "action_id": aid}

    def approve(self, action_id: str) -> dict:
        with self._lock:
            action = self._pending.get(action_id)
            if not action:
                raise KeyError(f"Unknown action_id: {action_id}")
            if action.status != "pending":
                raise ValueError(f"Action {action_id} is {action.status}, not pending.")
            token = f"tok_{secrets.token_urlsafe(18)}"
            action.status = "approved"
            action.approval_token = token
            self._record_locked("approved", action.tool_name, RiskTier(action.tier), action_id, "operator approved")
            return {"action_id": action_id, "status": "approved", "approval_token": token}

    def deny(self, action_id: str, reason: str = "") -> dict:
        with self._lock:
            action = self._pending.get(action_id)
            if not action:
                raise KeyError(f"Unknown action_id: {action_id}")
            if action.status != "pending":
                raise ValueError(f"Action {action_id} is {action.status}, not pending.")
            action.status = "denied"
            self._record_locked("denied", action.tool_name, RiskTier(action.tier), action_id, reason or "operator denied")
            return {"action_id": action_id, "status": "denied"}

    def pending(self) -> List[dict]:
        with self._lock:
            return [
                {"action_id": a.action_id, "tool_name": a.tool_name, "tier": a.tier, "summary": a.summary, "status": a.status}
                for a in self._pending.values()
                if a.status == "pending"
            ]

    def audit_log(self) -> List[dict]:
        with self._lock:
            return [asdict(e) for e in self._audit]
