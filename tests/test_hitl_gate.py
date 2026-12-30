from __future__ import annotations

import unittest

from hitl_gate import HITLGate, RiskTier


class TestHITLGate(unittest.TestCase):
    def test_tiers_and_single_use_token(self) -> None:
        gate = HITLGate(policy={
            "search_docs": RiskTier.TIER_0_READ,
            "draft_reply": RiskTier.TIER_1_DRAFT,
            "send_email": RiskTier.TIER_2_WRITE_HITL,
        })

        # TIER_0 auto-allows
        self.assertEqual(gate.evaluate("search_docs")["decision"], "allow")

        # TIER_1 queues as draft
        draft = gate.evaluate("draft_reply", summary="Draft follow-up")
        self.assertEqual(draft["decision"], "draft_queued")

        # Unknown tool fails closed to TIER_2
        unknown = gate.evaluate("delete_database", summary="Unknown destructive tool")
        self.assertEqual(unknown["decision"], "require_approval")
        self.assertEqual(unknown["tier"], "TIER_2_WRITE_HITL")

        # TIER_2 requires single-use approval token
        blocked = gate.evaluate("send_email", summary="Send invoice")
        self.assertEqual(blocked["decision"], "require_approval")

        approved = gate.approve(blocked["action_id"])
        token = approved["approval_token"]

        # First use succeeds, replay fails
        self.assertEqual(gate.evaluate("send_email", approval_token=token)["decision"], "allow")
        self.assertEqual(gate.evaluate("send_email", approval_token=token)["decision"], "deny")

        # Audit chain links properly
        events = gate.audit_log()
        self.assertEqual(events[0]["prev_hash"], "GENESIS")
        self.assertEqual(events[1]["prev_hash"], events[0]["entry_hash"])


if __name__ == "__main__":
    unittest.main()
