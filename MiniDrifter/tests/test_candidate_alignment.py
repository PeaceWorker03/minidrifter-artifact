# -*- coding: utf-8 -*-
"""Candidate order, failure branch, handle binding, and the M1 hop switch."""
from __future__ import annotations

import unittest

from minidrifter.rpgraph.workflow_recovery import recover_workflows
from minidrifter.runtime_trace.ablation_settings import reset, use
from minidrifter.runtime_trace.candidate_policy import (
    failure_branch,
    plan_resource_candidates,
)
from minidrifter.runtime_trace.chain_executor import DriftState
from minidrifter.runtime_trace.feedback_alts import synthesize_node_alts


def _graph() -> dict:
    def node(oid: str, path: str) -> dict:
        return {
            "node_id": f"{oid}::userId", "operation_id": oid, "credential": "userId",
            "scope": "s", "path": path, "method": "GET",
        }

    return {
        "nodes": [
            node("oa", "/api/member/device/list"),
            node("ob", "/api/member/device/detail"),
            node("oc", "/api/member/device/account"),
        ],
        "edges": [
            {"src": "oa::userId", "dst": "ob::userId", "kind": "DirectProp", "field": "userId"},
            {"src": "ob::userId", "dst": "oc::userId", "kind": "DirectProp", "field": "userId"},
        ],
        "identity_scopes": {"operation_scope": {"oa": "s", "ob": "s", "oc": "s"}},
        "precedence": {"pairs": [{"pred": "oa", "succ": "ob"}, {"pred": "ob", "succ": "oc"}]},
    }


def _ccrs() -> list:
    def ccr(oid: str, path: str) -> dict:
        return {
            "operation_id": oid, "endpoint": {"path": path}, "method": {"value": "GET"},
            "binding_credentials": ["userId"],
            "request_semantics": {"credentials": ["userId"], "operation": {"method": "GET"}},
        }

    return [
        ccr("oa", "/api/member/device/list"),
        ccr("ob", "/api/member/device/detail"),
        ccr("oc", "/api/member/device/account"),
    ]


def _max_depth(graph: dict, wf: dict) -> int:
    nodes = set(wf.get("binding_slice_nodes") or [])
    tid = (wf.get("target") or {}).get("target_node_id")
    rev: dict = {}
    for e in graph.get("edges") or []:
        if e.get("dst") in nodes and e.get("src") in nodes:
            rev.setdefault(e["dst"], []).append(e["src"])
    dist = {tid: 0}
    queue = [tid]
    while queue:
        node = queue.pop()
        for src in rev.get(node) or []:
            if src not in dist:
                dist[src] = dist[node] + 1
                queue.append(src)
    return max(dist.values()) if dist else 0


class CandidateOrderTests(unittest.TestCase):
    def test_observed_before_structure(self):
        alts = synthesize_node_alts(
            {
                "path": "/Wechat/Special/Mini/Device/List",
                "method": "GET",
                "inputs": {"userId": "2519481970"},
                "drift_fields": ["userId"],
            },
            har_entry={"request": {"method": "GET", "query": {"userId": "2519481970", "ByUserId": "2519481999"}}},
        )
        drift = [a for a in alts if a.get("kind") == "drift_source"]
        self.assertEqual(drift[0]["value"], "2519481999")
        self.assertEqual(drift[0]["source"], "observed")
        self.assertEqual([a["value"] for a in drift if a["source"] == "structure"][:1], ["2519481971"])

    def test_snowflake_has_no_probe(self):
        plan = plan_resource_candidates(field="memberId", original="1481309033418989568")
        self.assertEqual(plan.candidates, [])
        alts = synthesize_node_alts(
            {
                "path": "/api/member",
                "method": "GET",
                "inputs": {"memberId": "1481309033418989568"},
                "drift_fields": ["memberId"],
            }
        )
        self.assertFalse([a for a in alts if a.get("kind") == "drift_source"])

    def test_missing_field_uses_observation(self):
        alts = synthesize_node_alts(
            {"path": "/api/order", "method": "POST", "inputs": {}, "drift_fields": ["BindId"]}
        )
        kinds = {a.get("kind") for a in alts}
        self.assertIn("fill_missing_ids", kinds)
        self.assertFalse([a for a in alts if a.get("kind") == "drift_source"])


class FailureBranchTests(unittest.TestCase):
    def test_one_branch_per_response(self):
        self.assertEqual(failure_branch("user_not_exist", "", False), "advance")
        self.assertEqual(failure_branch("forbidden", "", False), "restore_session")
        self.assertEqual(failure_branch("", "sign invalid", True), "rebuild_freshness")
        self.assertEqual(failure_branch("business_error", "参数错误", False), "expand_distance")


class HandleBindingTests(unittest.TestCase):
    def test_bind_dropped_when_user_drifts(self):
        omega = DriftState()
        omega.remember_handle("BindId", "bind-A", "bindinfo", {"userId": "2519481970"})
        self.assertFalse(omega.handle_stale("BindId"))
        omega.set_drift("userId", "8800112233")
        self.assertIsNone(omega.handle("BindId"))

    def test_checkout_follows_order_not_user(self):
        omega = DriftState()
        omega.remember_handle("checkoutToken", "ck-A", "checkout", {"orderCode": "ORD-A"})
        omega.set_drift("userId", "8800112233")
        self.assertEqual((omega.handle("checkoutToken") or {}).get("value"), "ck-A")
        omega.set_drift("orderCode", "ORD-B")
        self.assertIsNone(omega.handle("checkoutToken"))


class GlobalHopSwitchTests(unittest.TestCase):
    def test_m1_drops_multihop_without_explicit_hops(self):
        graph = _graph()
        token = use("M0")
        try:
            full = recover_workflows(graph, _ccrs(), max_workflows=80)
        finally:
            reset(token)
        token = use("M1")
        try:
            local = recover_workflows(graph, _ccrs(), max_workflows=80)
        finally:
            reset(token)
        token = use("M0")
        try:
            explicit = recover_workflows(graph, _ccrs(), max_workflows=80, max_backward_hops=1)
        finally:
            reset(token)
        deep_full = [w for w in full.get("workflows") or [] if _max_depth(graph, w) >= 2]
        deep_local = [w for w in local.get("workflows") or [] if _max_depth(graph, w) >= 2]
        self.assertTrue(deep_full)
        self.assertFalse(deep_local)
        self.assertEqual(
            [w.get("workflow_id") for w in local.get("workflows") or []],
            [w.get("workflow_id") for w in explicit.get("workflows") or []],
        )


if __name__ == "__main__":
    unittest.main()
