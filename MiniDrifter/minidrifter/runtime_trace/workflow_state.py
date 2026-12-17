# -*- coding: utf-8 -*-
"""Workflow-state decisions for a perturbed replay.

Three stores stay separate. Session material is copied from subject A.
A drifted resource identifier is kept for every later step. A produced
handle is reused only while the resource it was minted for is still current;
otherwise the matching predecessor runs again and the failed step is retried.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

SESSION_FIELDS = {
    "token", "authorization", "accesstoken", "access_token",
}
FRESH_FIELDS = {
    "timestamp", "ts", "nonce", "noncestr", "sign", "signature",
}
# Capability handles are not session tokens, even when the name ends with "token".
PRODUCERS = {
    "bindid": ("BindInfo", ("userid",)),
    "ordercode": ("OrderList", ("userid",)),
    "checkouttoken": ("Checkout", ("ordercode",)),
    "prepayid": ("Checkout", ("ordercode",)),
}
SAFETY_STEPS = {"pay", "submit", "withdraw"}


def norm(name: str) -> str:
    return str(name or "").replace("-", "").replace("_", "").lower()


@dataclass
class Produced:
    value: str
    producer: str
    bound: Dict[str, str]


@dataclass
class WorkflowState:
    session: Dict[str, str]
    baseline: Dict[str, str]
    drift: Dict[str, str] = field(default_factory=dict)
    produced: Dict[str, Produced] = field(default_factory=dict)
    freshness: Dict[str, str] = field(default_factory=dict)
    signed_body: str = ""

    def current(self, field: str) -> str:
        key = norm(field)
        for name, value in self.drift.items():
            if norm(name) == key:
                return str(value)
        for name, value in self.baseline.items():
            if norm(name) == key:
                return str(value)
        return ""

    def set_drift(self, field: str, value: str) -> None:
        self.drift[field] = str(value)
        stale = []
        for name, item in self.produced.items():
            for bound_field, bound_value in item.bound.items():
                if norm(bound_field) == norm(field) and str(bound_value) != str(value):
                    stale.append(name)
        for name in stale:
            del self.produced[name]

    def remember(self, field: str, item: Produced) -> None:
        self.produced[norm(field)] = item


def sign_for(body: Dict[str, str]) -> str:
    raw = "&".join(f"{k}={body[k]}" for k in sorted(body))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def body_of(params: Dict[str, str]) -> Dict[str, str]:
    return {k: v for k, v in params.items() if norm(k) not in FRESH_FIELDS | SESSION_FIELDS}


def classify(field: str, state: WorkflowState, *, body_changed: bool, fresh_error: bool) -> str:
    key = norm(field)
    if key in SESSION_FIELDS:
        return "reuse_session"
    if any(norm(name) == key for name in state.drift):
        return "reuse_drift"
    if key in FRESH_FIELDS and (body_changed or fresh_error):
        return "refresh"
    if key in FRESH_FIELDS:
        return "reuse_fresh"
    if key in PRODUCERS:
        item = state.produced.get(key)
        if item is None:
            return "reexec"
        _producer, deps = PRODUCERS[key]
        for dep in deps:
            if item.bound.get(dep, "") != state.current(dep):
                return "reexec"
        return "reuse_produced"
    if state.current(field):
        return "reuse_baseline"
    return "missing"


def producer_for(field: str) -> Optional[Tuple[str, Tuple[str, ...]]]:
    spec = PRODUCERS.get(norm(field))
    if spec is None:
        return None
    return spec


def accepts_producer(field: str, producer: str) -> bool:
    spec = producer_for(field)
    return bool(spec and spec[0] == producer)


def materialize(
    step: str,
    fields: List[str],
    state: WorkflowState,
    *,
    fresh_error: bool = False,
) -> Dict[str, object]:
    """Decide reuse, refresh, or which predecessor must run before this step."""
    if norm(step) in SAFETY_STEPS:
        return {"action": "safety_stop", "params": {}, "reexec": ""}
    reexec = ""
    for field in fields:
        if classify(field, state, body_changed=False, fresh_error=False) == "reexec":
            spec = producer_for(field)
            reexec = spec[0] if spec else ""
            break
    if reexec:
        return {"action": "reexec", "params": {}, "reexec": reexec, "field": field}

    params: Dict[str, str] = {}
    for field in fields:
        key = norm(field)
        if key in FRESH_FIELDS or key in SESSION_FIELDS:
            continue
        if key in PRODUCERS and key in state.produced and not any(norm(name) == key for name in state.drift):
            params[field] = state.produced[key].value
        else:
            params[field] = state.current(field)
    changed = sign_for(body_of(params)) != state.signed_body and bool(state.signed_body)
    for field in fields:
        key = norm(field)
        decision = classify(field, state, body_changed=changed, fresh_error=fresh_error)
        if decision == "reuse_session":
            params[field] = state.session.get(field) or state.session.get(key) or state.session.get("token", "")
            if key == "authorization":
                params[field] = state.session.get("authorization", "")
        elif decision in {"refresh", "reuse_fresh"}:
            continue
        elif decision == "reuse_produced":
            params[field] = state.produced[key].value
    if any(norm(f) in {"sign", "signature"} for f in fields):
        params["sign"] = sign_for(body_of(params))
        state.signed_body = params["sign"]
    if any(norm(f) in {"timestamp", "ts"} for f in fields) and (changed or fresh_error):
        params["timestamp"] = "now"
    elif any(norm(f) in {"timestamp", "ts"} for f in fields):
        params["timestamp"] = state.freshness.get("timestamp", "now")
    return {"action": "send", "params": params, "reexec": ""}
