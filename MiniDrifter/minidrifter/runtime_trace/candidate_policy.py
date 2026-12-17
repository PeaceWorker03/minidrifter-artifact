# -*- coding: utf-8 -*-
"""One candidate sequence for a resource reference.

Observed identifiers come first. A structure-preserving edit is only a
grammar probe: it is sent after real identifiers, and a successful probe
is not eligible for cross-subject confirmation. Snowflake identifiers and
missing fields are never fabricated. ``user_not_exist`` advances the
sequence; an identity mismatch restores the session and resends the same
value.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterator, List, Optional, Sequence

SESSION = {
    "token", "authorization", "accesstoken", "access_token",
    "sessionkey", "session_key", "auth",
}
FRESH = {"timestamp", "ts", "time", "nonce", "noncestr", "requesttime", "_t", "sign", "signature"}
FORBIDDEN = {
    "name", "realname", "idno", "idcard", "idcardno", "certno", "truename",
}
WRITE_RE = re.compile(
    r"unbind|delete|putoff|puton|save|modify|remove|update|edit|create|add|payment|pay/|submit|withdraw",
    re.I,
)
_IDENTITY = re.compile(r"身份|不一致|identity", re.I)
_NOT_EXIST = re.compile(r"用户不存在|user not exist", re.I)
_FRESH_HINT = re.compile(r"过期|timestamp|nonce|签名|sign invalid", re.I)
MAX_CANDIDATES = 8


def norm(name: str) -> str:
    return re.sub(r"[_\-\s]", "", str(name or "")).lower()


def value_class(value: str) -> str:
    text = str(value or "")
    if text.isdigit():
        return "snowflake" if len(text) >= 15 else "digits"
    if re.fullmatch(r"[A-Za-z]+[0-9]+", text):
        return "prefixed_digits"
    if re.fullmatch(r"[0-9a-fA-F\-]{8,}", text):
        return "hex"
    return "text"


def same_width_step(original: str, distance: int) -> str:
    step = 10 ** max(int(distance) - 1, 0)
    width = len(original)
    nxt = (int(original) + step) % (10 ** width)
    return str(nxt).zfill(width)


def structure_edit(original: str, distance: int) -> Optional[str]:
    text = str(original or "")
    kind = value_class(text)
    if not text or kind == "snowflake":
        return None
    if kind == "digits":
        edited = same_width_step(text, distance)
    elif kind == "prefixed_digits":
        head, tail = re.fullmatch(r"([A-Za-z]+)([0-9]+)", text).groups()
        edited = head + same_width_step(tail, distance)
    elif kind == "hex":
        alphabet = "0123456789abcdef"
        chars = list(text.lower())
        step = 10 ** max(int(distance) - 1, 0)
        changed = False
        for i in range(len(chars) - 1, -1, -1):
            if chars[i] in alphabet:
                chars[i] = alphabet[(alphabet.index(chars[i]) + (step % 16)) % 16]
                changed = True
                break
        edited = "".join(chars) if changed else text
    else:
        last = text[-1]
        if last.isalpha():
            base = "a" if last.islower() else "A"
            edited = text[:-1] + chr(ord(base) + ((ord(last.lower()) - ord("a") + distance) % 26))
        else:
            edited = text[:-1] + str(distance % 10)
    return edited if edited != text else None


@dataclass
class Candidate:
    value: str
    source: str
    distance: int = 0
    confirm_eligible: bool = False


@dataclass
class Plan:
    send_original_first: bool
    candidates: List[str] = field(default_factory=list)
    confirm_eligible: List[str] = field(default_factory=list)
    refused_reason: str = ""
    items: List[Candidate] = field(default_factory=list)


def plan_resource_candidates(
    *,
    field: str,
    original: str,
    tau_b: Sequence[str] = (),
    related_observed: Sequence[str] = (),
    is_write: bool = False,
    forbidden: bool = False,
) -> Plan:
    if forbidden or norm(field) in FORBIDDEN or norm(field) in SESSION or norm(field) in FRESH:
        return Plan(False, refused_reason="not_a_drift_field")
    items: List[Candidate] = []
    seen = {str(original)} if str(original) else set()

    from minidrifter.runtime_trace.ablation_settings import (
        max_drift_distance,
        progressive,
    )

    is_progressive = progressive()
    ceiling = max_drift_distance()

    def push(value: str, source: str, distance: int = 0, confirm: bool = False) -> None:
        text = str(value)
        if not text or text in seen or len(items) >= MAX_CANDIDATES:
            return
        seen.add(text)
        items.append(Candidate(text, source, distance, confirm))

    # w/o P keeps only the paper's first layer: no observed identifiers, no escalation.
    if is_progressive:
        for value in tau_b:
            push(str(value), "tau_b", confirm=True)
        for value in related_observed:
            push(str(value), "observed")
    if str(original) and value_class(original) != "snowflake":
        if is_write or value_class(original) == "text":
            distances = (1,)
        else:
            distances = tuple(range(1, ceiling + 1))
        for distance in distances:
            edited = structure_edit(str(original), distance)
            if edited:
                push(edited, "structure", distance)
    return Plan(
        True,
        [item.value for item in items],
        [item.value for item in items if item.confirm_eligible],
        items=items,
    )


def failure_branch(category: str, body: str, missing_produced_field: bool) -> str:
    """One branch per response.

    ``advance`` moves to the next planned candidate; ``expand_distance`` keeps
    the same field and widens the edit; ``restore_session`` and
    ``rebuild_freshness`` resend the same value; ``predecessor`` reruns the
    producer first.
    """
    text = body or ""
    if category == "user_not_exist" or _NOT_EXIST.search(text):
        return "advance"
    if category in {"forbidden", "auth_required"} or _IDENTITY.search(text):
        return "restore_session"
    if _FRESH_HINT.search(text):
        return "rebuild_freshness"
    if missing_produced_field:
        return "predecessor"
    return "expand_distance"


@dataclass
class Send:
    value: str
    source: str
    repair: str = "none"


@dataclass
class Exploration:
    sends: List[Send]
    stop: str
    drift_value: str = ""
    confirm_eligible: bool = False


def explore(
    plan: Plan,
    original: str,
    script: Sequence[Dict[str, Any]],
    *,
    driftable: bool = True,
    safety: bool = False,
) -> Exploration:
    """Send the baseline, then walk the one candidate sequence.

    A repair resends the same value. ``advance`` takes the next planned
    candidate; ``expand_distance`` takes the next, which widens the edit for
    the same field because distances are listed in order.
    """
    if safety:
        return Exploration([], "safety_stop")
    if plan.refused_reason:
        return Exploration([], plan.refused_reason)
    cursor: Iterator[Dict[str, Any]] = iter(script)
    sends: List[Send] = []

    def pull() -> Optional[Dict[str, Any]]:
        return next(cursor, None)

    def outcome_of(value: str, source: str) -> str:
        outcome = pull()
        if outcome is None:
            return "exhausted"
        sends.append(Send(value, source, "none"))
        if outcome.get("identity_violation"):
            return "identity_replaced"
        if outcome.get("safety"):
            return "safety_stop"
        if outcome.get("success"):
            return "success"
        branch = failure_branch(
            str(outcome.get("category") or ""),
            str(outcome.get("body") or ""),
            bool(outcome.get("missing_produced")),
        )
        if branch == "advance":
            return "advance"
        if branch == "expand_distance":
            return "expand"
        resent = pull()
        if resent is None:
            return "exhausted"
        sends.append(Send(value, source, branch))
        if resent.get("identity_violation"):
            return "identity_replaced"
        if resent.get("safety"):
            return "safety_stop"
        if resent.get("success"):
            return "success"
        return "advance"

    baseline = outcome_of(str(original), "baseline")
    if baseline in {"identity_replaced", "safety_stop", "exhausted"}:
        return Exploration(sends, baseline)
    if baseline == "success" and not driftable:
        return Exploration(sends, "executed")
    if baseline == "advance" and not plan.items and not driftable:
        return Exploration(sends, "exhausted")
    for item in plan.items:
        result = outcome_of(item.value, item.source)
        if result == "success":
            return Exploration(sends, "drift_recorded", item.value, item.confirm_eligible)
        if result in {"identity_replaced", "safety_stop", "exhausted"}:
            return Exploration(sends, result)
        # advance / expand: both take the next planned candidate.
    return Exploration(sends, "exhausted")
