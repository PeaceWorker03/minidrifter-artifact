# -*- coding: utf-8 -*-
"""RQ1 component-ablation switches.

Repair flags match §4.6 and the executable alternative kinds:
  RR  -> rebuild_fresh, transform
  PRE -> insert_producer_prefix
  LAR -> restore_binding

§4.5 lists four perturbation operations, but the validator does not expose
four independent generators. Substring, sibling and nearby edits share one
drift_source operator (lightweight). Alternative references from other
requests or responses are fill_har plus history donors (stronger).
M6 therefore disables lightweight edits and M9 disables stronger substitution.
M7 and M8 are not separate runs.

The M1 switch is read by ``workflow_recovery.recover_workflows`` through
``max_backward_hops()``, so a caller does not have to pass the hop limit.
"""
from __future__ import annotations

from dataclasses import dataclass
from contextvars import ContextVar


@dataclass(frozen=True)
class Ablation:
    variant: str
    global_multihop: bool = True
    rr: bool = True
    pre: bool = True
    lar: bool = True
    lightweight: bool = True
    stronger: bool = True
    progressive: bool = True


VARIANTS = {
    # Legacy RQ1 component matrix.
    "M0": Ablation("M0"),
    "M1": Ablation("M1", global_multihop=False),
    "M2": Ablation("M2", rr=False, pre=False, lar=False),
    "M3": Ablation("M3", rr=False),
    "M4": Ablation("M4", pre=False),
    "M5": Ablation("M5", lar=False),
    "M6": Ablation("M6", lightweight=False),
    "M9": Ablation("M9", stronger=False),
    # Paper-aligned six-group design: P / R / R1 / R2 / R3.
    "Full": Ablation("Full"),
    "w/o P": Ablation("w/o P", progressive=False, stronger=False),
    "w/o R": Ablation("w/o R", rr=False, pre=False, lar=False),
    "w/o R1": Ablation("w/o R1", rr=False),
    "w/o R2": Ablation("w/o R2", pre=False),
    "w/o R3": Ablation("w/o R3", lar=False),
    # Eight-row ablation table (E0-E7): two combined configurations.
    "w/o P & R": Ablation("w/o P & R", progressive=False, stronger=False,
                          rr=False, pre=False, lar=False),
    "P + R1 only": Ablation("P + R1 only", pre=False, lar=False),
}

DESIGN = (
    "Full",
    "w/o P",
    "w/o R",
    "w/o R1",
    "w/o R2",
    "w/o R3",
)

_CURRENT: ContextVar[Ablation | None] = ContextVar("minidrifter_ablation", default=None)


def use(variant: str):
    if variant not in VARIANTS:
        raise KeyError(variant)
    return _CURRENT.set(VARIANTS[variant])


def reset(token) -> None:
    _CURRENT.reset(token)


def current() -> Ablation | None:
    return _CURRENT.get()


def max_backward_hops() -> int | None:
    """M1 keeps only the one-hop producer; M0 walks the full backward slice."""
    cfg = _CURRENT.get()
    if cfg is None or cfg.global_multihop:
        return None
    return 1


def progressive() -> bool:
    """Whether candidate generation is progressive (paper §4.5).

    ``w/o P`` falls back to the paper's first layer only: a structure-preserving
    edit at distance 1. Observed identifiers and distance escalation are off,
    so perturbation still happens — it is just no longer progressive.
    """
    cfg = _CURRENT.get()
    return True if cfg is None else cfg.progressive


def max_drift_distance() -> int:
    """Distance ceiling. The paper escalates 1 -> 2 -> 3."""
    return 3 if progressive() else 1


def kind_allowed(kind: str | None) -> bool:
    cfg = _CURRENT.get()
    if cfg is None or not kind:
        return True
    if kind in {"rebuild_fresh", "transform"}:
        return cfg.rr
    if kind == "insert_producer_prefix":
        return cfg.pre
    if kind == "restore_binding":
        return cfg.lar
    if kind == "drift_source":
        return cfg.lightweight
    if kind == "fill_har":
        return cfg.stronger
    return True
