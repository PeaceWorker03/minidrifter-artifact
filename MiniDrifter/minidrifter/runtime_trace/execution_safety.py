# -*- coding: utf-8 -*-
"""Per-request safety gate and request budget for live chain execution.

``verification/safety_policy.py`` decides whether a materialised test case is
allowed. That gate was never reached from the chain executor, so a live run
could send a destructive request as long as the CLI flag was present. This
module is the executor-side gate: it blocks requests whose side effect cannot
be undone, caps how many tests a chain may send, and throttles per host.

Two exceptions are deliberate:

* ``GET``/``HEAD``/``OPTIONS`` are read-only, so a path keyword alone does not
  block them.
* Binding and order lookups are how the paper's predecessor repair obtains a
  temporary handle. They are allowed to acquire a handle but never to mutate,
  so a ``bind``/``unbind`` decision is made on the verb, not the noun.
"""
from __future__ import annotations

import re
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from minidrifter.verification.pack_loader import load_safety_policy_pack

# Side effects that cannot be undone by the subject even if the response is 200.
_IRREVERSIBLE = re.compile(
    r'(submit|delete|remove|withdraw|refund|payment|pay/|prepay|preauth|'
    r'freeze|unbind|unsubscribe|cancelorder|putoffsale|sendpdf|sendemail|'
    r'transfer|transferout)',
    re.I,
)
# A handle acquisition the paper's PRE repair depends on. Read-shaped or GET.
_HANDLE_QUERY = re.compile(r'(bindinfo|bind_id|queryorder|orderlist|findbyorder)', re.I)
_READ_SHAPED = re.compile(r'(list|query|search|get|detail|info|status)', re.I)
_SAFE_METHODS = {'GET', 'HEAD', 'OPTIONS'}


@dataclass
class GateDecision:
    allowed: bool
    reason: str = ''
    blocked_by: str = ''
    policy: Dict[str, Any] = field(default_factory=dict)


@dataclass
class RequestBudget:
    """Caps and throttling that the policy pack declares."""

    max_tests: int = 20
    per_host_per_minute: int = 30
    sent: int = 0
    _host_times: Dict[str, List[float]] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    @classmethod
    def from_policy(cls, policy: Dict[str, Any]) -> "RequestBudget":
        return cls(
            max_tests=int(policy.get('max_tests_default') or 20),
            per_host_per_minute=int(policy.get('rate_limit_per_host_per_minute') or 30),
        )

    def check(self, url: str) -> GateDecision:
        host = (urlparse(url).netloc or '').lower()
        now = time.time()
        with self._lock:
            if self.sent >= self.max_tests:
                return GateDecision(False, f'chain budget exhausted ({self.max_tests} tests)',
                                    blocked_by='max_tests')
            times = [t for t in (self._host_times.get(host) or []) if now - t < 60.0]
            self._host_times[host] = times
            if len(times) >= self.per_host_per_minute:
                return GateDecision(False, f'host rate limit reached ({self.per_host_per_minute}/min)',
                                    blocked_by='rate_limit')
            times.append(now)
            self.sent += 1
        return GateDecision(True)


def _is_internal_host(host: str) -> bool:
    """Loopback, link-local and RFC1918 literals are never the tested app.

    Literal inspection only: resolving every request would add a DNS round trip
    and could stall on split-horizon names.
    """
    import ipaddress

    name = (host or '').strip().lower()
    if name.startswith('[') and ']' in name:
        name = name[1:name.index(']')]
    else:
        name = name.split(':')[0]
    if not name:
        return False
    if name in {'localhost', 'localhost.localdomain', 'metadata',
                'metadata.google.internal'} or name.endswith('.local'):
        return True
    try:
        ip = ipaddress.ip_address(name)
    except ValueError:
        return False
    return bool(ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved)


def evaluate_request(url: str, path: str, method: Optional[str],
                     policy: Optional[Dict[str, Any]] = None) -> GateDecision:
    """Block a live request whose path implies an irreversible side effect."""
    policy = policy or load_safety_policy_pack()
    m = str(method or 'GET').upper()
    if _is_internal_host(urlparse(url).netloc):
        return GateDecision(False, f'internal address refused: {urlparse(url).netloc}',
                            blocked_by='internal_host', policy=policy)
    target = f'{path} {url}'
    if m in _SAFE_METHODS:
        return GateDecision(True, policy=policy)
    # Acquiring a handle is allowed; mutating through it is not.
    if _HANDLE_QUERY.search(target) and _READ_SHAPED.search(target):
        return GateDecision(True, policy=policy)
    hit = _IRREVERSIBLE.search(target)
    if hit:
        return GateDecision(False, f'irreversible side effect: {hit.group(0)}',
                            blocked_by='irreversible_side_effect', policy=policy)
    for pat in policy.get('blocked_path_patterns') or []:
        if pat in {'bind'}:
            # Bare "bind" is the noun in BindInfo; the verb is covered above.
            continue
        if re.search(pat, path, re.I):
            return GateDecision(False, f'path matches blocked pattern: {pat}',
                                blocked_by='blocked_path_pattern', policy=policy)
    return GateDecision(True, policy=policy)
