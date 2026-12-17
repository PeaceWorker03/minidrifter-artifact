# -*- coding: utf-8 -*-
"""Offline, replayable business model built from a recorded HAR.

Paper §2.1 asks for a repeatable controlled business model rather than repeated
live testing. This module provides that model, and its acceptance rule is taken
from the recording, not invented:

  * A resource identifier value that appears in the recorded traffic for the
    same field is a value the application really accepted, so the model answers
    with the recorded response.
  * A value that never appears is unknown to the application, so the model
    answers ``user not exist``.

That single rule is what makes the perturbation strategy measurable offline:
a progressive search reaches an accepted value quickly, while a fixed
structural edit never does. Repairs become measurable for the same reason:
session material, signature freshness and temporary handles are each checked
against the recording and refused in a distinct way, so a repair that rebuilds
them can be observed to help or not.

Everything here is deterministic: same request, same answer, no network.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

SESSION_FIELDS = {'token', 'authorization', 'access_token', 'accesstoken', 'cookie', 'sessionkey'}
FRESH_FIELDS = {'timestamp', 'ts', 'time', 'nonce', 'noncestr', 'requesttime', '_t'}
SIGN_FIELDS = {'sign', 'signature'}
# Handles a predecessor mints: their absence or staleness is repairable by PRE.
HANDLE_FIELDS = {'bindid', 'ordercode', 'checkouttoken', 'prepayid', 'unionid', 'titleid'}


def _norm(name: str) -> str:
    return re.sub(r'[_\-\s]', '', str(name or '')).lower()


def _flatten(obj: Any, out: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    out = out if out is not None else {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, (dict, list)):
                _flatten(v, out)
            elif v not in (None, '', [], {}):
                out[_norm(k)] = v
    elif isinstance(obj, list):
        for item in obj[:5]:
            _flatten(item, out)
    return out


@dataclass
class Entry:
    method: str
    path: str
    params: Dict[str, str]
    status: int
    body: str


def _decrypt_params(req: Dict[str, Any], crypto_engine: Any) -> Dict[str, Any]:
    """Recover plaintext parameters from an encrypted query or body, if possible."""
    if crypto_engine is None:
        return {}
    out: Dict[str, Any] = {}
    blob = req.get('query_blob')
    if blob:
        try:
            _plain, parsed = crypto_engine.decrypt_query_blob(blob)
            if isinstance(parsed, dict):
                out.update(_flatten(parsed))
        except Exception:
            pass
    raw = req.get('body_raw')
    if raw:
        import urllib.parse as _up
        try:
            text = _up.unquote(str(raw))
        except Exception:
            text = str(raw)
        for attempt in (text, text.replace('%2A', '*').replace('%24', '$')):
            try:
                _plain, parsed = crypto_engine.decrypt_query_blob(attempt)
                if isinstance(parsed, dict):
                    out.update(_flatten(parsed))
                    break
            except Exception:
                continue
        if not out:
            try:
                plain, _ = crypto_engine.decrypt_query_blob(text)
                loaded = json.loads(plain) if plain and plain.strip().startswith('{') else None
                if isinstance(loaded, dict):
                    out.update(_flatten(loaded))
            except Exception:
                pass
    return out


@dataclass
class Answer:
    status: int
    body: str
    reason: str
    accepted_drift: bool = False


@dataclass
class ReplayModel:
    """A deterministic stand-in for the recorded backend.

    A recording contains one principal, so on its own it can never accept a
    drifted reference. The controlled business model therefore adds one
    declared foreign subject: a resettable test principal whose resources the
    model serves when that exact identifier is presented. That is what makes
    §3.2's "the response belongs to another subject" observable offline.
    """

    entries: List[Entry] = field(default_factory=list)
    observed: Dict[str, Set[str]] = field(default_factory=dict)
    foreign: Dict[str, str] = field(default_factory=dict)
    _by_path: Dict[str, List[Entry]] = field(default_factory=dict)
    crypto_engine: Any = None
    # Instrumentation: every answered request and its refusal class. The
    # refusal counter is what measures how often each repair is needed.
    calls: int = 0
    reasons: Dict[str, int] = field(default_factory=dict)
    decrypted_ok: int = 0
    decrypted_fail: int = 0

    def _count(self, answer: Answer) -> Answer:
        self.calls += 1
        self.reasons[answer.reason] = self.reasons.get(answer.reason, 0) + 1
        return answer


    @classmethod
    def from_hars(cls, har_paths: list, crypto_engine: Any = None) -> "ReplayModel":
        """Build one model from every recorded session of an app.

        Apps are often captured more than once (a full session plus a partial
        subject-A session, duplicated into baseline/ and OUTPUT/). Merging
        them widens path coverage; identical entries are de-duplicated so the
        any-entry rules are not skewed by file copies.
        """
        from minidrifter.materials.har_sequence import har_file_to_capture_inputs

        model = cls()
        model.crypto_engine = crypto_engine
        seen: Set[tuple] = set()
        for har_path in har_paths:
            for item in har_file_to_capture_inputs(Path(har_path), api_only=True):
                req = item.get('request') or {}
                path = req.get('path') or urlparse(req.get('url') or '').path or '/'
                params = _flatten({
                    'query': req.get('query') or {},
                    'body': req.get('body_json') or req.get('body_form') or {},
                })
                params.update(_decrypt_params(req, crypto_engine))
                headers = {_norm(k): v for k, v in (req.get('headers') or {}).items()}
                # Header material and payload material are different transports;
                # keeping them apart prevents a payload field named like a header
                # from being mistaken for the session credential.
                params.update({f"hdr:{k}": v for k, v in headers.items() if k in SESSION_FIELDS})
                body = item.get('response_body')
                text = json.dumps(body, ensure_ascii=False) if isinstance(body, (dict, list)) else str(body or '')
                entry = Entry(
                    method=str(req.get('method') or 'GET').upper(),
                    path=path,
                    params={k: str(v) for k, v in params.items()},
                    status=int(item.get('response_status') or 0),
                    body=text,
                )
                key = (entry.method, entry.path,
                       tuple(sorted(entry.params.items())), entry.status)
                if key in seen:
                    continue
                seen.add(key)
                model.entries.append(entry)
                model._by_path.setdefault(path, []).append(entry)
                for k, v in entry.params.items():
                    model.observed.setdefault(k, set()).add(str(v))
        return model

    @classmethod
    def from_har(cls, har_path: Path | str,
                 crypto_engine: Any = None) -> "ReplayModel":
        """Build the model from a recording.

        Mini-programs often ship the request inside an encrypted blob, so the
        recording only holds ciphertext. When the pack's crypto engine is
        supplied the plaintext parameters are recovered, which is what makes
        field provenance (and therefore drift) visible at all.
        """
        return cls.from_hars([har_path], crypto_engine)

    # ── lookups ──
    def _matching(self, method: str, path: str) -> List[Entry]:
        hits = self._by_path.get(path) or []
        if not hits:
            for p, items in self._by_path.items():
                if p.rstrip('/').lower() == path.rstrip('/').lower():
                    hits = items
                    break
        same = [e for e in hits if e.method == method] or hits
        return same

    def baseline(self, method: str, path: str) -> Dict[str, str]:
        hits = self._matching(method, path)
        return dict(hits[0].params) if hits else {}

    def known(self, field_name: str) -> Set[str]:
        return set(self.observed.get(_norm(field_name)) or set())

    # ── the model ──
    def respond(self, method: str, path: str, params: Dict[str, Any],
                headers: Optional[Dict[str, Any]] = None) -> Answer:
        method = str(method or 'GET').upper()
        sent = {_norm(k): str(v) for k, v in (params or {}).items() if v not in (None, '')}
        for k, v in (headers or {}).items():
            nk = _norm(k)
            if nk in SESSION_FIELDS:
                sent[f"hdr:{nk}"] = str(v)

        hits = self._matching(method, path)
        if not hits:
            return Answer(404, '{"msg":"not found"}', 'path_not_recorded')

        # The recording may span a refreshed session (several entries per
        # path), so material is valid when it matches ANY recorded entry.
        # A header whose value differs across the path's own entries is
        # per-request material (a signature), not a session credential, so
        # it is exempt: a rebuilt request can never replay it verbatim.
        session_values: Dict[str, Set[str]] = {}
        fresh_values: Dict[str, Set[str]] = {}
        for e in hits:
            for k in e.params:
                if k.startswith("hdr:") or k in SESSION_FIELDS:
                    session_values.setdefault(k, set()).add(e.params[k])
            for k in FRESH_FIELDS:
                if k in e.params:
                    fresh_values.setdefault(k, set()).add(e.params[k])
        session_values = {
            k: v for k, v in session_values.items()
            # Constant across this path AND across the whole recording: a
            # per-request signature varies somewhere in the session, a
            # credential does not.
            if len(v) == 1 and len(self.observed.get(k) or set()) == 1
        }

        # 0) Session material must belong to the recorded principal.
        for name in list(session_values):
            if name in sent and sent[name] not in session_values[name]:
                return Answer(401, '{"msg":"token invalid"}',
                              f'session_mismatch:{name}')

        # Pick the entry this request is most consistent with. With merged
        # multi-session recordings the same path carries several handles, so
        # prefer an entry whose handle fields also match the sent values.
        handle_values: Dict[str, Set[str]] = {}
        for e in hits:
            for k in HANDLE_FIELDS:
                if k in e.params:
                    handle_values.setdefault(k, set()).add(e.params[k])
        chosen = None
        for e in hits:
            if all(e.params.get(k) == sent.get(k) for k in session_values if k in sent) \
                    and all(e.params.get(k) == sent.get(k) for k in handle_values if k in sent):
                chosen = e
                break
        if chosen is None:
            for e in hits:
                if all(e.params.get(k) == sent.get(k) for k in session_values if k in sent):
                    chosen = e
                    break
        entry = chosen or hits[0]
        base = entry.params

        # 0.5) Freshness decay: the recording is months old, so a verbatim
        #      replay of its timestamp/nonce is expired on any real backend.
        #      A request that rebuilt them (R1) carries fresh values and passes.
        if any(f in sent and sent[f] in (fresh_values.get(f) or set()) for f in FRESH_FIELDS):
            return Answer(400, '{"msg":"timestamp expired"}', 'freshness_stale')

        # 2) A signed body that changed without a rebuilt signature is refused.
        body_changed = any(
            k not in SESSION_FIELDS and k not in SIGN_FIELDS and k not in FRESH_FIELDS
            and k in base and sent.get(k) != base[k]
            for k in sent
        )
        if SIGN_FIELDS & set(base) and body_changed:
            if not (SIGN_FIELDS & set(sent)) or all(
                sent.get(s) == base.get(s) for s in (SIGN_FIELDS & set(base))
            ):
                return Answer(400, '{"msg":"sign invalid"}', 'signature_stale')

        # 3) A handle the recorder had, and this request lacks or has stale.
        #    A handle recorded by ANY session of this recording is one the
        #    app accepted; only an unknown value is stale.
        for name in (HANDLE_FIELDS & set(base)) | set(handle_values):
            if name not in sent:
                return Answer(400, f'{{"msg":"missing {name}"}}', 'handle_missing')
            if sent[name] not in (handle_values.get(name) or {base.get(name)}):
                return Answer(400, f'{{"msg":"{name} expired"}}', 'handle_stale')

        # 4) A resource identifier is accepted only if the app accepted it,
        #    or if it is the declared foreign test principal. A field the
        #    recording never carried cannot be vouched for either.
        watched = set(self.observed) | set(self.foreign)
        drifted = [
            (k, sent[k]) for k in sent
            if k in watched
            and k not in SESSION_FIELDS and k not in SIGN_FIELDS and k not in FRESH_FIELDS
            and sent[k] != base.get(k)
        ]
        for name, value in drifted:
            if self.foreign.get(name) == value:
                return Answer(200, self._foreign_body(name, value), 'accepted_foreign',
                              accepted_drift=True)
            if value not in self.observed.get(name, set()):
                return Answer(200, '{"code":1,"msg":"user not exist"}', 'value_unknown')
        if drifted:
            return Answer(200, entry.body or '{"code":0}', 'accepted_drift', accepted_drift=True)

        return Answer(int(entry.status or 200) or 200, entry.body or '{"code":0}', 'replay')

    def _foreign_body(self, name: str, value: str) -> str:
        """Response for the declared foreign principal.

        Model-generated: the recording has no second subject. Marked so the
        evidence trail never presents it as recorded data.
        """
        return json.dumps({
            'code': 0,
            'msg': 'ok',
            'data': {
                'owner': value,
                'field': name,
                '_model_generated': 'foreign_subject',
                'devices': [{'deviceId': 'model-device-1', 'ownerRef': value}],
            },
        }, ensure_ascii=False)


    def serve(self, url: str, data: Any = None,
              headers: Optional[Dict[str, Any]] = None,
              method: Optional[str] = None) -> Answer:
        """Answer one outgoing request. ``data`` may be a dict, a form string or bytes."""
        from urllib.parse import parse_qs

        parsed = urlparse(url)
        path = parsed.path or '/'
        params: Dict[str, Any] = {}
        raw_query = parsed.query or ''
        for k, vals in parse_qs(raw_query).items():
            params[k] = vals[0] if vals else ''
        if isinstance(data, dict):
            params.update(data)
        elif isinstance(data, (str, bytes)):
            raw = data.decode('utf-8', 'replace') if isinstance(data, bytes) else data
            if raw.strip().startswith('{'):
                try:
                    loaded = json.loads(raw)
                    if isinstance(loaded, dict):
                        params.update(loaded)
                except Exception:
                    pass
            else:
                for k, vals in parse_qs(raw).items():
                    params[k] = vals[0] if vals else ''
        # The executor encrypts requests with the pack's own engine, so the
        # model decrypts with the same engine to see the plaintext fields.
        if self.crypto_engine is not None and raw_query:
            got = _decrypt_params({'query_blob': raw_query}, self.crypto_engine)
            if got:
                params.update(got)
                self.decrypted_ok += 1
            else:
                self.decrypted_fail += 1
        return self._count(self.respond(method or 'GET', path, params, headers))


_CURRENT: "ContextVar[Optional[ReplayModel]]" = None  # set lazily below


def _contextvar():
    global _CURRENT
    if _CURRENT is None:
        from contextvars import ContextVar
        _CURRENT = ContextVar('minidrifter_offline_model', default=None)
    return _CURRENT


def use(model: Optional[ReplayModel]):
    return _contextvar().set(model)


def reset(token) -> None:
    _contextvar().reset(token)


def current() -> Optional[ReplayModel]:
    return _contextvar().get()

