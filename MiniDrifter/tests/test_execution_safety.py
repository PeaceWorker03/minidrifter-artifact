# -*- coding: utf-8 -*-
"""Live execution must be gated per request, not only by the CLI flag."""
from __future__ import annotations

import unittest
from unittest.mock import patch

from minidrifter.runtime_trace.chain_executor import ChainExecutor, _build_ssl_context, _insecure_tls_requested
from minidrifter.runtime_trace.execution_safety import (
    RequestBudget,
    evaluate_request,
)


class SafetyGateTests(unittest.TestCase):
    def test_destructive_post_is_blocked(self):
        for path in ('/order/submit', '/api/payment/create', '/user/delete', '/wallet/withdraw'):
            verdict = evaluate_request('https://app.example.com' + path, path, 'POST')
            self.assertFalse(verdict.allowed, path)
            self.assertEqual(verdict.blocked_by, 'irreversible_side_effect')

    def test_read_only_methods_pass(self):
        for method in ('GET', 'HEAD', 'OPTIONS'):
            verdict = evaluate_request('https://app.example.com/order/submit', '/order/submit', method)
            self.assertTrue(verdict.allowed, method)

    def test_bind_lookup_allowed_but_unbind_blocked(self):
        lookup = evaluate_request(
            'https://app.example.com/Wechat/Account/BindInfo/V2',
            '/Wechat/Account/BindInfo/V2', 'POST',
        )
        self.assertTrue(lookup.allowed)
        unbind = evaluate_request('https://app.example.com/account/unbind', '/account/unbind', 'POST')
        self.assertFalse(unbind.allowed)

    def test_internal_hosts_refused(self):
        for host in ('https://127.0.0.1', 'https://localhost', 'https://10.0.0.5',
                     'https://169.254.169.254', 'https://192.168.1.10'):
            verdict = evaluate_request(host + '/api/list', '/api/list', 'POST')
            self.assertFalse(verdict.allowed, host)
            self.assertEqual(verdict.blocked_by, 'internal_host')

    def test_public_host_passes(self):
        verdict = evaluate_request('https://appmini.1hai.cn/api/list', '/api/list', 'POST')
        self.assertTrue(verdict.allowed, verdict.reason)


class BudgetTests(unittest.TestCase):
    def test_max_tests_caps_chain(self):
        budget = RequestBudget(max_tests=3, per_host_per_minute=100)
        for _ in range(3):
            self.assertTrue(budget.check('https://a.example.com/x').allowed)
        denied = budget.check('https://a.example.com/x')
        self.assertFalse(denied.allowed)
        self.assertEqual(denied.blocked_by, 'max_tests')

    def test_per_host_rate_limit(self):
        budget = RequestBudget(max_tests=100, per_host_per_minute=2)
        self.assertTrue(budget.check('https://a.example.com/1').allowed)
        self.assertTrue(budget.check('https://a.example.com/2').allowed)
        denied = budget.check('https://a.example.com/3')
        self.assertFalse(denied.allowed)
        self.assertEqual(denied.blocked_by, 'rate_limit')
        # A different host has its own bucket.
        self.assertTrue(budget.check('https://b.example.com/1').allowed)


class ExecutorSafetyTests(unittest.TestCase):
    def _executor(self, tmp):
        (tmp / 'rpgraph.json').write_text('{"nodes": [], "edges": []}', encoding='utf-8')
        (tmp / 'rcr_pack.json').write_text('{"ccrs": []}', encoding='utf-8')
        return ChainExecutor(tmp, feedback_mode='no_workflow')

    def test_chain_stops_before_destructive_step(self):
        import tempfile
        from pathlib import Path

        tmp = Path(tempfile.mkdtemp())
        ex = self._executor(tmp)
        chain = {
            'chain_id': 'safety:stop',
            'poc_steps': [
                {'step': 1, 'node_id': 'a', 'path': '/api/list', 'method': 'GET', 'inputs': {}},
                {'step': 2, 'node_id': 'b', 'path': '/order/submit', 'method': 'POST', 'inputs': {}},
            ],
            'nodes': {},
        }

        def http(url, data=None, headers=None, method=None, timeout=15):
            return 200, '{"ok": true}', 1.0

        with patch('minidrifter.runtime_trace.chain_executor._http', side_effect=http):
            result = ex.execute_chain(chain, base_url='https://app.example.com', mode='execute')
        self.assertEqual(result['final_status'], 'safety_stopped')
        self.assertEqual(result.get('blocked_at_step'), 2)
        paths = [s.get('path') for s in result['steps']]
        self.assertIn('/order/submit', paths)
        blocked = [s for s in result['steps'] if s.get('safety_blocked')]
        self.assertTrue(blocked)
        self.assertEqual(blocked[0]['status'], 'blocked')

    def test_destructive_step_never_reaches_http(self):
        import tempfile
        from pathlib import Path

        tmp = Path(tempfile.mkdtemp())
        ex = self._executor(tmp)
        chain = {
            'chain_id': 'safety:no-http',
            'poc_steps': [
                {'step': 1, 'node_id': 'a', 'path': '/pay/confirm', 'method': 'POST', 'inputs': {}},
            ],
            'nodes': {},
        }
        sent = []

        def http(url, data=None, headers=None, method=None, timeout=15):
            sent.append(url)
            return 200, '{}', 1.0

        with patch('minidrifter.runtime_trace.chain_executor._http', side_effect=http):
            result = ex.execute_chain(chain, base_url='https://app.example.com', mode='execute')
        self.assertEqual(sent, [])
        self.assertEqual(result['final_status'], 'safety_stopped')


class TlsDefaultTests(unittest.TestCase):
    def test_verification_on_by_default(self):
        with patch.dict('os.environ', {}, clear=False):
            import os
            os.environ.pop('MINIDRIFTER_INSECURE_TLS', None)
            ctx = _build_ssl_context()
            self.assertTrue(ctx.check_hostname)
            self.assertFalse(_insecure_tls_requested())

    def test_insecure_requires_explicit_flag(self):
        with patch.dict('os.environ', {'MINIDRIFTER_INSECURE_TLS': '1'}):
            self.assertTrue(_insecure_tls_requested())
            ctx = _build_ssl_context()
            self.assertFalse(ctx.check_hostname)


if __name__ == '__main__':
    unittest.main()
