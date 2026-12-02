"""Tests de non-régression des garanties de sécurité. Exécution :
   python -m unittest discover -s tests -v   (depuis la racine du dépôt)"""
import os
import sys
import unittest

os.environ.setdefault('FLASK_ENV', 'development')
os.environ.setdefault('SECRET_KEY', 'x' * 40)
os.environ.setdefault('JWT_SECRET', 'y' * 40)
os.environ.setdefault('SUPABASE_URL', 'https://example.supabase.co')
os.environ.setdefault('SUPABASE_KEY', 'k' * 40)
os.environ.setdefault('GATEWAY_CLIENT_ID', 'client-id-test')
os.environ.setdefault('GATEWAY_CLIENT_SECRET', 'z' * 32)
os.environ.setdefault('GATEWAY_ENVIRONMENT', 'sandbox')
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pyotp  # noqa: E402
from db import supabase as dbs  # noqa: E402
from services import features, gateway, webhooks  # noqa: E402
from services.restrictions import is_operator_blocked  # noqa: E402
from services.totp import verify_totp  # noqa: E402


class TotpTests(unittest.TestCase):
    def test_code_accepted_once(self):
        secret = pyotp.random_base32()
        code = pyotp.TOTP(secret).now()
        step = verify_totp(secret, code, None)
        self.assertIsNotNone(step)
        self.assertIsNone(verify_totp(secret, code, step), 'un code ne doit pas être rejouable')

    def test_malformed_codes_rejected(self):
        self.assertIsNone(verify_totp('JBSWY3DPEHPK3PXP', 'abcdef', None))
        self.assertIsNone(verify_totp('JBSWY3DPEHPK3PXP', '12345', None))
        self.assertIsNone(verify_totp('', '123456', None))


class WebhookTests(unittest.TestCase):
    def test_payload_is_whitelisted(self):
        tx = {'token': 't', 'amount': 1, 'status': 'paid', 'currency': 'XAF',
              'client_phone': '+237600000000', 'ip_address': '10.1.2.3', 'user_agent': 'x'}
        p = webhooks._minimal(tx)
        self.assertNotIn('client_phone', p)
        self.assertNotIn('ip_address', p)
        self.assertNotIn('user_agent', p)
        self.assertEqual(p['status'], 'paid')

    def test_signature_matches_documented_formula(self):
        import hashlib
        import hmac
        body = b'{"a":1}'
        expected = hmac.new(b'secret', b'1700000000.' + body, hashlib.sha256).hexdigest()
        self.assertEqual(webhooks.compute_signature('secret', '1700000000', body), expected)

    def test_internal_targets_refused(self):
        for url in ['https://127.0.0.1/x', 'https://169.254.169.254/latest/meta-data',
                    'https://10.0.0.5/', 'https://192.168.1.1/', 'https://[::1]/',
                    'https://100.64.0.1/', 'http://1.1.1.1/', 'https://user:pw@1.1.1.1/',
                    'https://localhost/', 'https://metadata.google.internal/']:
            self.assertFalse(webhooks.is_safe_webhook_url(url), url)

    def test_public_ip_literal_accepted(self):
        self.assertTrue(webhooks.is_safe_webhook_url('https://1.1.1.1/hook'))


class FeatureTests(unittest.TestCase):
    def test_key_validation(self):
        self.assertTrue(features.is_valid_key('page.payouts'))
        self.assertTrue(features.is_valid_key('network.orange'))
        self.assertFalse(features.is_valid_key('page.payouts;drop'))
        self.assertFalse(features.is_valid_key('admin.users'))

    def test_path_rules(self):
        f = features.feature_for_request
        self.assertEqual(f('/api/payouts/mine', 'POST'), 'feature.payouts')
        self.assertEqual(f('/api/keys', 'GET'), 'page.api_keys')
        self.assertEqual(f('/api/keys', 'POST'), 'feature.api_keys')
        self.assertEqual(f('/payouts', 'HEAD'), 'page.payouts')
        self.assertIsNone(f('/admin/users', 'GET'))
        self.assertIsNone(f('/pay/abc', 'GET'))

    def test_fail_closed_when_store_unavailable(self):
        original = dbs.sb_get_strict

        def broken(*a, **k):
            raise dbs.DbError('panne simulée')
        features.sb_get_strict = broken
        try:
            self.assertFalse(features.is_enabled('11111111-1111-1111-1111-111111111111', 'page.payouts'))
        finally:
            features.sb_get_strict = original


class RestrictionTests(unittest.TestCase):
    def test_operator_normalized_exact_match(self):
        u = {'restricted_operators': ['mtn']}
        self.assertTrue(is_operator_blocked(u, 'mtn_cm'))
        self.assertTrue(is_operator_blocked(u, 'MTN'))
        self.assertFalse(is_operator_blocked(u, 'orange_cm'))
        self.assertTrue(is_operator_blocked(u, ''), 'opérateur vide = bloqué (fail-closed)')


class GatewayRoutingTests(unittest.TestCase):
    def test_find_service_exact_and_fail_closed(self):
        services = [
            {'code': 'orange_cm', 'is_can_collect': True, 'id': 1, 'currency': 'XAF'},
            {'code': 'mtn_cm', 'is_can_collect': True, 'id': 2, 'currency': 'XAF'},
        ]
        original = gateway.list_services
        gateway.list_services = lambda country, currency=None: services
        try:
            self.assertEqual(gateway.find_service('CM', 'mtn')['id'], 2)
            self.assertIsNone(gateway.find_service('CM', ''), 'pas de routage par défaut')
            self.assertIsNone(gateway.find_service('CM', 'mo'), 'pas de correspondance par sous-chaîne')
        finally:
            gateway.list_services = original


if __name__ == '__main__':
    unittest.main()
