"""Chemin d'encaissement API : trace AVANT débit, idempotence, échec propre.
Base et prestataire sont simulés : ce test vérifie l'ORDRE des opérations."""
import os
import sys
import unittest
from unittest import mock

os.environ.setdefault('FLASK_ENV', 'development')
os.environ.setdefault('SECRET_KEY', 'x' * 40)
os.environ.setdefault('JWT_SECRET', 'y' * 40)
os.environ.setdefault('SUPABASE_URL', 'https://example.supabase.co')
os.environ.setdefault('SUPABASE_KEY', 'k' * 40)
os.environ.setdefault('GATEWAY_CLIENT_ID', 'client-id-test')
os.environ.setdefault('GATEWAY_CLIENT_SECRET', 'z' * 32)
os.environ.setdefault('GATEWAY_ENVIRONMENT', 'sandbox')
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app as app_module  # noqa: E402

MERCHANT_ID = '11111111-1111-1111-1111-111111111111'
SERVICE = {'code': 'mtn_cm', 'currency': 'XAF', 'id': 2, 'is_need_otp': False}


class ApiPayFlowTests(unittest.TestCase):
    def setUp(self):
        self.app = app_module.create_app()
        self.app.config['TESTING'] = True
        self.client = self.app.test_client()
        self.calls = []

    def _patches(self, *, insert_ok=True, collect_ok=True):
        calls = self.calls

        def fake_post(table, data):
            calls.append(('insert', table, data['token']))
            if not insert_ok:
                return {'_error': True, '_status': 500}
            return [data]

        def fake_collect(**kw):
            calls.append(('collect', kw['transaction_uuid']))
            if not collect_ok:
                return {'ok': False, 'error': 'refusé'}
            return {'ok': True, 'transaction_reference': 'REF1', 'customer_charge': 1010.0,
                    'provider_fee': 10.0, 'base_amount': 1000.0, 'confirmation_url': None,
                    'confirmation_helper': None}

        def fake_mark_failed(token):
            calls.append(('mark_failed', token))

        def fake_attach(token, result, base_price):
            calls.append(('attach', token, result['transaction_reference']))

        key_row = {'id': 7, 'user_id': MERCHANT_ID, 'active': True, 'environment': 'live'}
        merchant = {'id': MERCHANT_ID, 'is_active': True, 'country': 'CM', 'restricted_operators': []}
        return [
            mock.patch('routes.payments.sb_get_one', side_effect=lambda t, f, v: key_row if t == 'api_keys' else None),
            mock.patch('routes.payments.get_user_by_id', return_value=merchant),
            mock.patch('routes.payments.is_enabled', return_value=True),
            mock.patch('services.features.is_enabled', return_value=True),
            mock.patch('routes.payments.sb_get_eq', return_value=[]),
            mock.patch('routes.payments.sb_patch', return_value=True),
            mock.patch('routes.payments.check_quota', return_value=(True, None)),
            mock.patch('routes.payments.sb_post', side_effect=fake_post),
            mock.patch('routes.payments.gateway.find_service', return_value=SERVICE),
            mock.patch('routes.payments.gateway.collect_payment', side_effect=fake_collect),
            mock.patch('routes.payments.mark_failed', side_effect=fake_mark_failed),
            mock.patch('routes.payments.attach_gateway_reference', side_effect=fake_attach),
            mock.patch('routes.payments.log_user_activity'),
        ]

    def _post(self):
        return self.client.post('/api/pay', headers={'Authorization': 'Bearer fp_live_testkey'},
                                json={'amount': 1000, 'phone': '+237600000000', 'client_name': 'Client',
                                      'order_id': 'ORD-1', 'country': 'CM', 'operator': 'mtn'})

    def _run(self, **kw):
        patches = self._patches(**kw)
        for p in patches:
            p.start()
        try:
            return self._post()
        finally:
            for p in patches:
                p.stop()

    def test_trace_is_written_before_any_charge(self):
        res = self._run()
        self.assertEqual(res.status_code, 200, res.get_data(as_text=True))
        order = [c[0] for c in self.calls]
        self.assertEqual(order, ['insert', 'collect', 'attach'])
        self.assertEqual(self.calls[0][2], self.calls[1][1], 'clé d\'idempotence = token persisté')

    def test_no_charge_when_trace_cannot_be_written(self):
        res = self._run(insert_ok=False)
        self.assertEqual(res.status_code, 500)
        self.assertNotIn('collect', [c[0] for c in self.calls], 'aucun débit sans transaction')

    def test_failed_charge_is_marked_failed_not_left_pending(self):
        res = self._run(collect_ok=False)
        self.assertEqual(res.status_code, 502)
        self.assertIn('mark_failed', [c[0] for c in self.calls])


if __name__ == '__main__':
    unittest.main()
