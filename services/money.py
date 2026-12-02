"""services/money.py — point d'entrée UNIQUE pour tout mouvement de solde.

Aucune lecture-puis-écriture de solde ne doit exister ailleurs. Chaque fonction
ici appelle une fonction SQL transactionnelle (verrou de ligne, contrôle de
solde côté base). Une erreur remonte en MoneyError avec un code stable.
"""
import logging

from db.supabase import RpcError, sb_patch, sb_patch_if_pending, sb_rpc

logger = logging.getLogger('flinpay.money')


class MoneyError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _call(fn: str, args: dict) -> dict:
    try:
        res = sb_rpc(fn, args)
    except RpcError as e:
        logger.error(f"[money] {fn} a échoué: {e.code}")
        raise MoneyError(e.code) from e
    if not isinstance(res, dict):
        raise MoneyError('invalid_response')
    if res.get('ok') is not True:
        raise MoneyError(str(res.get('error') or 'rejected'))
    return res


# ── Retraits ───────────────────────────────────────────
def request_payout(*, user_id, currency, amount, fee, net, phone, operator,
                   country, note, idem=None) -> dict:
    return _call('request_payout', {
        'p_user_id': user_id, 'p_currency': currency, 'p_amount': amount,
        'p_fee': fee, 'p_net': net, 'p_phone': phone, 'p_operator': operator,
        'p_country': country, 'p_note': note, 'p_idem': idem,
    })


def cancel_payout(user_id, payout_id) -> dict:
    return _call('cancel_payout', {'p_user_id': user_id, 'p_payout_id': payout_id})


def admin_set_payout_status(payout_id, new_status) -> dict:
    return _call('admin_set_payout_status', {'p_payout_id': payout_id, 'p_new': new_status})


# ── Conversion ─────────────────────────────────────────
def convert_balance(user_id, from_currency, to_currency, amount, converted) -> dict:
    return _call('convert_balance', {
        'p_user_id': user_id, 'p_from': from_currency, 'p_to': to_currency,
        'p_amount': amount, 'p_converted': converted,
    })


# ── Encaissements ──────────────────────────────────────
def reconcile_credit(row: dict) -> None:
    """Crédite le marchand une seule fois. La base vérifie que la transaction
    est bien 'paid' ; l'appel est sûr à rejouer."""
    _call('settle_credit', {'p_tx_token': row['token']})
    row['credited_at'] = row.get('credited_at') or 'settled'


# ── Idempotence des écritures de transaction ───────────
def row_ok(res) -> bool:
    return bool(res) and not (isinstance(res, dict) and res.get('_error'))


def mark_failed(token: str) -> None:
    if not sb_patch_if_pending('transactions', 'token', token, {'status': 'failed'}):
        logger.error(f"[money] impossible de marquer failed token={token}")


def attach_gateway_reference(token: str, result: dict, base_price: float) -> None:
    patched = sb_patch('transactions', 'token', token, {
        'gateway_reference': result['transaction_reference'],
        'client_amount': result['customer_charge'],
        'fee_amount': round(result['customer_charge'] - base_price, 2),
    })
    if not patched:
        logger.critical(f"[money] référence prestataire non enregistrée token={token} "
                        f"ref={result.get('transaction_reference')}")
