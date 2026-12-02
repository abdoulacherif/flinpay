"""services/transactions.py — règlement des transactions.

Ordre garanti : statut (transition atomique pending -> X) PUIS crédit idempotent
côté base. Si le crédit échoue, la transaction reste 'paid' sans credited_at :
advance_transaction() le reprend à la prochaine sollicitation, et les routes
renvoient 500 pour que le prestataire rejoue le webhook.
"""
import logging

from db.supabase import sb_get_one, sb_patch_if_pending
from services import gateway
from services.billing import credit_fp_for_transaction, get_user_by_id
from services.gateway import GatewayError
from services.invoices import mark_invoice_paid_if_applicable
from services.money import reconcile_credit
from services.webhooks import dispatch_merchant_webhooks

logger = logging.getLogger('flinpay.transactions')


def settle_transaction(tx: dict, new_status: str) -> None:
    """À appeler uniquement après une transition atomique réussie.
    Lève MoneyError si le crédit marchand n'a pas pu être enregistré."""
    if new_status == 'paid':
        reconcile_credit(tx)  # MoneyError remonte : le règlement doit être rejoué
        try:
            credit_fp_for_transaction(tx['user_id'], float(tx.get('amount') or 0), tx['token'])
        except Exception as e:
            logger.error(f"[settle] points fidélité: {e}")
        try:
            mark_invoice_paid_if_applicable(tx)
        except Exception as e:
            logger.error(f"[settle] facture: {e}")
        try:
            from services.email import send_payment_notification_email
            merchant = get_user_by_id(tx['user_id'])
            if merchant:
                send_payment_notification_email(merchant, tx)
        except Exception:
            pass
    try:
        dispatch_merchant_webhooks(
            tx['user_id'], 'payment.success' if new_status == 'paid' else 'payment.failed', tx)
    except Exception as e:
        logger.warning(f"[settle] webhook: {e}")


def advance_transaction(tx: dict) -> None:
    """Fait avancer une transaction (prestataire -> base) puis reprend le crédit
    s'il est en attente. Idempotent. Lève MoneyError si le crédit échoue."""
    if tx.get('status') == 'pending' and tx.get('gateway_reference'):
        try:
            remote = gateway.collection_status(tx['gateway_reference'])
            new_status = gateway.map_remote_status(remote.get('status'))
        except GatewayError as e:
            logger.info(f"[transactions] statut prestataire indisponible: {e}")
            new_status = 'pending'
        if new_status != 'pending':
            update = {'status': new_status}
            if new_status == 'paid':
                from datetime import datetime
                update['paid_at'] = datetime.utcnow().isoformat()
            if sb_patch_if_pending('transactions', 'token', tx['token'], update):
                tx['status'] = new_status
                settle_transaction(tx, new_status)
                return
            refreshed = sb_get_one('transactions', 'token', tx['token'])
            if refreshed:
                tx.update(refreshed)
    if tx.get('status') == 'paid' and not tx.get('credited_at'):
        reconcile_credit(tx)
