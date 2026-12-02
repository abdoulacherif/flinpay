"""
services/invoices.py — logique de facturation partagée entre routes/invoices.py
(gestion des factures) et routes/payments.py (rapprochement paiement -> facture
quand un paiement lié à une facture passe à 'paid'). Séparé dans un module de
service pour éviter un import circulaire entre ces deux blueprints.
"""
import logging
import math
from datetime import datetime

from db.supabase import sb_get_eq, sb_patch_multi

logger = logging.getLogger('flinpay.invoices')


def generate_invoice_number(user_id):
    """Numérotation simple et séquentielle par marchand : INV-0001, INV-0002, ..."""
    existing = sb_get_eq('invoices', 'user_id', user_id, extra_query='order=id.desc&limit=1')
    next_num = 1
    if existing:
        last_num = existing[0].get('invoice_number', '')
        try:
            next_num = int(last_num.split('-')[-1]) + 1
        except (ValueError, IndexError):
            next_num = len(sb_get_eq('invoices', 'user_id', user_id)) + 1
    return f'INV-{next_num:04d}'


def mark_invoice_paid_if_applicable(tx):
    """Marque la facture liée comme payée UNIQUEMENT si : même marchand, statut
    sent, même devise, et montant identique au centime. Sinon, rien."""
    invoice_token = tx.get('invoice_token')
    if not invoice_token:
        return False
    rows = sb_get_eq('invoices', 'token', invoice_token)
    if not rows:
        return False
    invoice = rows[0]
    if str(invoice.get('user_id')) != str(tx.get('user_id')):
        logger.critical(f"[invoices] tentative de rapprochement hors marchand token={invoice_token}")
        return False
    if invoice.get('status') in ('paid', 'cancelled', 'draft'):
        return False
    if (invoice.get('currency') or 'XOF') != (tx.get('currency') or 'XOF'):
        return False
    if abs(float(tx.get('amount') or 0) - float(invoice.get('amount') or 0)) > 0.01:
        return False
    return sb_patch_multi('invoices', {'token': invoice_token, 'user_id': invoice['user_id']}, {
        'status': 'paid', 'paid_at': datetime.utcnow().isoformat(),
    })


def compute_invoice_amount(items):
    total = 0.0
    for it in items:
        try:
            total += float(it.get('quantity', 1)) * float(it.get('unit_price', 0))
        except (TypeError, ValueError):
            raise ValueError('ligne de facture invalide')
    return round(total, 2)


def clean_invoice_items(items):
    """Valide et nettoie une liste d'articles de facture. Retourne (items_valides,
    message_erreur_ou_None). Centralisé ici pour que la création ET la
    modification d'une facture appliquent exactement les mêmes règles."""
    if not isinstance(items, list) or not items:
        return None, 'Ajoutez au moins un article'
    cleaned = []
    for it in items:
        desc = (it.get('description') or '').strip()[:300]
        try:
            qty = float(it.get('quantity', 1))
            price = float(it.get('unit_price', 0))
        except (TypeError, ValueError):
            return None, 'Quantité ou prix invalide'
        if (not desc or not math.isfinite(qty) or not math.isfinite(price)
                or qty <= 0 or price < 0 or qty > 1_000_000 or price > 1_000_000_000):
            return None, 'Article invalide (description, quantité ou prix)'
        cleaned.append({'description': desc, 'quantity': qty, 'unit_price': price})
    return cleaned, None
