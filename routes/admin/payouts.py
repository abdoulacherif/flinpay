"""routes/admin/payouts.py — retraits côté admin.

Aucune écriture de solde ici : tout passe par services/money (fonctions SQL
atomiques). Pas de création forcée au-delà du solde, pas de suppression : un
retrait ne disparaît jamais, il passe à failed (remboursé une seule fois).
"""
import logging
import math

from flask import Blueprint, request, jsonify

from config import config
from db.supabase import sb_get
from services.auth import admin_required, csrf_protect
from services.audit import log_admin_action
from services.billing import get_user_by_id, get_currency_for_country
from services.money import MoneyError, admin_set_payout_status, request_payout
from services.restrictions import is_withdrawal_blocked

logger = logging.getLogger('flinpay.routes.admin.payouts')

admin_payouts_bp = Blueprint('admin_payouts', __name__)


@admin_payouts_bp.route('/api/admin/payouts', methods=['GET'])
@admin_required
def api_admin_get_payouts():
    return jsonify({'ok': True, 'items': sb_get('payouts', 'order=created_at.desc&limit=500')})


@admin_payouts_bp.route('/api/admin/payouts', methods=['POST'])
@admin_required
@csrf_protect
def api_admin_create_payout():
    data = request.get_json(silent=True) or {}
    target_user_id = str(data.get('user_id') or '')
    phone = str(data.get('phone') or '').strip()[:30]
    operator = str(data.get('operator') or '').strip()[:30]
    try:
        amount = float(data.get('amount'))
    except (TypeError, ValueError):
        return jsonify({'ok': False, 'error': 'Montant invalide'}), 400
    if not math.isfinite(amount) or amount <= 0 or not target_user_id or not phone or not operator:
        return jsonify({'ok': False, 'error': 'user_id, amount, phone et operator sont requis'}), 400
    amount = round(amount, 2)

    target = get_user_by_id(target_user_id)
    if not target:
        return jsonify({'ok': False, 'error': 'Marchand introuvable'}), 404
    if is_withdrawal_blocked(target):
        return jsonify({'ok': False, 'error': 'Ce compte est restreint : retrait refusé'}), 403

    country = (data.get('country') or target.get('country') or '').strip().upper()
    currency = get_currency_for_country(country)
    fee = round(amount * config.PAYOUT_FEE_PERCENT / 100, 2)
    try:
        res = request_payout(
            user_id=target_user_id, currency=currency, amount=amount, fee=fee,
            net=round(amount - fee, 2), phone=phone, operator=operator,
            country=country, note=str(data.get('note') or '')[:500], idem=None,
        )
    except MoneyError as e:
        msg = 'Solde insuffisant' if e.code == 'insufficient_balance' else 'Erreur lors de la création du retrait'
        return jsonify({'ok': False, 'error': msg}), 400

    log_admin_action('payout_create', {'target_user_id': target_user_id, 'amount': amount,
                                       'currency': currency, 'payout_id': res['payout_id']})
    return jsonify({'ok': True, 'payout_id': res['payout_id']})


@admin_payouts_bp.route('/api/admin/payouts/<int:pid>', methods=['PUT'])
@admin_required
@csrf_protect
def api_admin_update_payout(pid):
    data = request.get_json(silent=True) or {}
    new_status = data.get('status')
    if new_status not in ('paid', 'failed'):
        return jsonify({'ok': False, 'error': 'Statut invalide (paid ou failed)'}), 400
    try:
        res = admin_set_payout_status(pid, new_status)
    except MoneyError as e:
        if e.code == 'not_found':
            return jsonify({'ok': False, 'error': 'Introuvable'}), 404
        if e.code == 'invalid_transition':
            return jsonify({'ok': False, 'error': 'Transition interdite : seul un retrait en attente peut changer de statut'}), 409
        return jsonify({'ok': False, 'error': 'Mise à jour impossible'}), 500
    if not res.get('duplicate'):
        log_admin_action('payout_status', {'payout_id': pid, 'new_status': new_status})
    return jsonify({'ok': True, 'duplicate': bool(res.get('duplicate'))})


@admin_payouts_bp.route('/api/admin/payouts/<int:pid>', methods=['DELETE'])
@admin_required
@csrf_protect
def api_admin_delete_payout(pid):
    log_admin_action('payout_delete_refused', {'payout_id': pid})
    return jsonify({'ok': False, 'error': 'Suppression interdite : un retrait se clôture en failed ou paid'}), 405
