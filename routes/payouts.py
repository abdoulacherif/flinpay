import logging
import math
import re

from flask import Blueprint, request, jsonify, render_template

from config import config
from extensions import limiter
from db.supabase import sb_get_eq
from services.auth import user_required, get_current_user, csrf_protect
from services.restrictions import is_withdrawal_blocked, withdrawal_block_message
from services.activity_log import log_user_activity
from services.billing import get_currency_for_country, get_balances
from services.features import merchant_payout_denial
from services.money import MoneyError, cancel_payout, request_payout

logger = logging.getLogger('flinpay.routes.payouts')

payouts_bp = Blueprint('payouts', __name__)

_IDEM_RE = re.compile(r'^[A-Za-z0-9_\-]{8,64}$')


@payouts_bp.route('/payouts')
@user_required
def payouts_page():
    return render_template('payouts.html', user=get_current_user())


@payouts_bp.route('/api/payouts/mine', methods=['GET'])
@user_required
def api_my_payouts():
    payouts = sb_get_eq('payouts', 'user_id', request.user_id, extra_query='order=created_at.desc')
    return jsonify({'ok': True, 'payouts': payouts})


@payouts_bp.route('/api/payouts/mine', methods=['POST'])
@user_required
@csrf_protect
@limiter.limit('10 per hour')
def api_request_payout():
    user = get_current_user()
    if user.get('kyc_status') != 'verified':
        return jsonify({'ok': False, 'error': 'Vérifiez votre identité avant de demander un retrait'}), 403
    if is_withdrawal_blocked(user):
        log_user_activity(request.user_id, 'payout_blocked', {})
        return jsonify({'ok': False, 'error': withdrawal_block_message(user)}), 403

    data = request.get_json(silent=True) or {}
    try:
        amount = float(data.get('amount'))
    except (TypeError, ValueError):
        return jsonify({'ok': False, 'error': 'Montant invalide'}), 400
    if not math.isfinite(amount) or amount <= 0:
        return jsonify({'ok': False, 'error': 'Montant invalide'}), 400
    amount = round(amount, 2)
    if amount < config.PAYOUT_MIN_AMOUNT:
        return jsonify({'ok': False, 'error': f'Le montant minimum de retrait est de {config.PAYOUT_MIN_AMOUNT}'}), 400

    phone = (data.get('phone') or '').strip()[:30]
    operator = (data.get('operator') or '').strip()[:30]
    if not phone or not operator:
        return jsonify({'ok': False, 'error': 'Opérateur et numéro de téléphone requis'}), 400

    withdraw_country = (data.get('country') or user.get('country') or '').strip().upper()
    if withdraw_country not in {c['code'] for c in config.COUNTRIES}:
        return jsonify({'ok': False, 'error': 'Pays invalide'}), 400

    denial = merchant_payout_denial(user, withdraw_country, operator)
    if denial:
        log_user_activity(request.user_id, 'payout_blocked', {'country': withdraw_country, 'operator': operator})
        return jsonify({'ok': False, 'error': denial}), 403

    idem = (request.headers.get('Idempotency-Key') or '').strip() or None
    if idem and not _IDEM_RE.match(idem):
        return jsonify({'ok': False, 'error': 'Idempotency-Key invalide'}), 400

    withdraw_currency = get_currency_for_country(withdraw_country)
    fee = round(amount * config.PAYOUT_FEE_PERCENT / 100, 2)
    net_amount = round(amount - fee, 2)

    try:
        res = request_payout(
            user_id=request.user_id, currency=withdraw_currency, amount=amount,
            fee=fee, net=net_amount, phone=phone, operator=operator,
            country=withdraw_country, note=(data.get('note') or '').strip()[:500], idem=idem,
        )
    except MoneyError as e:
        if e.code == 'insufficient_balance':
            available = get_balances(user).get(withdraw_currency, 0.0)
            return jsonify({'ok': False, 'error':
                            f'Solde insuffisant en {withdraw_currency} (disponible : {available:,.0f})'}), 400
        if e.code.startswith('http_409'):
            return jsonify({'ok': False, 'error': 'Demande déjà en cours de traitement'}), 409
        return jsonify({'ok': False, 'error': 'Erreur lors de la demande de retrait'}), 500

    if not res.get('duplicate'):
        log_user_activity(request.user_id, 'payout_requested', {
            'amount': amount, 'currency': withdraw_currency, 'phone_last4': phone[-4:]})
    return jsonify({'ok': True, 'duplicate': bool(res.get('duplicate')), 'payout': {
        'id': res['payout_id'], 'status': 'pending', 'amount': amount,
        'fee': fee, 'net_amount': net_amount, 'currency': withdraw_currency}})


@payouts_bp.route('/api/payouts/mine/<int:pid>', methods=['DELETE'])
@user_required
@csrf_protect
def api_cancel_payout(pid):
    try:
        cancel_payout(request.user_id, pid)
    except MoneyError as e:
        if e.code == 'not_found':
            return jsonify({'ok': False, 'error': 'Introuvable'}), 404
        if e.code == 'not_pending':
            return jsonify({'ok': False, 'error': 'Seuls les retraits en attente peuvent être annulés'}), 400
        return jsonify({'ok': False, 'error': 'Annulation impossible'}), 500
    log_user_activity(request.user_id, 'payout_cancelled', {'payout_id': pid})
    return jsonify({'ok': True})
