import csv
import hashlib
import io
import logging
import math
import uuid as uuid_lib
from datetime import datetime
from urllib.parse import urlparse

from flask import Blueprint, request, jsonify, render_template, Response

from config import config
from extensions import limiter
from db.supabase import (
    sb_get_eq, sb_get_one, sb_post, sb_patch, sb_patch_multi,
    sb_patch_if_pending, sb_delete_multi, sb_storage_upload, sb_storage_public_url, eq,
)
from services.auth import user_required, get_current_user, csrf_protect
from services.billing import (
    get_user_by_id, get_currency_for_country, check_quota,
    link_amount_with_markup, api_amount_with_markup,
)
from services.restrictions import is_login_blocked, is_country_blocked, is_operator_blocked
from services.activity_log import log_user_activity
from services import gateway
from services import fx
from services.transactions import settle_transaction, advance_transaction
from services.tracking import get_request_client_info
from services.features import is_enabled, merchant_payment_denial
from services.money import MoneyError, attach_gateway_reference, mark_failed, row_ok

logger = logging.getLogger('flinpay.routes.payments')

payments_bp = Blueprint('payments', __name__)

VALID_COUNTRY_CODES = {c['code'] for c in config.COUNTRIES}
VALID_CURRENCIES = {c['currency'] for c in config.COUNTRIES}


def _localize_merchant_price(price, merchant_currency, service_currency):
    if merchant_currency == service_currency:
        return price
    return fx.convert(price, merchant_currency, service_currency)


def _check_merchant_restrictions(merchant: dict, country_code: str, operator_code: str):
    return merchant_payment_denial(merchant, country_code, operator_code)


def _safe_redirect(value):
    """Seules les URL https absolues, sans identifiants, sont acceptées.
    Toute autre valeur est refusée (None) : pas de redirection ouverte."""
    if not value:
        return None
    v = str(value).strip()[:500]
    try:
        p = urlparse(v)
    except ValueError:
        return None
    if p.scheme != 'https' or not p.hostname or p.username or p.password:
        return None
    return v


def _parse_amount(val):
    try:
        amt = float(val)
        if not math.isfinite(amt) or amt <= 0 or amt > 100_000_000:
            return None
        return amt
    except (TypeError, ValueError):
        return None

def _find_live_order(user_id, order_id):
    rows = sb_get_eq('transactions', 'user_id', user_id,
                     extra_query=f'order_id=eq.{eq(order_id)}&status=neq.failed&order=created_at.desc&limit=1')
    return rows[0] if rows else None


def _duplicate_response(tx, order_id):
    if not tx:
        return jsonify({'ok': False, 'error': 'Conflit, réessayez'}), 409
    return jsonify({'ok': True, 'duplicate': True, 'token': tx.get('token'), 'order_id': order_id,
                    'amount': tx.get('amount'), 'status': tx.get('status'),
                    'message': 'Transaction déjà existante pour cet order_id.'})


# ── API directe (authentification par clé API) ──────
@payments_bp.route('/api/pay', methods=['POST'])
@limiter.limit('60 per minute')
def api_pay():
    auth = request.headers.get('Authorization', '')
    if not auth.startswith('Bearer '):
        return jsonify({'ok': False, 'error': 'Clé API requise'}), 401
    provided_key = auth[len('Bearer '):].strip()
    key_hash = hashlib.sha256(provided_key.encode()).hexdigest()

    key_row = sb_get_one('api_keys', 'key_hash', key_hash)
    if not key_row or not key_row.get('active'):
        return jsonify({'ok': False, 'error': 'Clé API invalide ou révoquée'}), 401

    user_id = key_row['user_id']
    environment = key_row.get('environment', 'live')
    merchant = get_user_by_id(user_id)
    if not merchant or not merchant.get('is_active', True):
        return jsonify({'ok': False, 'error': 'Compte marchand introuvable'}), 401
    if not is_enabled(user_id, 'feature.api_payments'):
        return jsonify({'ok': False, 'error': 'Les paiements API sont désactivés pour ce compte'}), 403
    sb_patch('api_keys', 'id', key_row['id'], {'last_used_at': datetime.utcnow().isoformat()})

    data = request.get_json(silent=True)
    if not data:
        return jsonify({'ok': False, 'error': 'Données manquantes'}), 400
    for field in ['amount', 'phone', 'client_name', 'order_id']:
        if not data.get(field):
            return jsonify({'ok': False, 'error': f'Champ manquant: {field}'}), 400
    amount = _parse_amount(data['amount'])
    if amount is None:
        return jsonify({'ok': False, 'error': 'Montant invalide'}), 400
    country_code = str(data.get('country', '')).strip().upper()
    if country_code not in VALID_COUNTRY_CODES:
        return jsonify({'ok': False, 'error': 'Pays invalide'}), 400

    order_id = str(data['order_id'])[:120]
    operator = str(data.get('operator', '')).strip()
    is_live = environment != 'sandbox'
    merchant_currency = next((c['currency'] for c in config.COUNTRIES if c['code'] == country_code), 'XOF')

    # Idempotence : un order_id déjà encaissé ou en cours renvoie la transaction existante.
    existing = _find_live_order(user_id, order_id)
    if existing:
        return _duplicate_response(existing, order_id)

    if is_live:
        allowed, quota_error = check_quota(user_id)
        if not allowed:
            return jsonify({'ok': False, 'error': quota_error}), 403
        restriction_error = _check_merchant_restrictions(merchant, country_code, operator)
        if restriction_error:
            log_user_activity(user_id, 'payment_blocked', {'country': country_code, 'operator': operator, 'via': 'api'})
            return jsonify({'ok': False, 'error': restriction_error}), 403

    token = 'fp_tx_' + uuid_lib.uuid4().hex[:20]
    client_info = get_request_client_info()
    tx_payload = {
        'token': token, 'order_id': order_id, 'amount': amount,
        'client_name': str(data['client_name'])[:120], 'client_phone': str(data['phone'])[:30],
        'country': country_code, 'currency': merchant_currency, 'status': 'pending',
        'environment': 'production' if is_live else 'sandbox', 'user_id': user_id, 'operator': operator,
        'user_agent': str(data.get('customer_user_agent') or client_info['user_agent'])[:500],
        'ip_address': str(data.get('customer_ip') or client_info['ip_address'])[:100],
        'referer_url': str(data.get('customer_referrer') or client_info['referer_url'])[:500],
        'created_at': datetime.utcnow().isoformat(),
    }

    if not is_live:
        created = sb_post('transactions', tx_payload)
        if not row_ok(created):
            return jsonify({'ok': False, 'error': 'Erreur interne'}), 500
        log_user_activity(user_id, 'payment_created', {'token': token, 'amount': amount, 'via': 'api', 'sandbox': True})
        return jsonify({'ok': True, 'token': token, 'order_id': order_id, 'amount': amount,
                        'status': 'pending', 'message': 'Notification envoyée au client.'})

    service = gateway.find_service(country_code, operator, for_operation='collect')
    if not service:
        return jsonify({'ok': False, 'error': 'Opérateur indisponible'}), 400
    if service.get('is_need_otp'):
        return jsonify({'ok': False, 'error': 'Code de confirmation (OTP) requis pour cet opérateur', 'requires_otp': True}), 400
    base_price = _localize_merchant_price(amount, merchant_currency, service['currency'])
    if base_price is None:
        return jsonify({'ok': False, 'error': 'Conversion impossible'}), 400
    base_amount = api_amount_with_markup(base_price, operator)
    tx_payload.update({'currency': service['currency'], 'amount': base_price})

    # 1. TRACE AVANT TOUT DÉBIT : si l'insertion échoue, le client n'est jamais débité.
    created = sb_post('transactions', tx_payload)
    if not row_ok(created):
        if isinstance(created, dict) and created.get('_status') == 409:
            return _duplicate_response(_find_live_order(user_id, order_id), order_id)
        logger.error(f"[api_pay] échec création transaction user={user_id}")
        return jsonify({'ok': False, 'error': 'Erreur interne'}), 500

    # 2. ENCAISSEMENT idempotent : la clé est le token persisté à l'étape 1.
    result = gateway.collect_payment(
        base_amount=base_amount, currency=service['currency'], service=service,
        customer_wallet=str(data['phone']), description=f"Commande {order_id}"[:200],
        invoice_reference=order_id, transaction_uuid=token,
    )
    if not result['ok']:
        mark_failed(token)
        return jsonify({'ok': False, 'error': result['error']}), 502

    # 3. Rattachement de la référence prestataire.
    attach_gateway_reference(token, result, base_price)
    log_user_activity(user_id, 'payment_created', {'token': token, 'amount': base_price, 'via': 'api'})
    return jsonify({'ok': True, 'token': token, 'order_id': order_id, 'amount': base_price,
                    'status': 'pending', 'message': 'Notification envoyée au client.'})


# ── Historique / gestion (marchand connecté) ────────
@payments_bp.route('/transactions')
@user_required
def transactions_page():
    return render_template('transactions.html', user=get_current_user())

@payments_bp.route('/sandbox')
@user_required
def sandbox():
    return render_template('sandbox.html', user=get_current_user())

@payments_bp.route('/api/transactions', methods=['GET'])
@user_required
def api_get_transactions():
    txs = sb_get_eq('transactions', 'user_id', request.user_id, extra_query='order=created_at.desc&limit=100')
    return jsonify({'ok': True, 'transactions': txs})

@payments_bp.route('/api/transactions/export', methods=['GET'])
@user_required
def api_export_transactions():
    txs = sb_get_eq('transactions', 'user_id', request.user_id, extra_query='order=created_at.desc')
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(['ID', 'Client', 'Montant', 'Statut', 'Pays', 'Date'])
    for tx in txs:
        writer.writerow([tx.get('token', ''), tx.get('client_name', ''), tx.get('amount', ''), tx.get('status', ''), tx.get('country', ''), tx.get('created_at', '')])
    log_user_activity(request.user_id, 'transactions_exported', {'count': len(txs)})
    return Response(output.getvalue(), mimetype='text/csv', headers={'Content-Disposition': 'attachment; filename=transactions_flinpay.csv'})


def _resolve_transaction_status(tx):
    if not tx.get('gateway_reference'):
        return tx['status']
    try:
        status_data = gateway.collection_status(tx['gateway_reference'])
    except gateway.GatewayError as e:
        logger.info(f"[payments] statut indisponible pour {tx['token']}: {e}")
        return tx['status']
    return gateway.map_remote_status(status_data.get('status'))


@payments_bp.route('/api/transactions/<token>/sync', methods=['POST'])
@user_required
@csrf_protect
def api_sync_transaction(token):
    tx = sb_get_one('transactions', 'token', token)
    if not tx or tx.get('user_id') != request.user_id:
        return jsonify({'ok': False, 'error': 'Introuvable'}), 404
    if not tx.get('gateway_reference'):
        return jsonify({'ok': False, 'error': "Pas de paiement associé"}), 400
    try:
        advance_transaction(tx)
    except MoneyError:
        return jsonify({'ok': False, 'error': 'Règlement en attente, réessayez'}), 503
    return jsonify({'ok': True, 'status': tx['status']})


# ── Liens de paiement (gestion, marchand connecté) ──
@payments_bp.route('/payment-links')
@user_required
def payment_links_page():
    return render_template('payment_links.html', user=get_current_user())

@payments_bp.route('/api/payment-links', methods=['GET'])
@user_required
def api_get_payment_links():
    links = sb_get_eq('payment_links', 'user_id', request.user_id, extra_query='order=created_at.desc')
    for l in links:
        if l.get('image_path'):
            l['image_url'] = sb_storage_public_url('payment-link-images', l['image_path'])
    return jsonify({'ok': True, 'links': links})

@payments_bp.route('/api/payment-links', methods=['POST'])
@user_required
@csrf_protect
def api_create_payment_link():
    data = request.form
    name = (data.get('name') or '').strip()[:120]
    if not name:
        return jsonify({'ok': False, 'error': 'Le nom est requis'}), 400

    amount_type = data.get('amount_type') if data.get('amount_type') in ('fixed', 'flexible') else 'fixed'
    amount, min_amount = None, None
    
    if amount_type == 'fixed':
        amount = _parse_amount(data.get('amount'))
        if amount is None or amount < config.GATEWAY_MIN_AMOUNT:
            return jsonify({'ok': False, 'error': 'Montant invalide'}), 400
    else:
        raw_min = data.get('min_amount')
        if raw_min:
            min_amount = _parse_amount(raw_min)
            if min_amount is None or min_amount < config.GATEWAY_MIN_AMOUNT:
                return jsonify({'ok': False, 'error': 'Montant minimum invalide'}), 400

    image_path = None
    file = request.files.get('image')
    if file and file.filename:
        ext = file.filename.rsplit('.', 1)[-1].lower() if '.' in file.filename else ''
        if ext not in ('jpg', 'jpeg', 'png', 'webp'):
            return jsonify({'ok': False, 'error': 'Formats acceptés: jpg, png, webp'}), 400
        file_bytes = file.read()
        if len(file_bytes) > 5 * 1024 * 1024:
            return jsonify({'ok': False, 'error': 'Image trop volumineuse (5 Mo max)'}), 400
        image_path = f"{request.user_id}/{uuid_lib.uuid4().hex[:12]}.{ext}"
        uploaded = sb_storage_upload('payment-link-images', image_path, file_bytes, file.mimetype or 'image/jpeg')
        if not uploaded['ok']:
            return jsonify({'ok': False, 'error': "Erreur upload image"}), 500

    token = 'pay_' + uuid_lib.uuid4().hex[:12]
    payload = {
        'token': token, 'user_id': request.user_id, 'name': name, 'amount': amount,
        'amount_type': amount_type, 'min_amount': min_amount,
        'description': (data.get('description') or '').strip()[:500],
        'usage_limit': int(data['usage_limit']) if data.get('usage_limit') and str(data.get('usage_limit')).isdigit() else None,
        'expires_at': data.get('expires_at') or None,
        'redirect_url': _safe_redirect(data.get('redirect_url')),
        'thank_you_message': (data.get('thank_you_message') or '').strip()[:500] or None,
        'image_path': image_path, 'active': True, 'views': 0, 'paid_count': 0,
        'created_at': datetime.utcnow().isoformat()
    }
    link = sb_post('payment_links', payload)
    if not link or (isinstance(link, dict) and link.get('_error')):
        return jsonify({'ok': False, 'error': 'Erreur création du lien'}), 500
    log_user_activity(request.user_id, 'payment_link_created', {'token': token, 'name': name})
    return jsonify({'ok': True, 'link': link[0] if isinstance(link, list) else link})


@payments_bp.route('/api/payment-links/<token>', methods=['PUT'])
@user_required
@csrf_protect
def api_update_payment_link(token):
    data = request.get_json() or {}
    allowed = {}
    if 'active' in data: allowed['active'] = bool(data['active'])
    if 'name' in data and isinstance(data['name'], str) and data['name'].strip(): allowed['name'] = data['name'].strip()[:120]
    if 'description' in data: allowed['description'] = (data.get('description') or '').strip()[:500]
    if 'redirect_url' in data: allowed['redirect_url'] = _safe_redirect(data.get('redirect_url'))
    if 'thank_you_message' in data: allowed['thank_you_message'] = (data.get('thank_you_message') or '').strip()[:500] or None
    if 'expires_at' in data: allowed['expires_at'] = data.get('expires_at') or None
    if 'usage_limit' in data:
        raw_limit = data.get('usage_limit')
        allowed['usage_limit'] = int(raw_limit) if str(raw_limit).isdigit() else None
    if 'amount_type' in data and data['amount_type'] in ('fixed', 'flexible'):
        allowed['amount_type'] = data['amount_type']
        if data['amount_type'] == 'fixed':
            if 'amount' in data:
                amt = _parse_amount(data.get('amount'))
                if amt is None or amt < config.GATEWAY_MIN_AMOUNT:
                    return jsonify({'ok': False, 'error': 'Montant invalide'}), 400
                allowed['amount'] = amt
            allowed['min_amount'] = None
        else:
            if 'min_amount' in data:
                min_amt = _parse_amount(data.get('min_amount'))
                if min_amt and min_amt < config.GATEWAY_MIN_AMOUNT:
                    return jsonify({'ok': False, 'error': 'Montant minimum invalide'}), 400
                allowed['min_amount'] = min_amt
            allowed['amount'] = None

    if not allowed: return jsonify({'ok': False, 'error': 'Aucun champ'}), 400

    ok = sb_patch_multi('payment_links', {'token': token, 'user_id': request.user_id}, allowed)
    if not ok: return jsonify({'ok': False, 'error': 'Erreur mise à jour'}), 500
    return jsonify({'ok': True})


@payments_bp.route('/api/payment-links/<token>', methods=['DELETE'])
@user_required
@csrf_protect
def api_delete_payment_link(token):
    ok = sb_delete_multi('payment_links', {'token': token, 'user_id': request.user_id})
    if not ok: return jsonify({'ok': False, 'error': 'Erreur'}), 500
    return jsonify({'ok': True})


# ── Pages publiques : paiement via un lien ──────────
def _link_status(link):
    if not link: return False, 'introuvable'
    if not link.get('active', True): return False, 'inactif'
    if link.get('expires_at'):
        try:
            if datetime.utcnow().date() > datetime.fromisoformat(link['expires_at']).date():
                return False, 'expire'
        except (ValueError, TypeError): pass
    if link.get('usage_limit') and (link.get('paid_count') or 0) >= link['usage_limit']:
        return False, 'limite'
    return True, ''


@payments_bp.route('/pay/<token>')
def pay_page(token):
    link = sb_get_one('payment_links', 'token', token)
    valid, reason = _link_status(link)
    if link and valid:
        # On utilise un patch atomique pour incrémenter la vue, sinon deux appels simultanés s'écrasent.
        sb_patch_multi('payment_links', {'token': token}, {'views': (link.get('views') or 0) + 1})
    
    image_url = sb_storage_public_url('payment-link-images', link['image_path']) if (link and link.get('image_path')) else None
    
    merchant = get_user_by_id(link['user_id']) if link else None
    merchant_currency = get_currency_for_country(merchant.get('country')) if merchant else 'XOF'
    
    return render_template('pay.html', link=link, valid=valid, reason=reason, token=token, image_url=image_url,
                            countries_operators=gateway.build_countries_operators(list(VALID_COUNTRY_CODES)),
                            available_countries=config.COUNTRIES, merchant_currency=merchant_currency)


@payments_bp.route('/api/pay-link/<token>', methods=['POST'])
@limiter.limit('30 per minute')
def api_pay_link(token):
    link = sb_get_one('payment_links', 'token', token)
    valid, reason = _link_status(link)
    if not valid:
        messages = {'introuvable': 'Lien introuvable', 'inactif': 'Désactivé', 'expire': 'Expiré', 'limite': 'Limite atteinte'}
        return jsonify({'ok': False, 'error': messages.get(reason, 'Lien invalide')}), 400

    merchant = get_user_by_id(link['user_id'])
    if not merchant or not merchant.get('is_active', True):
        return jsonify({'ok': False, 'error': 'Lien indisponible'}), 400
    if not is_enabled(link['user_id'], 'feature.payment_links'):
        return jsonify({'ok': False, 'error': 'Ce lien de paiement est indisponible'}), 403

    allowed, quota_error = check_quota(link['user_id'])
    if not allowed:
        return jsonify({'ok': False, 'error': quota_error}), 403

    data = request.get_json(silent=True) or {}
    phone = (data.get('phone') or '').strip()[:30]
    operator = str(data.get('operator', '')).strip()
    customer_country = str(data.get('country', '')).strip().upper()
    if not phone or customer_country not in VALID_COUNTRY_CODES:
        return jsonify({'ok': False, 'error': 'Numéro et pays requis'}), 400

    if link.get('amount_type') == 'flexible':
        amount = _parse_amount(data.get('amount'))
        if amount is None:
            return jsonify({'ok': False, 'error': 'Montant invalide'}), 400
        if link.get('min_amount') and amount < link['min_amount']:
            return jsonify({'ok': False, 'error': f"Minimum {link['min_amount']} XOF"}), 400
    else:
        amount = link['amount']

    customer_name = (data.get('name') or '').strip()[:120] or 'Client'
    merchant_currency = get_currency_for_country(merchant.get('country'))

    restriction_error = _check_merchant_restrictions(merchant, customer_country, operator)
    if restriction_error:
        log_user_activity(link['user_id'], 'payment_blocked', {'country': customer_country, 'via': 'link'})
        return jsonify({'ok': False, 'error': restriction_error}), 403

    service = gateway.find_service(customer_country, operator, for_operation='collect')
    if not service:
        return jsonify({'ok': False, 'error': "Opérateur indisponible"}), 400
    otp = str(data.get('otp') or '').strip() or None
    if service.get('is_need_otp') and not otp:
        return jsonify({'ok': False, 'error': 'Code de confirmation (OTP) requis', 'requires_otp': True}), 400

    base_price = _localize_merchant_price(amount, merchant_currency, service['currency'])
    if base_price is None:
        return jsonify({'ok': False, 'error': "Paiement incompatible"}), 400
    base_amount = link_amount_with_markup(base_price, operator)

    tx_token = 'fp_tx_' + uuid_lib.uuid4().hex[:20]
    ref = 'link_' + uuid_lib.uuid4().hex[:10]
    client_info = get_request_client_info()

    # 1. Trace AVANT l'encaissement.
    created = sb_post('transactions', {
        'token': tx_token, 'order_id': ref,
        'amount': base_price, 'client_name': customer_name, 'client_phone': phone,
        'country': merchant.get('country', ''), 'currency': service['currency'],
        'status': 'pending', 'environment': 'production', 'user_id': link['user_id'],
        'operator': operator, 'payment_link_token': token,
        **client_info,
        'created_at': datetime.utcnow().isoformat(),
    })
    if not row_ok(created):
        return jsonify({'ok': False, 'error': 'Erreur interne'}), 500

    # 2. Encaissement idempotent sur le token.
    result = gateway.collect_payment(
        base_amount=base_amount, currency=service['currency'], service=service,
        customer_wallet=phone, description=(link.get('description') or link['name'])[:200],
        invoice_reference=ref, transaction_uuid=tx_token, otp=otp,
    )
    if not result['ok']:
        mark_failed(tx_token)
        return jsonify({'ok': False, 'error': result['error']}), 502

    attach_gateway_reference(tx_token, result, base_price)
    log_user_activity(link['user_id'], 'payment_created', {'token': tx_token, 'amount': base_price, 'via': 'link'})
    return jsonify({
        'ok': True, 'tx_token': tx_token,
        'confirmation_helper': result.get('confirmation_helper'),
        'confirmation_url': result.get('confirmation_url'),
        'message': 'Notification envoyée.',
    })


@payments_bp.route('/api/pay-status/<tx_token>')
@limiter.limit('10 per minute')
def api_pay_status(tx_token):
    tx = sb_get_one('transactions', 'token', tx_token)
    if not tx:
        return jsonify({'ok': False, 'error': 'Introuvable'}), 404
    try:
        advance_transaction(tx)
    except MoneyError:
        logger.critical(f"[payments] règlement en attente token={tx_token}")
    link = sb_get_one('payment_links', 'token', tx['payment_link_token']) if tx.get('payment_link_token') else None
    return jsonify({
        'ok': True, 'status': tx['status'],
        'message': (link.get('thank_you_message') if link and link.get('thank_you_message') else None) or 'Merci !',
        'redirect_url': link.get('redirect_url') if link else None,
    })


@payments_bp.route('/pay/<token>/merci')
def pay_thank_you(token):
    link = sb_get_one('payment_links', 'token', token)
    message = (link.get('thank_you_message') if link and link.get('thank_you_message') else None) or 'Merci pour votre paiement !'
    return render_template('pay_thanks.html', message=message)