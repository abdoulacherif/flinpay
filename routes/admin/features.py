"""routes/admin/features.py — pilotage des pages, fonctionnalités, opérateurs et
pays, pour tous les comptes (flag global) ou pour un compte (override).
Chaque modification est journalisée dans le journal d'audit admin."""
import logging
import re

from flask import Blueprint, jsonify, render_template, request

from services import features as F
from services.audit import log_admin_action
from services.auth import admin_required, csrf_protect, get_current_user

logger = logging.getLogger('flinpay.routes.admin.features')

admin_features_bp = Blueprint('admin_features', __name__)
_MAX_BULK = 500


def _reason(body) -> str:
    return str((body or {}).get('reason') or '').strip()[:300]


@admin_features_bp.route('/admin/features')
@admin_required
def admin_features_page():
    return render_template('admin_features.html', user=get_current_user())


@admin_features_bp.route('/api/admin/features', methods=['GET'])
@admin_required
def api_list_global():
    try:
        return jsonify({'ok': True, 'items': F.list_global()})
    except Exception as e:
        logger.error(f"[admin_features] lecture: {e}")
        return jsonify({'ok': False, 'error': 'Lecture impossible'}), 503


@admin_features_bp.route('/api/admin/features/<path:key>', methods=['PUT'])
@admin_required
@csrf_protect
def api_set_global(key):
    body = request.get_json(silent=True) or {}
    enabled = body.get('enabled')
    reason = _reason(body)
    if not F.is_valid_key(key) or not isinstance(enabled, bool):
        return jsonify({'ok': False, 'error': 'Clé ou valeur invalide'}), 400
    if not reason:
        return jsonify({'ok': False, 'error': 'Un motif est requis'}), 400
    try:
        F.set_global(key, enabled, request.user_id)
    except Exception as e:
        logger.error(f"[admin_features] écriture globale {key}: {e}")
        return jsonify({'ok': False, 'error': 'Écriture refusée'}), 503
    log_admin_action('feature_global_set', {'key': key, 'enabled': enabled, 'reason': reason})
    return jsonify({'ok': True})


@admin_features_bp.route('/api/admin/users/<user_id>/features', methods=['GET'])
@admin_required
def api_user_features(user_id):
    if not F.UUID_RE.match(user_id or ''):
        return jsonify({'ok': False, 'error': 'Identifiant invalide'}), 400
    try:
        return jsonify({'ok': True, 'items': F.effective_for_user(user_id)})
    except Exception as e:
        logger.error(f"[admin_features] lecture compte: {e}")
        return jsonify({'ok': False, 'error': 'Lecture impossible'}), 503


@admin_features_bp.route('/api/admin/users/<user_id>/features/<path:key>', methods=['PUT'])
@admin_required
@csrf_protect
def api_set_user_feature(user_id, key):
    body = request.get_json(silent=True) or {}
    enabled = body.get('enabled')  # True / False / None = revenir au global
    reason = _reason(body)
    if not F.UUID_RE.match(user_id or '') or not F.is_valid_key(key):
        return jsonify({'ok': False, 'error': 'Paramètres invalides'}), 400
    if enabled is not None and not isinstance(enabled, bool):
        return jsonify({'ok': False, 'error': 'Valeur invalide'}), 400
    if not reason:
        return jsonify({'ok': False, 'error': 'Un motif est requis'}), 400
    try:
        if enabled is None:
            F.clear_override(user_id, key)
        else:
            F.set_override(user_id, key, enabled, reason, request.user_id)
    except Exception as e:
        logger.error(f"[admin_features] écriture compte: {e}")
        return jsonify({'ok': False, 'error': 'Écriture refusée'}), 503
    log_admin_action('feature_user_set', {'target_user_id': user_id, 'key': key,
                                          'enabled': enabled, 'reason': reason})
    return jsonify({'ok': True})


@admin_features_bp.route('/api/admin/features/bulk', methods=['POST'])
@admin_required
@csrf_protect
def api_bulk_user_features():
    body = request.get_json(silent=True) or {}
    user_ids = body.get('user_ids')
    key = body.get('key')
    enabled = body.get('enabled')
    reason = _reason(body)
    if not isinstance(user_ids, list) or not user_ids or len(user_ids) > _MAX_BULK:
        return jsonify({'ok': False, 'error': f'Entre 1 et {_MAX_BULK} comptes requis'}), 400
    if not F.is_valid_key(key) or (enabled is not None and not isinstance(enabled, bool)):
        return jsonify({'ok': False, 'error': 'Clé ou valeur invalide'}), 400
    if not reason:
        return jsonify({'ok': False, 'error': 'Un motif est requis'}), 400
    updated, failed = 0, []
    for uid in user_ids:
        uid = str(uid)
        if not F.UUID_RE.match(uid):
            failed.append(uid)
            continue
        try:
            if enabled is None:
                F.clear_override(uid, key)
            else:
                F.set_override(uid, key, enabled, reason, request.user_id)
            updated += 1
        except Exception:
            failed.append(uid)
    log_admin_action('feature_bulk_set', {'key': key, 'enabled': enabled, 'reason': reason,
                                          'count': updated, 'failed': len(failed)})
    status = 200 if not failed else 207
    return jsonify({'ok': not failed, 'updated': updated, 'failed': failed}), status
