"""services/features.py — interrupteurs administrables par page, fonctionnalité,
opérateur (réseau) et pays, pour un compte ou pour tous les comptes.

Résolution, dans l'ordre :
  1. override du compte      (user_feature_overrides)
  2. flag global             (feature_flags : vaut pour tous les comptes)
  3. défaut du registre      (activé)

FAIL-CLOSED : si la base ne répond pas ou renvoie une réponse inexploitable,
la fonctionnalité est refusée. Jamais de repli silencieux vers « autorisé ».
"""
import logging
import re
from datetime import datetime

from db.supabase import DbError, eq, sb_delete_multi, sb_get_strict, sb_upsert
from services.restrictions import is_country_blocked, is_login_blocked, is_operator_blocked

logger = logging.getLogger('flinpay.features')

KEY_RE = re.compile(r'^(page|feature|network|country)\.[a-z0-9_]{2,40}$')
UUID_RE = re.compile(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')

# Registre des pages et fonctionnalités connues. Opérateurs et pays (network.*,
# country.*) sont acceptés dynamiquement, dès qu'ils respectent KEY_RE.
REGISTRY = {
    'page.transactions': 'Page Transactions',
    'page.sandbox': 'Page Sandbox',
    'page.payment_links': 'Page Liens de paiement',
    'page.invoices': 'Page Factures',
    'page.payouts': 'Page Retraits',
    'page.api_keys': 'Page Clés API',
    'page.webhooks': 'Page Webhooks',
    'page.convert': 'Page Conversion',
    'page.billing': 'Page Abonnement',
    'page.rewards': 'Page Récompenses',
    'page.referral': 'Page Parrainage',
    'page.kyc': 'Page Vérification d identité',
    'feature.api_payments': 'Encaissements par API',
    'feature.payment_links': 'Création et paiement par lien',
    'feature.invoices': 'Paiement de factures',
    'feature.payouts': 'Demandes de retrait',
    'feature.api_keys': 'Création de clés API',
    'feature.webhooks': 'Création de webhooks',
    'feature.conversion': 'Conversion de devises',
    'feature.subscription': 'Abonnement Pro',
    'feature.kyc_submit': 'Soumission KYC',
}

# (préfixe de chemin, méthodes concernées ou None pour toutes, clé)
_PATH_RULES = [
    ('/transactions', None, 'page.transactions'),
    ('/api/transactions', None, 'page.transactions'),
    ('/sandbox', None, 'page.sandbox'),
    ('/payment-links', None, 'page.payment_links'),
    ('/api/payment-links', None, 'feature.payment_links'),
    ('/invoices', None, 'page.invoices'),
    ('/api/invoices', ('GET',), 'page.invoices'),
    ('/api/invoices', ('POST', 'PUT', 'DELETE'), 'feature.invoices'),
    ('/payouts', None, 'page.payouts'),
    ('/api/payouts', None, 'feature.payouts'),
    ('/api-keys', None, 'page.api_keys'),
    ('/api/keys', ('GET',), 'page.api_keys'),
    ('/api/keys', ('POST', 'DELETE'), 'feature.api_keys'),
    ('/webhooks', None, 'page.webhooks'),
    ('/api/webhooks', ('GET',), 'page.webhooks'),
    ('/api/webhooks', ('POST', 'DELETE'), 'feature.webhooks'),
    ('/convert', None, 'page.convert'),
    ('/api/fx-preview', None, 'page.convert'),
    ('/api/convert-balance', None, 'feature.conversion'),
    ('/billing', None, 'page.billing'),
    ('/api/billing/subscribe', None, 'feature.subscription'),
    ('/rewards', None, 'page.rewards'),
    ('/api/rewards', None, 'page.rewards'),
    ('/referral', None, 'page.referral'),
    ('/api/referral', None, 'page.referral'),
    ('/kyc', None, 'page.kyc'),
    ('/api/kyc/submit', None, 'feature.kyc_submit'),
]


class FeatureStoreError(Exception):
    pass


def is_valid_key(key) -> bool:
    return bool(KEY_RE.match(key or ''))


def normalize_operator(operator) -> str:
    return (operator or '').strip().lower().split('_')[0]


def feature_for_request(path: str, method: str):
    """Clé de fonctionnalité exigée pour une requête merchant, ou None."""
    method = 'GET' if method == 'HEAD' else method
    for prefix, methods, key in _PATH_RULES:
        if path == prefix or path.startswith(prefix + '/'):
            if methods is None or method in methods:
                return key
    return None


# ── Lecture ────────────────────────────────────────────
def is_enabled(user_id, key) -> bool:
    """True seulement si la fonctionnalité est active pour ce compte. Fail-closed."""
    try:
        rows = sb_get_strict('user_feature_overrides',
                             f'user_id=eq.{eq(user_id)}&feature_key=eq.{eq(key)}&limit=1')
        if rows:
            return bool(rows[0].get('enabled'))
        rows = sb_get_strict('feature_flags', f'key=eq.{eq(key)}&limit=1')
        if rows:
            return bool(rows[0].get('enabled'))
        return True
    except (DbError, ValueError, TypeError, AttributeError, KeyError) as e:
        logger.error(f"[features] lecture impossible pour {key}: {e}")
        return False


def feature_denial(user_id, key):
    if is_enabled(user_id, key):
        return None
    return "Cette fonctionnalité est désactivée pour votre compte."


def network_blocked(user_id, country, operator):
    """Message d'erreur si le pays ou l'opérateur est désactivé pour ce compte."""
    if country:
        ck = f'country.{str(country).strip().lower()}'
        if KEY_RE.match(ck) and not is_enabled(user_id, ck):
            return "Ce pays est désactivé pour ce compte."
    op = normalize_operator(operator)
    if op:
        nk = f'network.{op}'
        if KEY_RE.match(nk) and not is_enabled(user_id, nk):
            return "Cet opérateur est désactivé pour ce compte."
    return None


def merchant_payment_denial(merchant: dict, country, operator):
    """Contrôles appliqués à tout encaissement marchand (API, lien, facture)."""
    if not merchant.get('is_active', True):
        return "Ce compte marchand est inactif."
    if is_login_blocked(merchant):
        return "Ce compte marchand est actuellement restreint."
    if is_country_blocked(merchant, country):
        return "Ce corridor pays est actuellement indisponible pour ce compte."
    if is_operator_blocked(merchant, operator):
        return "Cet opérateur est actuellement indisponible pour ce compte."
    return network_blocked(merchant['id'], country, operator)


def merchant_payout_denial(user: dict, country, operator):
    """Contrôles appliqués à tout retrait."""
    if is_country_blocked(user, country):
        return "Ce pays est indisponible pour les retraits de ce compte."
    if is_operator_blocked(user, operator):
        return "Cet opérateur est indisponible pour les retraits de ce compte."
    return network_blocked(user['id'], country, operator)


def list_global() -> list:
    stored = {r['key']: r for r in sb_get_strict('feature_flags', 'order=key.asc')}
    items = []
    for key in sorted(set(REGISTRY) | set(stored)):
        row = stored.get(key)
        items.append({
            'key': key,
            'label': REGISTRY.get(key, key),
            'enabled': bool(row['enabled']) if row else True,
            'stored': row is not None,
            'updated_at': row.get('updated_at') if row else None,
        })
    return items


def effective_for_user(user_id) -> list:
    globals_by_key = {i['key']: i for i in list_global()}
    overrides = {r['feature_key']: r for r in sb_get_strict(
        'user_feature_overrides', f'user_id=eq.{eq(user_id)}')}
    out = []
    for key in sorted(set(globals_by_key) | set(overrides)):
        g = globals_by_key.get(key, {'label': key, 'enabled': True, 'stored': False})
        ov = overrides.get(key)
        if ov is not None:
            enabled, source = bool(ov['enabled']), 'compte'
        else:
            enabled, source = g['enabled'], ('global' if g['stored'] else 'défaut')
        out.append({'key': key, 'label': g['label'], 'enabled': enabled,
                    'source': source, 'reason': ov.get('reason') if ov else None})
    return out


# ── Écriture (appelée uniquement par les routes admin, audités) ──
def set_global(key, enabled: bool, admin_id) -> None:
    res = sb_upsert('feature_flags', [{
        'key': key, 'enabled': enabled,
        'updated_at': datetime.utcnow().isoformat(), 'updated_by': admin_id,
    }], 'key')
    if not isinstance(res, list) or not res:
        raise FeatureStoreError('écriture refusée')


def set_override(user_id, key, enabled: bool, reason: str, admin_id) -> None:
    res = sb_upsert('user_feature_overrides', [{
        'user_id': user_id, 'feature_key': key, 'enabled': enabled,
        'reason': reason, 'set_by': admin_id,
        'created_at': datetime.utcnow().isoformat(),
    }], 'user_id,feature_key')
    if not isinstance(res, list) or not res:
        raise FeatureStoreError('écriture refusée')


def clear_override(user_id, key) -> None:
    if not sb_delete_multi('user_feature_overrides', {'user_id': user_id, 'feature_key': key}):
        raise FeatureStoreError('suppression refusée')
