"""services/webhooks.py — notifications marchands sécurisées.

Garanties :
  - SSRF : l'hôte est résolu UNE fois, toutes les IP doivent être globales
    (ipaddress.is_global), puis la connexion est FIGÉE sur cette IP. Le nom
    d'origine reste utilisé pour le SNI, l'en-tête Host et la vérification du
    certificat : pas de DNS rebinding possible entre contrôle et envoi.
  - https uniquement, sans identifiants dans l'URL, pas de redirection suivie.
  - Signature HMAC-SHA256 par webhook : X-Flinpay-Signature = v1=HMAC(secret,
    "<timestamp>.<corps brut>"). Le marchand doit rejeter tout timestamp
    différant de plus de 5 minutes.
  - Payload en liste blanche : aucune donnée personnelle du payeur.
"""
import hashlib
import hmac
import ipaddress
import json
import logging
import socket
import time
from urllib.parse import urlparse, urlunparse

import requests
import urllib3
from requests.adapters import HTTPAdapter
from urllib3.poolmanager import PoolManager

logger = logging.getLogger('flinpay.webhooks')

WEBHOOK_TIMEOUT = 8
_BLOCKED_HOSTNAMES = {'localhost', 'metadata.google.internal', 'metadata'}
PAYLOAD_FIELDS = ('token', 'order_id', 'amount', 'currency', 'status', 'country',
                  'environment', 'created_at', 'paid_at')


class UnsafeTargetError(Exception):
    pass


def _resolve_public(url):
    """(hôte, IP, port) si la cible est publique, sinon None."""
    try:
        parsed = urlparse(url)
        if parsed.scheme != 'https' or parsed.username or parsed.password:
            return None
        host = (parsed.hostname or '').lower().rstrip('.')
        if not host or host in _BLOCKED_HOSTNAMES or host.endswith(('.internal', '.local')):
            return None
        port = parsed.port or 443
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except (ValueError, OSError, UnicodeError):
        return None
    addresses = []
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0].split('%')[0])
        except ValueError:
            return None
        if ip.version == 6 and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        if not ip.is_global or ip.is_multicast:
            return None
        addresses.append(str(ip))
    if not addresses:
        return None
    return host, addresses[0], port


def is_safe_webhook_url(url: str) -> bool:
    return _resolve_public(url) is not None


def _make_pinned_pool(hostname):
    class _PinnedHTTPSPool(urllib3.HTTPSConnectionPool):
        def _prepare_conn(self, conn):
            conn.server_hostname = hostname  # SNI et vérification sur le nom d'origine
            return super()._prepare_conn(conn)
    return _PinnedHTTPSPool


class _PinnedAdapter(HTTPAdapter):
    def __init__(self, hostname, ca_bundle=None, **kwargs):
        self._hostname = hostname
        self._pool_cls = _make_pinned_pool(hostname)
        self._ca_bundle = ca_bundle
        super().__init__(**kwargs)

    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
        pool_kwargs['assert_hostname'] = self._hostname
        self.poolmanager = PoolManager(num_pools=connections, maxsize=maxsize,
                                       block=block, **pool_kwargs)
        self.poolmanager.pool_classes_by_scheme = {
            'http': urllib3.HTTPConnectionPool,
            'https': self._pool_cls,
        }


def _post_pinned(url, body: bytes, headers: dict, ca_bundle=None):
    target = _resolve_public(url)
    if not target:
        raise UnsafeTargetError('cible non autorisée')
    host, ip, port = target
    parsed = urlparse(url)
    ip_netloc = f'[{ip}]:{port}' if ':' in ip else f'{ip}:{port}'
    pinned_url = urlunparse(parsed._replace(netloc=ip_netloc))
    host_header = host if port == 443 else f'{host}:{port}'

    session = requests.Session()
    session.trust_env = False  # aucun proxy d'environnement ne doit contourner l'épinglage
    session.mount('https://', _PinnedAdapter(host, ca_bundle=ca_bundle))
    try:
        return session.post(
            pinned_url, data=body,
            headers={**headers, 'Host': host_header},
            timeout=WEBHOOK_TIMEOUT, allow_redirects=False,
            verify=ca_bundle or True,
        )
    finally:
        session.close()


def compute_signature(secret: str, timestamp: str, body: bytes) -> str:
    return hmac.new(secret.encode('utf-8'), timestamp.encode('utf-8') + b'.' + body,
                    hashlib.sha256).hexdigest()


def _build(event: str, data: dict, secret: str):
    ts = str(int(time.time()))
    body = json.dumps({'event': event, 'data': data, 'created': ts},
                      separators=(',', ':'), sort_keys=True, default=str).encode('utf-8')
    headers = {
        'Content-Type': 'application/json',
        'User-Agent': 'Flinpay-Webhooks/1',
        'X-Flinpay-Event': event,
        'X-Flinpay-Timestamp': ts,
        'X-Flinpay-Signature': 'v1=' + compute_signature(secret, ts, body),
    }
    return body, headers


def _minimal(tx: dict) -> dict:
    return {k: tx.get(k) for k in PAYLOAD_FIELDS}


def dispatch_merchant_webhooks(user_id, event: str, tx: dict) -> None:
    """Best-effort : un échec d'envoi ne doit jamais annuler un paiement."""
    from db.supabase import sb_get_eq
    hooks = sb_get_eq('webhooks', 'user_id', user_id, extra_query='active=eq.true')
    payload = _minimal(tx)
    for h in hooks:
        if event not in (h.get('events') or []):
            continue
        secret = h.get('secret')
        if not secret:
            logger.warning(f"[webhooks] webhook sans secret ignoré user={user_id}")
            continue
        body, headers = _build(event, payload, secret)
        try:
            _post_pinned(h.get('url', ''), body, headers)
        except UnsafeTargetError:
            logger.warning(f"[webhooks] cible bloquée pour user={user_id}")
        except requests.RequestException as e:
            logger.info(f"[webhooks] échec d'envoi user={user_id}: {type(e).__name__}")


def test_merchant_webhook(url: str, secret: str, _ca_bundle=None) -> dict:
    if not secret:
        return {'ok': False, 'error': "Secret manquant : recréez ce webhook"}
    body, headers = _build('test', {'message': 'Ceci est un test envoyé depuis Flinpay'}, secret)
    try:
        r = _post_pinned(url, body, headers, ca_bundle=_ca_bundle)
    except UnsafeTargetError:
        return {'ok': False, 'error': "Cette URL n'est pas autorisée"}
    except requests.RequestException:
        return {'ok': False, 'error': 'Destination injoignable'}
    return {'ok': True, 'status_code': r.status_code}
