"""services/totp.py — vérification TOTP anti-rejeu.

Un code valide ne peut être utilisé qu'une seule fois : le pas de temps accepté
est enregistré (users.totp_last_step) par la fonction SQL consume_totp_step,
qui le fait de façon atomique. Tout pas <= au dernier pas consommé est refusé.
"""
import hmac
import time

import pyotp

TOTP_STEP_SECONDS = 30
VALID_WINDOW_STEPS = 1  # ±30 s : tolérance de dérive d'horloge standard


def clean_code(value) -> str:
    """Ne garde que les chiffres, tronqués à 6 caractères."""
    return ''.join(ch for ch in str(value or '') if ch.isdigit())[:6]


def verify_totp(secret, code, last_step):
    """Retourne le pas de temps accepté (int) ou None."""
    if not secret or not code or len(code) != 6 or not code.isdigit():
        return None
    totp = pyotp.TOTP(secret.strip())
    current = int(time.time()) // TOTP_STEP_SECONDS
    for offset in range(-VALID_WINDOW_STEPS, VALID_WINDOW_STEPS + 1):
        step = current + offset
        if last_step is not None and step <= int(last_step):
            continue
        if hmac.compare_digest(totp.at(step * TOTP_STEP_SECONDS), code):
            return step
    return None
