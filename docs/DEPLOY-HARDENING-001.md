# Déploiement — durcissement sécurité 001

## Ordre impératif (sinon des comptes sont bloqués ou des paiements échouent)

1. **Sauvegarde** : export complet de la base Supabase.
2. **Doublons bloquants** (à exécuter dans le SQL Editor, doit renvoyer 0 ligne) :
   `select user_id, order_id, count(*) from transactions where status <> 'failed' group by 1,2 having count(*) > 1;`
3. **Migration** : exécuter `db/migrations/002_security_hardening.sql` en entier, une seule fois.
4. **Clé Supabase** : `SUPABASE_KEY` doit être la clé `service_role`. Les fonctions de solde ne sont
   exécutables que par `service_role` ; avec une clé `anon`, tous les encaissements échoueront (erreur explicite, aucun débit).
5. **Admins** : chaque compte `is_admin` doit avoir la 2FA activée AVANT le déploiement
   (Profil → Activer la 2FA). Sans cela, l'accès admin est refusé.
6. **Variable d'environnement** : `GATEWAY_WEBHOOK_TOKEN` est désormais obligatoire en production.
   Configurer le même jeton côté prestataire (en-tête `x-private-key` = SHA-256 du jeton, comme avant).
7. **Déploiement** du code, puis `python -m unittest discover -s tests -v`.
8. **Marchands** : les webhooks existants ont été désactivés (aucun secret connu). Le marchand recrée
   son webhook et récupère `signing_secret` (affiché une seule fois).

## Changements de comportement à communiquer

- Mot de passe modifié ou 2FA désactivée : toutes les sessions sont révoquées.
- Suppression de compte : clés API désactivées.
- Connexion par lien magique avec 2FA : la 2FA reste demandée. Le lien est détruit après 3 erreurs.
- Code 2FA : fenêtre ±30 s (au lieu de ±60 s) et un code ne peut servir qu'une fois.
- Activation de la 2FA : mot de passe demandé.
- Retraits : `Idempotency-Key` (8 à 64 caractères, `[A-Za-z0-9_-]`) recommandé pour éviter les doublons.
- Conversion, retrait, annulation : opérations atomiques, plus de débit sans crédit possible.
- Retrait admin : plus de création forcée au-delà du solde, plus de suppression. Un retrait se clôture en `paid` ou `failed`.
- Transaction : un admin ne peut plus passer une transaction à `paid` à la main (cela créerait de l'argent).

## Interrupteurs

Page admin : `/admin/features`. Un réglage global vaut pour tous les comptes ; un réglage de compte prime.
Clés : `page.*`, `feature.*`, `network.<opérateur>`, `country.<CC>`. Tout changement exige un motif et est journalisé.
Fail-closed : si la base ne répond pas, la fonctionnalité est refusée.

## Reste à faire (hors de ce lot)

- Job de rapprochement : transactions `pending` sans `gateway_reference` (crash entre l'encaissement
  et la mise à jour). Le token de transaction sert de clé d'idempotence côté prestataire.
- Rotation des secrets de webhook et de `GATEWAY_WEBHOOK_TOKEN`.
- Tests de charge et de concurrence sur un environnement de préproduction (les fonctions SQL n'ont
  pas été exécutées contre une vraie base dans cette revue).
