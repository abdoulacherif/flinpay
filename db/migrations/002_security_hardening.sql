-- =============================================================================
-- 002_security_hardening.sql
-- À exécuter UNE SEULE FOIS dans l'éditeur SQL Supabase, AVANT de déployer le code.
--
-- Hypothèse : users.id, payouts.user_id, transactions.user_id, invoices.user_id
-- et webhooks.user_id sont de type uuid (défaut Supabase). Si ce n'est pas le cas,
-- le script échoue : adapter les types avant de relancer.
--
-- Vérifier AVANT l'exécution qu'il n'y a pas de doublons bloquants :
--   select user_id, order_id, count(*) from transactions
--   where status <> 'failed' group by 1, 2 having count(*) > 1;
-- =============================================================================
begin;

create extension if not exists pgcrypto;

-- 1. Soldes en jsonb (requis par les opérations atomiques)
alter table users alter column balances type jsonb
  using coalesce(balances::jsonb, '{}'::jsonb);
alter table users alter column balances set default '{}'::jsonb;
alter table users add column if not exists totp_last_step bigint;

-- 2. Colonnes de suivi
alter table transactions add column if not exists credited_at timestamptz;
alter table payouts add column if not exists idempotency_key text;
alter table payouts add column if not exists cancelled_at timestamptz;
alter table payouts add column if not exists processed_at timestamptz;

-- 3. Index d'unicité (idempotence et anti double-crédit)
create unique index if not exists payouts_user_idem_uq
  on payouts (user_id, idempotency_key) where idempotency_key is not null;
create unique index if not exists transactions_user_order_live_uq
  on transactions (user_id, order_id) where status <> 'failed';
create unique index if not exists fp_history_tx_uq
  on fp_history (transaction_token);

-- 4. Webhooks : secret de signature par webhook
alter table webhooks add column if not exists secret text;
-- Les webhooks existants n'ont aucun secret connu du marchand : on les désactive.
-- Le marchand devra en recréer un (le secret n'est affiché qu'une seule fois).
update webhooks set active = false where secret is null;

-- 5. Interrupteurs de fonctionnalités
create table if not exists feature_flags (
  key text primary key,
  enabled boolean not null default true,
  updated_at timestamptz not null default now(),
  updated_by uuid
);

create table if not exists user_feature_overrides (
  user_id uuid not null references users(id) on delete cascade,
  feature_key text not null,
  enabled boolean not null,
  reason text,
  set_by uuid,
  created_at timestamptz not null default now(),
  primary key (user_id, feature_key)
);

-- 6. Anti-rejeu TOTP : enregistre le pas de temps accepté, de façon atomique
create or replace function consume_totp_step(p_user_id uuid, p_step bigint)
returns boolean language plpgsql set search_path = public, pg_temp as $$
declare ok boolean;
begin
  update users set totp_last_step = p_step
   where id = p_user_id and (totp_last_step is null or totp_last_step < p_step)
  returning true into ok;
  return coalesce(ok, false);
end $$;

-- 7. Cœur des soldes : une seule fonction modifie un solde, avec verrou de ligne.
create or replace function _apply_balance_delta(p_user_id uuid, p_currency text, p_delta numeric)
returns numeric language plpgsql set search_path = public, pg_temp as $$
declare b jsonb; cur numeric; newv numeric;
begin
  if p_currency !~ '^[A-Z]{3}$' then raise exception 'invalid_currency'; end if;
  select balances into b from users where id = p_user_id for update;
  if not found then raise exception 'user_not_found'; end if;
  b := coalesce(b, '{}'::jsonb);
  cur := coalesce((b ->> p_currency)::numeric, 0);
  newv := round(cur + p_delta, 2);
  if newv < 0 then raise exception 'insufficient_balance'; end if;
  b := jsonb_set(b, array[p_currency], to_jsonb(newv), true);
  update users set balances = b where id = p_user_id;
  return newv;
end $$;

-- 8. Demande de retrait : débit + création du retrait dans la même transaction.
create or replace function request_payout(
  p_user_id uuid, p_currency text, p_amount numeric, p_fee numeric, p_net numeric,
  p_phone text, p_operator text, p_country text, p_note text, p_idem text)
returns jsonb language plpgsql set search_path = public, pg_temp as $$
declare ex payouts%rowtype; nid bigint;
begin
  if p_idem is not null then
    select * into ex from payouts where user_id = p_user_id and idempotency_key = p_idem;
    if found then
      return jsonb_build_object('ok', true, 'payout_id', ex.id, 'duplicate', true);
    end if;
  end if;
  perform _apply_balance_delta(p_user_id, p_currency, -p_amount);
  insert into payouts (user_id, amount, fee, net_amount, currency, phone, operator,
                       country, status, note, idempotency_key, created_at)
  values (p_user_id, p_amount, p_fee, p_net, p_currency, p_phone, p_operator,
          p_country, 'pending', p_note, p_idem, now())
  returning id into nid;
  return jsonb_build_object('ok', true, 'payout_id', nid, 'duplicate', false);
end $$;

-- 9. Annulation utilisateur : uniquement si pending, rembourse le montant débité.
create or replace function cancel_payout(p_user_id uuid, p_payout_id bigint)
returns jsonb language plpgsql set search_path = public, pg_temp as $$
declare p payouts%rowtype;
begin
  select * into p from payouts where id = p_payout_id and user_id = p_user_id for update;
  if not found then return jsonb_build_object('ok', false, 'error', 'not_found'); end if;
  if p.status <> 'pending' then return jsonb_build_object('ok', false, 'error', 'not_pending'); end if;
  update payouts set status = 'cancelled', cancelled_at = now() where id = p_payout_id;
  perform _apply_balance_delta(p_user_id, coalesce(p.currency, 'XOF'), p.amount);
  return jsonb_build_object('ok', true);
end $$;

-- 10. Changement de statut admin : machine d'état stricte, remboursement une seule fois.
--     pending -> paid | failed uniquement. paid et failed sont terminaux.
create or replace function admin_set_payout_status(p_payout_id bigint, p_new text)
returns jsonb language plpgsql set search_path = public, pg_temp as $$
declare p payouts%rowtype;
begin
  if p_new not in ('paid', 'failed') then
    return jsonb_build_object('ok', false, 'error', 'invalid_status');
  end if;
  select * into p from payouts where id = p_payout_id for update;
  if not found then return jsonb_build_object('ok', false, 'error', 'not_found'); end if;
  if p.status = p_new then return jsonb_build_object('ok', true, 'duplicate', true); end if;
  if p.status <> 'pending' then return jsonb_build_object('ok', false, 'error', 'invalid_transition'); end if;
  update payouts set status = p_new,
         processed_at = case when p_new = 'paid' then now() else processed_at end
   where id = p_payout_id;
  if p_new = 'failed' then
    perform _apply_balance_delta(p.user_id, coalesce(p.currency, 'XOF'), p.amount);
  end if;
  return jsonb_build_object('ok', true, 'duplicate', false);
end $$;

-- 11. Conversion de devise : débit + crédit atomiques.
create or replace function convert_balance(p_user_id uuid, p_from text, p_to text,
                                           p_amount numeric, p_converted numeric)
returns jsonb language plpgsql set search_path = public, pg_temp as $$
begin
  perform _apply_balance_delta(p_user_id, p_from, -p_amount);
  perform _apply_balance_delta(p_user_id, p_to, p_converted);
  return jsonb_build_object('ok', true);
end $$;

-- 12. Crédit marchand à l'encaissement : idempotent (credited_at), verrouille la transaction.
create or replace function settle_credit(p_tx_token text)
returns jsonb language plpgsql set search_path = public, pg_temp as $$
declare t transactions%rowtype;
begin
  select * into t from transactions where token = p_tx_token for update;
  if not found then return jsonb_build_object('ok', false, 'error', 'not_found'); end if;
  if t.status <> 'paid' then return jsonb_build_object('ok', false, 'error', 'not_paid'); end if;
  if t.credited_at is not null then return jsonb_build_object('ok', true, 'duplicate', true); end if;
  perform _apply_balance_delta(t.user_id, coalesce(t.currency, 'XOF'), t.amount);
  update transactions set credited_at = now() where token = p_tx_token;
  return jsonb_build_object('ok', true, 'duplicate', false);
end $$;

-- 13. Droits : aucune fonction de solde n'est appelable par anon / authenticated.
revoke all on function _apply_balance_delta(uuid, text, numeric) from public, anon, authenticated;
revoke all on function request_payout(uuid, text, numeric, numeric, numeric, text, text, text, text, text) from public, anon, authenticated;
revoke all on function cancel_payout(uuid, bigint) from public, anon, authenticated;
revoke all on function admin_set_payout_status(bigint, text) from public, anon, authenticated;
revoke all on function convert_balance(uuid, text, text, numeric, numeric) from public, anon, authenticated;
revoke all on function settle_credit(text) from public, anon, authenticated;
revoke all on function consume_totp_step(uuid, bigint) from public, anon, authenticated;
grant execute on function request_payout(uuid, text, numeric, numeric, numeric, text, text, text, text, text) to service_role;
grant execute on function cancel_payout(uuid, bigint) to service_role;
grant execute on function admin_set_payout_status(bigint, text) to service_role;
grant execute on function convert_balance(uuid, text, text, numeric, numeric) to service_role;
grant execute on function settle_credit(text) to service_role;
grant execute on function consume_totp_step(uuid, bigint) to service_role;

commit;
