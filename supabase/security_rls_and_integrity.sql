-- Kerennnn: RLS, grants, session revocation and referential integrity.
-- Additive and idempotent — safe to re-run. Run in the Supabase SQL Editor.
--
-- Why this exists: the API uses only the service_role key, which bypasses RLS.
-- Every table below was therefore protected solely by handler code. Turning RLS
-- on costs nothing at runtime (service_role still passes) and closes the gap if
-- an anon/authenticated key is ever issued, or a table is reached directly.
--
-- Deleting a user cascades to that user's own rows (keys, usage, prefs, webhooks,
-- scan history) by design. Audit rows are deliberately preserved: they are set to
-- null actor rather than deleted, so the trail survives account removal.

begin;

-- ── 1. Session revocation support ────────────────────────────────────────────
-- Stateless HMAC sessions had no way to invalidate a stolen cookie before its
-- 24h hard expiry. Bumping this value invalidates every outstanding session for
-- that user (logout-everywhere, password reset, suspected compromise).
alter table public.app_users
  add column if not exists session_version integer not null default 0;

-- ── 2. RLS + grants on every table the API touches ───────────────────────────
-- Append-only audit tables get INSERT/SELECT only; immutability triggers already
-- block UPDATE/DELETE, and the grant makes the intent explicit.
do $$
declare
  t text;
  full_tables text[] := array[
    'app_users', 'api_keys', 'api_usage', 'login_attempts', 'scan_history',
    'user_prefs', 'user_webhooks', 'ip_scan_events', 'vt_ip_cache', 'vt_ioc_cache',
    'ir_cases', 'ir_case_notes', 'ir_case_iocs', 'ir_case_events', 'ir_case_dev_scope',
    'merger_scanned_ips', 'team_filter_ips', 'charlie_filter_clients',
    'charlie_client_filter_ips'
  ];
  append_tables text[] := array[
    'audit_log', 'team_filter_audit', 'charlie_client_filter_audit'
  ];
  -- anon/authenticated only exist on Supabase; on a plain Postgres neither role
  -- is present, so build the revoke list from the roles that actually exist.
  client_roles text := '';
begin
  if exists (select 1 from pg_roles where rolname = 'anon') then
    client_roles := client_roles || ', anon';
  end if;
  if exists (select 1 from pg_roles where rolname = 'authenticated') then
    client_roles := client_roles || ', authenticated';
  end if;

  foreach t in array full_tables loop
    if to_regclass('public.' || t) is null then
      raise notice 'skip (missing table): %', t;
      continue;
    end if;
    execute format('alter table public.%I enable row level security', t);
    execute format('revoke all on public.%I from public%s', t, client_roles);
    execute format('grant select, insert, update, delete on public.%I to service_role', t);
  end loop;

  foreach t in array append_tables loop
    if to_regclass('public.' || t) is null then
      raise notice 'skip (missing table): %', t;
      continue;
    end if;
    execute format('alter table public.%I enable row level security', t);
    execute format('revoke all on public.%I from public%s', t, client_roles);
    execute format('grant select, insert on public.%I to service_role', t);
  end loop;
end $$;

-- ── 3. The one RPC that shipped without its revoke ───────────────────────────
-- Every other SECURITY DEFINER helper already has this; a missing revoke leaves
-- it callable by any role that can reach PostgREST.
do $$
begin
  if to_regprocedure('public.get_api_usage_stats(timestamptz, timestamptz, text)') is not null then
    execute 'revoke all on function public.get_api_usage_stats(timestamptz, timestamptz, text) from public, anon, authenticated';
    execute 'grant execute on function public.get_api_usage_stats(timestamptz, timestamptz, text) to service_role';
  else
    raise notice 'skip: get_api_usage_stats not present';
  end if;
end $$;

-- ── 4. Foreign keys so orphaned rows cannot accumulate ───────────────────────
-- user_id columns had no FK: deleting a user left their keys, quota counters and
-- scan history behind, still attributed to a nonexistent account.
do $$
declare
  spec record;
begin
  for spec in
    select * from (values
      ('api_keys',        'user_id',  'api_keys_user_id_fkey',        'cascade'),
      ('api_usage',       'user_id',  'api_usage_user_id_fkey',       'cascade'),
      ('ip_scan_events',  'user_id',  'ip_scan_events_user_id_fkey',  'cascade'),
      ('scan_history',    'user_id',  'scan_history_user_id_fkey',    'cascade'),
      ('user_prefs',      'user_id',  'user_prefs_user_id_fkey',      'cascade'),
      ('user_webhooks',   'user_id',  'user_webhooks_user_id_fkey',   'cascade'),
      -- Audit trails outlive the account: null the actor, keep the row.
      ('audit_log',       'actor_id', 'audit_log_actor_id_fkey',      'set null'),
      ('team_filter_audit','actor_id','team_filter_audit_actor_id_fkey','set null'),
      ('charlie_client_filter_audit', 'actor_id', 'charlie_audit_actor_id_fkey', 'set null')
    ) as v(tbl, col, cname, ondelete)
  loop
    if to_regclass('public.' || spec.tbl) is null then
      raise notice 'skip (missing table): %', spec.tbl;
      continue;
    end if;
    -- Skip if the column is absent or a constraint on it already exists.
    if not exists (
      select 1 from information_schema.columns
      where table_schema = 'public' and table_name = spec.tbl and column_name = spec.col
    ) then
      raise notice 'skip (missing column): %.%', spec.tbl, spec.col;
      continue;
    end if;
    if exists (select 1 from pg_constraint where conname = spec.cname) then
      raise notice 'skip (constraint exists): %', spec.cname;
      continue;
    end if;
    -- Audit rows are immutable (reject_audit_mutation triggers) and audit actor_id
    -- is intentionally a dangling reference after account deletion — the trail must
    -- survive. Skip FK creation for audit tables entirely. NOT NULL user_id rows:
    -- orphan QA/e2e residue is deleted (verified: usernames e2e-admin-*/
    -- E2E_AUTO_ADMIN_*/QA_API_*/VTQA_* only).
    if spec.tbl in ('audit_log', 'team_filter_audit', 'charlie_client_filter_audit') then
      raise notice 'skip (append-only audit, actors may dangle): %', spec.tbl;
      continue;
    end if;
    if exists (
      select 1 from information_schema.columns
      where table_schema = 'public' and table_name = spec.tbl
        and column_name = spec.col and is_nullable = 'NO'
    ) then
      execute format(
        'delete from public.%I t where %I is not null and not exists (select 1 from public.app_users u where u.id = t.%I)',
        spec.tbl, spec.col, spec.col
      );
    else
      execute format(
        'update public.%I t set %I = null where %I is not null and not exists (select 1 from public.app_users u where u.id = t.%I)',
        spec.tbl, spec.col, spec.col, spec.col
      );
    end if;
    execute format(
      'alter table public.%I add constraint %I foreign key (%I) references public.app_users(id) on delete %s',
      spec.tbl, spec.cname, spec.col, spec.ondelete
    );
  end loop;
end $$;

commit;

-- Verification (optional):
--   select relname, relrowsecurity from pg_class
--   where relnamespace = 'public'::regnamespace and relkind = 'r'
--   order by relrowsecurity desc, relname;
