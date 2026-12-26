-- Apply after ir_case_workspace.sql and security_rls_and_integrity.sql,
-- before deploying the matching application release. Safe to re-run.
begin;

alter table public.app_users add column if not exists session_version integer not null default 0;

create or replace function public.revoke_sessions_on_password_change()
returns trigger language plpgsql set search_path = '' as $$
begin
  if new.password_hash is distinct from old.password_hash then
    new.session_version := old.session_version + 1;
  end if;
  return new;
end;
$$;
revoke all on function public.revoke_sessions_on_password_change() from public, anon, authenticated;
drop trigger if exists app_users_password_session_version on public.app_users;
create trigger app_users_password_session_version before update of password_hash on public.app_users
  for each row execute function public.revoke_sessions_on_password_change();

-- Backfill once, when introducing the column. Re-running must never assign a
-- deleted user's cases to a new account that reuses their old username.
do $$
begin
  if not exists (select 1 from information_schema.columns
    where table_schema = 'public' and table_name = 'ir_cases' and column_name = 'created_by_id') then
    alter table public.ir_cases add column created_by_id uuid references public.app_users(id) on delete set null;
    update public.ir_cases c set created_by_id = u.id from public.app_users u where u.username = c.created_by;
    -- The dev scope already records authoritative IDs, including renamed users.
    update public.ir_cases c set created_by_id = s.creator_id from public.ir_case_dev_scope s where s.case_id = c.id;
  end if;
end;
$$;
create index if not exists ir_cases_created_by_id_idx on public.ir_cases(created_by_id);

-- Keep the existing transactional dev creation RPC and rolling deployments
-- working: resolve ownership once at insertion, never during authorization.
create or replace function public.set_ir_case_owner()
returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if new.created_by_id is null then
    select id into new.created_by_id from public.app_users where username = new.created_by;
  end if;
  return new;
end;
$$;
revoke all on function public.set_ir_case_owner() from public, anon, authenticated;
drop trigger if exists ir_cases_set_owner on public.ir_cases;
create trigger ir_cases_set_owner before insert on public.ir_cases
  for each row execute function public.set_ir_case_owner();

commit;
