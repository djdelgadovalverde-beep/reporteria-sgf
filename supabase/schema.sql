-- Estructura en Supabase para Reportería SGF (sin datos ni contraseñas)
create table if not exists public.rpt_config (key text primary key, value jsonb not null, updated_at timestamptz not null default now());
create table if not exists public.rpt_sheets (sheet text not null, part int not null, kind text, rows jsonb not null, updated_at timestamptz not null default now(), primary key (sheet, part));
alter table public.rpt_config enable row level security;
alter table public.rpt_sheets enable row level security;
create or replace function public.rpt_role() returns text language sql stable set search_path = '' as $$ select coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '') $$;
create policy rpt_config_read on public.rpt_config for select to authenticated using (public.rpt_role() in ('lector','admin'));
create policy rpt_config_ins on public.rpt_config for insert to authenticated with check (public.rpt_role() = 'admin');
create policy rpt_config_upd on public.rpt_config for update to authenticated using (public.rpt_role() = 'admin') with check (public.rpt_role() = 'admin');
create policy rpt_config_del on public.rpt_config for delete to authenticated using (public.rpt_role() = 'admin');
create policy rpt_sheets_read on public.rpt_sheets for select to authenticated using (public.rpt_role() in ('lector','admin'));
create policy rpt_sheets_ins on public.rpt_sheets for insert to authenticated with check (public.rpt_role() = 'admin');
create policy rpt_sheets_upd on public.rpt_sheets for update to authenticated using (public.rpt_role() = 'admin') with check (public.rpt_role() = 'admin');
create policy rpt_sheets_del on public.rpt_sheets for delete to authenticated using (public.rpt_role() = 'admin');
revoke all on public.rpt_config, public.rpt_sheets from anon;
grant select, insert, update, delete on public.rpt_config, public.rpt_sheets to authenticated;
-- Cambio de contraseñas (solo admin). Usuarios: lector@sgf.app y admin@sgf.app con app_metadata.role = 'lector' / 'admin'.
create or replace function public.rpt_set_password(target text, newpw text) returns void language plpgsql security definer set search_path = '' as $$
begin
  if public.rpt_role() <> 'admin' then raise exception 'solo admin'; end if;
  if target not in ('lector','admin') then raise exception 'destino inválido'; end if;
  if length(coalesce(newpw,'')) < 6 then raise exception 'la contraseña debe tener al menos 6 caracteres'; end if;
  update auth.users set encrypted_password = extensions.crypt(newpw, extensions.gen_salt('bf')), updated_at = now() where email = target || '@sgf.app';
end $$;
revoke all on function public.rpt_set_password(text,text) from public, anon;
grant execute on function public.rpt_set_password(text,text) to authenticated;

-- Valores manuales registrados desde el reporte (lector y admin registran; solo admin edita/elimina)
create table if not exists public.rpt_manual(
  id bigserial primary key, base text not null, pid text not null, uid text not null,
  val text, obs text, dt date not null, rids jsonb not null default '[]'::jsonb,
  by_name text, by_role text, deleted boolean not null default false,
  created_at timestamptz not null default now(), updated_at timestamptz not null default now());
alter table public.rpt_manual enable row level security;
create policy rpt_manual_read on public.rpt_manual for select to authenticated using (public.rpt_role() in ('lector','consulta','admin'));
create policy rpt_manual_ins on public.rpt_manual for insert to authenticated with check (public.rpt_role() in ('lector','admin'));
create policy rpt_manual_upd on public.rpt_manual for update to authenticated using (public.rpt_role()='admin') with check (public.rpt_role()='admin');
-- Rol "consulta" (solo lectura): usuario consulta@sgf.app con app_metadata.role = 'consulta'; lee rpt_config, rpt_sheets y rpt_manual.
-- rpt_pw: copia de las contraseñas visible solo para el admin (se actualiza con rpt_set_password).

-- Solicitudes de columnas calculadas (lector solicita; admin aprueba o rechaza)
create table if not exists public.rpt_calc_req(
  id bigserial primary key, calc jsonb not null, by_name text, by_role text,
  status text not null default 'pendiente' check (status in ('pendiente','aprobada','rechazada')),
  created_at timestamptz not null default now(), updated_at timestamptz not null default now());
alter table public.rpt_calc_req enable row level security;
create policy rpt_calc_req_read on public.rpt_calc_req for select to authenticated using (public.rpt_role() in ('lector','admin'));
create policy rpt_calc_req_ins on public.rpt_calc_req for insert to authenticated with check (public.rpt_role() in ('lector','admin'));
create policy rpt_calc_req_upd on public.rpt_calc_req for update to authenticated using (public.rpt_role()='admin') with check (public.rpt_role()='admin');
