-- ATTACK Academy — Supabase schema
-- كل البيانات في جداول مقفولة (RLS من غير سياسات)، والوصول ليها من خلال دوال على السيرفر بس
-- الدوال بتراجع الصلاحية بنفسها: إداري / مدرب (مجموعاته بس) / ولي أمر (لينك العيلة بس)

create extension if not exists pgcrypto with schema extensions;

create table if not exists public.app_users (
  u          text primary key,
  pass       text not null,
  role       text not null check (role in ('admin','coach')),
  name       text not null,
  title      text,
  coach      text,
  active     boolean not null default true,
  created_at timestamptz not null default now()
);

create table if not exists public.app_sessions (
  token      text primary key,
  u          text not null references public.app_users(u) on delete cascade,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null default now() + interval '30 days'
);

create table if not exists public.kv (
  coll       text not null,
  k          text not null,
  data       jsonb not null,
  updated_at timestamptz not null default now(),
  updated_by text,
  primary key (coll, k)
);
create index if not exists kv_links_t on public.kv ((data->>'t')) where coll = 'links';
create index if not exists kv_players_mem on public.kv ((data->>'mem')) where coll = 'players';

create table if not exists public.audit (
  id     bigserial primary key,
  at     timestamptz not null default now(),
  u      text,
  action text,
  detail jsonb
);

alter table public.app_users    enable row level security;
alter table public.app_sessions enable row level security;
alter table public.kv           enable row level security;
alter table public.audit        enable row level security;
revoke all on public.app_users, public.app_sessions, public.kv, public.audit from anon, authenticated;
revoke all on sequence public.audit_id_seq from anon, authenticated;

-- ===== helpers (not callable from outside) =====
create or replace function public._me(p_token text)
returns public.app_users language plpgsql security definer set search_path = public, extensions as $$
declare r public.app_users;
begin
  select u.* into r from public.app_sessions s join public.app_users u on u.u = s.u
   where s.token = p_token and s.expires_at > now() and u.active;
  if not found then raise exception 'AUTH: انتهت الجلسة، سجّل دخول تاني'; end if;
  return r;
end $$;

create or replace function public._coach_groups(p_coach text)
returns text[] language sql security definer set search_path = public as $$
  select coalesce(array_agg(k), '{}') from public.kv where coll = 'groups' and data->>'coach' = p_coach;
$$;

create or replace function public._player_in(p_data jsonb, p_groups text[])
returns boolean language sql immutable as $$
  select (p_data->>'g') = any(p_groups)
      or (jsonb_typeof(p_data->'gs') = 'array' and (p_data->'gs') ?| p_groups);
$$;

revoke all on function public._me(text), public._coach_groups(text), public._player_in(jsonb, text[]) from public, anon, authenticated;

-- ===== auth =====
create or replace function public.login(p_u text, p_p text)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare r public.app_users; t text;
begin
  select * into r from public.app_users where u = lower(trim(p_u));
  if not found or r.pass <> crypt(p_p, r.pass) then
    perform pg_sleep(0.6);
    raise exception 'LOGIN: اسم المستخدم أو الباسورد غلط';
  end if;
  if not r.active then raise exception 'LOGIN: الحساب ده موقوف. كلم الإدارة'; end if;
  t := encode(gen_random_bytes(32), 'hex');
  insert into public.app_sessions(token, u) values (t, r.u);
  delete from public.app_sessions where expires_at < now();
  insert into public.audit(u, action) values (r.u, 'login');
  return jsonb_build_object('token', t, 'user', jsonb_build_object('u', r.u, 'name', r.name, 'role', r.role, 'title', r.title, 'coach', r.coach));
end $$;

create or replace function public.logout(p_token text)
returns void language sql security definer set search_path = public as $$
  delete from public.app_sessions where token = p_token;
$$;

create or replace function public.me(p_token text)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare r public.app_users;
begin
  r := public._me(p_token);
  return jsonb_build_object('u', r.u, 'name', r.name, 'role', r.role, 'title', r.title, 'coach', r.coach);
end $$;

create or replace function public.change_my_password(p_token text, p_old text, p_new text)
returns void language plpgsql security definer set search_path = public, extensions as $$
declare r public.app_users;
begin
  r := public._me(p_token);
  if r.pass <> crypt(p_old, r.pass) then raise exception 'LOGIN: الباسورد الحالي غلط'; end if;
  if length(p_new) < 6 then raise exception 'BAD: الباسورد لازم يبقى 6 حروف على الأقل'; end if;
  update public.app_users set pass = crypt(p_new, gen_salt('bf')) where u = r.u;
  delete from public.app_sessions where u = r.u and token <> p_token;
end $$;

-- ===== data =====
-- p_from: أول يوم يتحمل منه الحضور والمستحقات (مثلاً 2026-10-01)
create or replace function public.load_data(p_token text, p_from text default null)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare r public.app_users; g text[]; f text; res jsonb;
begin
  r := public._me(p_token);
  f := coalesce(p_from, to_char(date_trunc('month', now() - interval '1 month'), 'YYYY-MM-DD'));
  if r.role = 'admin' then
    select coalesce(jsonb_agg(jsonb_build_object('c', coll, 'k', k, 'd', data)), '[]') into res from public.kv
     where (coll = 'att'  and split_part(k, '|', 2) >= f)
        or (coll = 'dues' and split_part(k, '|', 1) >= left(f, 7))
        or (coll = 'log'  and updated_at > now() - interval '60 days')
        or coll not in ('att', 'dues', 'log');
  else
    g := public._coach_groups(r.coach);
    select coalesce(jsonb_agg(jsonb_build_object('c', coll, 'k', k, 'd', data)), '[]') into res from public.kv
     where (coll = 'groups' and k = any(g))
        or (coll = 'players' and public._player_in(data, g))
        or (coll = 'att' and split_part(k, '|', 1) = any(g) and split_part(k, '|', 2) >= f)
        or (coll = 'follow' and k in (select p.k from public.kv p where p.coll = 'players' and public._player_in(p.data, g)))
        or (coll in ('months', 'meta'));
  end if;
  return jsonb_build_object('rows', res, 'user', jsonb_build_object('u', r.u, 'name', r.name, 'role', r.role, 'title', r.title, 'coach', r.coach));
end $$;

-- p_rows: [{c, k, d}] (d = null → delete, للإدارة بس)
create or replace function public.put_rows(p_token text, p_rows jsonb)
returns int language plpgsql security definer set search_path = public, extensions as $$
declare r public.app_users; g text[]; x jsonb; v_c text; v_k text; n int := 0;
  admin_colls text[] := array['players','groups','dues','att','follow','docs','priv','links','log','seq','clubrc','clubmonths','months','meta'];
begin
  r := public._me(p_token);
  if jsonb_typeof(p_rows) <> 'array' or jsonb_array_length(p_rows) > 5000 then raise exception 'BAD: طلب غير صالح'; end if;
  if r.role <> 'admin' then g := public._coach_groups(r.coach); end if;
  for x in select * from jsonb_array_elements(p_rows) loop
    v_c := x->>'c'; v_k := x->>'k';
    if v_c is null or v_k is null or length(v_k) > 200 then raise exception 'BAD: طلب غير صالح'; end if;
    if r.role = 'admin' then
      if not (v_c = any(admin_colls)) then raise exception 'FORBIDDEN: %', v_c; end if;
    else
      if v_c = 'att' then
        if not (split_part(v_k, '|', 1) = any(g)) then raise exception 'FORBIDDEN: المجموعة دي مش بتاعتك'; end if;
      elsif v_c = 'follow' then
        if not exists (select 1 from public.kv p where p.coll = 'players' and p.k = v_k and public._player_in(p.data, g)) then
          raise exception 'FORBIDDEN: اللاعب ده مش في مجموعاتك'; end if;
      elsif v_c = 'log' then null;
      else raise exception 'FORBIDDEN: %', v_c;
      end if;
      if x->'d' is null or jsonb_typeof(x->'d') = 'null' then raise exception 'FORBIDDEN: الحذف للإدارة بس'; end if;
    end if;
    if x->'d' is null or jsonb_typeof(x->'d') = 'null' then
      delete from public.kv t where t.coll = v_c and t.k = v_k;
    else
      insert into public.kv as t (coll, k, data, updated_at, updated_by) values (v_c, v_k, x->'d', now(), r.u)
      on conflict (coll, k) do update set data = excluded.data, updated_at = now(), updated_by = r.u;
    end if;
    n := n + 1;
  end loop;
  return n;
end $$;

-- صفحة ولي الأمر: بيانات ولاده بس، من غير دخول
create or replace function public.parent_view(p_t text)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare fam text; kids jsonb; ids text[]; gids text[]; f text;
begin
  if p_t is null or length(p_t) < 12 then raise exception 'LINK: اللينك مش شغال'; end if;
  select k into fam from public.kv where coll = 'links' and data->>'t' = p_t and coalesce((data->>'on')::boolean, false);
  if fam is null then perform pg_sleep(0.4); raise exception 'LINK: اللينك مش شغال'; end if;
  select coalesce(jsonb_agg(jsonb_build_object('id', k, 'name', data->>'name', 'g', data->>'g', 'gs', coalesce(data->'gs', '[]'::jsonb))), '[]'),
         coalesce(array_agg(k), '{}')
    into kids, ids
    from public.kv where coll = 'players' and coalesce(nullif(data->>'mem', ''), k) = fam;
  select coalesce(array_agg(distinct x), '{}') into gids from (
    select data->>'g' x from public.kv where coll = 'players' and k = any(ids)
    union select jsonb_array_elements_text(data->'gs') from public.kv where coll = 'players' and k = any(ids) and jsonb_typeof(data->'gs') = 'array') q;
  f := to_char(date_trunc('month', now() - interval '2 month'), 'YYYY-MM-DD');
  return jsonb_build_object(
    'kids', kids,
    'groups', (select coalesce(jsonb_object_agg(k, jsonb_build_object('name', data->>'name', 'coach', data->>'coach', 'days', data->'days')), '{}') from public.kv where coll = 'groups' and k = any(gids)),
    'att', (select coalesce(jsonb_agg(jsonb_build_object('k', k, 'v', data->>'v')), '[]') from public.kv
             where coll = 'att' and split_part(k, '|', 3) = any(ids) and split_part(k, '|', 2) >= f));
end $$;

-- ===== users (الإدارة بس) =====
create or replace function public.users_list(p_token text)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare r public.app_users;
begin
  r := public._me(p_token);
  if r.role <> 'admin' then raise exception 'FORBIDDEN: للإدارة بس'; end if;
  return (select coalesce(jsonb_agg(jsonb_build_object('u', u, 'name', name, 'role', role, 'title', title, 'coach', coach, 'active', active) order by role, created_at), '[]') from public.app_users);
end $$;

create or replace function public.user_save(p_token text, p_u text, p_name text, p_role text, p_title text, p_coach text, p_active boolean, p_pass text default null)
returns void language plpgsql security definer set search_path = public, extensions as $$
declare r public.app_users; uu text := lower(trim(p_u));
begin
  r := public._me(p_token);
  if r.role <> 'admin' then raise exception 'FORBIDDEN: للإدارة بس'; end if;
  if uu !~ '^[a-z0-9._-]{3,30}$' then raise exception 'BAD: اسم المستخدم بالإنجليزي وأرقام بس (3 حروف على الأقل)'; end if;
  if p_role not in ('admin', 'coach') then raise exception 'BAD: صلاحية غير معروفة'; end if;
  if uu = r.u and (not p_active or p_role <> 'admin') then raise exception 'BAD: مش هينفع توقف أو تقلل صلاحية حسابك'; end if;
  if p_pass is not null and length(p_pass) < 4 then raise exception 'BAD: الباسورد 4 حروف على الأقل'; end if;
  if exists (select 1 from public.app_users where u = uu) then
    update public.app_users set name = p_name, role = p_role, title = p_title, coach = case when p_role = 'coach' then p_coach end, active = p_active,
      pass = case when p_pass is not null then crypt(p_pass, gen_salt('bf')) else pass end where u = uu;
    if p_pass is not null or not p_active then delete from public.app_sessions where u = uu; end if;
  else
    if p_pass is null then raise exception 'BAD: اكتب باسورد للمستخدم الجديد'; end if;
    insert into public.app_users(u, pass, role, name, title, coach, active)
      values (uu, crypt(p_pass, gen_salt('bf')), p_role, p_name, p_title, case when p_role = 'coach' then p_coach end, p_active);
  end if;
  insert into public.audit(u, action, detail) values (r.u, 'user_save', jsonb_build_object('target', uu, 'role', p_role, 'active', p_active, 'pass_changed', p_pass is not null));
end $$;

revoke all on function public.login(text,text), public.logout(text), public.me(text), public.change_my_password(text,text,text),
  public.load_data(text,text), public.put_rows(text,jsonb), public.parent_view(text), public.users_list(text),
  public.user_save(text,text,text,text,text,text,boolean,text) from public;
grant execute on function public.login(text,text), public.logout(text), public.me(text), public.change_my_password(text,text,text),
  public.load_data(text,text), public.put_rows(text,jsonb), public.parent_view(text), public.users_list(text),
  public.user_save(text,text,text,text,text,text,boolean,text) to anon, authenticated;

-- ===== الحسابات الأولى =====
-- بتتضاف مرة واحدة من SQL Editor (ملف seed_users.sql مش مرفوع على GitHub علشان الباسوردات)
-- بعد كده الحسابات بتتدار من شاشة "المستخدمين" جوه التطبيق.

insert into public.kv(coll, k, data) values ('meta', 'branch', '{"name":"فرع نادي مدينتي"}') on conflict do nothing;
