-- Shared Shopping List: run once in Supabase SQL Editor.
-- Also enable: Authentication > Providers > Anonymous sign-ins.
create table profiles(id uuid primary key references auth.users on delete cascade, display_name text not null);
create table groups(id uuid primary key default gen_random_uuid(), name text not null, join_code text unique not null, created_by uuid not null, created_at timestamptz default now());
create table group_members(group_id uuid references groups on delete cascade, user_id uuid references auth.users on delete cascade, display_name text not null, joined_at timestamptz default now(), primary key(group_id,user_id));
create table lists(id uuid primary key default gen_random_uuid(), group_id uuid not null references groups on delete cascade, status text not null default 'open' check(status in('open','closed')), created_at timestamptz default now(), closed_at timestamptz, closed_by uuid, collected_count int, remaining_count int);
create unique index one_open_list on lists(group_id) where status='open';
create table items(id uuid primary key default gen_random_uuid(), list_id uuid not null references lists on delete cascade, name text not null check(length(trim(name))>0), qty int not null default 1 check(qty>0), note text, checked boolean not null default false, created_at timestamptz default now(), updated_at timestamptz default now(), updated_by uuid default auth.uid());
create index on items(list_id);

create function is_member(gid uuid) returns boolean language sql stable security definer set search_path=public as
$$ select exists(select 1 from group_members where group_id=gid and user_id=auth.uid()) $$;

alter table profiles enable row level security; alter table groups enable row level security;
alter table group_members enable row level security; alter table lists enable row level security; alter table items enable row level security;
create policy p_self on profiles for all using(id=auth.uid()) with check(id=auth.uid());
create policy g_sel on groups for select using(is_member(id));
create policy gm_sel on group_members for select using(is_member(group_id));
create policy gm_del on group_members for delete using(user_id=auth.uid());
create policy l_sel on lists for select using(is_member(group_id));
create policy i_sel on items for select using(exists(select 1 from lists l where l.id=list_id and is_member(l.group_id)));
create policy i_ins on items for insert with check(exists(select 1 from lists l where l.id=list_id and l.status='open' and is_member(l.group_id)));
create policy i_upd on items for update using(exists(select 1 from lists l where l.id=list_id and l.status='open' and is_member(l.group_id)));
create policy i_del on items for delete using(exists(select 1 from lists l where l.id=list_id and l.status='open' and is_member(l.group_id)));

create function create_group(p_name text, p_user text) returns uuid language plpgsql security definer set search_path=public as $$
declare g uuid; c text;
begin
  if auth.uid() is null then raise exception 'not_authenticated'; end if;
  c := upper(substr(md5(random()::text||clock_timestamp()::text),1,6));
  insert into groups(name,join_code,created_by) values(p_name,c,auth.uid()) returning id into g;
  insert into profiles values(auth.uid(),p_user) on conflict(id) do update set display_name=excluded.display_name;
  insert into group_members values(g,auth.uid(),p_user);
  insert into lists(group_id) values(g);
  return g;
end $$;

create function join_group(p_code text, p_user text) returns uuid language plpgsql security definer set search_path=public as $$
declare g uuid;
begin
  if auth.uid() is null then raise exception 'not_authenticated'; end if;
  select id into g from groups where join_code=upper(trim(p_code)) for update;  -- row lock serializes concurrent joins
  if g is null then raise exception 'invalid_code'; end if;
  if exists(select 1 from group_members where group_id=g and user_id=auth.uid()) then return g; end if;
  if (select count(*) from group_members where group_id=g) >= 5 then raise exception 'group_full'; end if;
  insert into profiles values(auth.uid(),p_user) on conflict(id) do update set display_name=excluded.display_name;
  insert into group_members values(g,auth.uid(),p_user);
  return g;
end $$;

-- Atomic + idempotent: second concurrent caller waits on the lock, sees status='closed', and gets the same new list.
create function finish_shopping(p_list uuid) returns uuid language plpgsql security definer set search_path=public as $$
declare l lists; n uuid; col int; rem int;
begin
  select * into l from lists where id=p_list for update;
  if l.id is null or not is_member(l.group_id) then raise exception 'forbidden'; end if;
  if l.status='closed' then return (select id from lists where group_id=l.group_id and status='open'); end if;
  select count(*) filter(where checked), count(*) filter(where not checked) into col, rem from items where list_id=l.id;
  update lists set status='closed', closed_at=now(), closed_by=auth.uid(), collected_count=col, remaining_count=rem where id=l.id;
  insert into lists(group_id) values(l.group_id) returning id into n;
  insert into items(list_id,name,qty,note) select n,name,qty,note from items where list_id=l.id and not checked;
  return n;
end $$;

grant execute on function create_group, join_group, finish_shopping to authenticated;
alter publication supabase_realtime add table items, lists, group_members;
