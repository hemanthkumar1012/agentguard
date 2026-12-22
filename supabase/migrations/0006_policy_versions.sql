-- Versions of the operator policy and what happened to them. Rows can be added, never changed or removed.
-- Additive: older releases do not read these tables.

create table if not exists policy_versions (
  version_id text primary key,
  config jsonb not null,
  fingerprint text not null,
  base_fingerprint text not null,
  author text not null,
  note text not null default '',
  created_at timestamptz not null default now()
);

create table if not exists policy_events (
  id uuid primary key default gen_random_uuid(),
  version_id text not null references policy_versions(version_id),
  event text not null check (event in ('captured','approved','rejected','activation-requested','activated')),
  actor text not null,
  note text not null default '',
  created_at timestamptz not null default now()
);

create index if not exists policy_events_version_idx on policy_events(version_id, created_at);

create or replace function prevent_policy_history_mutation()
returns trigger
language plpgsql
as $$
begin
  raise exception 'policy history is append-only';
end;
$$;

drop trigger if exists policy_versions_immutable on policy_versions;
create trigger policy_versions_immutable
before update or delete on policy_versions
for each row execute function prevent_policy_history_mutation();

drop trigger if exists policy_events_immutable on policy_events;
create trigger policy_events_immutable
before update or delete on policy_events
for each row execute function prevent_policy_history_mutation();

alter table policy_versions enable row level security;
alter table policy_events enable row level security;
create policy policy_versions_server_only on policy_versions for all using (false) with check (false);
create policy policy_events_server_only on policy_events for all using (false) with check (false);
