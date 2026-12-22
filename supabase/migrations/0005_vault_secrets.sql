-- Rules for injected secrets, shared by every worker (AGENTGUARD_SECRETS_PROVIDER=env).
--
-- The secret value is never stored: it stays in the host's environment settings. value_fingerprint is the
-- start of its SHA-256, so a worker that holds another value (a half-finished rotation) can be refused.
-- Additive: older releases do not read this table. To undo: drop table vault_secrets.

create table if not exists vault_secrets (
  name text primary key,
  allowed_destinations jsonb not null check (jsonb_array_length(allowed_destinations) > 0),
  allowed_agents jsonb not null check (jsonb_array_length(allowed_agents) > 0),
  value_fingerprint text not null,
  created_at timestamptz not null default now(),
  revoked_at timestamptz
);

alter table vault_secrets enable row level security;
create policy vault_secrets_server_only on vault_secrets for all using (false) with check (false);
