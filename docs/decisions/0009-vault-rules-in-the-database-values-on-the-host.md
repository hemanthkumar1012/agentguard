# 0009. Vault rules in the database, values on the host

Date: 2026-12-23. Status: accepted, opt-in.

## Context

The vault (ADR 0007) kept rules and values in each process. With several workers a secret had to be registered on
each one, and a revocation reached only the worker that received it. Values were lost on every restart.

## Decision

`AGENTGUARD_SECRETS_PROVIDER=env`:

- **Values** come from the host's environment settings, `AGENTGUARD_SECRET_<NAME>`. The prefix is fixed, so nobody
  who can register a rule can make the vault send another setting, such as the database key.
- **Rules** (agents, destinations, revoked or not) are in Supabase and read for every use, also right before the tool
  runs. A secret revoked between the decision and the execution is not sent.
- **A short fingerprint of the value** is stored with the rule. A worker with a different value is refused, which
  catches a half-finished rotation and a wrongly pasted key.
- **Tool output is scrubbed** of every value the worker holds, revoked ones too.
- The provider is a small interface (`app/secrets_provider.py`), so a managed service can be added later.

## Alternatives considered

- **AWS Secrets Manager or another KMS now.** Better access logs and rotation without a restart, but a paid account.
- **Values in Supabase, encrypted.** The key would have to live on the host anyway, and a database copy would then
  hold every customer's credentials in some form.
- **Rules in Redis with the other flow state.** Revocations should outlive a Redis loss.

## Consequences

- A new value needs a restart, then one registration to confirm it. Between the two, requests using it are blocked.
- One database read when a request with a handle is checked, and one more when it runs.
- Anyone who can read the host's environment can read the values.
