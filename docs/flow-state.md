# Flow state: who owns it, how it fails, how to operate it

Verified against the code on 2026-12-23. Reasoning is in [ADR 0008](decisions/0008-full-shared-state.md).

## Modes

| Mode | Set | Shared between workers | Use for |
|---|---|---|---|
| standalone | nothing | nothing | local development, demos, one worker |
| labels (default with Redis) | `AGENTGUARD_FLOW_REDIS_URL` | session labels | one worker that must survive restarts |
| full | also `AGENTGUARD_FLOW_SHARED_STATE=full` and `AGENTGUARD_FLOW_STATE_KEY` | labels, fingerprints, secret pieces, manifests, destinations, lifecycle record | several workers |

Full mode never falls back to another mode. If it is half configured, the API does not start.

## State ownership

"Agent" scope means keyed by agent id. There is no tenant field in the data model: a tenant is a deployment,
separated by `AGENTGUARD_FLOW_NAMESPACE` (its own keys, hashes and lifecycle record) or by its own Redis.

| State | Owner | Lifetime | Scope | Atomicity | Sensitivity | If missing or unreachable |
|---|---|---|---|---|---|---|
| Session labels | process / Redis (labels, full) | operator sessions: TTL; default sessions: no expiry | agent + session | compare-and-set | tool names, readers (may be email addresses) | block (F0) |
| Fingerprints | process / Redis (full) | full: `AGENTGUARD_FLOW_EVIDENCE_TTL` after the last private read, 256 outputs; process: until restart | agent, across sessions on purpose | one Lua script per append | keyed hashes, no text | full: block. Otherwise not recognised on another worker or after a restart |
| Secret pieces | process / Redis (full) | as above, 512 secrets | agent, across sessions | as above | keyed hashes, no text | as above |
| Piece exposure per domain | process / Redis (full) | 24 hours, 4,096 pairs | agent + domain + secret | added up inside one Lua script | bit masks, hashed domains | as above |
| Manifests, destinations | process / Redis (full) | until changed | deployment | compare-and-set on the whole document | low | full: block. Otherwise **a worker that was not told about a private tool does not label its output** |
| Policy versions and history | process, or Supabase | permanent | deployment | rows are only added; activation compares the live fingerprint | operator ids, notes | the request fails; the policy in use stays |
| Lifecycle record | Redis (full) | permanent | deployment | checked inside every script | key id only | block |
| Vault rules | process, or Supabase (`AGENTGUARD_SECRETS_PROVIDER=env`) | until revoked | deployment | single row, read for every use | fingerprint of the value | the request fails |
| Vault values | process, or each host's environment (env) | until restart | deployment | read once at start | **plaintext secrets**, never written to Redis or Supabase | block (S1) |
| Approvals | process, or Supabase (needed for several workers) | 15 minutes | exact request + the policy that applied to it | one conditional update | note text | block. Without Supabase, an approval is known only to the worker that created it |
| Scoped credentials | process, or Supabase (needed for several workers) | 5 minutes by default | agent + tool + action | single row, read for every call | token hash | the request fails |
| Agent identity, delegations | process, or Supabase (needed for several workers) | permanent | deployment | single row, read for every decision | low | the request fails |
| Audit chain | process, or Supabase | permanent | deployment | unique sequence number | findings by type, not value | the request fails |
| Rate limits | process | 1 minute | client address + path | process lock | addresses | each worker counts alone |

Several workers therefore need full mode, Supabase and, if you use the vault, `AGENTGUARD_SECRETS_PROVIDER=env`. Rate
limits are still per worker.

## What full mode decides

| Situation | Decision | Audit factor |
|---|---|---|
| Redis slow (over 0.5 s) or unreachable | block, no tool runs | `flow-state:timeout`, `flow-state:unreachable` |
| No lifecycle record: never declared, or wiped | block everything | `flow-state:not-initialised`, `flow-state:state-lost` |
| Redis went back to older data | block everything on every worker | `flow-state:rolled-back` |
| One label or evidence key is gone before its time | block that agent | `flow-state:session-lost`, `flow-state:evidence-lost` |
| A stored label cannot be read | block that session | `flow-state:damaged-label` |
| A worker without shared evidence wrote a label | block everything | `flow-state:foreign-writer` |
| Worker started with another key | block on that worker | `flow-state:key-mismatch` |
| Tool ran, but its output cannot be recorded | output withheld (HTTP 503, or 502 from `/mcp/call`) | `tool.execution.error` event |
| After `recover`, unknown default session | worst-case label: outbound requests blocked (F1) | normal F1 factors |
| After `recover`, any other session | outbound requests need approval until the lost evidence would have expired (F0) | `flow-evidence-incomplete` |
| Operator session or evidence reached its TTL | session: block; evidence: gone, as intended | - |

`GET /health/ready` returns 503 in the first six cases and names the cause in `checks.flow_state`.

## Commands

Run from `backend/` with the API's environment.

```bash
python -m app.flow.state_cli status          # includes agents that hold live evidence
python -m app.flow.state_cli init            # once, for a deployment that has never run
python -m app.flow.state_cli export-config > flow.json    # back up manifests and destinations after changes
python -m app.flow.state_cli recover --config flow.json   # after a loss, an upgrade or a key change
python -m app.flow.state_cli retire          # before stepping down to labels mode
```

`init` refuses if Redis holds anything, or if Supabase already has audit events. `recover` keeps what is left,
and asks for `--config` (or `--no-config`) when the stored configuration is gone or cannot be trusted, because a
missing manifest would silently stop private reads from being labelled. `--review-hours 0` skips the approval
window: that is a decision to accept missing evidence, and it is written to the audit chain when Supabase is
configured. After restoring an old backup by hand, add `--distrust-labels`.

## Turn on full mode (drain and upgrade)

Workers with and without shared evidence cannot safely run together: the old ones do not see the evidence of the
new ones. Full-mode workers detect a write by any other worker and stop, but do not rely on that as the plan.

1. Save the configuration from a running worker: put the output of `GET /api/v1/flow/manifests` and
   `GET /api/v1/flow/destinations` into one file, `{"manifests": [...], "destinations": [...]}`.
2. Create a key: `python -c "import secrets; print(secrets.token_urlsafe(48))"`. Store it like any other secret.
3. Stop **all** workers. Run Redis 5 or newer (not Cluster) with `appendonly yes` and `maxmemory-policy noeviction`.
4. Set `AGENTGUARD_FLOW_SHARED_STATE=full` and `AGENTGUARD_FLOW_STATE_KEY` everywhere.
5. New deployment: `init`. Existing one: `recover --config flow.json`. Labels are kept.
6. Start the workers and check that `/api/v1/health/ready` answers 200.

For an existing deployment, evidence held in the old workers' memory is gone, as after any earlier restart. The
difference is that it is now treated as missing: expect approvals on outbound requests for the review window.

## Roll back

1. Run `retire`. Full-mode workers now block, and `status` lists agents with live evidence.
2. Stop all workers, set `AGENTGUARD_FLOW_SHARED_STATE=labels` (or deploy the previous release), start again.

Labels carry over, so F1, F2 and F4 keep working; nothing is deleted. F3 and F5 go back to one worker's memory, so
suspend the listed agents if that is not acceptable. Without step 1, this release refuses to run in labels mode
(`full-mode-required`); **the previous release cannot check this**. Going back to full mode needs `recover`.

## Change the key

Stop the workers, set the new key, run `recover`, start. Old evidence cannot be matched with a new key, so the
review window applies.

## Limits

- A rollback of Redis is noticed only while a worker that saw the newer data is still running. If Redis and every
  worker restart together from an old snapshot, run `recover --distrust-labels --config flow.json` yourself.
- The key protects a copy of the Redis data, not a host where an attacker can read the environment. Session labels
  hold tool names, purposes and reader addresses in plain text.
- Anyone who can write to Redis can change labels. Use authentication, TLS and a private network.
