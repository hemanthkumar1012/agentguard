# Upgrade progress

| Phase | State |
|---|---|
| 1. Shared state and safe dependency failure | done, merged in #44 |
| 2. Credentials, identity and policy governance | done, with the pending database checks below: approvals are single use and end when the policy changes, and suspensions, revocations and vault rules count, on every worker; policy changes can require review |
| 3. Evaluation and observability | not started |
| 4. Integration and operator experience | not started |

## Phase 1

Base commit `a20f0c0`. Guide, ownership table, rollout and rollback: [`flow-state.md`](flow-state.md). Reasons:
[ADR 0008](decisions/0008-full-shared-state.md).

### Requested capability, before and after

| Capability | Before | Now |
|---|---|---|
| Shared session labels, atomic updates | existing (`app/flow/redis_store.py`) | reused |
| Shared fingerprints, pieces, exposure | missing (`fingerprints.py`, `pieces.py` were per process) | `app/flow/shared_store.py` |
| Shared manifests and destinations | missing and undocumented (`labels.py`) | `app/flow/shared_store.py` |
| New session told apart from lost state | missing (`RedisSessionStore.resolve` created a clean label) | `app/flow/lifecycle.py` |
| Block when Redis fails | partial (gateway yes, `/flow` endpoints answered 500) | also 503 with a cause; cause in the audit factors |
| No raw secrets in shared state | not applicable | `app/flow/keyed_hash.py` |
| Operator recovery and rollback | missing | `app/flow/state_cli.py` |
| Approvals, revocations, suspensions across workers | unsafe | **unchanged, phase 2** |

### Measured results

2 CPU cores, CPython 3.13.18, Redis 7.0.15 on the same machine, synthetic data.

| Check | Before | After |
|---|---|---|
| Backend tests | 607 passed | 677 passed |
| Rego tests | 8 of 8 | 8 of 8 |
| Attack traces stopped, one process | 9 of 10 | 9 of 10 |
| Attack traces stopped, two workers taking turns | 7 of 10 (labels mode) | 9 of 10 (full mode) |
| Benign traces interrupted, two workers | 2 of 9 | 2 of 9 |
| Detector recall / false-positive rate | 1.000 / 0.000 | 1.000 / 0.000 |

The trace set is small (10 attacks, 9 benign), so these are regression checks, not protection rates.

Default mode, five interleaved runs of 1,000 requests each, median of the p50 values: 1 KB 1,155 µs before and 892 µs
after; 10 KB 4,493 µs before and 5,368 µs after. Single runs varied by more than these differences, so no change can be
claimed in either direction.

Cost of the modes on the new code, three runs (1,000, 600 and 600 iterations), lowest to highest:

| Mode | 1 KB p50 | 1 KB p95 | 10 KB p50 | 10 KB p95 | Two busy workers |
|---|---|---|---|---|---|
| local | 1.2 ms | 1.3-1.5 ms | 4.5-6.1 ms | 6.6-6.8 ms | - |
| labels | 1.2-1.8 ms | 1.6-2.0 ms | 4.9-6.7 ms | 7.1-8.6 ms | 652-786 requests/s |
| full | 2.9-3.6 ms | 3.9-5.0 ms | 7.0-9.8 ms | 9.7-11.3 ms | 297-406 requests/s |

A Redis on another host adds its network round trip five or six times per request. Memory: about 120 KB of Redis
for one agent with 50 records and 20 secrets, plus labels. No request was wrongly reported as unavailable.

**Review rate.** Unchanged in normal operation. After `recover`, every outbound request that would have been allowed
needs approval until the review window ends (7 days by default), and unknown default sessions cannot send at all.

### Evidence

- Real: two API processes over HTTP with a private Redis that is frozen, killed, restarted, wiped and rolled back. Mock
  tools write a line when they run; the tests check that no line appears while state cannot be verified.
- Real: the previous release (`a20f0c0`) writing to the same Redis was detected; its label was kept by `recover`, and it
  read the labels after a rollback. Run by hand, not part of the test suite.
- Simulated: Supabase, by a small in-memory class. No real Supabase was used.
- 14 bugs that change behaviour were planted one at a time; the tests catch all 14. The first round missed two (a race
  on labels, a stale position after recovery), and tests for them were added.

```bash
cd backend
AGENTGUARD_TEST_REDIS_URL=redis://127.0.0.1:6379/15 AGENTGUARD_REQUIRE_REDIS_TESTS=1 python -m pytest -q
python -m benchmarks.run              # prints only
python -m benchmarks.shared_state     # needs redis-server; starts its own
```

### Changes visible outside full mode

- Audit events and decisions during an outage carry one more factor, `flow-state:<cause>`.
- `/flow` endpoints answer 503 instead of 500 when Redis is unavailable. `/flow/status` has a new field, `shared_state`.
- Labels mode blocks if a default session that the worker has already seen disappears, and refuses a Redis that is in
  full mode.

### Not verified

- Redis over a network, with TLS, with replicas and failover, or under real load.

CI, including the Redis outage tests and the Docker builds, passed on pull request #44.

## Phase 2, step 1: single-use approvals

Before, an approval could be used once on every worker, and a decision made on one worker could be missed or overwritten
by another. Now, with Supabase, approvals are read fresh and each change is one `UPDATE ... WHERE status = <what we read>`
(`ApprovalStore._move`, `SupabaseStore.transition_approval`). Without Supabase, behaviour is the same as before.

- **Evidence:** six workers that all read "approved" before any may write: one executes, five are blocked. The tests use
  the real Supabase client against a stand-in HTTP server. Removing the condition makes them fail.
- **Pending:** the same check against a real Supabase or PostgREST with the real migrations.
- **Visible change:** with Supabase, `GET /approvals` now lists the newest first, and each approval lookup reads the
  database.
- **Rollout:** no migration. Stop all old workers first, because they still update without a condition.
- **Rollback:** deploy the previous release with one worker.

## Phase 2, step 2: suspensions and revocations on every worker

Before, each worker used its own copy: a suspended agent kept working on the others until they restarted, and a revoked
credential kept working on the worker that issued it. Now, with Supabase, every decision reads the agent, its
permissions and the credential from the database. Without Supabase, behaviour is the same as before.

- **Evidence:** `tests/test_revocation_workers.py`, 9 tests with the real Supabase client and a stand-in server; 8 of
  them failed before the change.
- **Pending:** the same check against a real Supabase, and the added latency there.
- **Cost:** three small reads for each tool call with a credential, one of them new for credentials issued by the same
  worker and two for the agent. If the database is down, the request fails and no tool runs.
- **Visible change:** an agent registered on one worker works on the others at once, without a restart.
- **Rollout:** no migration; workers can be replaced one at a time, but the old ones keep the old behaviour.
- **Rollback:** deploy the previous release with one worker.

## Phase 2, step 3: shared vault

Opt-in with `AGENTGUARD_SECRETS_PROVIDER=env`; the in-memory vault stays the default. Values stay in the host's environment,
rules are in Supabase. Reasons and limits: [ADR 0009](decisions/0009-vault-rules-in-the-database-values-on-the-host.md).

- **Evidence:** `tests/test_shared_vault.py`, 9 tests with the real Supabase client and a stand-in server.
- **Pending:** migration `0005_vault_secrets.sql` has not been run on any PostgreSQL, and nothing here has met a real
  Supabase.
- **Visible change in every mode:** if a secret is revoked between the decision and the execution, the tool does not run.
  Before, it ran with the handle as plain text.
- **Rollout:** apply 0005, set the values and the provider on every worker, restart, register the rules.
- **Rollback:** set the provider back to `memory`, restart, register secrets with their values. The table can stay.

## Phase 2, step 4: approvals end when the policy changes

An approval was bound to the exact request. It is now also bound to the policy that applied to it: the tool's manifest, the
audience of each destination, the flow mode, the policy engine and `AGENTGUARD_POLICY_VERSION`. Changes to other tools or
destinations do not cancel it.

- **Evidence:** `tests/test_approval_policy.py`, 8 tests; the 3 policy-change cases were allowed before the change.
- **Limit:** a change inside an OPA policy is visible only if `AGENTGUARD_POLICY_VERSION` changes with it.
- **Rollout:** no migration; the binding uses the existing `request_fingerprint` column. Approvals still open during the
  upgrade (15 minutes at most) must be asked for again.
- **Rollback:** deploy the previous release. It refuses approvals made by this one, so those must be asked for again too.

## Phase 2, step 5: policy versions

Propose, review by someone else, activate, roll back. Reasons and limits:
[ADR 0010](decisions/0010-policy-versions.md). How to use it: `docs/flow-control.md`, section 9.

- **Evidence:** `tests/test_policy_versions.py`, with an in-memory store and with the real Supabase client against a
  stand-in server; two workers over real Redis activating at the same moment (`tests/test_shared_state.py`).
- **Pending:** migration `0006_policy_versions.sql`, with its append-only triggers, has not been run on any PostgreSQL.
- **Default:** `AGENTGUARD_POLICY_GOVERNANCE=off`. Direct edits work as before; `/policies` is new.
- **Rollout:** apply 0006, then set `required` when two people have their own keys.
- **Rollback:** set `off`. The live policy and the history stay.

## Phase 2, step 6: roles in the console

The console had no sign-in and used a shared admin key. Operators now sign in with their own key; the API applies the role
and records the operator id. Reviewers and admins can approve or deny in the console, viewers cannot.

- **Evidence:** `frontend/tests/console.test.mjs` (9 tests of the built console, now in CI); also checked by hand in a
  browser against the real API as viewer and reviewer, on desktop and phone widths.
- **Incompatible on purpose:** a console that was open to everyone now asks for a key.
- **Limit:** the console holds operator keys in encrypted cookies. Single sign-on would avoid that and is not supported.
- **Rollout and rollback:** `DEPLOYMENT.md`, "Signing in to the console". Do not roll back to an open console.

## Phase 2: what is still open

- Migrations 0004 to 0006 were applied to the real Supabase project (PostgreSQL 17) on 2026-12-23, after the steps above
  were written. Checked there, in a transaction that was rolled back: a repeated `seq`, an edited audit event, an edited
  policy version and a vault rule without destinations are all refused. The API starts and reports ready on it.
- The API's own reads and writes under several workers have still only been tested against the stand-in server.
- No managed KMS and no single sign-on.
- There is no tenant field: one deployment serves one tenant (`docs/flow-state.md`).
- Policy versions have an API but no console view (phase 4).

Next: phase 3, evaluation and observability.
