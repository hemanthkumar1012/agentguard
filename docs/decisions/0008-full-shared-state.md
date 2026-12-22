# 0008. Shared evidence, and telling a new deployment from a lost one

Date: 2026-12-23. Status: accepted, opt-in.

## Context

ADR 0005 shared the session labels. Checked with two workers and a real Redis, three things still failed open:

1. Data read through worker A and sent through worker B was allowed (F3), and so was a secret sent in pieces
   through alternating workers (F5). Two workers stopped 7 of 10 attack traces instead of 9.
2. After Redis lost its data, default sessions came back clean.
3. Not in the README: a manifest registered on one worker was unknown to the others. A private tool then ran as an
   unknown tool, its output was not labelled, and F1 and F2 did not apply either.

## Decision

- **Evidence is a shared log, matched locally.** Each worker keeps a copy of an agent's fingerprints and secrets and
  asks Redis on every request whether there is anything newer. Output is recorded before the agent receives it, so
  no request can come before its evidence. Exposure must be added up over workers, so that happens inside Redis.
- **Only keyed hashes leave the process.** There are about 1.7 million possible 4-character pieces, so a plain hash
  is reversed by trying them all. SipHash-2-4 with a key per agent, written in numpy for speed, is tested against
  the published vector.
- **An operator declares the state.** Redis cannot say whether it is new or empty after a loss. One record states
  it, and every operation checks the record in the same Lua script. No record means blocked.
- **The record knows what should exist:** default sessions, and the position and expiry of every evidence log. A key
  that is missing too early was lost; one that is missing on time has expired.
- **A write counter notices time going backwards.** Each worker sends the newest count it has seen. If Redis is
  behind, it marks the state for all workers.
- **Recovery assumes the worst instead of asking for a clean slate:** worst-case labels for unknown default
  sessions, and approval for outbound requests until the lost evidence would have expired.
- **Opt-in.** Declaring the state is a manual step, and an upgrade must not start blocking by itself.

## Alternatives considered

- **Look fingerprints up in Redis.** A 10 KB request has thousands; the matching rules would exist twice.
- **Treat an empty Redis as new.** This is the bug.
- **Keep the lifecycle record in Supabase.** Independent of Redis, but every decision would then need both, and
  Supabase is optional. `init` does check the audit trail when Supabase is configured.
- **Put the evidence in signed session tokens held by the agent.** The agent is what we do not trust.

## Consequences

- Two workers stop 9 of 10 attack traces again, with the same benign outcomes as one process.
- A decision takes two to three times as long for a 1 KB request (about 2 ms more at p50 with a local Redis), and two
  busy workers handle about half as many requests per second; numbers in `docs/upgrade-progress.md`.
- Redis becomes a hard dependency in full mode, and losing it needs an operator.
- In labels mode one gap is closed too: a worker blocks when a default session it has already seen disappears.
