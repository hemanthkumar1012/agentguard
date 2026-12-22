# 0010. Policy versions with a second pair of eyes

Date: 2026-12-23. Status: accepted, opt-in.

## Context

One admin could change a tool manifest or a destination audience with one request, live at once, with no review and no
way back. These settings decide what counts as private and who may receive it, so a slip here quietly turns the
data-flow rules off for a tool.

## Decision

- **A version is a complete configuration that never changes.** What happens to it is a separate list of events that
  only grows; database triggers refuse updates and deletes. Its status is worked out from the events.
- **The author cannot review.** Operators are told apart by their key, not by a name they type.
- **The reviewer sees the effect, not only the text:** what was added, removed or changed, which changes make the policy
  weaker, and which of the 19 recorded traces would end differently.
- **A version that lets a recorded attack through cannot be approved.** There is no override.
- **Activation is a separate step** and works only if the live policy is still the one the version was written for.
- **Rollback** is activating an earlier version, asked for as a rollback and recorded. The policy in use before the first
  proposal is stored too, so there is always something to return to.
- **No "current version" flag.** A version is live if its fingerprint equals that of the configuration in use, so an edit
  made outside the workflow shows up.
- `AGENTGUARD_POLICY_GOVERNANCE=required` closes the direct way. It is off by default.

## Alternatives considered

- **Policy in Git with pull requests.** Good review tools, but activation and rollback would need a deployment. The API
  accepts a complete configuration, so a pipeline can still propose from Git.
- **Letting a reviewer override a failed replay.** An override that exists gets used on a busy day.

## Consequences

- The Rego and Python policies are code and are still versioned with the release, not here.
- Two keys held by one person defeat the separation. Give each person one key.
- The replay covers 19 synthetic traces. Passing it does not prove a policy safe; it catches gross mistakes.
- The state command can still replace the configuration (`recover --config`). It needs access to the server and Redis.
