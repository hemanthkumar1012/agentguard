"""Operator commands for shared flow state. Run with the same environment as the API, from backend/:

    python -m app.flow.state_cli status
    python -m app.flow.state_cli init                          a deployment that has never run
    python -m app.flow.state_cli recover --config flow.json    after a loss, an upgrade or a key change
    python -m app.flow.state_cli export-config > flow.json     manifests and destinations, for backup
    python -m app.flow.state_cli retire                        before going back to labels-only mode

`recover` keeps what is still in Redis and assumes the worst about the rest: unknown default sessions
get the worst-case label, and outbound requests need approval until the lost evidence would have expired.
Commands that change state are written to the audit chain when Supabase is configured.
"""
from __future__ import annotations

import argparse
import json
import sys

from app.audit import AuditLedger
from app.config import settings, shared_state
from app.flow.lifecycle import FlowConfig, SharedState
from app.flow.session import FlowStateUnavailable
from app.supabase_store import SupabaseStore


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m app.flow.state_cli", description=__doc__.split("\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("status", "init", "export-config", "retire"):
        commands.add_parser(name)
    recover = commands.add_parser("recover")
    source = recover.add_mutually_exclusive_group()
    source.add_argument("--config", help="JSON file with the operator's manifests and destinations")
    source.add_argument("--no-config", action="store_true", help="state that none were ever registered")
    recover.add_argument("--review-hours", type=float, default=None,
                         help="how long outbound requests need approval (default: the evidence lifetime)")
    recover.add_argument("--distrust-labels", action="store_true",
                         help="also give every stored session the worst-case label, e.g. after restoring an old backup")
    return parser


def run(argv: list[str], state: SharedState, persistence=None, evidence_ttl_seconds: int = 604_800) -> dict:
    args = _parser().parse_args(argv)
    if args.command == "status":
        return state.status()
    if args.command == "export-config":
        state.ping()
        return state.config().to_dict()
    if args.command == "init":
        if persistence is not None and persistence.get_last_event_hash() is not None:
            raise ValueError("the audit trail shows that this deployment has already run; use 'recover'")
        state.init()
        result = {}
    elif args.command == "retire":
        state.retire()
        result = {}
    else:
        config = None
        if args.no_config:
            config = FlowConfig()
        elif args.config:
            with open(args.config, encoding="utf-8") as handle:
                config = FlowConfig.from_dict(json.load(handle))
        hours = evidence_ttl_seconds / 3600 if args.review_hours is None else args.review_hours
        if hours < 0:
            raise ValueError("--review-hours cannot be negative")
        result = state.recover(review_ms=int(hours * 3_600_000), config=config, distrust_labels=args.distrust_labels)
    if persistence is not None:
        AuditLedger(store=persistence).append(
            agent_id="operator", action=f"flow_state.{args.command}", target=state.record, decision="allow", risk_score=0,
            reason=f"Operator ran '{args.command}' on the shared flow state.",
            risk_factors=[f"{k}={v}" for k, v in result.items()], policy_version=settings.policy_version,
            event_type="flow.state.change")
    return {**result, **state.status()}


def main() -> int:
    try:
        print(json.dumps(run(sys.argv[1:], shared_state(), SupabaseStore.from_env(),
                             settings.flow_evidence_ttl_seconds), indent=2))
    except (ValueError, KeyError, OSError, FlowStateUnavailable) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
