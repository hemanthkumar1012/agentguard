from __future__ import annotations

from collections.abc import Iterable, Mapping
import os
from datetime import datetime, timezone
from typing import Any

from supabase import Client, create_client

from app.audit import ChainConflict


def _is_unique_violation(exc: Exception) -> bool:
    """PostgREST reports Postgres errors with their SQLSTATE; 23505 is unique_violation."""
    code = getattr(exc, "code", None)
    if code is None and exc.args and isinstance(exc.args[0], dict):
        code = exc.args[0].get("code")
    return str(code) == "23505"


class SupabaseStore:
    """Server-side persistence adapter using the Supabase service key."""

    def __init__(self, client: Client) -> None:
        self.client = client

    @classmethod
    def from_env(cls) -> "SupabaseStore | None":
        url = os.getenv("SUPABASE_URL")
        key = os.getenv("SUPABASE_SERVICE_KEY")
        if not url or not key:
            return None
        return cls(create_client(url, key))

    _AGENT_COLUMNS = "id,agent_id,name,owner,environment,status,created_at"

    def _permissions(self, row_id: str) -> list[str]:
        rows = self.client.table("agent_permissions").select("permission").eq("agent_id", row_id).execute().data or []
        return [item["permission"] for item in rows]

    def get_agent(self, agent_id: str) -> dict[str, Any] | None:
        rows = self.client.table("agents").select(self._AGENT_COLUMNS).eq("agent_id", agent_id).limit(1).execute().data or []
        return {**rows[0], "permissions": self._permissions(rows[0]["id"])} if rows else None

    def list_agents(self, known_permissions: Mapping[str, Iterable[str]]) -> list[dict[str, Any]]:
        """Every agent; permissions are fetched only for agents that are not in `known_permissions`."""
        rows = self.client.table("agents").select(self._AGENT_COLUMNS).execute().data or []
        for row in rows:
            known = known_permissions.get(row["agent_id"])
            row["permissions"] = self._permissions(row["id"]) if known is None else known
        return rows

    def insert_agent(self, agent: Any) -> None:
        self.client.table("agents").insert({
            "agent_id": agent.agent_id, "name": agent.name, "owner": agent.owner,
            "environment": agent.environment, "status": agent.status.value,
            "created_at": agent.created_at.isoformat(),
        }).execute()
        agent_row = self.client.table("agents").select("id").eq("agent_id", agent.agent_id).single().execute().data
        if agent_row and agent.permissions:
            self.client.table("agent_permissions").insert([
                {"agent_id": agent_row["id"], "permission": permission} for permission in agent.permissions
            ]).execute()

    def update_agent_status(self, agent_id: str, status: str) -> None:
        self.client.table("agents").update({"status": status}).eq("agent_id", agent_id).execute()

    def insert_credential(self, credential_id: str, agent_id: str, tool: str, scopes, token_hash: str, expires_at) -> None:
        self.client.table("scoped_credentials").insert({
            "credential_id": credential_id, "agent_id": agent_id, "tool": tool,
            "scopes": list(scopes), "token_hash": token_hash, "expires_at": expires_at.isoformat(),
        }).execute()

    def get_credential(self, credential_id: str) -> dict[str, Any] | None:
        rows = self.client.table("scoped_credentials").select(
            "credential_id,agent_id,tool,scopes,token_hash,expires_at,revoked_at"
        ).eq("credential_id", credential_id).limit(1).execute().data or []
        return rows[0] if rows else None

    def revoke_credential(self, credential_id: str) -> bool:
        response = self.client.table("scoped_credentials").update(
            {"revoked_at": datetime.now(timezone.utc).isoformat()}
        ).eq("credential_id", credential_id).is_("revoked_at", "null").execute()
        return bool(response.data)

    def list_credentials(self) -> list[dict[str, Any]]:
        rows = self.client.table("scoped_credentials").select(
            "credential_id,agent_id,tool,scopes,expires_at,revoked_at"
        ).order("created_at", desc=True).execute().data or []
        return [{**row, "revoked": bool(row.get("revoked_at"))} for row in rows]

    def get_delegation(self, source_agent_id: str, target_agent_id: str) -> list[str]:
        """The delegated scopes; empty if there is no active delegation."""
        rows = self.client.table("agent_relationships").select("scopes").eq("source_agent_id", source_agent_id).eq(
            "target_agent_id", target_agent_id).eq("enabled", True).limit(1).execute().data or []
        return rows[0]["scopes"] if rows else []

    def upsert_delegation(self, source_agent_id: str, target_agent_id: str, scopes) -> None:
        self.client.table("agent_relationships").upsert({
            "source_agent_id": source_agent_id,
            "target_agent_id": target_agent_id,
            "scopes": list(scopes),
            "enabled": True,
        }, on_conflict="source_agent_id,target_agent_id").execute()

    def revoke_delegation(self, source_agent_id: str, target_agent_id: str) -> bool:
        response = self.client.table("agent_relationships").update({
            "enabled": False,
        }).eq("source_agent_id", source_agent_id).eq("target_agent_id", target_agent_id).eq("enabled", True).execute()
        return bool(response.data)

    def insert_approval(self, approval: Any) -> None:
        self.client.table("approvals").insert({
            "approval_id": approval.approval_id, "event_id": approval.event_id,
            "requested_by": approval.requested_by,
            # "<request>:<policy>" in one text column, so binding to the policy needed no migration
            "request_fingerprint": f"{approval.request_fingerprint}:{approval.policy_fingerprint}",
            "status": approval.status,
            "decision_note": approval.decision_note, "expires_at": approval.expires_at.isoformat(),
            "decided_by": approval.decided_by,
            "decided_at": approval.decided_at.isoformat() if approval.decided_at else None,
            "consumed_at": approval.consumed_at.isoformat() if approval.consumed_at else None,
        }).execute()

    @staticmethod
    def _approval(row: dict[str, Any]):
        from app.approvals import Approval
        request_fingerprint, _, policy_fingerprint = (row.get("request_fingerprint") or "").partition(":")
        return Approval(
            approval_id=row["approval_id"], event_id=row.get("event_id"), requested_by=row["requested_by"],
            request_fingerprint=request_fingerprint, policy_fingerprint=policy_fingerprint, status=row["status"], decision_note=row.get("decision_note"),
            expires_at=datetime.fromisoformat(row["expires_at"].replace("Z", "+00:00")),
            decided_by=row.get("decided_by"),
            decided_at=datetime.fromisoformat(row["decided_at"].replace("Z", "+00:00")) if row.get("decided_at") else None,
            consumed_at=datetime.fromisoformat(row["consumed_at"].replace("Z", "+00:00")) if row.get("consumed_at") else None,
        )

    def get_approval(self, approval_id: str):
        rows = self.client.table("approvals").select(
            "approval_id,event_id,requested_by,request_fingerprint,status,decision_note,expires_at,decided_by,decided_at,consumed_at"
        ).eq("approval_id", approval_id).limit(1).execute().data or []
        return self._approval(rows[0]) if rows else None

    def list_approvals(self):
        rows = self.client.table("approvals").select(
            "approval_id,event_id,requested_by,request_fingerprint,status,decision_note,expires_at,decided_by,decided_at,consumed_at"
        ).order("created_at", desc=True).execute().data or []
        return [self._approval(row) for row in rows]

    def transition_approval(self, approval: Any, from_status: str) -> bool:
        """Writes the new state only if the row still has `from_status`. False: another worker was faster.

        PostgREST runs this as one UPDATE ... WHERE and returns the rows it changed.
        """
        response = self.client.table("approvals").update({
            "status": approval.status, "decision_note": approval.decision_note, "decided_by": approval.decided_by,
            "decided_at": approval.decided_at.isoformat() if approval.decided_at else None,
            "consumed_at": approval.consumed_at.isoformat() if approval.consumed_at else None,
        }).eq("approval_id", approval.approval_id).eq("status", from_status).is_("consumed_at", "null").execute()
        return bool(response.data)

    # Policy versions and their history: rows are only ever added (triggers in migration 0006).
    def insert_policy_version(self, row: dict[str, Any]) -> None:
        self.client.table("policy_versions").insert(row).execute()

    _POLICY_COLUMNS = "version_id,config,fingerprint,base_fingerprint,author,note,created_at"
    _POLICY_EVENT_COLUMNS = "version_id,event,actor,note,created_at"

    def get_policy_version(self, version_id: str) -> dict[str, Any] | None:
        rows = self.client.table("policy_versions").select(self._POLICY_COLUMNS).eq("version_id", version_id).limit(1).execute().data or []
        return rows[0] if rows else None

    def list_policy_versions(self) -> list[dict[str, Any]]:
        """Newest first. For display: Supabase returns at most 1,000 rows by default."""
        return self.client.table("policy_versions").select(self._POLICY_COLUMNS).order("created_at", desc=True).execute().data or []

    def insert_policy_event(self, row: dict[str, Any]) -> None:
        self.client.table("policy_events").insert(row).execute()

    def policy_events(self, version_id: str) -> list[dict[str, Any]]:
        """Everything that happened to one version, oldest first. Decisions about a version use this."""
        return self.client.table("policy_events").select(self._POLICY_EVENT_COLUMNS).eq("version_id", version_id).order(
            "created_at", desc=False).execute().data or []

    def recent_policy_events(self) -> list[dict[str, Any]]:
        """Newest first, for display and to find the last activation."""
        return self.client.table("policy_events").select(self._POLICY_EVENT_COLUMNS).order("created_at", desc=True).execute().data or []

    # Rules for injected secrets. The value is never sent here, only a short fingerprint of it.
    _VAULT_COLUMNS = "name,allowed_destinations,allowed_agents,value_fingerprint,created_at"

    def upsert_vault_secret(self, name: str, allowed_destinations, allowed_agents, value_fingerprint: str, created_at) -> None:
        self.client.table("vault_secrets").upsert({
            "name": name, "allowed_destinations": list(allowed_destinations), "allowed_agents": list(allowed_agents),
            "value_fingerprint": value_fingerprint, "created_at": created_at.isoformat(), "revoked_at": None,
        }, on_conflict="name").execute()

    def get_vault_secret(self, name: str) -> dict[str, Any] | None:
        rows = self.client.table("vault_secrets").select(self._VAULT_COLUMNS).eq("name", name).is_(
            "revoked_at", "null").limit(1).execute().data or []
        return rows[0] if rows else None

    def list_vault_secrets(self) -> list[dict[str, Any]]:
        return self.client.table("vault_secrets").select(self._VAULT_COLUMNS).is_("revoked_at", "null").execute().data or []

    def revoke_vault_secret(self, name: str) -> bool:
        response = self.client.table("vault_secrets").update(
            {"revoked_at": datetime.now(timezone.utc).isoformat()}
        ).eq("name", name).is_("revoked_at", "null").execute()
        return bool(response.data)

    # Chain order is the sequence number, not created_at: clocks on different workers disagree.
    _EVENT_COLUMNS = ("event_id,agent_id,action,target,decision,risk_score,reason,risk_factors,data_findings,tool,"
                      "credential_id,correlation_id,policy_version,event_type,created_at,previous_hash,event_hash,seq")

    def get_last_event_hash(self) -> str | None:
        rows = self.client.table("security_events").select("event_hash").order("seq", desc=True).limit(1).execute().data or []
        return rows[0].get("event_hash") if rows else None

    def list_security_events(self) -> list[dict[str, Any]]:
        return self.client.table("security_events").select(self._EVENT_COLUMNS).order("seq", desc=False).execute().data or []

    def list_security_events_after(self, seq: int) -> list[dict[str, Any]]:
        return self.client.table("security_events").select(self._EVENT_COLUMNS).gt("seq", seq).order(
            "seq", desc=False).execute().data or []

    def insert_security_event(self, event: Any) -> None:
        try:
            self._insert_security_event(event)
        except Exception as exc:
            if _is_unique_violation(exc):
                # Another writer took this sequence number (unique index, migration 0004).
                raise ChainConflict(str(exc)) from exc
            raise

    def _insert_security_event(self, event: Any) -> None:
        self.client.table("security_events").insert({
            "event_id": event.event_id, "event_type": event.event_type, "agent_id": event.agent_id,
            "action": event.action, "target": event.target, "tool": event.tool,
            "credential_id": event.credential_id, "correlation_id": event.correlation_id,
            "decision": event.decision, "risk_score": event.risk_score,
            "risk_factors": list(event.risk_factors), "data_findings": list(event.data_findings),
            "reason": event.reason, "policy_version": event.policy_version,
            "created_at": event.created_at.isoformat(), "previous_hash": event.previous_hash,
            "event_hash": event.event_hash, "seq": event.sequence,
        }).execute()

    def healthcheck(self) -> bool:
        self.client.table("security_events").select("event_id").limit(1).execute()
        return True
