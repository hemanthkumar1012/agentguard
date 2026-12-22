import os

from app.audit import AuditLedger
from app.approvals import ApprovalStore
from app.config import settings, shared_state
from app.credentials import CredentialBroker
from app.flow.engine import FlowEngine
from app.gateway import ToolGateway
from app.identity import AgentRegistry
from app.policy_versions import MemoryPolicyStore, PolicyVersions
from app.secrets_provider import EnvSecretsProvider
from app.vault import SecretVault, SharedSecretVault
from app.supabase_store import SupabaseStore


# Shared runtime services. Supabase becomes the durable adapter when both
# server-side credentials are configured; local development remains zero-config.
persistence = SupabaseStore.from_env()
agent_registry = AgentRegistry(store=persistence)
audit_ledger = AuditLedger(store=persistence)
credential_broker = CredentialBroker(store=persistence)
approval_store = ApprovalStore(store=persistence)


def build_flow_engine(config=settings) -> FlowEngine:
    """Which flow state is shared. A half-configured full mode stops the start; it never falls back."""
    if config.flow_shared_state not in {"labels", "full"}:
        raise ValueError("AGENTGUARD_FLOW_SHARED_STATE must be 'labels' or 'full'")
    if config.flow_shared_state == "full":
        from app.flow.shared_store import shared_engine
        return shared_engine(shared_state(config), mode=config.flow_mode,
                             session_ttl_seconds=config.flow_session_ttl_seconds,
                             evidence_ttl_seconds=config.flow_evidence_ttl_seconds)
    if config.flow_redis_url:
        # Several workers or restarts need shared labels; otherwise a second worker sees a clean label.
        from app.flow.lifecycle import key_base
        from app.flow.redis_store import RedisSessionStore
        return FlowEngine(mode=config.flow_mode, sessions=RedisSessionStore.from_url(
            config.flow_redis_url, ttl_seconds=config.flow_session_ttl_seconds,
            prefix=f"{key_base(config.flow_namespace)}:session:"))
    return FlowEngine(mode=config.flow_mode)


flow_engine = build_flow_engine()


def build_vault(config=settings, store=persistence) -> SecretVault:
    if config.secrets_provider == "memory":
        return SecretVault()
    if config.secrets_provider != "env":
        raise ValueError("AGENTGUARD_SECRETS_PROVIDER must be 'memory' or 'env'")
    if store is None:
        raise ValueError("AGENTGUARD_SECRETS_PROVIDER=env keeps its rules in Supabase, which is not configured")
    return SharedSecretVault(EnvSecretsProvider(os.environ), store)


secret_vault = build_vault()


def build_policy_versions(config=settings, store=persistence, flow=flow_engine) -> PolicyVersions:
    if config.policy_governance not in {"off", "required"}:
        raise ValueError("AGENTGUARD_POLICY_GOVERNANCE must be 'off' or 'required'")
    versions = PolicyVersions(flow, store if store is not None else MemoryPolicyStore())
    if config.policy_governance == "required":
        if store is None:
            raise ValueError("AGENTGUARD_POLICY_GOVERNANCE=required keeps versions in Supabase, which is not configured")
        if len({key for key, role in config.operator_credentials if role in {"admin", "reviewer"}}) < 2:
            raise ValueError("AGENTGUARD_POLICY_GOVERNANCE=required needs two operator keys that may approve")
        versions.restore()
    return versions


policy_versions = build_policy_versions()
tool_gateway = ToolGateway(agent_registry, audit_ledger, credential_broker, approval_store, flow=flow_engine,
                           vault=secret_vault)
