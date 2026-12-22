import os

from dotenv import load_dotenv
from pydantic import BaseModel, Field

load_dotenv()


class Settings(BaseModel):
    app_name: str = os.getenv("AGENTGUARD_APP_NAME", "AgentGuard API")
    environment: str = os.getenv("AGENTGUARD_ENV", "development")
    cors_origins: str = os.getenv("AGENTGUARD_CORS_ORIGINS", "http://localhost:3000")
    policy_version: str = os.getenv("AGENTGUARD_POLICY_VERSION", "2026.09")
    api_key: str | None = os.getenv("AGENTGUARD_API_KEY")
    operators: str | None = os.getenv("AGENTGUARD_OPERATORS")
    supabase_url: str | None = os.getenv("SUPABASE_URL")
    supabase_service_key: str | None = os.getenv("SUPABASE_SERVICE_KEY")
    # optional OPA server, e.g. http://localhost:8181; empty means the Python policy is used
    opa_url: str | None = os.getenv("AGENTGUARD_OPA_URL") or None
    # data-flow rules: enforce (default), monitor (record what would happen, change nothing) or off
    flow_mode: str = os.getenv("AGENTGUARD_FLOW_MODE", "enforce").strip().lower()
    # shared session labels for several workers, e.g. redis://localhost:6379/0; empty = process memory
    flow_redis_url: str | None = os.getenv("AGENTGUARD_FLOW_REDIS_URL") or None
    flow_session_ttl_seconds: int = Field(default_factory=lambda: int(os.getenv("AGENTGUARD_FLOW_SESSION_TTL", "86400")), ge=60)
    # what workers share through that Redis: "labels" (default) or "full" (also fingerprints, secret pieces,
    # manifests, destinations and a lifecycle record; needs the key below and app/flow/state_cli.py init)
    flow_shared_state: str = os.getenv("AGENTGUARD_FLOW_SHARED_STATE", "labels").strip().lower()
    flow_state_key: str | None = Field(default=os.getenv("AGENTGUARD_FLOW_STATE_KEY") or None, repr=False)
    flow_namespace: str = os.getenv("AGENTGUARD_FLOW_NAMESPACE", "").strip()
    flow_evidence_ttl_seconds: int = Field(default_factory=lambda: int(os.getenv("AGENTGUARD_FLOW_EVIDENCE_TTL", "604800")))
    # vault: "memory" (rules and values in this process) or "env" (rules in Supabase, values in AGENTGUARD_SECRET_*)
    secrets_provider: str = os.getenv("AGENTGUARD_SECRETS_PROVIDER", "memory").strip().lower()
    # "off": manifests and destinations can be edited directly. "required": only through reviewed policy versions
    policy_governance: str = os.getenv("AGENTGUARD_POLICY_GOVERNANCE", "off").strip().lower()
    # /demo: read-only public replays on synthetic data. Off by default in production; "on" or "off" overrides.
    public_demo_setting: str = os.getenv("AGENTGUARD_PUBLIC_DEMO", "").strip().lower()
    rate_limit_requests: int = Field(default_factory=lambda: int(os.getenv("AGENTGUARD_RATE_LIMIT", "120")), ge=1)
    rate_limit_window_seconds: int = Field(default_factory=lambda: int(os.getenv("AGENTGUARD_RATE_LIMIT_WINDOW", "60")), ge=1)

    @property
    def public_demo(self) -> bool:
        if self.public_demo_setting:
            return self.public_demo_setting in {"on", "1", "true"}
        return self.environment.lower() != "production"

    @property
    def cors_origin_list(self) -> list[str]:
        return [item.strip() for item in self.cors_origins.split(",") if item.strip()]

    @property
    def supabase_configured(self) -> bool:
        return bool(self.supabase_url and self.supabase_service_key)

    @property
    def operator_credentials(self):
        from app.operator_auth import parse_operator_keys
        return parse_operator_keys(self.operators, self.api_key)


settings = Settings()


def shared_state(config: Settings = settings):
    """The connection behind AGENTGUARD_FLOW_SHARED_STATE=full, for the API and the state command."""
    from app.flow.keyed_hash import StateKey
    from app.flow.lifecycle import SharedState

    if not config.flow_redis_url or not config.flow_state_key:
        raise ValueError("AGENTGUARD_FLOW_SHARED_STATE=full needs AGENTGUARD_FLOW_REDIS_URL and AGENTGUARD_FLOW_STATE_KEY")
    return SharedState.from_url(config.flow_redis_url, StateKey(config.flow_state_key, config.flow_namespace),
                                config.flow_namespace)
