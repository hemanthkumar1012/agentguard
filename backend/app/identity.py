from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from enum import Enum
from uuid import uuid4


class AgentStatus(str, Enum):
    ACTIVE = "active"
    SUSPENDED = "suspended"
    REVOKED = "revoked"


@dataclass(frozen=True)
class AgentIdentity:
    agent_id: str
    name: str
    owner: str
    environment: str
    permissions: frozenset[str] = field(default_factory=frozenset)
    status: AgentStatus = AgentStatus.ACTIVE
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


class AgentRegistry:
    """Known agents. With a database, the database decides: another worker may have stopped the agent."""

    def __init__(self, store=None) -> None:
        self._agents: dict[str, AgentIdentity] = {}      # without a store: the agents; with one: the last copy read
        self.store = store
        if store is not None:
            self.list_agents()

    @staticmethod
    def _from_row(row: dict) -> AgentIdentity:
        created_at = row.get("created_at")
        if isinstance(created_at, str):
            created_at = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
        return AgentIdentity(
            agent_id=row["agent_id"],
            name=row["name"],
            owner=row["owner"],
            environment=row.get("environment", "development"),
            permissions=frozenset(row.get("permissions", [])),
            status=AgentStatus(row.get("status", AgentStatus.ACTIVE.value)),
            created_at=created_at or datetime.now(timezone.utc),
        )

    def register(self, name, owner, environment="development", permissions=None):
        agent = AgentIdentity(
            agent_id=f"agt_{uuid4().hex[:16]}",
            name=name,
            owner=owner,
            environment=environment,
            permissions=frozenset(permissions or set()),
        )
        if self.store is not None:
            self.store.insert_agent(agent)
        self._agents[agent.agent_id] = agent
        return agent

    def get(self, agent_id):
        if self.store is None:
            return self._agents.get(agent_id)
        row = self.store.get_agent(agent_id)
        return self._from_row(row) if row is not None else None

    def list_agents(self) -> list[AgentIdentity]:
        """For display. Status is read fresh; permissions, which have no way to change, only once per agent."""
        if self.store is None:
            return list(self._agents.values())
        known = {agent_id: agent.permissions for agent_id, agent in self._agents.items()}
        self._agents = {row["agent_id"]: self._from_row(row) for row in self.store.list_agents(known)}
        return list(self._agents.values())

    def suspend(self, agent_id):
        return self._set_status(agent_id, AgentStatus.SUSPENDED)

    def revoke(self, agent_id):
        return self._set_status(agent_id, AgentStatus.REVOKED)

    def _set_status(self, agent_id, status: AgentStatus) -> AgentIdentity:
        agent = self.get(agent_id)
        if agent is None:
            raise KeyError(agent_id)
        if self.store is not None:
            self.store.update_agent_status(agent_id, status.value)
        updated = self._agents[agent_id] = replace(agent, status=status)
        return updated
