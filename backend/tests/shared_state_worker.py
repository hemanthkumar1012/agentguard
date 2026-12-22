"""One API worker process for tests/test_shared_state_workers.py: the real app plus mock tools.

Without Supabase, agents and credentials live in each process, so every worker is given the same
synthetic ones. The tools only append their name to a file: a line there means the tool really ran.
"""
from datetime import datetime, timedelta, timezone
import json
import os
import sys

import uvicorn

from app.api.tools import runtime
from app.credentials import ScopedCredential
from app.identity import AgentIdentity
from app.main import app
from app.services import agent_registry, credential_broker

ACTIONS = {"get_customer": ("crm", {"address": "Flat 12B, Lakshmi Nagar, Tirupati 517501"}),
           "read_secret": ("vault", {"value": "rzp_live_Q8wT2kLm9XvB3nZp"}),
           "read_ticket": ("helpdesk", {"body": "please help"}),
           "send_email": ("gmail", {"queued": True})}


def tool(output):
    def run(agent_id, action, payload):
        with open(os.environ["TEST_CALL_LOG"], "a", encoding="utf-8") as log:
            log.write(json.dumps({"action": action, "payload": payload}) + "\n")
        return output
    return run


for agent_id in ("agt_one", "agt_two"):
    agent_registry._agents[agent_id] = AgentIdentity(agent_id, agent_id, "test", "test", frozenset(ACTIONS))
    for action, (name, output) in ACTIONS.items():
        credential = f"cred_{agent_id}_{action}"
        credential_broker._credentials[credential] = ScopedCredential(
            credential, agent_id, name, frozenset({action}), "synthetic-token", datetime.now(timezone.utc) + timedelta(hours=1))
        runtime.register(name, action, tool(output))

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=int(sys.argv[1]), log_level="warning")
