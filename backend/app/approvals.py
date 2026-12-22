from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
import hashlib
import json
from threading import Lock
from uuid import uuid4


@dataclass
class Approval:
    approval_id: str
    event_id: str | None
    requested_by: str
    request_fingerprint: str
    status: str
    decision_note: str | None
    expires_at: datetime
    decided_by: str | None = None
    decided_at: datetime | None = None
    consumed_at: datetime | None = None
    policy_fingerprint: str = ""      # the policy that applied when a human was asked


class ApprovalStore:
    def __init__(self, ttl_seconds: int = 900, store=None):
        self.ttl_seconds = ttl_seconds
        self.store = store
        self._items: dict[str, Approval] = {}
        self._lock = Lock()

    @staticmethod
    def fingerprint(request) -> str:
        payload = {
            "agent_id": request.agent_id,
            "action": request.action,
            "target": request.target,
            "data_classification": request.data_classification,
            "risk_score": request.risk_score,
            "content": request.content,
            "tool": request.tool,
            "credential_id": request.credential_id,
            "correlation_id": request.correlation_id,
            "session_id": getattr(request, "session_id", None),
            "execution_payload": request.execution_payload,
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def create(self, requested_by: str, event_id: str | None = None, request_fingerprint: str = "",
               policy_fingerprint: str = "") -> Approval:
        approval = Approval(
            approval_id=f"apr_{uuid4().hex[:16]}",
            event_id=event_id,
            requested_by=requested_by,
            request_fingerprint=request_fingerprint,
            status="pending",
            decision_note=None,
            expires_at=datetime.now(timezone.utc) + timedelta(seconds=self.ttl_seconds),
            policy_fingerprint=policy_fingerprint,
        )
        if self.store is not None:
            self.store.insert_approval(approval)
        else:
            self._items[approval.approval_id] = approval
        return approval

    def get(self, approval_id: str) -> Approval | None:
        # With a database the row is read every time: another worker may have decided or used it.
        approval = self._items.get(approval_id) if self.store is None else self.store.get_approval(approval_id)
        if approval and approval.status == "pending" and approval.expires_at <= datetime.now(timezone.utc):
            approval = self._expire(approval)
        return approval

    def _move(self, approval: Approval, **changes) -> Approval | None:
        """Changes the approval only if its status is still the one we read; None if someone was faster.

        With a database this is one conditional update, so the database picks the winner. The lock is
        enough without one, because then there is a single process.
        """
        changed = replace(approval, **changes)
        if self.store is not None:
            return changed if self.store.transition_approval(changed, from_status=approval.status) else None
        with self._lock:
            current = self._items[approval.approval_id]
            if current.status != approval.status:
                return None
            self._items[approval.approval_id] = changed
            return changed

    def _expire(self, approval: Approval) -> Approval | None:
        return self._move(approval, status="expired") or self.get(approval.approval_id)

    def decide(self, approval_id: str, approved: bool, decided_by: str, note: str | None = None) -> Approval:
        approval = self.get(approval_id)
        if approval is None:
            raise KeyError("Approval not found")
        if approval.status == "pending":
            decided = self._move(approval, status="approved" if approved else "denied", decided_by=decided_by,
                                 decision_note=note, decided_at=datetime.now(timezone.utc))
            if decided is not None:
                return decided
            approval = self.get(approval_id) or approval
        raise ValueError(f"Approval is already {approval.status}")

    def validate_approved(self, approval_id: str, request, policy_fingerprint: str = "") -> Approval:
        approval = self.get(approval_id)
        if approval is None:
            raise ValueError("Approval not found")
        if approval.status == "approved" and approval.expires_at <= datetime.now(timezone.utc):
            self._expire(approval)
            raise ValueError("Approval has expired")
        if approval.status != "approved":
            raise ValueError(f"Approval is {approval.status}")
        if approval.consumed_at is not None:
            raise ValueError("Approval has already been consumed")
        if approval.request_fingerprint != self.fingerprint(request):
            raise ValueError("Approval does not match this request")
        if approval.policy_fingerprint != policy_fingerprint:
            raise ValueError("The policy changed after this approval was requested; ask for a new one")
        return approval

    def consume(self, approval_id: str, request, policy_fingerprint: str = "") -> Approval:
        approval = self.validate_approved(approval_id, request, policy_fingerprint)
        consumed = self._move(approval, status="consumed", consumed_at=datetime.now(timezone.utc))
        if consumed is None:
            raise ValueError("Approval has already been consumed")
        return consumed

    def list(self) -> list[Approval]:
        """Newest first."""
        items = list(reversed(self._items.values())) if self.store is None else self.store.list_approvals()
        now = datetime.now(timezone.utc)
        checked = [self._expire(i) if i.status == "pending" and i.expires_at <= now else i for i in items]
        return [item for item in checked if item is not None]
