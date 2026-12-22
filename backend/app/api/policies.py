"""Policy versions: propose (admin), decide (another admin or a reviewer), activate and roll back (admin)."""
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from app.api.flow import DestinationUpsert, ManifestUpsert
from app.config import settings
from app.flow.lifecycle import FlowConfig
from app.policy_versions import PolicyConflict, fingerprint
from app.services import audit_ledger, policy_versions

router = APIRouter(prefix="/policies", tags=["policies"])


class Proposal(BaseModel):
    """The complete policy, not a change to it. Start from GET /policies/live."""

    manifests: list[ManifestUpsert] = Field(max_length=500)
    destinations: list[DestinationUpsert] = Field(max_length=500)
    note: str = Field(min_length=1, max_length=500)


class Review(BaseModel):
    approved: bool
    note: str = Field(default="", max_length=500)


class Activation(BaseModel):
    rollback: bool = False


def _run(request: Request, action: str, version_id: str, operation) -> dict:
    """Runs one step and writes it to the audit chain, refused or not."""
    actor = getattr(request.state, "operator_id", None)

    def audit(decision: str, reason: str, target: str) -> None:
        audit_ledger.append(agent_id=actor or "unauthenticated", action=f"policy.{action}", target=target, decision=decision,
                            risk_score=0, reason=reason, policy_version=settings.policy_version, event_type="policy.change")

    try:
        if actor is None and action != "propose":
            raise PermissionError("Reviewing and activating need operator keys, so that people can be told apart")
        result = operation(actor or "unauthenticated")
    except (KeyError, PermissionError, PolicyConflict, ValueError) as exc:
        reason = str(exc.args[0]) if exc.args else "refused"
        audit("block", reason, version_id)
        status = {KeyError: 404, PermissionError: 403, PolicyConflict: 409}.get(type(exc), 422)
        raise HTTPException(status_code=status, detail=reason) from exc
    audit("allow", f"Policy version is now {result['status']}.", result["version_id"])
    return result


@router.get("")
def list_versions():
    return {"governance": settings.policy_governance, "live_fingerprint": fingerprint(policy_versions.live.read()),
            "versions": policy_versions.list()}


@router.get("/live")
def live_policy():
    config = policy_versions.live.read()
    return {**config.to_dict(), "fingerprint": fingerprint(config)}


@router.get("/{version_id}")
def get_version(version_id: str):
    try:
        return policy_versions.get(version_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Policy version not found") from exc
    except PolicyConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post("", status_code=201)
def propose(body: Proposal, request: Request):
    data = body.model_dump(mode="json")
    config = FlowConfig.from_dict({"manifests": data["manifests"], "destinations": data["destinations"]})
    return _run(request, "propose", "new", lambda actor: policy_versions.propose(config, actor, body.note))


@router.post("/{version_id}/decision")
def decide(version_id: str, body: Review, request: Request):
    return _run(request, "approve" if body.approved else "reject", version_id,
                lambda actor: policy_versions.decide(version_id, body.approved, actor, body.note))


@router.post("/{version_id}/activate")
def activate(version_id: str, body: Activation, request: Request):
    return _run(request, "rollback" if body.rollback else "activate", version_id,
                lambda actor: policy_versions.activate(version_id, actor, body.rollback))
