from fastapi import APIRouter, Request

router = APIRouter(prefix="/operators", tags=["operators"])


@router.get("/me")
def who_am_i(request: Request):
    """The role and id behind the caller's key. Without operator keys the API is open, which is said plainly."""
    role = getattr(request.state, "operator_role", None)
    return {"role": role or "admin", "operator_id": getattr(request.state, "operator_id", None), "authentication": role is not None}
