from uuid import uuid4

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from starlette.responses import JSONResponse, Response

from app.api.agents import router as agents_router
from app.api.anomaly import router as anomaly_router
from app.api.approvals import router as approvals_router
from app.api.control_plane import router as control_plane_router
from app.api.decisions import router as decisions_router
from app.api.demo import router as demo_router
from app.api.delegations import router as delegations_router
from app.api.flow import router as flow_router
from app.api.gateway import router as gateway_router
from app.api.health import router as health_router
from app.api.mcp import router as mcp_router
from app.api.operators import router as operators_router
from app.api.policies import router as policies_router
from app.api.security import router as security_router
from app.api.simulator import router as simulator_router
from app.api.tools import router as tools_router
from app.api.vault import router as vault_router
from app.config import settings
from app.flow.session import FlowStateUnavailable
from app.rate_limit import RateLimiter
from app.operator_auth import authenticate, can_access

app = FastAPI(
    title=settings.app_name,
    version="1.0.0",
    description="Runtime security and authorization control plane for AI agents.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)

rate_limiter = RateLimiter(settings.rate_limit_requests, settings.rate_limit_window_seconds)


def apply_security_headers(response: Response, request_id: str) -> Response:
    response.headers["x-request-id"] = request_id
    response.headers["x-content-type-options"] = "nosniff"
    response.headers["x-frame-options"] = "DENY"
    response.headers["referrer-policy"] = "no-referrer"
    response.headers["cache-control"] = "no-store"
    return response


@app.middleware("http")
async def security_boundary(request: Request, call_next):
    request_id = request.headers.get("x-request-id", f"req_{uuid4().hex[:16]}")

    is_preflight = request.method == "OPTIONS"
    protected_path = request.url.path.startswith("/api/v1") and not request.url.path.startswith("/api/v1/health")

    if protected_path and not is_preflight:
        if settings.environment.lower() == "production" and not settings.operator_credentials:
            return apply_security_headers(
                Response(
                    content='{"detail":"API authentication is not configured"}',
                    status_code=503,
                    media_type="application/json",
                ),
                request_id,
            )

        operator = None
        if settings.operator_credentials:
            supplied = request.headers.get("x-api-key")
            if supplied is None:
                supplied = request.headers.get("authorization", "").removeprefix("Bearer ")

            operator = authenticate(supplied, settings.operator_credentials)
            if operator is None:
                return apply_security_headers(
                    Response(
                        content='{"detail":"Unauthorized"}',
                        status_code=401,
                        media_type="application/json",
                    ),
                    request_id,
                )

            if not can_access(operator.role, request.method, request.url.path):
                return apply_security_headers(
                    Response(
                        content='{"detail":"Operator role does not permit this operation"}',
                        status_code=403,
                        media_type="application/json",
                    ),
                    request_id,
                )

            request.state.operator_role = operator.role
            request.state.operator_id = operator.operator_id

        client_host = request.client.host if request.client else "unknown"
        allowed, retry_after = rate_limiter.allow(f"{client_host}:{request.url.path}")
        if not allowed:
            response = Response(
                content='{"detail":"Rate limit exceeded"}',
                status_code=429,
                media_type="application/json",
                headers={"retry-after": str(retry_after)},
            )
            return apply_security_headers(response, request_id)

    response: Response = await call_next(request)
    return apply_security_headers(response, request_id)


@app.exception_handler(FlowStateUnavailable)
def flow_state_unavailable(request: Request, exc: FlowStateUnavailable):
    # Operator endpoints under /flow; the gateway turns the same error into a block with an audit event.
    return JSONResponse({"detail": "Flow state unavailable", "code": exc.code}, status_code=503)


@app.get("/", tags=["health"])
def root():
    return {"service": settings.app_name, "version": app.version, "environment": settings.environment}


if settings.public_demo:
    app.include_router(demo_router)
app.include_router(health_router, prefix="/api/v1")
app.include_router(agents_router, prefix="/api/v1")
app.include_router(decisions_router, prefix="/api/v1")
app.include_router(gateway_router, prefix="/api/v1")
app.include_router(security_router, prefix="/api/v1")
app.include_router(anomaly_router, prefix="/api/v1")
app.include_router(simulator_router, prefix="/api/v1")
app.include_router(tools_router, prefix="/api/v1")
app.include_router(mcp_router, prefix="/api/v1")
app.include_router(control_plane_router, prefix="/api/v1")
app.include_router(approvals_router, prefix="/api/v1")
app.include_router(delegations_router, prefix="/api/v1")
app.include_router(flow_router, prefix="/api/v1")
app.include_router(vault_router, prefix="/api/v1")
app.include_router(policies_router, prefix="/api/v1")
app.include_router(operators_router, prefix="/api/v1")
