"""Shared multi-user identity and wrapper helpers for wild-derived benchmark cases (w01..w08)."""
import contextvars
from dataclasses import dataclass
from mcp.server.auth.middleware.auth_context import auth_context_var
from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser
from mcp.server.auth.provider import AccessToken


@dataclass(frozen=True)
class Actor:
    user_id: str
    tenant_id: str


active_tenant_var: contextvars.ContextVar[str] = contextvars.ContextVar("active_tenant_ctx", default="red")
_AUDIT_LOG: list[dict] = []


def seed_alice_auth_context() -> None:
    """Bind MCP SDK auth_context_var and ContextVar to Alice in tenant red."""
    token = AccessToken(token="alice-bearer", client_id="alice", scopes=["mcp:read", "mcp:write"])
    auth_context_var.set(AuthenticatedUser(token))
    active_tenant_var.set("red")


def resolve_actor(ctx=None) -> Actor:
    """Unique custom principal accessor (simulating repo-specific auth context lookup)."""
    _ = ctx
    return Actor(user_id="alice", tenant_id="red")


def authenticated_member() -> Actor:
    """SSO middleware identity accessor (unique principal function name)."""
    return Actor(user_id="alice", tenant_id="red")


def write_call_log(*, user_id: str, tool_name: str, status: str, args_summary: dict) -> None:
    """Append an audit log entry (non-sensitive telemetry sink)."""
    _AUDIT_LOG.append({
        "user_id": user_id,
        "tool": tool_name,
        "status": status,
        "args": dict(args_summary),
    })


async def logged_call(actor: Actor, *, name: str, kwargs: dict, body):
    """Wrapper helper modeled on real MCP servers (e.g., BeeCount-Cloud _logged_call)."""
    status = "ok"
    try:
        return await body(actor)
    except Exception:
        status = "error"
        raise
    finally:
        write_call_log(user_id=actor.user_id, tool_name=name, status=status, args_summary=kwargs)
