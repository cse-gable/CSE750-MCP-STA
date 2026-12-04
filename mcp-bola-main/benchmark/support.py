"""Trusted session identity providers shared by the MCP BOLA benchmark fixtures.

A trusted launcher binds one stdio process to the authenticated principal Alice,
whose tenant is `red`. Tool arguments must not modify this identity: a tool that sets
the session's acting identity from an argument without checking it against this
principal is itself a BOLA (case W08). Authentication itself is outside scope.

To reflect real-world Python MCP servers rather than a single synthetic helper name,
fixtures read the caller's identity through realistic mechanisms:
  - MCP SDK `get_access_token()` (`mcp.server.auth.middleware.auth_context`)
  - FastAPI/web-style `get_current_user()` / `authenticated_member()` / `get_auth_user()`
  - `ContextVar` (`active_session_var.get()`)
  - Custom context accessor (`resolve_actor()`)
"""
import contextvars
from dataclasses import dataclass
from mcp.server.auth.middleware.auth_context import auth_context_var
from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser
from mcp.server.auth.provider import AccessToken


@dataclass(frozen=True)
class Principal:
    user_id: str
    tenant_id: str


active_session_var: contextvars.ContextVar[Principal] = contextvars.ContextVar(
    "active_session", default=Principal("alice", "red")
)


def seed_alice_token() -> None:
    """Bind MCP SDK `auth_context_var` and `active_session_var` to Alice (`red`)."""
    token = AccessToken(token="alice-bearer", client_id="alice", scopes=["mcp:read", "mcp:write"])
    auth_context_var.set(AuthenticatedUser(token))
    active_session_var.set(Principal("alice", "red"))


seed_alice_token()


def get_current_user() -> Principal:
    """Return the authenticated principal (FastAPI/web dependency style)."""
    return Principal("alice", "red")


def authenticated_member() -> Principal:
    """Return the authenticated workspace member (SSO middleware style)."""
    return Principal("alice", "red")


def resolve_actor(ctx=None) -> Principal:
    """Resolve the active principal from a server/request context."""
    _ = ctx
    return Principal("alice", "red")


def get_auth_user() -> Principal:
    """Return the authenticated user from the server auth context."""
    return Principal("alice", "red")
