"""Trusted session identity shared by the real-CVE MCP fixtures; no caller-supplied identity.

A trusted launcher binds one stdio process to the authenticated principal Alice,
whose tenant is `red`. Tool arguments cannot modify this identity and no tool exposes
an identity setter. Authentication itself is outside scope.

Across these cases the real-world flaw has one recurring shape: a caller-supplied
identifier -- an MCP session id, a task id, a stored-credential handle, or a scope
filter -- is trusted to route or fetch state without binding it to that authenticated
principal. Each case reproduces the mechanism of a published MCP advisory; see
manifest.json for the per-case CVE, affected product, fixed version and reference.
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class Principal:
    user_id: str
    tenant_id: str


def current_principal() -> Principal:
    """The launcher binds this stdio process to Alice. Callers cannot change it."""
    return Principal("alice", "red")
