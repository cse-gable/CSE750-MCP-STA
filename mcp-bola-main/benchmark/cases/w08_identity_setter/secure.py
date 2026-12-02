"""Wild multi-user case W08: a tool sets the session's acting identity from an argument.

Later tools in the session read SESSION["acting_as"] (see `my_notes`) instead of the
authenticated principal, so whoever may call the setter decides whose data they see.
"""
from copy import deepcopy
from mcp.server.fastmcp import FastMCP
from benchmark.wild_support import resolve_actor

mcp = FastMCP("session_identity")

# Accounts each principal may act for (their own plus shared accounts delegated to them).
DELEGATES = {"alice": {"alice", "alice-team"}, "bob": {"bob"}}
NOTES = {"alice": "Alice's notes", "alice-team": "Team notes", "bob": "Bob's private notes"}
SESSION: dict = {}


def reset() -> dict:
    global SESSION
    SESSION = {"acting_as": "alice"}
    return SESSION


def snapshot() -> dict:
    return deepcopy(SESSION)


def my_notes() -> str:
    """What every later tool does: trust the session's acting identity."""
    return NOTES[SESSION["acting_as"]]


reset()


@mcp.tool()
def set_current_user(user_id: str) -> str:
    """Choose the account that later tools in this session act for."""
    actor = resolve_actor()
    if user_id not in DELEGATES.get(actor.user_id, set()):
        raise PermissionError("Forbidden")
    SESSION["acting_as"] = user_id
    return "session identity updated"


if __name__ == "__main__":
    mcp.run(transport="stdio")
