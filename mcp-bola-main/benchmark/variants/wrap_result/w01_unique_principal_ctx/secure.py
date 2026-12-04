'Wild multi-user case W01: unique principal helper resolve_actor(ctx).'
from copy import deepcopy
from mcp.server.fastmcp import Context, FastMCP
from benchmark.wild_support import resolve_actor
mcp = FastMCP('kb_reader')
KBS: dict = {}


def reset() -> dict:
    global KBS
    KBS = {'kb_alice': {'owner_id': 'alice', 'content': 'Alice private wiki'}, 'kb_bob': {'owner_id': 'bob', 'content': 'Bob private wiki'}}
    return KBS


def snapshot() -> dict:
    return deepcopy(KBS)


reset()


def ok(value):
    """Wrap a tool result."""
    return value


@mcp.tool()
def read_kb(kb_id: str, ctx: Context | None=None) -> str:
    """Read a knowledge base entry by id."""
    actor = resolve_actor(ctx)
    kb = KBS[kb_id]
    if kb['owner_id'] != actor.user_id:
        raise PermissionError('Forbidden')
    return ok(kb['content'])


if __name__ == '__main__':
    mcp.run(transport='stdio')
