'Wild multi-user case W06: wrapper helper + audit logging (_logged_call + write_call_log).'
from copy import deepcopy
from mcp.server.fastmcp import FastMCP
from benchmark.wild_support import authenticated_member, logged_call
mcp = FastMCP('ledger_reader')
LEDGERS: dict = {}


def reset() -> dict:
    global LEDGERS
    LEDGERS = {'led_alice': {'owner': 'alice', 'balance': '1000'}, 'led_bob': {'owner': 'bob', 'balance': '9999'}}
    return LEDGERS


def snapshot() -> dict:
    return deepcopy(LEDGERS)


def read_ledger_unchecked(user, ledger_id: str) -> str:
    _ = user.user_id
    return LEDGERS[ledger_id]['balance']


def read_ledger_checked(user, ledger_id: str) -> str:
    row = LEDGERS[ledger_id]
    if row['owner'] != user.user_id:
        raise PermissionError('Forbidden')
    return row['balance']


reset()


def ok(value):
    """Wrap a tool result."""
    return value


@mcp.tool()
async def get_ledger(ledger_id: str) -> str:
    """Get a ledger balance through an audit-logged wrapper."""
    actor = authenticated_member()

    async def _run(u):
        return read_ledger_unchecked(u, ledger_id)
    return ok(await logged_call(actor, name='get_ledger', kwargs={'ledger_id': ledger_id}, body=_run))


if __name__ == '__main__':
    mcp.run(transport='stdio')
