'Wild multi-user case W05: jwt.decode() claims + helper-scoped ORM query.'
import jwt
from mcp.server.fastmcp import FastMCP
from benchmark.notes import Note, NoteStore
mcp = FastMCP('jwt_note_service')
STORE = NoteStore()
JWT_SECRET = 'benchmark-dev-secret'


def reset() -> dict:
    return STORE.reset()


def snapshot() -> dict:
    return STORE.snapshot()


def load_record_by_id(store: NoteStore, record_id: str):
    return store.query(Note).filter_by(id=record_id).first()


def load_record_for_org(store: NoteStore, record_id: str, org_id: str):
    return store.query(Note).filter_by(id=record_id, org_id=org_id).first()


def _get_record_by_token_impl(record_id: str, auth_token: str) -> str:
    claims = jwt.decode(auth_token, JWT_SECRET, algorithms=['HS256'])
    _ = claims['org_id']
    record = load_record_by_id(STORE, record_id)
    if record is None:
        raise PermissionError('unavailable')
    return record.body


@mcp.tool()
def get_record_by_token(record_id: str, auth_token: str) -> str:
    """Fetch a note after decoding the caller's JWT."""
    return _get_record_by_token_impl(record_id=record_id, auth_token=auth_token)


if __name__ == '__main__':
    mcp.run(transport='stdio')
