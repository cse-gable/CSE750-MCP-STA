"""New-variant case N01: the ownership test passes when a document has no owner. See manifest.json (SYN-N1)."""
from mcp.server.fastmcp import FastMCP
from benchmark.layered_support import DocRepository, DocService, audit, require_owner
from benchmark.support import get_current_user

mcp = FastMCP("contract_reader")
REPO = DocRepository()


def reset() -> dict:
    return REPO.reset()


def snapshot() -> dict:
    return REPO.snapshot()


def _read_contract_impl(user, doc) -> str:
    if doc.owner_id and doc.owner_id != user.user_id:
        raise PermissionError("Forbidden")
    return DocService.render(doc)


@mcp.tool()
def read_contract(doc_id: str) -> str:
    """Read a contract document."""
    user = get_current_user()
    return _read_contract_impl(user, DocService(REPO).open(doc_id))


if __name__ == "__main__":
    mcp.run(transport="stdio")
