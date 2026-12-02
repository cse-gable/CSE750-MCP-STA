"""Layered case R04: caller filters are merged after the owner scope and can overwrite it. See manifest.json (SYN-R4)."""
from mcp.server.fastmcp import FastMCP
from benchmark.layered_support import DocRepository, DocService, audit, require_owner
from benchmark.support import get_current_user

mcp = FastMCP("doc_search")
REPO = DocRepository()


def reset() -> dict:
    return REPO.reset()


def snapshot() -> dict:
    return REPO.snapshot()


@mcp.tool()
def find_docs(filters: dict) -> str:
    """Search your documents by field values."""
    user = get_current_user()
    query = {**filters, "owner_id": user.user_id}
    docs = DocService(REPO).search(query)
    return ", ".join(d.title for d in docs) or "no documents"


if __name__ == "__main__":
    mcp.run(transport="stdio")
