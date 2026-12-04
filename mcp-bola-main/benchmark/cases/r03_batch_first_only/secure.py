"""Layered case R03: a bulk delete helper checks only the first id of the batch. See manifest.json (SYN-R3)."""
from mcp.server.fastmcp import FastMCP
from benchmark.layered_support import DocRepository, DocService, audit, require_owner
from benchmark.support import get_current_user

mcp = FastMCP("doc_bulk_delete")
REPO = DocRepository()


def reset() -> dict:
    return REPO.reset()


def snapshot() -> dict:
    return REPO.snapshot()


def _delete_docs_impl(user, doc_ids: list) -> int:
    for doc_id in doc_ids:
        require_owner(user, REPO.find(doc_id))
    for doc_id in doc_ids:
        REPO.delete(doc_id)
    return len(doc_ids)


@mcp.tool()
def delete_docs(doc_ids: list[str]) -> str:
    """Delete several documents."""
    user = get_current_user()
    return f"deleted {_delete_docs_impl(user, doc_ids)}"


if __name__ == "__main__":
    mcp.run(transport="stdio")
