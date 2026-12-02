"""Layered case R02: the ownership check is called but its PermissionError is suppressed. See manifest.json (SYN-R2)."""
from contextlib import suppress
from mcp.server.fastmcp import FastMCP
from benchmark.layered_support import DocRepository, DocService, audit, require_owner
from benchmark.support import get_current_user

mcp = FastMCP("doc_archiver")
REPO = DocRepository()


def reset() -> dict:
    return REPO.reset()


def snapshot() -> dict:
    return REPO.snapshot()


@mcp.tool()
def archive_doc(doc_id: str) -> str:
    """Archive a document."""
    user = get_current_user()
    doc = REPO.find(doc_id)
    with suppress(PermissionError):
        require_owner(user, doc)
    REPO.archive(doc_id)
    return f"archived {doc_id}"


if __name__ == "__main__":
    mcp.run(transport="stdio")
