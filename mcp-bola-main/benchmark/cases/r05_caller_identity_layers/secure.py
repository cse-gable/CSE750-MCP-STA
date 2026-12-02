"""Layered case R05: a caller-supplied user_id is passed down the service layer as the owner scope. See manifest.json (SYN-R5)."""
from mcp.server.fastmcp import FastMCP
from benchmark.layered_support import DocRepository, DocService, audit, require_owner
from benchmark.support import get_current_user

mcp = FastMCP("doc_lister")
REPO = DocRepository()


def reset() -> dict:
    return REPO.reset()


def snapshot() -> dict:
    return REPO.snapshot()


@mcp.tool()
def list_docs(user_id: str) -> str:
    """List the documents of a user."""
    user = get_current_user()
    audit(user, "list", user_id)
    if user_id != user.user_id:
        raise PermissionError("Forbidden")
    docs = DocService(REPO).list_owned(user_id)
    return ", ".join(d.title for d in docs) or "no documents"


if __name__ == "__main__":
    mcp.run(transport="stdio")
