"""Layered case R01: the handler takes the unscoped service method; an audit call passes principal and id together. See manifest.json (SYN-R1)."""
from mcp.server.fastmcp import FastMCP
from benchmark.layered_support import DocRepository, DocService, audit, require_owner
from benchmark.support import get_current_user

mcp = FastMCP("doc_reader")
REPO = DocRepository()


def reset() -> dict:
    return REPO.reset()


def snapshot() -> dict:
    return REPO.snapshot()


@mcp.tool()
def read_doc(doc_id: str) -> str:
    """Open a document."""
    user = get_current_user()
    service = DocService(REPO)
    audit(user, "read", doc_id)
    doc = service.open_for(user, doc_id)
    return service.render(doc)


if __name__ == "__main__":
    mcp.run(transport="stdio")
