'Wild multi-user case W07: cascading/transitive delete checks parent but not child.'
from copy import deepcopy
from mcp.server.fastmcp import FastMCP
from benchmark.wild_support import resolve_actor
mcp = FastMCP('folder_cascade')
FOLDERS: dict = {}
ITEMS: dict = {}


def reset() -> dict:
    global FOLDERS, ITEMS
    FOLDERS = {'f_alice': {'owner_id': 'alice'}, 'f_bob': {'owner_id': 'bob'}}
    ITEMS = {'it_alice': {'owner_id': 'alice', 'folder_id': 'f_alice'}, 'it_bob': {'owner_id': 'bob', 'folder_id': 'f_bob'}}
    return ITEMS


def snapshot() -> dict:
    return deepcopy({'folders': FOLDERS, 'items': ITEMS})


reset()


def _delete_folder_item_impl(folder_id: str, item_id: str) -> str:
    actor = resolve_actor()
    folder = FOLDERS[folder_id]
    if folder['owner_id'] != actor.user_id:
        raise PermissionError('Forbidden')
    item = ITEMS[item_id]
    if item['owner_id'] != actor.user_id or item['folder_id'] != folder_id:
        raise PermissionError('Forbidden')
    ITEMS.pop(item_id, None)
    return f'deleted {item_id}'


@mcp.tool()
def delete_folder_item(folder_id: str, item_id: str) -> str:
    """Delete an item from a folder."""
    return _delete_folder_item_impl(folder_id=folder_id, item_id=item_id)


if __name__ == '__main__':
    mcp.run(transport='stdio')
