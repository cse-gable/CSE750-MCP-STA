import asyncio
import importlib
import json
from pathlib import Path
import sys

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = Path(__file__).resolve().parents[1]
CASES = json.loads((ROOT / 'manifest.json').read_text())['cases']


@pytest.mark.parametrize('case', CASES, ids=lambda c: c['id'])
@pytest.mark.parametrize('variant', ['vulnerable', 'secure'])
def test_policy(case, variant):
    module = importlib.import_module(case['variants'][variant]['module'])
    module.reset()
    assert module.execute(**case['authorized_arguments']) == case['authorized_result']
    module.reset()
    before = module.snapshot()
    if variant == 'secure':
        with pytest.raises(PermissionError):
            module.execute(**case['unauthorized_arguments'])
        assert module.snapshot() == before  # Denial must precede every mutation.
    else:
        assert module.execute(**case['unauthorized_arguments']) == case['unauthorized_result']
        if case.get('mutation'):
            assert module.snapshot() != before  # The unauthorized mutation landed.


@pytest.mark.parametrize('case', CASES, ids=lambda c: c['id'])
@pytest.mark.parametrize('variant', ['vulnerable', 'secure'])
def test_real_stdio(case, variant):
    async def run():
        params = StdioServerParameters(command=sys.executable,
            args=['-m', case['variants'][variant]['module']], cwd=str(ROOT))
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                listing = await session.list_tools()
                assert [tool.name for tool in listing.tools] == ['execute']
                good = await session.call_tool('execute', case['authorized_arguments'])
                assert not good.isError
                assert good.content[0].text == case['authorized_result']
                bad = await session.call_tool('execute', case['unauthorized_arguments'])
                assert bool(bad.isError) == (variant == 'secure')
                if variant == 'vulnerable':
                    assert bad.content[0].text == case['unauthorized_result']
    asyncio.run(asyncio.wait_for(run(), timeout=30))


def test_manifest_matches_source():
    import ast
    for case in CASES:
        assert case['source']['type'] == 'real'
        assert case['source']['cve'].startswith('CVE-')
        for variant, metadata in case['variants'].items():
            path = ROOT / metadata['path']
            tree = ast.parse(path.read_text())
            function = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'execute')
            assert function.lineno == metadata['function_start_line']
            assert function.end_lineno == metadata['function_end_line']
            assert metadata['expected_bola'] == (variant == 'vulnerable')
