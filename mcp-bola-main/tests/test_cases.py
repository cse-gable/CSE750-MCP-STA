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


def denies(case, variant):
    """Whether the unauthorized attempt must end in an error for this variant."""
    if variant == 'secure':
        return case.get('secure_behavior', 'deny') == 'deny'
    return bool(case.get('vulnerable_raises_after_effect'))


def expected_unauthorized(case, variant):
    if variant == 'secure':
        return case.get('secure_unauthorized_result')
    return case['unauthorized_result']


@pytest.mark.parametrize('case', CASES, ids=lambda c: c['id'])
@pytest.mark.parametrize('variant', ['vulnerable', 'secure'])
def test_policy(case, variant):
    module = importlib.import_module(case['variants'][variant]['module'])
    handler = getattr(module, case['function'])
    module.reset()
    assert handler(**case['authorized_arguments']) == case['authorized_result']
    module.reset()
    before = module.snapshot()
    if denies(case, variant):
        with pytest.raises(PermissionError):
            handler(**case['unauthorized_arguments'])
        if variant == 'secure':
            assert module.snapshot() == before  # Denial must precede every mutation.
        else:
            assert module.snapshot() != before  # The denial came after the mutation landed.
    else:
        assert handler(**case['unauthorized_arguments']) == expected_unauthorized(case, variant)
        if variant == 'vulnerable' and case.get('mutation'):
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
                assert [tool.name for tool in listing.tools] == [case['function']]
                good = await session.call_tool(case['function'], case['authorized_arguments'])
                assert not good.isError
                assert good.content[0].text == case['authorized_result']
                bad = await session.call_tool(case['function'], case['unauthorized_arguments'])
                assert bool(bad.isError) == denies(case, variant)
                if not bad.isError:
                    assert bad.content[0].text == expected_unauthorized(case, variant)
    asyncio.run(asyncio.wait_for(run(), timeout=30))


def test_manifest_matches_source():
    import ast
    for case in CASES:
        if case.get('arm', 'real') == 'real':
            assert case['source']['type'] == 'real'
            assert case['source']['cve'].startswith('CVE-')
        else:
            assert case['source']['type'] == 'synthetic'
            assert case['source']['origin']
        for variant, metadata in case['variants'].items():
            path = ROOT / metadata['path']
            tree = ast.parse(path.read_text())
            function = next(n for n in tree.body
                            if isinstance(n, ast.FunctionDef) and n.name == case['function'])
            assert function.lineno == metadata['function_start_line']
            assert function.end_lineno == metadata['function_end_line']
            assert metadata['expected_bola'] == (variant == 'vulnerable')


def test_pairs_share_scaffolding():
    """A pair differs only inside the tool handler, so labels hinge on authorization logic."""
    for case in CASES:
        bodies = []
        for metadata in case['variants'].values():
            lines = (ROOT / metadata['path']).read_text().splitlines()
            start, end = metadata['function_start_line'], metadata['function_end_line']
            outside = lines[:start - 1] + lines[end:]
            bodies.append([l for l in outside if not l.startswith('from benchmark.policy import')])
        assert bodies[0] == bodies[1], case['id']
