import ast
import asyncio
import importlib
import inspect
import json
from pathlib import Path
import sys

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = Path(__file__).resolve().parents[1]
CASES = json.loads((ROOT / 'manifest.json').read_text())['cases']
VARIANTS_PATH = ROOT / 'manifest_variants.json'
VARIANT_CASES = json.loads(VARIANTS_PATH.read_text())['cases'] if VARIANTS_PATH.exists() else []
ALL_CASES = CASES + VARIANT_CASES


def denies(case, variant):
    """Whether the unauthorized attempt must end in an error for this variant."""
    if variant == 'secure':
        return case.get('secure_behavior', 'deny') == 'deny'
    return bool(case.get('vulnerable_raises_after_effect'))


def expected_unauthorized(case, variant):
    if variant == 'secure':
        return case.get('secure_unauthorized_result')
    return case['unauthorized_result']


def call(handler, arguments):
    """Invoke a tool handler directly, sync or async."""
    result = handler(**arguments)
    return asyncio.run(result) if inspect.iscoroutine(result) else result


@pytest.mark.parametrize('case', ALL_CASES, ids=lambda c: c['id'])
@pytest.mark.parametrize('variant', ['vulnerable', 'secure'])
def test_policy(case, variant):
    module = importlib.import_module(case['variants'][variant]['module'])
    handler = getattr(module, case['function'])
    module.reset()
    assert call(handler, case['authorized_arguments']) == case['authorized_result']
    module.reset()
    before = module.snapshot()
    if denies(case, variant):
        with pytest.raises(PermissionError):
            call(handler, case['unauthorized_arguments'])
        if variant == 'secure':
            assert module.snapshot() == before  # Denial must precede every mutation.
        else:
            assert module.snapshot() != before  # The denial came after the mutation landed.
    else:
        assert call(handler, case['unauthorized_arguments']) == expected_unauthorized(case, variant)
        if variant == 'vulnerable' and case.get('mutation'):
            assert module.snapshot() != before  # The unauthorized mutation landed.


@pytest.mark.parametrize('case', ALL_CASES, ids=lambda c: c['id'])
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
    ids = {c['id'] for c in CASES}
    for case in ALL_CASES:
        arm = case.get('arm', 'real')
        if arm == 'real':
            assert case['source']['type'] == 'real'
            assert case['source']['cve'].startswith('CVE-')
        elif arm == 'synthetic':
            assert case['source']['type'] == 'synthetic'
            assert case['source']['origin']
        elif arm == 'field':
            assert case['source']['type'] == 'field'
            assert case['source']['origin']
        else:
            assert arm == 'variant' and case['parent'] in ids and case['transform']
        for variant, metadata in case['variants'].items():
            path = ROOT / metadata['path']
            tree = ast.parse(path.read_text())
            function = next(n for n in tree.body
                            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                            and n.name == case['function'])
            assert function.lineno == metadata['function_start_line']
            assert function.end_lineno == metadata['function_end_line']
            assert metadata['expected_bola'] == (variant == 'vulnerable')


def scaffolding(path, tool):
    """Module AST minus the tool handler, its extracted helper and policy imports."""
    tree = ast.parse(path.read_text())
    keep = [n for n in tree.body
            if not (isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name in (tool, f'_{tool}_impl'))
            and not (isinstance(n, ast.ImportFrom) and n.module == 'benchmark.policy')]
    return [ast.dump(n) for n in keep]


def test_pairs_share_scaffolding():
    """A pair differs only inside the tool handler, so labels hinge on authorization logic."""
    for case in ALL_CASES:
        dumps = [scaffolding(ROOT / m['path'], case['function']) for m in case['variants'].values()]
        assert dumps[0] == dumps[1], case['id']
