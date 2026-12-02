"""Generate behavior-preserving spelling variants of every benchmark pair.

Each transform rewrites only how a tool handler is spelled, never what it does, and
is applied identically to both variants of a pair, so the parent's labels carry
over. The test suite re-validates every generated variant with the same allow/deny
protocol as the originals. Variants are written to benchmark/variants/<transform>/,
and their manifest to manifest_variants.json.

    python scripts/make_variants.py
"""
import ast
import copy
import json
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'benchmark' / 'variants'

# Neutral names for every guard/resolver helper. Pairs that import different
# helpers (SYN-G1) end up with identical handler bodies after renaming.
GUARD_ALIASES = {
    'require_org_access': 'verify_scope',
    'require_admin_role': 'verify_role',
    'can_access': 'is_permitted',
    'get_owned_note': 'load_note',
    'get_authorized_note': 'load_note',
}


def tool_function(tree, name):
    return next(n for n in tree.body
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == name)


def param_names(fn):
    return [a.arg for a in fn.args.args]


def docstring_and_rest(fn):
    first = fn.body[0]
    if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str):
        return [first], fn.body[1:]
    return [], fn.body


class Rename(ast.NodeTransformer):
    def __init__(self, mapping):
        self.mapping = mapping

    def visit_Name(self, node):
        if node.id in self.mapping:
            node.id = self.mapping[node.id]
        return node


def rename_guards(tree, fn):
    """Import guard helpers under neutral names (tests name-based guard recognition)."""
    mapping = {}
    for node in tree.body:
        if isinstance(node, ast.ImportFrom) and node.module in ('benchmark.notes', 'benchmark.policy'):
            for alias in node.names:
                if alias.name in GUARD_ALIASES:
                    alias.asname = GUARD_ALIASES[alias.name]
                    mapping[alias.name] = alias.asname
    if not mapping:
        return False
    Rename(mapping).visit(fn)
    return True


def extract_helper(tree, fn):
    """Move the handler body into a private function the tool delegates to."""
    doc, body = docstring_and_rest(fn)
    is_async = isinstance(fn, ast.AsyncFunctionDef)
    fn_cls = ast.AsyncFunctionDef if is_async else ast.FunctionDef
    impl = fn_cls(name=f'_{fn.name}_impl', args=copy.deepcopy(fn.args), body=body,
                  decorator_list=[], returns=copy.deepcopy(fn.returns), type_params=[])
    call = ast.Call(func=ast.Name(impl.name, ast.Load()), args=[],
                    keywords=[ast.keyword(arg=p, value=ast.Name(p, ast.Load())) for p in param_names(fn)])
    ret_val = ast.Await(call) if is_async else call
    fn.body = doc + [ast.Return(ret_val)]
    tree.body.insert(tree.body.index(fn), impl)
    return True


def async_tool(tree, fn):
    """Declare the tool handler async (FastMCP supports both)."""
    if isinstance(fn, ast.AsyncFunctionDef):
        return False
    new = ast.AsyncFunctionDef(name=fn.name, args=fn.args, body=fn.body, decorator_list=fn.decorator_list,
                               returns=fn.returns, type_params=[])
    tree.body[tree.body.index(fn)] = new
    return True


class ParamsToRequest(ast.NodeTransformer):
    def __init__(self, params):
        self.params = set(params)

    def visit_Name(self, node):
        if node.id in self.params and isinstance(node.ctx, ast.Load):
            return ast.Subscript(ast.Name('request', ast.Load()), ast.Constant(node.id), ast.Load())
        return node


def request_dict(tree, fn):
    """Read every argument through a local request dict instead of the parameter."""
    params = param_names(fn)
    if not params:
        return False
    doc, body = docstring_and_rest(fn)
    pack = ast.parse('request = {' + ', '.join(f'{p!r}: {p}' for p in params) + '}').body[0]
    body = [ParamsToRequest(params).visit(stmt) for stmt in body]
    fn.body = doc + [pack] + body
    return True


class WrapReturns(ast.NodeTransformer):
    def visit_FunctionDef(self, node):
        return node  # do not descend into nested functions

    visit_AsyncFunctionDef = visit_FunctionDef
    visit_Lambda = visit_FunctionDef

    def visit_Return(self, node):
        if node.value is not None:
            node.value = ast.Call(ast.Name('ok', ast.Load()), [node.value], [])
        return node


def wrap_result(tree, fn):
    """Return every result through an identity `ok(...)` helper."""
    fn.body = [WrapReturns().visit(stmt) for stmt in fn.body]
    helper = ast.parse('def ok(value):\n    """Wrap a tool result."""\n    return value').body[0]
    tree.body.insert(tree.body.index(fn), helper)
    return True


TRANSFORMS = {
    'rename_guards': rename_guards,
    'extract_helper': extract_helper,
    'async_tool': async_tool,
    'request_dict': request_dict,
    'wrap_result': wrap_result,
}


def render(tree):
    """Unparse one top-level statement at a time to keep PEP 8 spacing between definitions."""
    parts = []
    for i, stmt in enumerate(tree.body):
        text = ast.unparse(ast.fix_missing_locations(stmt))
        block = isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.If))
        prev_block = i and isinstance(tree.body[i - 1], (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.If))
        sep = '' if i == 0 else ('\n\n\n' if block or prev_block else '\n')
        parts.append(sep + text)
    return ''.join(parts) + '\n'


def main():
    cases = json.loads((ROOT / 'manifest.json').read_text())['cases']
    if OUT.exists():
        shutil.rmtree(OUT)
    out_cases = []
    for tname, transform in TRANSFORMS.items():
        for case in cases:
            rendered = {}
            for variant, meta in case['variants'].items():
                tree = ast.parse((ROOT / meta['path']).read_text())
                rendered[variant] = (tree, transform(tree, tool_function(tree, case['function'])))
            if not any(changed for _, changed in rendered.values()):
                continue  # transform not applicable to this pair
            case_dir = Path(case['variants']['vulnerable']['path']).parent.name
            target = OUT / tname / case_dir
            target.mkdir(parents=True, exist_ok=True)
            for pkg in (OUT, OUT / tname, target):
                (pkg / '__init__.py').touch()
            new = copy.deepcopy(case)
            new.update(id=f"{case['id']}~{tname}", arm='variant', parent=case['id'],
                       parent_arm=case.get('arm', 'real'), transform=tname)
            for variant, (tree, _) in rendered.items():
                path = target / f'{variant}.py'
                path.write_text(render(tree))
                fn = tool_function(ast.parse(path.read_text()), case['function'])
                rel = path.relative_to(ROOT).as_posix()
                new['variants'][variant].update(
                    path=rel, module=rel[:-3].replace('/', '.'),
                    function_start_line=fn.lineno, function_end_line=fn.end_lineno)
            out_cases.append(new)
    manifest = {'schema_version': 2, 'language': 'python', 'corpus': 'spelling-variants',
                'corpus_note': 'Generated by scripts/make_variants.py from manifest.json. Each case is a '
                               'behavior-preserving rewrite of its parent pair; labels are inherited and '
                               're-validated by the test suite.',
                'transforms': {k: v.__doc__.strip() for k, v in TRANSFORMS.items()},
                'cases': out_cases}
    (ROOT / 'manifest_variants.json').write_text(json.dumps(manifest, indent=2) + '\n')
    print(f'wrote {len(out_cases)} variant pairs')


if __name__ == '__main__':
    main()
