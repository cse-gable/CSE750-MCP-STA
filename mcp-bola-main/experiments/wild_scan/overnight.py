"""Overnight real-world study: discover Python MCP servers, scan them, mine fixes.

Phases (each resumable; state lives in OUT):
  1. discover  GitHub code search for Python MCP tools with selector-like params.
  2. advisories  GitHub advisories for MCP projects with authorization CWEs.
  3. scan     per repo, treeless clone; mine authorization-fix commits from history;
              check out HEAD; count tool functions statically (AST only, nothing is
              executed); run the lab and refined Semgrep rules and the refined CodeQL
              query; keep alerts with code context; delete the clone and database.

Safety: repository code is never executed, installed or imported. Clones skip LFS
and submodules. The job pauses below MIN_FREE_GB of free disk or on a low battery.

    python overnight.py --out DIR --hours 9 --workers 2
"""
import argparse
import ast
import concurrent.futures as cf
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parents[1]
SELECTOR = re.compile(r'(?i)^(.*_)?(ids?|keys?|grant|token|handle|scope|filter|org|tenant|owner|user)(_.*)?$')
FIX_MSG = re.compile(r'(?i)\b(idor|bola|authori[sz]|unauthori[sz]ed|permission|forbidden|access[ -]control|'
                     r'tenant|ownership|owner check|cross[- ](user|tenant|account)|privilege|security fix|'
                     r'vulnerab|data leak|leaks? (other|another)|isolation)')
FIX_DIFF = re.compile(r'(?i)^\+.*(raise .*(permission|forbidden|unauthori|access|denied)|403|'
                      r'(owner|tenant|user|org|account|workspace)_?id\s*(!=|==)|current_user|'
                      r'check_(access|permission|owner)|require_|is_owner|has_access)')
QUERIES = [f'"@mcp.tool" {p} language:python' for p in
           ('user_id', 'tenant_id', 'org_id', 'account_id', 'project_id', 'workspace_id', 'owner_id',
            'customer_id', 'document_id', 'session_id', 'team_id', 'record_id')]
QUERIES += ['FastMCP user_id database language:python', 'FastMCP tenant language:python',
            '"@app.tool" user_id language:python', '"@server.tool" user_id language:python']
# Architecture signals. BOLA in the server is only in scope when one process serves
# several principals AND holds the data itself. A single-credential wrapper around an
# external API delegates authorization to that API.
IDENTITY = re.compile(r'get_access_token\(|AccessToken\b|request_context|\.client_id\b|current_user|'
                      r'get_current_user|get_http_headers|request\.headers|jwt\.decode|TokenVerifier|'
                      r'AuthSettings|auth_context|principal|\bctx\.session\.|X-User|user_id\s*=\s*(token|claims|ctx|auth)')
DATASTORE = re.compile(r'(?m)^\s*(from|import)\s+(sqlalchemy|sqlite3|psycopg2?|asyncpg|pymongo|motor|supabase|'
                       r'redis|peewee|tortoise|sqlmodel|prisma|firebase_admin|google\.cloud\.firestore|'
                       r'django\.db|databases|aiosqlite|pinecone|chromadb|qdrant_client)\b')
TENANCY = re.compile(r'(?i)\b(tenant_id|owner_id|org_id|organization_id|workspace_id|account_id|user_id)\b\s*(==|=|:)')
MIN_FREE_GB = 1.5
LOCK = threading.Lock()


def log(out, msg):
    line = f"{time.strftime('%Y-%m-%d %H:%M:%S')} {msg}"
    with LOCK:
        with open(out / 'run.log', 'a') as f:
            f.write(line + '\n')
    print(line, flush=True)


def run(cmd, timeout, cwd=None, env=None):
    try:
        p = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return 124, '', f'timeout after {timeout}s'


def gh_json(args, timeout=60):
    code, out, err = run(['gh', 'api', *args], timeout)
    if code != 0:
        raise RuntimeError(err.strip()[:300])
    return json.loads(out)


def free_gb(path):
    return shutil.disk_usage(path).free / 2**30


def battery_ok():
    code, out, _ = run(['pmset', '-g', 'batt'], 10)
    if 'AC Power' in out:
        return True
    m = re.search(r'(\d+)%', out)
    return not m or int(m.group(1)) > 15


def wait_for_resources(out):
    while free_gb(out) < MIN_FREE_GB or not battery_ok():
        log(out, f'PAUSED free={free_gb(out):.1f}GB battery_ok={battery_ok()}; retrying in 5 min')
        time.sleep(300)


# ---------------------------------------------------------------- discovery
def discover(out):
    path = out / 'repos.json'
    repos = json.loads(path.read_text()) if path.exists() else {}
    done_q = set(json.loads((out / 'queries_done.json').read_text())) if (out / 'queries_done.json').exists() else set()
    for q in QUERIES:
        if q in done_q:
            continue
        for page in range(1, 11):
            for attempt in range(4):
                try:
                    res = gh_json(['-X', 'GET', 'search/code', '-f', f'q={q}', '-f', 'per_page=100', '-f', f'page={page}'])
                    break
                except RuntimeError as e:
                    log(out, f'search retry ({e}); sleeping 65s')
                    time.sleep(65)
            else:
                res = {'items': []}
            for item in res.get('items', []):
                r = item['repository']
                if r.get('fork'):
                    continue
                entry = repos.setdefault(r['full_name'], {'hits': 0, 'files': []})
                entry['hits'] += 1
                if item['path'] not in entry['files']:
                    entry['files'].append(item['path'])
            time.sleep(7)  # code search allows 10 requests per minute
            if len(res.get('items', [])) < 100:
                break
        done_q.add(q)
        (out / 'queries_done.json').write_text(json.dumps(sorted(done_q)))
        path.write_text(json.dumps(repos, indent=1))
        log(out, f'query done: {q!r}; repos so far {len(repos)}')
    # Metadata (core API: 5000/hour).
    for name, entry in repos.items():
        if 'stars' in entry:
            continue
        try:
            meta = gh_json([f'repos/{name}'])
            entry.update(stars=meta['stargazers_count'], size_kb=meta['size'], archived=meta['archived'],
                         default_branch=meta['default_branch'], pushed_at=meta['pushed_at'],
                         license=(meta.get('license') or {}).get('spdx_id'))
        except RuntimeError as e:
            entry.update(stars=-1, size_kb=-1, error=str(e))
    path.write_text(json.dumps(repos, indent=1))
    log(out, f'discovery complete: {len(repos)} repos')
    return repos


# ---------------------------------------------------------------- advisories
def advisories(out):
    path = out / 'advisories.json'
    if path.exists():
        return
    found = []
    for eco in ('pip', 'npm', 'go', None):
        for page in range(1, 11):
            args = ['-X', 'GET', 'advisories', '-f', 'per_page=100', '-f', f'page={page}',
                    '-f', 'cwes=639,862,863,284,285,269,566']
            if eco:
                args += ['-f', f'ecosystem={eco}']
            try:
                res = gh_json(args)
            except RuntimeError as e:
                log(out, f'advisory query failed: {e}')
                break
            for a in res:
                text = f"{a.get('summary', '')} {a.get('description', '')}"
                if re.search(r'(?i)\bMCP\b|model context protocol', text):
                    found.append({k: a.get(k) for k in ('ghsa_id', 'cve_id', 'summary', 'severity', 'published_at',
                                                       'source_code_location', 'html_url')}
                                 | {'cwes': [c['cwe_id'] for c in a.get('cwes', [])],
                                    'packages': [(v['package']['ecosystem'], v['package']['name'])
                                                 for v in a.get('vulnerabilities', [])]})
            if len(res) < 100:
                break
    uniq = {a['ghsa_id']: a for a in found}
    path.write_text(json.dumps(list(uniq.values()), indent=1))
    log(out, f'advisories: {len(uniq)} MCP authorization advisories')


# ---------------------------------------------------------------- static census
def census(root):
    """Count MCP tool functions and those with selector-like parameters (AST only)."""
    tools, selector_tools, py_files, loc = [], [], 0, 0
    signals = {'identity': set(), 'datastore': set(), 'tenancy': 0}
    for p in root.rglob('*.py'):
        if any(part in ('.git', 'node_modules', '.venv', 'venv', 'site-packages') for part in p.parts):
            continue
        py_files += 1
        try:
            text = p.read_text(errors='replace')
            loc += text.count('\n')
            signals['identity'].update(m.group(0)[:30] for m in IDENTITY.finditer(text))
            signals['datastore'].update(m.group(2) for m in DATASTORE.finditer(text))
            signals['tenancy'] += len(TENANCY.findall(text))
            tree = ast.parse(text)
        except Exception:
            continue
        for n in ast.walk(tree):
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and any(
                    isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr == 'tool'
                    for d in n.decorator_list):
                sel = [a.arg for a in n.args.args + n.args.kwonlyargs if SELECTOR.match(a.arg)]
                rel = str(p.relative_to(root))
                tools.append(rel)
                if sel:
                    selector_tools.append({'file': rel, 'line': n.lineno, 'name': n.name, 'selectors': sel})
    multi = bool(signals['identity']) and bool(signals['datastore']) and signals['tenancy'] > 0
    return {'py_files': py_files, 'loc': loc, 'tool_functions': len(tools), 'selector_tools': selector_tools,
            'identity_signals': sorted(signals['identity'])[:15], 'datastore_signals': sorted(signals['datastore']),
            'tenancy_mentions': signals['tenancy'],
            'architecture': 'multi_principal_candidate' if multi else
                            'local_datastore' if signals['datastore'] else 'delegating_or_stateless'}


def context(root, rel, line, before=30, after=30):
    try:
        lines = (root / rel).read_text(errors='replace').splitlines()
    except Exception:
        return ''
    lo, hi = max(0, line - 1 - before), min(len(lines), line + after)
    return '\n'.join(f'{i + 1:5d}  {lines[i]}' for i in range(lo, hi))


# ---------------------------------------------------------------- fix mining
def mine_fixes(root, out_dir, name, env):
    code, log_out, _ = run(['git', 'log', '--all', '-n', '3000', '--no-merges', '--format=%x1e%H%x1f%ad%x1f%s%x1f%b',
                            '--date=short', '--name-only'], 300, cwd=root, env=env)
    if code != 0:
        return []
    cands = []
    for rec in log_out.split('\x1e')[1:]:
        head, _, files = rec.partition('\n')
        parts = (head + '\x1f\x1f\x1f').split('\x1f')
        sha, date, subject, body = parts[0], parts[1], parts[2], parts[3]
        changed = [f for f in files.strip().splitlines() if f.endswith('.py')]
        msg = f'{subject}\n{body}'
        if not changed or not FIX_MSG.search(msg):
            continue
        cands.append({'sha': sha, 'date': date, 'subject': subject[:200], 'py_files': changed[:20]})
    kept = []
    for c in cands[:25]:
        code, diff, _ = run(['git', 'show', '--format=', '--unified=6', c['sha'], '--', '*.py'], 120, cwd=root, env=env)
        if code != 0:
            continue
        added = [l for l in diff.splitlines() if FIX_DIFF.search(l)]
        if not added:
            continue
        c['guard_lines_added'] = added[:15]
        diff_path = out_dir / 'fix_diffs' / f"{name.replace('/', '__')}__{c['sha'][:10]}.diff"
        diff_path.write_text(diff[:60000])
        c['diff'] = str(diff_path.relative_to(out_dir))
        kept.append(c)
    return kept


# ---------------------------------------------------------------- scanning
def semgrep(cfg, root):
    args = [cfg['semgrep'], 'scan', '--metrics=off', '--disable-version-check', '--json', '--timeout', '30',
            '--max-target-bytes', '1500000', '--config', cfg['lab_rules'], '--config', cfg['refined_rules']]
    code, out, err = run(args + ['.'], 1200, cwd=root)
    try:
        data = json.loads(out)
    except Exception:
        return None, (err or out)[-400:]
    res = []
    for r in data.get('results', []):
        rid = r['check_id'].split('.')[-1]
        res.append({'tool': 'semgrep-refined' if rid.startswith('mcp-bola-') else 'semgrep-lab', 'rule': rid,
                    'file': r['path'], 'line': r['start']['line']})
    return res, None


def codeql(cfg, root, work):
    db = work / 'db'
    sarif = work / 'codeql.sarif'
    code, _, err = run([cfg['codeql'], 'database', 'create', str(db), '--language=python', f'--source-root={root}',
                        '--threads=2', '--ram=3000', '--overwrite'], 1500)
    if code != 0:
        return None, f'create: {err[-300:]}'
    code, _, err = run([cfg['codeql'], 'database', 'analyze', str(db), cfg['query'], '--format=sarif-latest',
                        f'--output={sarif}', '--threads=2', '--ram=3000'], 1500)
    shutil.rmtree(db, ignore_errors=True)
    if code != 0:
        return None, f'analyze: {err[-300:]}'
    data = json.loads(sarif.read_text())
    res = []
    for r in data['runs'][0]['results']:
        loc = r['locations'][0]['physicalLocation']
        res.append({'tool': 'codeql-refined', 'rule': r['ruleId'], 'file': loc['artifactLocation']['uri'],
                    'line': loc['region']['startLine'], 'message': r['message']['text'][:200]})
    return res, None


def scan_repo(cfg, out, name, meta):
    rec_path = out / 'records' / f"{name.replace('/', '__')}.json"
    if rec_path.exists():
        return
    wait_for_resources(out)
    work = out / 'work' / name.replace('/', '__')
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    root = work / 'src'
    env = dict(os.environ, GIT_LFS_SKIP_SMUDGE='1', GIT_TERMINAL_PROMPT='0')
    rec = {'repo': name, **{k: meta.get(k) for k in ('stars', 'size_kb', 'hits', 'pushed_at', 'license')}}
    t0 = time.time()
    try:
        code, _, err = run(['git', 'clone', '--quiet', '--filter=blob:none', '--no-checkout',
                            f'https://github.com/{name}.git', str(root)], 600, env=env)
        if code != 0:
            rec['error'] = f'clone: {err[-200:]}'
            return
        rec['fix_candidates'] = mine_fixes(root, out, name, env)
        code, _, err = run(['git', 'checkout', '--quiet', 'HEAD'], 900, cwd=root, env=env)
        if code != 0:
            rec['error'] = f'checkout: {err[-200:]}'
            return
        _, head, _ = run(['git', 'rev-parse', 'HEAD'], 30, cwd=root)
        rec['commit'] = head.strip()
        rec['census'] = census(root)
        if not rec['census']['selector_tools']:
            rec['skipped'] = 'no tool function with a selector-like parameter'
            return
        # Full scans for in-scope architectures; a deterministic 1-in-4 sample of the rest
        # measures the alert rate outside the threat model.
        arch = rec['census']['architecture']
        rec['full_scan_reason'] = ('in_scope' if arch != 'delegating_or_stateless'
                                   else 'out_of_scope_sample' if sum(map(ord, name)) % 4 == 0 else None)
        if not rec['full_scan_reason']:
            rec['skipped'] = 'delegating/stateless architecture (census only)'
            return
        alerts, rec['semgrep_error'] = semgrep(cfg, root)
        cq, rec['codeql_error'] = codeql(cfg, root, work)
        alerts = (alerts or []) + (cq or [])
        for a in alerts:
            a['context'] = context(root, a['file'], a['line'])
        rec['alerts'] = alerts
    finally:
        rec['seconds'] = round(time.time() - t0)
        rec_path.write_text(json.dumps(rec, indent=1))
        shutil.rmtree(work, ignore_errors=True)
        n = len(rec.get('alerts') or [])
        log(out, f"scanned {name}: {rec.get('skipped') or rec.get('error') or f'{n} alerts'} ({rec['seconds']}s)")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--out', type=Path, required=True)
    ap.add_argument('--hours', type=float, default=9)
    ap.add_argument('--workers', type=int, default=2)
    ap.add_argument('--limit', type=int, default=0, help='scan at most N repos (smoke tests)')
    ap.add_argument('--codeql', required=True)
    ap.add_argument('--semgrep', required=True)
    ap.add_argument('--lab-rules', required=True)
    ap.add_argument('--only', nargs='*', help='scan just these owner/name repos')
    a = ap.parse_args()
    out = a.out
    for d in ('records', 'fix_diffs', 'work'):
        (out / d).mkdir(parents=True, exist_ok=True)
    cfg = {'codeql': a.codeql, 'semgrep': a.semgrep, 'lab_rules': a.lab_rules,
           'refined_rules': str(PROJECT / 'rules/semgrep/mcp-bola-refined.yml'),
           'query': str(PROJECT / 'rules/codeql/McpBolaUnboundSelector.ql')}
    deadline = time.time() + a.hours * 3600
    log(out, f'start: free={free_gb(out):.1f}GB workers={a.workers} hours={a.hours}')
    if a.only:
        repos = {n: {} for n in a.only}
    else:
        repos = discover(out)
        advisories(out)
    order = sorted(repos.items(), key=lambda kv: (-(kv[1].get('hits') or 0), -(kv[1].get('stars') or 0)))
    order = [(n, m) for n, m in order
             if not m.get('archived') and 0 <= (m.get('size_kb') if m.get('size_kb') is not None else 0) <= 60000]
    if a.limit:
        order = order[:a.limit]
    log(out, f'scan queue: {len(order)} repos')
    with cf.ThreadPoolExecutor(a.workers) as ex:
        futures = []
        for name, meta in order:
            futures.append(ex.submit(lambda n=name, m=meta: time.time() < deadline and scan_repo(cfg, out, n, m)))
        for f in cf.as_completed(futures):
            try:
                f.result()
            except Exception as e:  # keep going; one repo must not stop the night
                log(out, f'worker error: {e!r}')
    log(out, 'done')


if __name__ == '__main__':
    main()
