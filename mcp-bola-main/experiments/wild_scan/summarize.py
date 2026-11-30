"""Summarize an overnight run: corpus statistics, alert rates, tool agreement, and a
ranked triage queue (summary.md, triage.md, summary.json in the run directory).

    python summarize.py RUN_DIR
"""
import collections
import json
import sys
from pathlib import Path

TOOLS = ('codeql-refined', 'semgrep-refined', 'semgrep-lab')


def main():
    run = Path(sys.argv[1])
    recs = [json.loads(p.read_text()) for p in sorted((run / 'records').glob('*.json'))]
    repos = json.loads((run / 'repos.json').read_text()) if (run / 'repos.json').exists() else {}
    adv = json.loads((run / 'advisories.json').read_text()) if (run / 'advisories.json').exists() else []
    scanned = [r for r in recs if 'census' in r]
    with_sel = [r for r in scanned if r['census']['selector_tools']]
    analyzed = [r for r in with_sel if 'alerts' in r]
    errors = collections.Counter((r.get('error') or '').split(':')[0] for r in recs if r.get('error'))

    per_tool = {t: {'alerts': 0, 'repos': 0} for t in TOOLS}
    agree = collections.Counter()
    queue = []
    for r in analyzed:
        by_tool = collections.defaultdict(list)
        for a in r['alerts']:
            by_tool[a['tool']].append(a)
        for t in TOOLS:
            per_tool[t]['alerts'] += len(by_tool[t])
            per_tool[t]['repos'] += bool(by_tool[t])
        # Group alerts by file and nearby line (the same tool handler) for agreement and triage.
        groups = collections.defaultdict(set)
        sample = {}
        for a in r['alerts']:
            key = (a['file'], a['line'] // 40)
            groups[key].add(a['tool'])
            sample.setdefault(key, a)
        for key, tools in groups.items():
            agree[tuple(sorted(tools))] += 1
            score = 3 * ('codeql-refined' in tools) + 2 * ('semgrep-refined' in tools) + ('semgrep-lab' in tools)
            score += min(2, (r.get('stars') or 0) // 50)
            queue.append({'repo': r['repo'], 'commit': r.get('commit'), 'stars': r.get('stars'), 'file': key[0],
                          'line': sample[key]['line'], 'tools': sorted(tools), 'score': score,
                          'context': sample[key].get('context', '')})
    arch_of = {r['repo']: r['census'].get('architecture') for r in scanned}
    for q in queue:
        q['architecture'] = arch_of.get(q['repo'])
        q['score'] += 4 * (q['architecture'] == 'multi_principal_candidate') + 2 * (q['architecture'] == 'local_datastore')
    queue.sort(key=lambda q: (-q['score'], -(q['stars'] or 0)))
    arch_counts = collections.Counter(arch_of.values())
    alerts_by_arch = collections.defaultdict(lambda: {'repos': 0, 'alerts': 0, 'tool_functions': 0})
    for r in analyzed:
        a = alerts_by_arch[r['census'].get('architecture')]
        a['repos'] += 1
        a['alerts'] += len(r['alerts'])
        a['tool_functions'] += r['census']['tool_functions']
    fixes = [(r['repo'], c) for r in recs for c in r.get('fix_candidates') or []]

    summary = {
        'repos_discovered': len(repos), 'records': len(recs), 'cloned_and_censused': len(scanned),
        'with_selector_tools': len(with_sel), 'analyzed': len(analyzed),
        'tool_functions': sum(r['census']['tool_functions'] for r in scanned),
        'selector_tool_functions': sum(len(r['census']['selector_tools']) for r in scanned),
        'loc_analyzed': sum(r['census']['loc'] for r in analyzed),
        'architectures': dict(arch_counts), 'alerts_by_architecture': dict(alerts_by_arch),
        'errors': dict(errors), 'per_tool': per_tool,
        'agreement_groups': {'+'.join(k): v for k, v in agree.most_common()},
        'fix_candidates': len(fixes), 'mcp_authz_advisories': len(adv),
        'codeql_failures': sum(1 for r in analyzed if r.get('codeql_error')),
        'semgrep_failures': sum(1 for r in analyzed if r.get('semgrep_error')),
    }
    (run / 'summary.json').write_text(json.dumps(summary, indent=2) + '\n')

    md = ['# Overnight real-world scan: summary', '', '```', json.dumps(summary, indent=2), '```', '',
          '## MCP authorization advisories found', '']
    md += [f"- {a.get('ghsa_id')} {a.get('cve_id') or ''} [{', '.join(a.get('cwes') or [])}] {a.get('summary')} "
           f"({a.get('source_code_location') or ''})" for a in adv] or ['(none)']
    md += ['', '## Authorization-fix commit candidates', '']
    md += [f"- `{repo}` {c['date']} `{c['sha'][:10]}` {c['subject']} → `{c['diff']}`" for repo, c in fixes] or ['(none)']
    (run / 'summary.md').write_text('\n'.join(md) + '\n')

    tri = ['# Triage queue', '',
           'Ranked by tool agreement (CodeQL 3, Semgrep refined 2, lab 1) and stars. Label each entry '
           'TP / FP / unclear, with the reason.', '']
    for i, q in enumerate(queue[:150], 1):
        tri += [f"## {i}. `{q['repo']}` — `{q['file']}:{q['line']}` (score {q['score']}, ★{q['stars']}, "
                f"{'+'.join(q['tools'])}, {q['architecture']})", '',
                f"https://github.com/{q['repo']}/blob/{q['commit']}/{q['file']}#L{q['line']}", '',
                '```python', q['context'], '```', '', 'Label: ', '']
    (run / 'triage.md').write_text('\n'.join(tri) + '\n')
    print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    main()
