"""Score CodeQL v2 (rules/codeql_v2) against the labeled field sample.

    python score_v2.py --sample sample.json --labels labels1.json ... \
                       --orig-records DIR --v2-records DIR --specs DIR [--json OUT]

A sampled alert group, a (file, line // 40) bucket in one repository, is *kept* if v2
raises an alert in that bucket. With the deployment gate, it must also belong to a
repository whose specification says it has more than one principal. Volume compares
v2 with the frozen CodeQL v1 query and with v1 plus the refined Semgrep rules.
"""
import argparse
import collections
import json
import math
from pathlib import Path


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (round(100 * (c - h), 1), round(100 * (c + h), 1))


def buckets(alerts):
    return {(a['file'], a['line'] // 40) for a in alerts}


def median(xs):
    xs = sorted(xs)
    return xs[len(xs) // 2] if xs else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--sample', type=Path, required=True)
    ap.add_argument('--labels', type=Path, nargs='+', required=True)
    ap.add_argument('--orig-records', type=Path, required=True)
    ap.add_argument('--v2-records', type=Path, required=True)
    ap.add_argument('--specs', type=Path, required=True)
    ap.add_argument('--json', type=Path)
    a = ap.parse_args()
    sample = json.loads(a.sample.read_text())
    labels = {r['id']: r for f in a.labels for r in json.loads(f.read_text())}
    v2 = {}
    for p in a.v2_records.glob('*.json'):
        r = json.loads(p.read_text())
        v2[r['name']] = r

    kept = {c: collections.Counter() for c in ('v2', 'v2_gate')}
    total = collections.Counter()
    rows = []
    for s in sample:
        name = s['repo'].replace('/', '__')
        r = v2.get(name)
        lab = labels[s['id']]['label']
        if not r or r.get('error'):
            rows.append({'id': s['id'], 'label': lab, 'status': 'not scanned'})
            continue
        spec = json.loads((a.specs / f'{name}.json').read_text())
        flagged = (s['file'], s['line'] // 40) in buckets(r['codeql_v2'])
        multi = bool(spec.get('multi_principal'))
        total[lab] += 1
        kept['v2'][lab] += flagged
        kept['v2_gate'][lab] += flagged and multi
        rows.append({'id': s['id'], 'label': lab, 'tools': s['tools'], 'v2': flagged, 'multi_principal': multi})

    out = {'scanned': sum(total.values()), 'by_label': dict(total)}
    for c in kept:
        tp, n = kept[c]['TP'], sum(kept[c].values())
        out[c] = {'kept': dict(kept[c]), 'kept_total': n, 'tp': tp,
                  'precision': round(100 * tp / n, 1) if n else None, 'wilson95': wilson(tp, n)}

    vol = []
    for name, r in v2.items():
        o = a.orig_records / f'{name}.json'
        if r.get('error') or not o.exists():
            continue
        orig = json.loads(o.read_text())
        if orig.get('codeql_error') or orig.get('semgrep_error'):
            continue
        al = orig.get('alerts') or []
        v1 = [x for x in al if x['tool'] == 'codeql-refined']
        v1sg = [x for x in al if x['tool'] in ('codeql-refined', 'semgrep-refined')]
        spec = json.loads((a.specs / f'{name}.json').read_text())
        vol.append({'repo': name, 'v1': len(v1), 'v1_semgrep': len(v1sg), 'v2': len(r['codeql_v2']),
                    'v2_gated': len(r['codeql_v2']) if spec.get('multi_principal') else 0,
                    'v2_groups': len(buckets(r['codeql_v2'])),
                    'v2_new_groups': len(buckets(r['codeql_v2']) - buckets(al))})
    keys = ('v1', 'v1_semgrep', 'v2', 'v2_gated', 'v2_groups', 'v2_new_groups')
    out['volume'] = {'repos': len(vol),
                     'totals': {k: sum(v[k] for v in vol) for k in keys},
                     'medians': {k: median([v[k] for v in vol]) for k in keys},
                     'repos_with_v2_alerts': sum(1 for v in vol if v['v2'])}
    out['rows'] = rows
    if a.json:
        a.json.write_text(json.dumps(out, indent=1) + '\n')
    print(json.dumps({k: v for k, v in out.items() if k != 'rows'}, indent=1))


if __name__ == '__main__':
    main()
