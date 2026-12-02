"""Score the specification study against the labelled field sample.

    python score.py --sample sample.json --labels labels1.json labels2.json ... \
                    --orig-records DIR --spec-records DIR [--json OUT]

An alert group is a (file, line // 40) bucket in one repository, as in summarize.py. A
sampled group is *kept* by a configuration if, after the change, some detector that
flagged it originally still flags that bucket. The lab rules are not spec-aware, so
only the deployment gate can remove their alerts.
"""
import argparse
import collections
import json
import math
from pathlib import Path

SPEC_TOOL = {'codeql-refined': 'codeql', 'semgrep-refined': 'semgrep'}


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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--sample', type=Path, required=True)
    ap.add_argument('--labels', type=Path, nargs='+', required=True)
    ap.add_argument('--orig-records', type=Path, required=True)
    ap.add_argument('--spec-records', type=Path, required=True)
    ap.add_argument('--json', type=Path)
    a = ap.parse_args()
    sample = json.loads(a.sample.read_text())
    labels = {r['id']: r for f in a.labels for r in json.loads(f.read_text())}
    spec = {}
    for p in a.spec_records.glob('*.json'):
        r = json.loads(p.read_text())
        spec[r['name']] = r

    configs = ('principal', 'gate', 'full')
    kept = {c: collections.Counter() for c in configs}
    rows = []
    for s in sample:
        name = s['repo'].replace('/', '__')
        r = spec.get(name)
        lab = labels[s['id']]['label']
        kind = 'TP' if lab == 'TP' else lab
        if not r or r.get('codeql_error') or r.get('semgrep_error') or r.get('error'):
            rows.append({'id': s['id'], 'label': kind, 'status': 'not rescanned'})
            continue
        key = (s['file'], s['line'] // 40)
        still = {t: key in buckets(r.get(SPEC_TOOL[t], [])) for t in SPEC_TOOL}
        principal_kept = any(still[t] if t in SPEC_TOOL else True for t in s['tools'])
        gate_kept = bool(r['spec'].get('multi_principal'))
        res = {'principal': principal_kept, 'gate': gate_kept, 'full': principal_kept and gate_kept}
        for c in configs:
            kept[c][kind] += res[c]
        kept['_all'] = kept.get('_all', collections.Counter())
        kept['_all'][kind] += 1
        rows.append({'id': s['id'], 'label': kind, 'tools': s['tools'], **res,
                     'multi_principal': gate_kept, **{f'still_{k}': v for k, v in still.items()}})

    out = {'n_rescanned': sum(kept['_all'].values()), 'by_label': dict(kept['_all'])}
    for c in configs:
        tp, total = kept[c]['TP'], sum(kept[c].values())
        out[c] = {'kept': dict(kept[c]), 'kept_total': total, 'tp': tp,
                  'precision': round(100 * tp / total, 1) if total else None, 'wilson95': wilson(tp, total)}

    # Alert volume on the rescanned repositories: frozen refined detectors vs spec-aware.
    vol = []
    for name, r in spec.items():
        o = a.orig_records / f'{name}.json'
        if not o.exists() or r.get('codeql_error') or r.get('semgrep_error'):
            continue
        orig = [x for x in json.loads(o.read_text()).get('alerts') or [] if x['tool'] in SPEC_TOOL]
        new = (r.get('codeql') or []) + (r.get('semgrep') or [])
        gated = new if r['spec'].get('multi_principal') else []
        vol.append({'repo': name, 'orig': len(orig), 'spec': len(new), 'spec_gated': len(gated),
                    'orig_groups': len(buckets(orig)), 'spec_groups': len(buckets(new)),
                    'new_groups': len(buckets(new) - buckets(orig))})
    tot = {k: sum(v[k] for v in vol) for k in ('orig', 'spec', 'spec_gated', 'orig_groups', 'spec_groups', 'new_groups')}
    med = {k: sorted(v[k] for v in vol)[len(vol) // 2] if vol else None for k in ('orig', 'spec_gated')}
    out['volume'] = {'repos': len(vol), 'totals': tot, 'medians': med}
    out['rows'] = rows
    text = json.dumps(out, indent=1)
    if a.json:
        a.json.write_text(text + '\n')
    print(json.dumps({k: v for k, v in out.items() if k != 'rows'}, indent=1))


if __name__ == '__main__':
    main()
