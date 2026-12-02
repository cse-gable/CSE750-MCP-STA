"""Score every configuration in results/eval/ by stratum and write reports/evaluation.{json,md}.

    python scripts/evaluate.py [results/eval] [output-stem]

output-stem defaults to `evaluation` (reports/evaluation.{json,md}, the committed
results the report's main table cites); the 2026-12-02 re-run used `evaluation_rerun`.

Strata: development vs. held-out (split.json, the original 20 pairs), case source
(lab ports, guard patterns, real-CVE, field-derived, layered rewrites, new shapes), and
each spelling-variant transform. A configuration whose SARIF is missing (e.g.
semgrep-auto when run with SKIP_SEMGREP_AUTO=1) is left out. Stability is the share of
variant pairs whose verdicts (vulnerable flagged?, secure flagged?) match their
parent's. All rules in each SARIF are counted, so any alert from a generic
configuration would be scored as a BOLA claim (none occurred).
"""
import json
import math
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts.score_sarif import score  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
CONFIGS = {
    'codeql-stock': ['codeql-stock'],
    'semgrep-auto': ['semgrep-auto'],
    'semgrep-lab': ['semgrep-lab'],
    'semgrep-refined': ['semgrep-refined'],
    'semgrep-lab+refined': ['semgrep-lab', 'semgrep-refined'],
    'codeql-refined': ['codeql-refined'],
    'codeql-v2': ['codeql-v2'],
}
LABELS = {
    'codeql-stock': 'CodeQL security-extended',
    'semgrep-auto': 'Semgrep --config=auto',
    'semgrep-lab': 'Semgrep lab rules (existing MCP-aware)',
    'semgrep-refined': 'Semgrep refined (ours)',
    'semgrep-lab+refined': 'Semgrep lab + refined',
    'codeql-refined': 'CodeQL refined query (ours)',
    'codeql-v2': 'CodeQL v2 query (ours)',
}


def wilson(k, n, z=1.96):
    if n == 0:
        return None
    p = k / n
    centre = (p + z * z / (2 * n)) / (1 + z * z / n)
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return [round(max(0.0, centre - half), 3), round(min(1.0, centre + half), 3)]


def counts(cases, detected):
    c = {'TP': 0, 'FP': 0, 'FN': 0, 'TN': 0}
    for case in cases:
        c['TP' if case['variants']['vulnerable']['path'] in detected else 'FN'] += 1
        c['FP' if case['variants']['secure']['path'] in detected else 'TN'] += 1
    tp, fp, fn = c['TP'], c['FP'], c['FN']
    c['precision'] = round(tp / (tp + fp), 3) if tp + fp else None
    c['recall'] = round(tp / (tp + fn), 3) if tp + fn else None
    c['recall_ci95'] = wilson(tp, tp + fn)
    return c


def verdict(case, detected):
    return (case['variants']['vulnerable']['path'] in detected,
            case['variants']['secure']['path'] in detected)


def main():
    sarif_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / 'results' / 'eval'
    stem = sys.argv[2] if len(sys.argv) > 2 else 'evaluation'
    cases = json.loads((ROOT / 'manifest.json').read_text())['cases']
    variants = json.loads((ROOT / 'manifest_variants.json').read_text())['cases']
    split = json.loads((ROOT / 'split.json').read_text())
    by_id = {c['id']: c for c in cases}
    everything = {'cases': cases + variants}

    configs = {k: v for k, v in CONFIGS.items() if all((sarif_dir / f'{p}.sarif').exists() for p in v)}
    detected, alerts = {}, {}
    for name in {s for parts in configs.values() for s in parts}:
        sarif = json.loads((sarif_dir / f'{name}.sarif').read_text())
        rules = {r['id'] for run in sarif['runs'] for r in run['tool']['driver'].get('rules', [])}
        rules |= {r.get('ruleId') for run in sarif['runs'] for r in run['results']}
        result = score(everything, sarif, rules)
        detected[name] = set(result['detected_variants'])
        alerts[name] = {'total': sum(len(run['results']) for run in sarif['runs']),
                        'unmatched': len(result['unmatched_selected_alerts'])}

    def group(c):
        i = c['id']
        if i.startswith('MCP-REAL'):
            return 'real'
        if i.startswith('SYN-S'):
            return 'lab_ports'
        if i.startswith('SYN-G'):
            return 'guard_patterns'
        if i.startswith('WILD-'):
            return 'field'
        if i.startswith('SYN-R'):
            return 'layered'
        return 'new_shape'

    strata = {
        'development': [by_id[i] for i in split['development']],
        'held_out': [by_id[i] for i in split['held_out']],
        'lab_ports': [c for c in cases if group(c) == 'lab_ports'],
        'guard_patterns': [c for c in cases if group(c) == 'guard_patterns'],
        'real': [c for c in cases if group(c) == 'real'],
        'field': [c for c in cases if group(c) == 'field'],
        'layered': [c for c in cases if group(c) == 'layered'],
        'new_shape': [c for c in cases if group(c) == 'new_shape'],
        'original_20': [by_id[i] for i in split['development'] + split['held_out']],
        'all_original': cases,
        'all_variants': variants,
    }
    transforms = sorted({v['transform'] for v in variants})
    out = {'configs': {}, 'per_case': {}, 'strata_sizes': {k: len(v) for k, v in strata.items()}}
    for config, parts in configs.items():
        det = set().union(*(detected[p] for p in parts))
        entry = {'label': LABELS[config], 'alerts': {p: alerts[p] for p in parts},
                 'strata': {k: counts(v, det) for k, v in strata.items()},
                 'transforms': {}}
        for t in transforms:
            tv = [v for v in variants if v['transform'] == t]
            same = sum(verdict(v, det) == verdict(by_id[v['parent']], det) for v in tv)
            entry['transforms'][t] = {**counts(tv, det), 'pairs': len(tv), 'stable_pairs': same}
        flips = [v['id'] for v in variants if verdict(v, det) != verdict(by_id[v['parent']], det)]
        entry['stability'] = {'pairs': len(variants), 'stable': len(variants) - len(flips), 'flipped': flips}
        out['configs'][config] = entry
        for c in cases:
            v, s = verdict(c, det)
            out['per_case'].setdefault(c['id'], {})[config] = {'vulnerable_flagged': v, 'secure_flagged': s}
    (ROOT / 'reports' / f'{stem}.json').write_text(json.dumps(out, indent=2) + '\n')

    def cell(c):
        return f"{c['TP']}/{c['TP'] + c['FN']} ({c['FP']} FP)"

    lines = ['# Final evaluation', '',
             f'Generated by `scripts/evaluate.py` from `{sarif_dir.name}/*.sarif`. Cells: bugs found / '
             'bugs in stratum (false positives on the secure variants).', '',
             'Dev and Held-out are the frozen split of the original 20 pairs (split.json). Field, '
             'Layered and New shape were added after the freeze.', '']
    n = out['strata_sizes']
    cols = [('development', 'Dev'), ('held_out', 'Held-out'), ('lab_ports', 'Lab ports'),
            ('guard_patterns', 'Guard patterns'), ('real', 'Real CVE'), ('field', 'Field'),
            ('layered', 'Layered'), ('new_shape', 'New shape'), ('all_original', 'All pairs'),
            ('all_variants', 'Variants')]
    lines += ['| Configuration | ' + ' | '.join(f'{t} ({n[k]})' for k, t in cols) + ' | Stable variant pairs |',
              '|---|' + '---|' * (len(cols) + 1)]
    for config, e in out['configs'].items():
        s = e['strata']
        lines.append(f"| {e['label']} | " + ' | '.join(cell(s[k]) for k, _ in cols) +
                     f" | {e['stability']['stable']}/{e['stability']['pairs']} |")
    lines += ['', '## Per transform (bugs found / pairs, FP; stable pairs)', '',
              '| Configuration | ' + ' | '.join(transforms) + ' |', '|---|' + '---|' * len(transforms)]
    for config, e in out['configs'].items():
        lines.append(f"| {e['label']} | " + ' | '.join(
            f"{cell(e['transforms'][t])}; {e['transforms'][t]['stable_pairs']}/{e['transforms'][t]['pairs']} stable"
            for t in transforms) + ' |')
    lines += ['', '## Per original case (V = vulnerable flagged, S = secure flagged)', '',
              '| Case | Split | ' + ' | '.join(LABELS[c] for c in configs) + ' |', '|---|---|' + '---|' * len(configs)]
    dev, held = set(split['development']), set(split['held_out'])
    for c in cases:
        row = []
        for config in configs:
            v = out['per_case'][c['id']][config]
            row.append(('V' if v['vulnerable_flagged'] else '·') + ('S' if v['secure_flagged'] else '·'))
        tag = 'dev' if c['id'] in dev else 'held-out' if c['id'] in held else 'post-freeze'
        lines.append(f"| {c['id']} | {tag} | " + ' | '.join(row) + ' |')
    (ROOT / 'reports' / f'{stem}.md').write_text('\n'.join(lines) + '\n')
    print('\n'.join(lines[:16]))


if __name__ == '__main__':
    main()
