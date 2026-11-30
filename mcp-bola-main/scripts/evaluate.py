"""Score every configuration in results/eval/ by stratum and write reports/evaluation.{json,md}.

    python scripts/evaluate.py [results/eval]

Strata: development vs. held-out (split.json), case source (lab ports, guard
patterns, real-CVE), and each spelling-variant transform. Stability is the share of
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
}
LABELS = {
    'codeql-stock': 'CodeQL security-extended',
    'semgrep-auto': 'Semgrep --config=auto',
    'semgrep-lab': 'Semgrep lab rules (existing MCP-aware)',
    'semgrep-refined': 'Semgrep refined (ours)',
    'semgrep-lab+refined': 'Semgrep lab + refined',
    'codeql-refined': 'CodeQL refined query (ours)',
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
    cases = json.loads((ROOT / 'manifest.json').read_text())['cases']
    variants = json.loads((ROOT / 'manifest_variants.json').read_text())['cases']
    split = json.loads((ROOT / 'split.json').read_text())
    by_id = {c['id']: c for c in cases}
    everything = {'cases': cases + variants}

    detected, alerts = {}, {}
    for name in {s for parts in CONFIGS.values() for s in parts}:
        sarif = json.loads((sarif_dir / f'{name}.sarif').read_text())
        rules = {r['id'] for run in sarif['runs'] for r in run['tool']['driver'].get('rules', [])}
        rules |= {r.get('ruleId') for run in sarif['runs'] for r in run['results']}
        result = score(everything, sarif, rules)
        detected[name] = set(result['detected_variants'])
        alerts[name] = {'total': sum(len(run['results']) for run in sarif['runs']),
                        'unmatched': len(result['unmatched_selected_alerts'])}

    def group(c):
        return 'real' if c['id'].startswith('MCP-REAL') else 'lab_ports' if c['id'].startswith('SYN-S') else 'guard_patterns'

    strata = {
        'development': [by_id[i] for i in split['development']],
        'held_out': [by_id[i] for i in split['held_out']],
        'lab_ports': [c for c in cases if group(c) == 'lab_ports'],
        'guard_patterns': [c for c in cases if group(c) == 'guard_patterns'],
        'real': [c for c in cases if group(c) == 'real'],
        'all_original': cases,
        'all_variants': variants,
    }
    transforms = sorted({v['transform'] for v in variants})
    out = {'configs': {}, 'per_case': {}, 'strata_sizes': {k: len(v) for k, v in strata.items()}}
    for config, parts in CONFIGS.items():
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
    (ROOT / 'reports' / 'evaluation.json').write_text(json.dumps(out, indent=2) + '\n')

    def cell(c):
        return f"{c['TP']}/{c['TP'] + c['FN']} ({c['FP']} FP)"

    lines = ['# Final evaluation', '',
             'Generated by `scripts/evaluate.py` from `results/eval/*.sarif`. Cells: bugs found / '
             'bugs in stratum (false positives on the secure variants).', '',
             '| Configuration | Dev (11) | Held-out (9) | Lab ports (8) | Guard patterns (7) | Real CVE (5) | Variants (90) | Stable variant pairs |',
             '|---|---|---|---|---|---|---|---|']
    for config, e in out['configs'].items():
        s = e['strata']
        lines.append(f"| {e['label']} | {cell(s['development'])} | {cell(s['held_out'])} | {cell(s['lab_ports'])} | "
                     f"{cell(s['guard_patterns'])} | {cell(s['real'])} | {cell(s['all_variants'])} | "
                     f"{e['stability']['stable']}/{e['stability']['pairs']} |")
    lines += ['', '## Per transform (bugs found / pairs, FP; stable pairs)', '',
              '| Configuration | ' + ' | '.join(transforms) + ' |', '|---|' + '---|' * len(transforms)]
    for config, e in out['configs'].items():
        lines.append(f"| {e['label']} | " + ' | '.join(
            f"{cell(e['transforms'][t])}; {e['transforms'][t]['stable_pairs']}/{e['transforms'][t]['pairs']} stable"
            for t in transforms) + ' |')
    lines += ['', '## Per original case (V = vulnerable flagged, S = secure flagged)', '',
              '| Case | Split | ' + ' | '.join(LABELS[c] for c in CONFIGS) + ' |', '|---|---|' + '---|' * len(CONFIGS)]
    dev = set(split['development'])
    for c in cases:
        row = []
        for config in CONFIGS:
            v = out['per_case'][c['id']][config]
            row.append(('V' if v['vulnerable_flagged'] else '·') + ('S' if v['secure_flagged'] else '·'))
        lines.append(f"| {c['id']} | {'dev' if c['id'] in dev else 'held-out'} | " + ' | '.join(row) + ' |')
    (ROOT / 'reports' / 'evaluation.md').write_text('\n'.join(lines) + '\n')
    print('\n'.join(lines[:14]))


if __name__ == '__main__':
    main()
