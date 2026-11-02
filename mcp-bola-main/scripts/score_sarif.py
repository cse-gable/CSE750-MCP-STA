"""Score explicitly selected BOLA rules at variant/file level, not alert level."""
import argparse
import json
from pathlib import Path
from urllib.parse import unquote, urlparse


def score(manifest, sarif, rule_ids, arm=None):
    # Alerts on the other arm's files are matched (not "unmatched") but not counted.
    all_paths = [v['path'] for c in manifest['cases'] for v in c['variants'].values()]
    cases = [c for c in manifest['cases'] if arm is None or c.get('arm', 'real') == arm]
    expected = {v['path']: v['expected_bola'] for c in cases for v in c['variants'].values()}
    detected = set()
    unmatched = []
    for run in sarif.get('runs', []):
        for result in run.get('results', []):
            if result.get('ruleId') not in rule_ids:
                continue
            matched = False
            for loc in result.get('locations', []):
                artifact = loc.get('physicalLocation', {}).get('artifactLocation', {})
                uri = artifact.get('uri')
                if uri is None and 'index' in artifact:
                    uri = run.get('artifacts', [])[artifact['index']]['location']['uri']
                path = unquote(urlparse(uri or '').path).replace('\\', '/')
                for target in all_paths:
                    if path in (target, target.removeprefix('benchmark/')) or path.endswith('/' + target):
                        if target in expected:
                            detected.add(target)
                        matched = True
            if not matched:
                unmatched.append(result.get('message', {}).get('text', 'unmatched alert'))
    counts = {'TP': 0, 'FN': 0, 'FP': 0, 'TN': 0}
    for path, positive in expected.items():
        counts[('TP' if path in detected else 'FN') if positive else ('FP' if path in detected else 'TN')] += 1
    tp, fp, fn = counts['TP'], counts['FP'], counts['FN']
    return {**counts, 'precision': tp / (tp + fp) if tp + fp else None,
            'recall': tp / (tp + fn) if tp + fn else None,
            'detected_variants': sorted(detected), 'unmatched_selected_alerts': unmatched}

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('sarif', type=Path)
    parser.add_argument('--manifest', type=Path, default=Path(__file__).resolve().parents[1] / 'manifest.json')
    parser.add_argument('--rule', action='append', default=[], help='BOLA rule ID to score; repeat as needed')
    parser.add_argument('--all-rules', action='store_true',
                        help="score every rule the SARIF declares; only for configs whose rules all target BOLA")
    parser.add_argument('--arm', choices=['real', 'synthetic'], help='score one benchmark arm only')
    args = parser.parse_args()
    sarif = json.loads(args.sarif.read_text())
    rules = set(args.rule)
    if args.all_rules:
        rules |= {r['id'] for run in sarif.get('runs', []) for r in run['tool']['driver'].get('rules', [])}
    if not rules:
        parser.error('pass --rule at least once, or --all-rules')
    print(json.dumps(score(json.loads(args.manifest.read_text()), sarif, rules, args.arm), indent=2))
