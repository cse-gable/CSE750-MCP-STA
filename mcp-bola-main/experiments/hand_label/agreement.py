"""Compare hand labels with the LLM labels, and with each other.

    python agreement.py --llm labels1.json labels2.json labels3.json \
                        --human hand_labels_A.json [hand_labels_B.json] [--show-disagreements]

For each reviewer: raw agreement and Cohen's kappa with the LLM labels, on the five
categories and on real bug vs. false positive, and precision (real bugs / labeled)
with a Wilson 95% interval. With two reviewers, the same statistics between them.
Items a reviewer left blank or marked "unsure" are excluded from that comparison
and counted separately.
"""
import argparse
import collections
import json
import math
from pathlib import Path

CATS = ['TP', 'FP-guarded', 'FP-single-principal', 'FP-not-object', 'FP-upstream-authz']


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (round(100 * (c - h), 1), round(100 * (c + h), 1))


def kappa(pairs):
    n = len(pairs)
    if n == 0:
        return None
    po = sum(a == b for a, b in pairs) / n
    ca, cb = collections.Counter(a for a, _ in pairs), collections.Counter(b for _, b in pairs)
    pe = sum(ca[k] * cb[k] for k in set(ca) | set(cb)) / (n * n)
    return None if pe == 1 else round((po - pe) / (1 - pe), 3)


def binary(label):
    return 'TP' if label == 'TP' else 'FP'


def compare(name_a, a, name_b, b, reasons=None, notes=None, show=False):
    ids = sorted(set(a) & set(b))
    pairs = [(a[i], b[i]) for i in ids]
    bin_pairs = [(binary(x), binary(y)) for x, y in pairs]
    agree = sum(x == y for x, y in pairs)
    bin_agree = sum(x == y for x, y in bin_pairs)
    print(f'\n{name_a} vs {name_b}: {len(ids)} items compared')
    print(f'  five categories:  agree {agree}/{len(ids)}, kappa {kappa(pairs)}')
    print(f'  bug vs. FP:       agree {bin_agree}/{len(ids)}, kappa {kappa(bin_pairs)}')
    conf = collections.Counter(pairs)
    print('  confusion (rows ' + name_a + ', columns ' + name_b + '):')
    short = {'TP': 'TP', 'FP-guarded': 'guarded', 'FP-single-principal': 'single',
             'FP-not-object': 'not-obj', 'FP-upstream-authz': 'upstream'}
    print('    ' + ' ' * 10 + ''.join(f'{short[c]:>10}' for c in CATS))
    for r in CATS:
        print(f'    {short[r]:<10}' + ''.join(f'{conf[(r, c)]:>10}' for c in CATS))
    diffs = [i for i in ids if a[i] != b[i]]
    if show and diffs:
        print('  disagreements:')
        for i in diffs:
            print(f'   - {i}: {name_a}={a[i]}  {name_b}={b[i]}')
            if notes and notes.get(i):
                print(f'       note: {notes[i]}')
            if reasons and reasons.get(i):
                print(f'       LLM reason: {reasons[i]}')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--llm', type=Path, nargs='+', required=True)
    ap.add_argument('--human', type=Path, nargs='+', required=True)
    ap.add_argument('--show-disagreements', action='store_true')
    a = ap.parse_args()
    llm, reasons = {}, {}
    for f in a.llm:
        for r in json.loads(f.read_text()):
            llm[r['id']] = r['label']
            reasons[r['id']] = r.get('reason', '')
    humans = []
    for f in a.human:
        d = json.loads(f.read_text())
        labs = {l['id']: l['label'] for l in d['labels'] if l.get('label') in CATS}
        notes = {l['id']: l.get('note', '') for l in d['labels']}
        unsure = sum(1 for l in d['labels'] if l.get('label') == 'unsure')
        blank = sum(1 for l in d['labels'] if not l.get('label'))
        name = d.get('reviewer') or f.stem
        humans.append((name, labs, notes))
        tp = sum(1 for v in labs.values() if v == 'TP')
        print(f'{name}: {len(labs)} labeled, {unsure} unsure, {blank} blank; '
              f'precision {tp}/{len(labs)} = {100 * tp / len(labs) if labs else 0:.1f}% '
              f'(Wilson 95% {wilson(tp, len(labs))[0]}-{wilson(tp, len(labs))[1]}%)')
        print('  by label: ' + ', '.join(f'{c} {sum(1 for v in labs.values() if v == c)}' for c in CATS))
    for name, labs, notes in humans:
        compare(name, labs, 'LLM', llm, reasons, notes, a.show_disagreements)
    if len(humans) == 2:
        (na, la, notes_a), (nb, lb, _) = humans
        compare(na, la, nb, lb, None, notes_a, a.show_disagreements)


if __name__ == '__main__':
    main()
