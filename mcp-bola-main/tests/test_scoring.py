import json
from pathlib import Path
from scripts.score_sarif import score

MANIFEST = json.loads((Path(__file__).resolve().parents[1] / 'manifest.json').read_text())
N = len(MANIFEST['cases'])


def alert(path, rule='test/bola'):
    return {'ruleId': rule, 'locations': [{'physicalLocation': {'artifactLocation': {'uri': path}}}]}


def test_scoring_duplicates_and_rule_filter():
    first = MANIFEST['cases'][0]['variants']
    results = [alert(first['vulnerable']['path'])] * 2
    results += [alert(first['secure']['path']), alert(MANIFEST['cases'][1]['variants']['vulnerable']['path'], 'other')]
    result = score(MANIFEST, {'runs': [{'results': results}]}, {'test/bola'})
    assert [result[k] for k in ('TP', 'FN', 'FP', 'TN')] == [1, N - 1, 1, N - 1]
    assert result['precision'] == .5
    assert result['recall'] == 1 / N


def test_empty_results():
    result = score(MANIFEST, {'runs': []}, {'test/bola'})
    assert result['precision'] is None
    assert result['recall'] == 0
    assert result['TN'] == result['FN'] == N


def test_source_root_paths_and_encoded_absolute_paths():
    variants = MANIFEST['cases'][0]['variants']
    relative = variants['vulnerable']['path'].removeprefix('benchmark/')
    absolute = 'file:///tmp/my%20project/' + variants['secure']['path']
    result = score(MANIFEST, {'runs': [{'results': [alert(relative), alert(absolute)]}]}, {'test/bola'})
    assert result['TP'] == result['FP'] == 1
    assert not result['unmatched_selected_alerts']
