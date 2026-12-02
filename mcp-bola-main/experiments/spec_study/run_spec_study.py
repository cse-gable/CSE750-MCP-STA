"""Re-run the refined detectors with a per-repository specification.

    python run_spec_study.py --clones DIR --specs DIR --out DIR --codeql BIN --semgrep BIN [--workers 2]

For every checked-out repository in --clones that has a spec in --specs (same name +
.json), generate the spec-aware CodeQL query and Semgrep rules (make_spec.py), build a
CodeQL database, run both, and write OUT/records/<name>.json. Repository code is never
executed: the Python extractor and Semgrep only parse it. Databases are deleted after
each repository.
"""
import argparse
import concurrent.futures as cf
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent


def run(cmd, timeout, cwd=None):
    try:
        p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return 124, '', f'timeout after {timeout}s'


def free_gb(p):
    return shutil.disk_usage(p).free / 2**30


def scan(a, src):
    name = src.name
    rec_path = a.out / 'records' / f'{name}.json'
    if rec_path.exists():
        return
    spec_file = a.specs / f'{name}.json'
    if not spec_file.exists():
        return
    while free_gb(a.out) < 2.0:
        time.sleep(60)
    work = a.out / 'work' / name
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    rec = {'name': name, 'spec': json.loads(spec_file.read_text())}
    t0 = time.time()
    try:
        code, _, err = run([a.python, str(HERE / 'make_spec.py'), str(spec_file), str(work / 'gen')], 120)
        if code != 0:
            rec['error'] = f'make_spec: {err[-300:]}'
            return
        code, out, err = run([a.semgrep, 'scan', '--metrics=off', '--disable-version-check', '--json', '--timeout', '30',
                              '--max-target-bytes', '1500000', '--config', str(work / 'gen/semgrep.yml'), '.'], 1800, cwd=src)
        try:
            rec['semgrep'] = [{'rule': r['check_id'].split('.')[-1], 'file': r['path'], 'line': r['start']['line']}
                              for r in json.loads(out)['results']]
        except Exception:
            rec['semgrep_error'] = (err or out)[-300:]
        db, sarif = work / 'db', work / 'cq.sarif'
        code, _, err = run([a.codeql, 'database', 'create', str(db), '--language=python', f'--source-root={src}',
                            '--threads=2', f'--ram={a.ram}', '--overwrite'], 2400)
        if code != 0:
            rec['codeql_error'] = f'create: {err[-300:]}'
            return
        code, _, err = run([a.codeql, 'database', 'analyze', str(db), str(work / 'gen/codeql/McpBolaSpec.ql'),
                            '--format=sarif-latest', f'--output={sarif}', '--threads=2', f'--ram={a.ram}'], 3600)
        if code != 0:
            rec['codeql_error'] = f'analyze: {err[-300:]}'
            return
        rec['codeql'] = [{'file': r['locations'][0]['physicalLocation']['artifactLocation']['uri'],
                          'line': r['locations'][0]['physicalLocation']['region']['startLine']}
                         for r in json.loads(sarif.read_text())['runs'][0]['results']]
    finally:
        rec['seconds'] = round(time.time() - t0)
        rec_path.write_text(json.dumps(rec, indent=1))
        shutil.rmtree(work, ignore_errors=True)
        print(f"{time.strftime('%H:%M:%S')} {name}: codeql={len(rec.get('codeql') or [])} "
              f"semgrep={len(rec.get('semgrep') or [])} {rec.get('error') or rec.get('codeql_error') or ''} "
              f"({rec['seconds']}s)", flush=True)


def main():
    ap = argparse.ArgumentParser()
    for k in ('clones', 'specs', 'out'):
        ap.add_argument(f'--{k}', type=Path, required=True)
    ap.add_argument('--codeql', required=True)
    ap.add_argument('--semgrep', required=True)
    ap.add_argument('--python', default=sys.executable, help='interpreter with ruamel.yaml for make_spec.py')
    ap.add_argument('--workers', type=int, default=2)
    ap.add_argument('--ram', type=int, default=3000, help='MB per CodeQL process')
    a = ap.parse_args()
    for k in ('clones', 'specs', 'out'):
        setattr(a, k, getattr(a, k).resolve())
    for k in ('codeql', 'semgrep', 'python'):
        p = Path(getattr(a, k))
        if p.exists():
            setattr(a, k, str(p.absolute()))
    (a.out / 'records').mkdir(parents=True, exist_ok=True)
    srcs = sorted(p for p in a.clones.iterdir() if p.is_dir())
    with cf.ThreadPoolExecutor(a.workers) as ex:
        for f in cf.as_completed([ex.submit(scan, a, s) for s in srcs]):
            f.result()
    print('done', flush=True)


if __name__ == '__main__':
    main()
