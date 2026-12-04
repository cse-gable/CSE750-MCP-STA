"""Run CodeQL v2 (rules/codeql_v2/McpBolaV2.ql) on checked-out field repositories.

    python run_v2_field.py --sources DIR [DIR ...] --names NAME ... --out DIR --codeql BIN [--workers 3]

Each NAME is a directory under one of --sources (the repository checked out at the
commit the field study scanned). Writes OUT/records/<name>.json with the v2 alerts.
Repository code is never executed: the Python extractor only parses it. Databases
are deleted after each repository.
"""
import argparse
import concurrent.futures as cf
import json
import shutil
import subprocess
import time
from pathlib import Path

QUERY = Path(__file__).resolve().parents[2] / 'rules/codeql_v2/McpBolaV2.ql'


def run(cmd, timeout):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stderr
    except subprocess.TimeoutExpired:
        return 124, f'timeout after {timeout}s'


def scan(a, name):
    rec_path = a.out / 'records' / f'{name}.json'
    if rec_path.exists():
        return
    src = next((d / name for d in a.sources if (d / name).is_dir()), None)
    rec, t0, work = {'name': name}, time.time(), a.out / 'work' / name
    try:
        if src is None:
            rec['error'] = 'no source'
            return
        while shutil.disk_usage(a.out).free < 2.5 * 2**30:
            time.sleep(30)
        shutil.rmtree(work, ignore_errors=True)
        work.mkdir(parents=True)
        db, sarif = work / 'db', work / 'v2.sarif'
        code, err = run([a.codeql, 'database', 'create', str(db), '--language=python', f'--source-root={src}',
                         '--threads=2', f'--ram={a.ram}', '--overwrite'], 2400)
        if code:
            rec['error'] = 'create: ' + err[-300:]
            return
        code, err = run([a.codeql, 'database', 'analyze', str(db), str(QUERY), '--format=sarif-latest',
                         f'--output={sarif}', '--threads=2', f'--ram={a.ram}', '--max-disk-cache=3000'], 3600)
        if code:
            rec['error'] = 'analyze: ' + err[-300:]
            return
        rec['codeql_v2'] = [{'file': r['locations'][0]['physicalLocation']['artifactLocation']['uri'],
                             'line': r['locations'][0]['physicalLocation']['region']['startLine']}
                            for r in json.loads(sarif.read_text())['runs'][0]['results']]
    finally:
        rec['seconds'] = round(time.time() - t0)
        rec_path.write_text(json.dumps(rec, indent=1))
        shutil.rmtree(work, ignore_errors=True)
        print(time.strftime('%H:%M:%S'), name, len(rec.get('codeql_v2') or []), rec.get('error', ''), flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--sources', type=lambda p: Path(p).resolve(), nargs='+', required=True)
    ap.add_argument('--names', nargs='+', required=True)
    ap.add_argument('--out', type=lambda p: Path(p).resolve(), required=True)
    ap.add_argument('--codeql', type=lambda p: str(Path(p).absolute()), required=True)
    ap.add_argument('--workers', type=int, default=3)
    ap.add_argument('--ram', type=int, default=6000)
    a = ap.parse_args()
    (a.out / 'records').mkdir(parents=True, exist_ok=True)
    with cf.ThreadPoolExecutor(a.workers) as ex:
        list(ex.map(lambda n: scan(a, n), a.names))


if __name__ == '__main__':
    main()
