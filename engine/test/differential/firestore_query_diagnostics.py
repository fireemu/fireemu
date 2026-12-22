"""Compare structured query refusals against the public Rust REST listener."""
import argparse
import csv
import json
from pathlib import Path
import subprocess

from firestore_create_collection_id import PROJECT, request, server


def load_steps(reference_repo):
    script = """import {pathToFileURL} from 'node:url';
const {PROGRAMS} = await import(pathToFileURL(process.argv[1]));
const steps = PROGRAMS.filter(p => ['queries/filters', 'queries/aggregations', 'errors/rest-shapes'].includes(p.id))
  .flatMap(p => p.steps).filter(step => step.path.endsWith(':runQuery') || step.path.endsWith(':runAggregationQuery'));
console.log(JSON.stringify(steps));"""
    module = reference_repo / 'conformance/src/firestore-probe/programs.mjs'
    raw = subprocess.check_output(['node', '--input-type=module', '-e', script, module], text=True)
    return {step['id']: step for step in json.loads(raw.replace('PROJECT', PROJECT))}


def run(binary, profile, reference, cases, steps):
    results = {}
    with server(binary, profile, reference) as host:
        for case in cases:
            step = steps[case]
            status, data = request(host, step['method'], step['path'], step['body'])
            assert status == 400 and len(data) == 1, (case, status, data)
            error = data[0]['error']
            results[case] = (status, error['code'], error['status'], error['message'])
    return results


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('native', type=Path)
    parser.add_argument('reference', type=Path)
    parser.add_argument('reference_repo', type=Path)
    args = parser.parse_args()
    steps = load_steps(args.reference_repo.resolve())
    with (Path(__file__).resolve().parents[2] / 'verification/pict/firestore-query-diagnostics.tsv').open() as source:
        rows = list(csv.DictReader(source, delimiter='\t'))
    mismatches = []
    for profile in ('strict', 'emulator'):
        cases = [row['Case'] for row in rows if row['Profile'] == profile]
        expected = run(args.reference.resolve(), profile, True, cases, steps)
        actual = run(args.native.resolve(), profile, False, cases, steps)
        for case in cases:
            if expected[case] != actual[case]:
                mismatches.append((profile, case, expected[case], actual[case]))
    for mismatch in mismatches:
        print(json.dumps(mismatch))
    assert not mismatches, f'{len(mismatches)} of {len(rows)} query refusals differ'
    print(f'{len(rows)} public query refusals match')


if __name__ == '__main__':
    main()
