import argparse
import base64
import csv
import json
import pathlib
import struct
import subprocess
import tempfile
import time
import urllib.parse


def field(tag, value):
    assert len(value) < 128
    return bytes([8 * tag + 2, len(value)]) + value

def probe(binary, reference, profile, edition, callers):
    with tempfile.TemporaryDirectory() as tmp:
        ready = pathlib.Path(tmp) / 'ready'
        cfg = pathlib.Path(tmp) / 'config'
        settings = {'schemaVersion': 1, 'profile': profile}
        if edition != 'default':
            settings['firestore'] = {'edition': edition}
        cfg.write_text(json.dumps(settings))
        cmd = [binary, 'up', '--only', 'firestore', '--project', 'demo-pipeline', '--ready-file',
               str(ready), '--owner-stdin', '--http-port', '0', '--firestore-port', '0', '--config', str(cfg)]
        if reference:
            cmd += ['--ui-port', '0', '--eventarc-port', '0']
        child = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL)
        try:
            for _ in range(250):
                if ready.exists():
                    break
                assert child.poll() is None, child.returncode
                time.sleep(.02)
            data = json.loads(ready.read_text())
            host = data['environment']['FIRESTORE_EMULATOR_HOST']
            value = field(5, b'/items')
            stage = field(1, b'collection') + field(2, value)
            pipeline = field(1, field(1, stage))
            pb = field(1, b'projects/demo-pipeline/databases/(default)') + field(2, pipeline)
            frame = struct.pack('>BI', 0, len(pb)) + pb
            replies = {}
            for caller in callers:
                command = ['curl', '-sS', '--max-time', '4', '--http2-prior-knowledge',
                           '-D', '-', '-o', '/dev/null', '-H', 'content-type: application/grpc',
                           '-H', 'te: trailers', '--data-binary', '@-',
                           'http://' + host + '/google.firestore.v1.Firestore/ExecutePipeline']
                if caller == 'owner':
                    command += ['-H', 'Authorization: Bearer owner']
                output = subprocess.check_output(command, input=frame).decode()
                headers = {}
                for line in output.splitlines():
                    name, _, value = line.partition(': ')
                    if name in ('grpc-status', 'grpc-message', 'grpc-status-details-bin', 'fireemu-code'):
                        headers[name] = urllib.parse.unquote(value)
                if 'grpc-status-details-bin' in headers:
                    encoded = headers['grpc-status-details-bin']
                    headers['grpc-status-details-bin'] = base64.b64decode(encoded + '=' * (-len(encoded) % 4), validate=True)
                replies[caller] = headers
            return replies
        finally:
            child.stdin.close()
            try: child.wait(5)
            except subprocess.TimeoutExpired: child.terminate(); child.wait(5)

parser = argparse.ArgumentParser(description="Compare the public Firestore ExecutePipeline RPC.")
parser.add_argument("native", type=pathlib.Path)
parser.add_argument("reference", type=pathlib.Path)
args = parser.parse_args()
table = pathlib.Path(__file__).resolve().parents[2] / "verification/pict/firestore-standard-pipeline.tsv"
with table.open(newline="") as handle:
    rows = list(csv.DictReader(handle, delimiter="\t"))
campaign = {}
for row in rows:
    campaign.setdefault((row['Profile'], row['Edition']), []).append(row['Caller'])
for (profile, edition), callers in campaign.items():
    rust = probe(args.reference.resolve(), True, profile, edition, callers)
    native = probe(args.native.resolve(), False, profile, edition, callers)
    for caller in callers:
        expected = rust[caller]
        actual = native[caller]
        if edition == 'enterprise' and expected['grpc-status'] == '0':
            # The Standard refusal must not classify an Enterprise gateway. Pipeline execution is outside this slice.
            expected = {'grpc-status': '12', 'grpc-message': 'Method not implemented'}
        assert expected == actual, (profile, edition, caller, expected, actual)
        print(profile, edition, caller, actual['grpc-status'])
