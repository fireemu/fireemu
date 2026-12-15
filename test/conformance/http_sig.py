"""Compare single messages without starting either product."""
import csv
import hashlib
import json
import re
import tempfile
import subprocess
from email import policy
from email.parser import BytesParser
from pathlib import Path

DRIVER = 'build/conformance/http_sig_driver'
ORACLE = 'build/http-sig/debug/http-sig-oracle'
checks = failures = 0


def run(exe, mode, data, *args):
    return subprocess.check_output([exe, mode, *args], input=data)


def check(label, actual, expected):
    global checks, failures
    checks += 1
    if actual != expected:
        failures += 1
        print(f'{label}: {actual!r} != {expected!r}')


for file, expected_hash in {
    'test/external/llhttp/sample.md': '6f63df3a320cf8d06020438a1faca5fe7e45fb3da6555581d94737589c5be379',
    'test/external/superstatic/10.0.0.json': '9cb431a596199b72eb5fe02ea934315eb6bb5f67a1bfcfe0f0e05bff5ad51828',
    'test/external/superstatic/i18n.spec.ts': '737a4efdbc8d15a4cc4f5accc87d9157e8399852a0d1edc3e210a03b70a268da',
    'verification/pict/http_sig.tsv': '6335a54e5ece445c5f10b0cbd7698cff47aac00924e09632220e7c9d31fcb217',
}.items():
    if hashlib.sha256(Path(file).read_bytes()).hexdigest() != expected_hash:
        raise ValueError(f'changed fixture: {file}')

with Path('verification/pict/http_sig.tsv').open() as rows:
    for method, target, framing in list(csv.reader(rows, delimiter='\t'))[1:]:
        request = f'{method} {target} HTTP/1.1\r\nHost: localhost\r\n'
        request += {
            'fixed': 'Content-Length: 5\r\n\r\nhello',
            'chunked': 'Transfer-Encoding: chunked\r\n\r\n2\r\nhe\r\n3\r\nllo\r\n0\r\n\r\n',
            'empty': '\r\n',
        }[framing]
        data = request.encode()
        check((method, target, framing), run(DRIVER, 'http', data), run(ORACLE, 'http', data))

samples = Path('test/external/llhttp/sample.md').read_text()
requests = re.findall(r'```http\n(.*?)\n```', samples, re.S)
if len(requests) != 4:
    raise ValueError('incomplete llhttp sample')
for sample in requests:
    lines = sample.rstrip().replace(r'\t', '\t').splitlines()
    data = ('\r\n'.join(lines + ['Host: localhost', '', ''])).encode()
    check(lines[0], run(DRIVER, 'http', data), run(ORACLE, 'http', data))

# RFC 2046 section 5.1.1, adapted to Storage's two-part related profile.
ct = 'multipart/related; boundary="simple boundary"'
related = (b'This is the preamble.\r\n--simple boundary\r\nContent-Type: application/json\r\n\r\n{}\r\n'
           b'--simple boundary\r\nContent-Type: text/plain\r\n\r\nThis is the second part.\r\n')
for ending in (b'--simple boundary--\r\nEpilogue', b''):
    data = related + ending
    msg = BytesParser(policy=policy.default).parsebytes(f'Content-Type: {ct}\r\n\r\n'.encode() + data)
    first, second = msg.iter_parts()
    expected = b'invalid' if msg.defects else b'\n'.join([
        first.get_payload(decode=True), second.get_content_type().encode(), second.get_payload(decode=True)])
    check('related', run(DRIVER, 'related', data, ct), expected)

for boundary in ('simple', 'AaB03x', 'b' * 70):
    ct = f'multipart/form-data; boundary="{boundary}"'
    data = ''.join(f'--{boundary}\r\nContent-Disposition: form-data; name="{key}"\r\n\r\n{value}\r\n'
                   for key, value in [('key', 'one'), ('label', 'café'), ('key', 'two')])
    data = (data + f'--{boundary}--\r\n').encode()
    msg = BytesParser(policy=policy.default).parsebytes(f'Content-Type: {ct}\r\n\r\n'.encode() + data)
    expected = b''.join(p.get_param('name', header='content-disposition').encode() + b'=' +
                        p.get_payload(decode=True) + b'\n' for p in msg.iter_parts())
    check(boundary, run(DRIVER, 'form', data, ct), expected)
    check(boundary, run(ORACLE, 'form', data, ct), expected)

for size in ('0', '1', '17'):
    for spec in (b'bytes=0-3', b'bytes=-3', b'bytes=16-', b'bytes=17-', b'bytes=3-1',
                 b'bytes=0-1,4-5', b'bytes=-0', b'items=0-1'):
        check((size, spec), run(DRIVER, 'range', spec, size), run(ORACLE, 'range', spec, size))

fixture = json.loads(Path('test/external/superstatic/10.0.0.json').read_text())
for pattern, path, matches in fixture['glob']:
    check((pattern, path), run(DRIVER, 'glob', path.encode(), pattern), str(int(matches)).encode())

for headers, candidates in fixture['i18n']:
    request = 'GET /index.html HTTP/1.1\r\nHost: localhost\r\n'
    request += ''.join(f'{k}: {v}\r\n' for k, v in headers.items()) + '\r\n'
    with tempfile.TemporaryDirectory() as root:
        paths = [*candidates, '/index.html']
        for path in paths:
            file = Path(root, path.lstrip('/'))
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text(path)
        for path in paths:
            check((headers, path), run(DRIVER, 'i18n', request.encode(), root), path.encode())
            Path(root, path.lstrip('/')).unlink()

for date in (b'Sun, 06 Nov 1994 08:49:37 GMT', b'Thu, 01 Jan 1970 00:00:00 GMT',
             b'Sunday, 06-Nov-94 08:49:37 GMT', b'Sun Nov  6 08:49:37 1994',
             b'Sun Nov 06 08:49:37 1994', b'Tuesday, 01-Jan-69 00:00:00 GMT',
             b'Wed, 01 Jan 1969 00:00:00 GMT', b'Fri, 01 Jan 9999 00:00:00 GMT',
             b'Mon, 06 Nov 1994 08:49:37 GMT', b'Thu, 31 Feb 2000 00:00:00 GMT',
             b'Sun, 06 Nov 1994 08:49:37 GMT extra', b'invalid'):
    expected = run(ORACLE, 'date', date)
    for language in ('C', 'fr_FR.UTF-8'):
        check((language, date), run(DRIVER, 'date', date, language), expected)

print(f'{checks} checks, {failures} failures')
raise SystemExit(bool(failures))
