"""Compare single messages without starting either product."""
import csv
import hashlib
import json
import os
import random
import re
import tempfile
import subprocess
from email import policy
from email.parser import BytesParser
from pathlib import Path

DRIVER = 'build/conformance/http_sig_driver'
ORACLE = os.environ.get('FEMU_HTTP_SIG_ORACLE', 'build/http-sig/debug/http-sig-oracle')
checks = failures = 0


def run(exe, mode, data, *args):
    return subprocess.check_output([exe, mode, *args], input=data)


def check(label, actual, expected):
    global checks, failures
    checks += 1
    if actual != expected:
        failures += 1
        print(f'{label}: {actual!r} != {expected!r}')


def chunk_examples():
    with Path('verification/pict/http-chunk.tsv').open() as table:
        for size, ext, trail, coding in list(csv.reader(table, delimiter='\t'))[1:]:
            digits = dict(lower='a', upper='A', padded='000a', sixteen='000000000000000A')[size]
            suffix = dict(none='', flag=';flag', token=';name=value', quoted=';name="a;b"')[ext]
            trailer = dict(none='', one='X-End: 1\r\n', two='X-End: 1\r\nX-Meta: done\r\n')[trail]
            value = dict(lower='chunked', mixed='ChUnKeD')[coding]
            raw = (f'PUT / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: {value}\r\n\r\n'
                   f'{digits}{suffix}\r\n0123456789\r\n0\r\n{trailer}\r\n').encode()
            check((size, ext, trail, coding), run(DRIVER, 'http', raw), run(ORACLE, 'http', raw))


def llhttp_messages():
    root = Path('test/external/llhttp/9.3.0')
    digest = hashlib.sha256()
    for path in sorted(root.rglob('*.md')):
        digest.update(path.relative_to(root).as_posix().encode() + b'\0' + path.read_bytes())
    if digest.hexdigest() != 'cf6c4305994e1b02f558ada2ed9e26d16804ccd0a547cbd18b42e3053348d1d3':
        raise ValueError('llhttp corpus changed')
    # Complete, single HTTP/1.1 messages with no additional transfer coding.
    for stem, indices in [('content-length', [0, 1]), ('transfer-encoding', [1, 2, 3, 4, 5])]:
        cases = re.findall(r'```http\n(.*?)\n```\s+```log\n(.*?)\n```', (root / 'request' / (stem + '.md')).read_text(), re.S)
        for index in indices:
            raw, log = cases[index]
            if log.count('message complete') != 1:
                raise ValueError((stem, index))
            data = raw.replace('\n', '\nHost: localhost\n', 1).replace('\n', '\r\n').encode()
            expected = ''.join(re.findall(r'span\[body\]="(.*?)"', log)).encode()
            actual = run(DRIVER, 'http', data)
            check((stem, index), actual, run(ORACLE, 'http', data))
            check((stem, index, 'body'), actual.rsplit(b'\n', 1)[-1], expected)


def storage_vectors():
    from urllib.parse import urlsplit
    root = Path('test/external/gcs-v4')
    cases = json.loads((root / 'v4_signatures.json').read_text())['signingV4Tests']
    if len(cases) != 29:
        raise ValueError('incomplete signing vectors')
    observed = []
    for i, case in enumerate(cases):
        url = urlsplit(case['expectedUrl'])
        headers = {k.lower(): v for k, v in case.get('headers', {}).items()}
        headers['host'] = url.netloc
        query = url.query
        expiry = next(p for p in query.split('&') if p.startswith('X-Goog-Expires='))
        variants = [
            ('original', query, headers),
            ('reordered', '&'.join(reversed(query.split('&'))), headers),
            ('duplicate', query + '&' + expiry, headers),
            ('case', query.replace('X-Goog-Date=', 'x-goog-date='), headers),
            ('expires', query.replace(expiry, expiry + '0'), headers),
            ('host', query, dict(headers, host='other.invalid')),
            ('signed', query.replace('X-Goog-SignedHeaders=', 'X-Goog-SignedHeaders=extra%3B'), headers),
        ]
        if 'x-goog-content-sha256' in headers:
            variants.append(('digest', query, {**headers, 'x-goog-content-sha256': '0' * 64}))
        for label, raw, fields in variants:
            data = '\n'.join([case['method'], url.path, raw, *(k + ':' + v for k, v in fields.items())]).encode()
            verdict, rest = run(DRIVER, 'v4', data).split(b'\n', 1)
            sign, canonical = rest.split(b'\0')
            rust = run(ORACLE, 'v4', data)
            valid = label in ('original', 'reordered')
            check((i, label), verdict, b'valid' if valid else b'mismatch')
            if rust != verdict:
                observed.append([i, label, rust.decode(), verdict.decode()])
            if valid:
                # Vector 16 signs a truncated (63-digit) hash. RSA succeeds but no body can match.
                content = fields.get('x-testcasemetadata-payload-value', '')
                with_body = run(DRIVER, 'v4', data, content).split(b'\n', 1)[0]
                check((i, label, 'body'), with_body, b'mismatch' if i == 16 else b'valid')
                check((i, label, 'string'), sign == case['expectedStringToSign'].encode(), True)
                expected = case['expectedCanonicalRequest'].encode()
                if canonical != expected:
                    observed.append([i, label, 'canonical', hashlib.sha256(canonical).hexdigest()])
                check((i, label, 'digest'), hashlib.sha256(canonical).hexdigest().encode(), sign.splitlines()[-1])
    # Entries with `http1` belong to http1_framing.py.
    known = [k for k in json.loads(Path(__file__).with_name('http_sig_known_differences.json').read_text()) if 'difference' in k]
    if any(not entry['reason'].strip() for entry in known) or observed != [entry['difference'] for entry in known]:
        raise ValueError(f'Unexplained or stale V4 differences: {observed}')
    return len(known)


for file, expected_hash in {
    'verification/pict/http-chunk.tsv': '8d07391a1febab46dd661ff5947a4e9a537216172ce2455dcf1b02868da9ac92',
    'test/external/gcs-v4/v4_signatures.json': '5da2708039e2cf17173a031838e3448509d801ba4ce1577fde79970c072178fe',
    'test/external/gcs-v4/public.pem': '560a3e75fd97e9694527a5115d71559016b028e9db3a49068eb14e474cea7af6',
    'test/external/llhttp/sample.md': '6f63df3a320cf8d06020438a1faca5fe7e45fb3da6555581d94737589c5be379',
    'test/external/superstatic/10.0.0.json': '9cb431a596199b72eb5fe02ea934315eb6bb5f67a1bfcfe0f0e05bff5ad51828',
    'test/external/superstatic/i18n.spec.ts': '737a4efdbc8d15a4cc4f5accc87d9157e8399852a0d1edc3e210a03b70a268da',
    'verification/pict/http_form.tsv': '4fb2d46c11c227d96127f52ac6180c34f81e6ac7bb3e788ca86752961ee51cf6',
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

date_pins = json.loads(Path(__file__).with_name('hosting_date_known_differences.json').read_text())
pinned_dates = {pin['input'].encode(): pin for pin in date_pins}
if len(pinned_dates) != len(date_pins) or any(not pin['reason'].strip() for pin in date_pins):
    raise ValueError('Duplicate or unexplained Hosting date pin')
for date in (b'Sun, 06 Nov 1994 08:49:37 GMT', b'Thu, 01 Jan 1970 00:00:00 GMT',
             b'Sunday, 06-Nov-94 08:49:37 GMT', b'Sun Nov  6 08:49:37 1994',
             b'Sun Nov 06 08:49:37 1994', b'Tuesday, 01-Jan-69 00:00:00 GMT',
             b'Mon, 01 Jan 1601 00:00:00 GMT', b'Wed, 31 Dec 1969 23:59:59 GMT',
             b'Wed, 01 Jan 1969 00:00:00 GMT', b'Fri, 01 Jan 9999 00:00:00 GMT',
             b'Mon, 06 Nov 1994 08:49:37 GMT', b'Thu, 31 Feb 2000 00:00:00 GMT',
             b'Sun, 06 Nov 1994 08:49:37 GMT extra', b'invalid'):
    expected = run(ORACLE, 'date', date)
    pin = pinned_dates.pop(date, None)
    if pin:
        if expected != pin['reference'].encode() or pin['native'] == pin['reference']:
            raise ValueError(f'Stale Hosting date pin: {date}')
        expected = pin['native'].encode()
    for language in ('C', 'fr_FR.UTF-8'):
        check((language, date), run(DRIVER, 'date', date, language), expected)

if pinned_dates:
    raise ValueError(f'Unused Hosting date pins: {list(pinned_dates)}')
if checks != 127:
    raise ValueError(f'expected 127 original comparisons, got {checks}')

# Compare the exact error selected by the product parser, independently of multer.
def form_error_cases():
    with Path('verification/pict/http_form.tsv').open() as rows:
        for length, shape, eol in list(csv.reader(rows, delimiter='\t'))[1:]:
            boundary = 'b' * {'short': 1, 'max': 70, 'over': 71, 'absent': 1}[length]
            ct = 'multipart/form-data'
            if length != 'absent':
                ct += f'; boundary="{boundary}"'
            sep = '\r\n' if eol == 'crlf' else '\n'
            start = f'--{boundary}{sep}'
            close = f'--{boundary}--{sep}'
            named = start + f'Content-Disposition: form-data; name="field"{sep}{sep}text{sep}'
            unnamed = start + f'Content-Disposition: form-data{sep}{sep}text{sep}'
            body = {'complete': named + close, 'empty': '', 'unclosed': named,
                    'no_parts': close, 'unnamed': unnamed + close,
                    'unnamed_second': named + unnamed + close}[shape]
            yield (length, shape, eol), ct, body.encode()


for args in [('form-error',), ('unknown', 'multipart/form-data')]:
    if subprocess.run([DRIVER, *args], input=b'', capture_output=True).returncode != 2:
        raise ValueError(f'expected usage error: {args}')

for label, ct, data in form_error_cases():
    expected = run(ORACLE, 'form-error', data, ct)
    success = label[0] in ('short', 'max') and label[1] == 'complete'
    if bool(expected) == success:
        raise ValueError(f'unexpected reference result: {label}')
    check(label, run(DRIVER, 'form-error', data, ct), (b'ok:' if success else b'refused:') + expected)


def ordinary_requests():
    rng = random.Random(20261215)
    with Path('verification/pict/http_sig.tsv').open() as rows:
        for method, target, framing in list(csv.reader(rows, delimiter='\t'))[1:]:
            for i in range(320):
                tag = f'{rng.getrandbits(64):016x}'
                head = f'{method} {target} HTTP/1.1\r\nHost: localhost\r\nX-Tag: {tag}\r\n'
                if framing == 'empty':
                    yield (head + '\r\n').encode()
                    continue
                sizes = (0, 1, 15, 16, 255, 256, 4095, 4096)
                size = sizes[i] if i < len(sizes) else rng.randrange(4097)
                payload = rng.randbytes(size).hex()[:size]
                if framing == 'fixed':
                    yield (head + f'Content-Length: {size}\r\n\r\n' + payload).encode()
                    continue
                chunks = []
                while payload:
                    width = rng.randint(1, len(payload))
                    chunks.append(f'{width:x}\r\n{payload[:width]}\r\n')
                    payload = payload[width:]
                yield (head + 'Transfer-Encoding: chunked\r\n\r\n' + ''.join(chunks) + '0\r\n\r\n').encode()


for index, data in enumerate(ordinary_requests()):
    check(('ordinary', index), run(DRIVER, 'http', data), run(ORACLE, 'http', data))

if checks != 127 + 25 + 3520:
    raise ValueError(f'incomplete comparisons: {checks}')
llhttp_messages()
chunk_examples()
known_count = storage_vectors() + len(date_pins)
if checks != 3672 + 14 + 16 + 204 + 116 + 58:
    raise ValueError(f'incomplete V4 comparisons: {checks}')
print(f'known differences: {known_count}')
print(f'{checks} checks, {failures} failures')
raise SystemExit(bool(failures))
