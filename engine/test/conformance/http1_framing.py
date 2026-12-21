"""Compare HTTP/1.1 request framing and refusals: the product parser, hyper, llhttp and an RFC 9112 model.

Each input is one byte string sent on a fresh connection. Four judges see it:

- the C parser (`build/conformance/http1_framing_driver`, Storage's options: chunked bodies taken);
- fireemu's Rust stack: hyper 1.11.0 (`http1::Builder::new()`, which parses heads with httparse 1.10.1) serving
  the bytes, followed by fireemu's own Host guard (`tools/http-sig-oracle`, mode `http1-batch`);
- llhttp 9.3.0's strict-mode expectation, for the inputs taken from its request corpus;
- `Rfc9112`, below: the requirements of RFC 9112 and RFC 9110 sections 5.5, 5.6 and 8.6. It names the verdicts
  the RFC allows (`accept`, `refuse`, `incomplete`) and, when it allows acceptance, the framing a recipient must
  then see: method, target, version, field lines, decoded content and where the message ends.

The C parser must stay inside what the RFC allows and, when it accepts, agree with the model's framing.
Where it and the Rust stack or llhttp still differ, the difference must be pinned in
http_sig_known_differences.json under the RFC rule that permits or requires it.
"""
import hashlib
import itertools
import ipaddress
import json
import os
import random
import re
import struct
import subprocess
import sys
from collections import Counter
from pathlib import Path

DRIVER = 'build/conformance/http1_framing_driver'
ORACLE = os.environ.get('FEMU_HTTP_SIG_ORACLE', 'build/http-sig/debug/http-sig-oracle')
KNOWN = Path(__file__).with_name('http_sig_known_differences.json')
MAX_BODY = 16 * 1024 * 1024  # The driver's body limit.
SENTINEL = b'GET /__end HTTP/1.1\r\nHost: localhost\r\n\r\n'

ALPHA = set(b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz')
DIGIT = set(b'0123456789')
HEXDIG = DIGIT | set(b'ABCDEFabcdef')
TCHAR = ALPHA | DIGIT | set(b"!#$%&'*+-.^_`|~")
UNRESERVED = ALPHA | DIGIT | set(b'-._~')
SUB_DELIMS = set(b"!$&'()*+,;=")
PCHAR = UNRESERVED | SUB_DELIMS | set(b':@')
OWS = b' \t'


class Need(Exception):
    """The input ended before the message did."""


class Bad(Exception):
    """The RFC requires the message to be refused."""


class Unmodeled(Exception):
    """The RFC lets the recipient choose and the model does not follow the lenient branch."""


def pct_ok(s, allowed):
    i = 0
    while i < len(s):
        if s[i] == 0x25:
            if i + 2 >= len(s) + 0 or not (s[i + 1] in HEXDIG and s[i + 2] in HEXDIG):
                return False
            i += 3
        elif s[i] in allowed:
            i += 1
        else:
            return False
    return True


def ipv6_ok(text):
    """RFC 3986 section 3.2.2 IPv6address, by Python's own parser (no zone, no leading zero in a dec-octet)."""
    if not re.fullmatch(rb'[0-9A-Fa-f:.]+', text):
        return False
    try:
        ipaddress.IPv6Address(text.decode('ascii'))
    except ValueError:
        return False
    return True


def host_ok(value):
    """RFC 9110 section 7.2: uri-host [ ":" port ]."""
    if value.startswith(b'['):
        end = value.find(b']')
        if end < 0 or not (ipv6_ok(value[1:end]) or
                           re.fullmatch(rb'[vV][0-9A-Fa-f]+\.[!$&\'()*+,;=:A-Za-z0-9._~-]+', value[1:end])):
            return False
        rest = value[end + 1:]
    else:
        colon = value.find(b':')
        name, rest = (value, b'') if colon < 0 else (value[:colon], value[colon:])
        if not pct_ok(name, UNRESERVED | SUB_DELIMS):
            return False
    return rest == b'' or (rest[0] == 0x3A and all(c in DIGIT for c in rest[1:]))


def authority_ok(value):
    """The authority of an http or https URI: uri-host [ ":" port ] with a non-empty host (RFC 9110 section 4.2.1: a
    recipient MUST reject an empty host identifier as invalid). Userinfo is judged on its own."""
    if not host_ok(value):
        return False
    return bool(value[:value.find(b']') + 1] if value.startswith(b'[') else value.split(b':', 1)[0])


def host_policy_admits(value):
    """Independent model of the wildcard Host policy (`*`, matching host_guard.rs parse_authority):
    admits IPv4, bracketed IPv6, or ASCII DNS labels (A-Za-z0-9-_ with optional single trailing dot, <= 253 bytes),
    each with an optional non-empty ASCII-digit port in 0..65535."""
    try:
        raw = value.decode('ascii')
    except UnicodeDecodeError:
        return False

    def port_ok(port):
        return bool(port) and port.isdigit() and int(port) <= 65535

    if raw.startswith('['):
        end = raw.find(']')
        if end < 0:
            return False
        addr, suffix = raw[1:end], raw[end + 1:]
        if '%' in addr:  # Rust's Ipv6Addr::from_str has no zone IDs; Python 3.9+ accepts them
            return False
        try:
            ipaddress.IPv6Address(addr)
        except ValueError:
            return False
        return suffix == '' or (suffix.startswith(':') and port_ok(suffix[1:]))
    if ':' in raw:
        host, port = raw.split(':', 1)
        if not port_ok(port):
            return False
    else:
        host = raw
    try:
        ipaddress.IPv4Address(host)
        return True
    except ValueError:
        pass
    name = host[:-1] if host.endswith('.') else host
    if not name or len(name) > 253:
        return False
    labels = name.split('.')
    return all(label and all(c.isascii() and (c.isalnum() or c in '-_') for c in label) for label in labels)


def split_quoted_list(value):
    """Split an RFC 9110 #list on commas outside quoted-strings; return None on malformed quoted-string."""
    parts = []
    start = 0
    i = 0
    while i < len(value):
        c = value[i]
        if c == 0x22:
            end = quoted_end(value, i)
            if end is None:
                return None
            i = end
        elif c == 0x2C:
            parts.append(value[start:i])
            start = i + 1
            i += 1
        else:
            i += 1
    parts.append(value[start:])
    return parts


def quoted_end(s, i):
    """Index after the RFC 9110 quoted-string starting at s[i], or None."""
    i += 1
    while i < len(s):
        c = s[i]
        if c == 0x22:
            return i + 1
        if c == 0x5C:
            if i + 1 >= len(s) or not (s[i + 1] in (9, 0x20) or 0x21 <= s[i + 1] <= 0x7E or s[i + 1] >= 0x80):
                return None
            i += 2
        elif c in (9, 0x20, 0x21) or 0x23 <= c <= 0x5B or 0x5D <= c <= 0x7E or c >= 0x80:
            i += 1
        else:
            return None
    return None


def skip_ows(s, i):
    while i < len(s) and s[i] in OWS:
        i += 1
    return i


def token_end(s, i):
    while i < len(s) and s[i] in TCHAR:
        i += 1
    return i


def chunk_ext_ok(s):
    """RFC 9112 section 7.1.1: *( BWS ";" BWS chunk-ext-name [ BWS "=" BWS chunk-ext-val ] )."""
    i = 0
    while i < len(s):
        i = skip_ows(s, i)
        if i >= len(s) or s[i] != 0x3B:
            return False
        i = skip_ows(s, i + 1)
        j = token_end(s, i)
        if j == i:
            return False
        k = skip_ows(s, j)
        if k < len(s) and s[k] == 0x3D:
            i = skip_ows(s, k + 1)
            if i < len(s) and s[i] == 0x22:
                end = quoted_end(s, i)
                if end is None:
                    return False
                i = end
            else:
                j = token_end(s, i)
                if j == i:
                    return False
                i = j
        elif k == len(s) and k > j:
            return False  # Whitespace only comes before ";" or "=".
        else:
            i = j
    return True


def coding_ok(s):
    """RFC 9112 section 7: transfer-coding = token *( OWS ";" OWS transfer-parameter )."""
    i = token_end(s, 0)
    if i == 0:
        return False
    while i < len(s):
        i = skip_ows(s, i)
        if i >= len(s) or s[i] != 0x3B:
            return False
        i = skip_ows(s, i + 1)
        j = token_end(s, i)
        if j == i or j >= len(s) or s[j] != 0x3D:
            return False
        if j + 1 < len(s) and s[j + 1] == 0x22:
            end = quoted_end(s, j + 1)
            if end is None:
                return False
            i = end
        else:
            i = token_end(s, j + 1)
            if i == j + 1:
                return False
    return True


class Rfc9112:
    """What RFC 9112 lets a server do with one received byte string.

    `rules` lists the RFC rules the input touched, in order. `allowed` is the set of verdicts the RFC permits;
    `framing` is what an accepting recipient must see, or None when acceptance is not modeled."""

    # Sizes below which a recipient is expected to cope; above them a limit may refuse (RFC 9112 section 3,
    # 8000 octets for a request line, applied here to the whole head and to each chunk line and trailer section).
    HEAD_LIMIT = 8000
    FIELD_LIMIT = 64
    CHUNK_LINE_LIMIT = 128

    def __init__(self, data):
        self.b = data
        self.rules = []
        self.lenient = False
        self.framing = None
        self.section = None  # Where the field section being read (head or trailers) starts.
        self.persist = set()  # Whether the connection may persist after an accepted message (section 9.3).
        self.unmodeled = None  # The rule the model leaves open (Unmodeled), if any.
        try:
            self.framing = self.parse()
            self.allowed = {'accept'}
        except Need:
            self.allowed = {'incomplete'}
            if self.head_open():
                self.rules.append('head-open')
        except Bad as bad:
            self.rules.append(str(bad))
            self.allowed = {'refuse'}
            if self.head_open():
                # A parser may wait for the end of the head before judging it.
                self.rules.append('head-open')
                self.allowed.add('incomplete')
            elif self.section is not None and self.section_open():
                # Or for the end of the trailer section.
                self.rules.append('section-open')
                self.allowed.add('incomplete')
            self.lenient = False
        except Unmodeled as rule:
            self.unmodeled = str(rule)
            self.rules.append(str(rule))
            if self.head_open():
                self.rules.append('head-open')
            self.allowed = {'accept', 'refuse', 'incomplete'}
        if self.lenient:
            self.allowed.add('refuse')

    # The statuses the RFCs name for refusing on a rule; any other rule that permits refusal is answered 400.
    # RFC 9112 section 6.1 (501 for an unknown transfer coding), RFC 6585 section 5 (431), RFC 9110 sections 15.5.14
    # (413 for a body past the limit; a length past what the recipient can represent at all, 2**64 - 1 here, may also be
    # a 400, RFC 9110 section 8.6 and RFC 9112 section 7.1),
    # 15.5.15 (414), 15.6.6 (505 for the major version) and 9.3.6 (CONNECT: 405 or 501 from a non-proxy).
    STATUS = {'te-unknown-coding': {501}, 'limit-head': {414, 431}, 'limit-fields': {431}, 'limit-body': {413},
              'length-overflow': {400, 413},
              'version-major': {400, 505}, 'version-minor': {400, 505}, 'authority-form': {400, 405, 501}}
    # Rules that record where the input stands, not a reason to refuse it.
    STATE_RULES = {'head-open', 'section-open', 'line-open', 'absolute-form', 'list-empty-element'}

    def head_acceptable(self):
        """Whether the RFC lets a server take the head alone, whatever follows it: a refusal by the Host policy then
        answers before any of the body is judged. A head the model leaves open (Unmodeled) is not acceptable: the RFC
        lets the server refuse it on its own rule, and a Host policy 403 must not stand in for that rule's status. The
        body limit is the exception, since it is judged on the body the head announces."""
        end = re.search(rb'\r?\n\r?\n', self.b.lstrip(b'\r\n'))
        if end is None:
            return False
        offset = len(self.b) - len(self.b.lstrip(b'\r\n'))
        head = Rfc9112(self.b[:offset + end.end()])
        return bool(head.allowed & {'accept', 'incomplete'}) and head.unmodeled in (None, 'limit-body')

    def statuses(self):
        """The statuses a refusal of this input may carry: the union over the rules that permit or require it."""
        out = set()
        for rule in self.rules:
            if rule not in self.STATE_RULES:
                out |= self.STATUS.get(rule, {400})
        return out

    def may(self, rule):
        """A rule that permits refusal; the model goes on as a lenient recipient would."""
        self.rules.append(rule)
        self.lenient = True

    def head_open(self):
        """Whether the head has not ended yet: a parser may wait for it before judging any of it."""
        b = self.b.lstrip(b'\r\n')
        return re.search(rb'\r?\n\r?\n', b) is None

    def section_open(self):
        # A recipient that does not take a bare LF as a line end (section 2.2) sees the section end only at CRLF CRLF.
        return re.search(rb'(^|\r\n)\r\n', self.b[self.section:]) is None

    def line(self, pos, limit=None):
        end = self.b.find(b'\n', pos)
        if end < 0:
            if limit is not None and len(self.b) - pos > limit:
                raise Unmodeled('limit-line')
            if b'\r' in self.b[pos:-1]:
                self.may('bare-cr')  # Visible already, before the line ends.
            self.rules.append('line-open')
            raise Need
        content = self.b[pos:end]
        if content.endswith(b'\r'):
            content = content[:-1]
        else:
            self.may('bare-lf')
        if b'\r' in content:
            self.may('bare-cr')
            content = content.replace(b'\r', b' ')
        return content, end + 1

    def fields(self, pos, after_start):
        fields = []
        start = self.section = pos
        while True:
            content, pos = self.line(pos)
            if pos - start > self.HEAD_LIMIT:
                self.may('limit-head')
            if content == b'':
                return fields, pos
            if content[0] in OWS:
                if after_start and not fields:
                    self.may('whitespace-after-start-line')
                    continue
                self.may('obs-fold')
                raise Unmodeled('obs-fold')
            colon = content.find(b':')
            if colon < 0:
                raise Bad('field-no-colon')
            name = content[:colon]
            if name and name[-1] in OWS:
                raise Bad('field-space-before-colon')
            if not name or any(c not in TCHAR for c in name):
                raise Bad('field-name')
            value = content[colon + 1:].strip(OWS)
            if 0 in value:
                self.may('field-nul')
                value = value.replace(b'\0', b' ')
            if any((c < 0x20 and c != 9) or c == 0x7F for c in value):
                self.may('field-ctl')
            fields.append((name, value))
            if len(fields) > self.FIELD_LIMIT:
                self.may('limit-fields')

    def target(self, method, target):
        if b'#' in target:
            raise Bad('target-fragment')
        if target == b'*':
            if method != b'OPTIONS':
                raise Unmodeled('asterisk-form-method')
            return target
        if target.startswith(b'/'):
            path, _, query = target.partition(b'?')
            if not pct_ok(path, PCHAR | {0x2F}) or not pct_ok(query, PCHAR | {0x2F, 0x3F}):
                # Section 3.2: SHOULD answer 400 (or redirect); a lenient recipient goes on with the bytes as sent.
                self.may('target-chars')
            return target
        m = re.fullmatch(rb'([A-Za-z][A-Za-z0-9+.-]*)://([^/?#]*)([^?#]*)(\?[^#]*)?', target)
        if m:
            self.rules.append('absolute-form')
            self.authority = m.group(2)
            if m.group(1).lower() not in (b'http', b'https'):
                raise Unmodeled('absolute-form-scheme')
            if b'@' in m.group(2):
                # RFC 9110 section 4.2.4: a recipient SHOULD treat userinfo as an error.
                raise Unmodeled('absolute-form-userinfo')
            path, query = m.group(3), (m.group(4) or b'')
            if (not authority_ok(m.group(2)) or not pct_ok(path, PCHAR | {0x2F})
                    or not pct_ok(query[1:], PCHAR | {0x2F, 0x3F})):
                raise Unmodeled('target-chars')
            return (path or b'/') + query
        if method == b'CONNECT':
            raise Unmodeled('authority-form')
        raise Unmodeled('target-form')

    def parse(self):
        b = self.b
        pos = 0
        while pos < len(b) and b[pos] in (0x0D, 0x0A):
            if b.startswith(b'\r\n', pos):
                pos += 2
            elif b[pos] == 0x0A:
                self.may('bare-lf')
                pos += 1
            elif pos + 1 == len(b):
                raise Need
            else:
                break
            self.may('leading-empty-line')
        if pos >= len(b):
            raise Need
        first = pos
        line, pos = self.line(pos)
        if pos - first > self.HEAD_LIMIT:
            self.may('limit-head')
        words = line.split(b' ')
        if len(words) != 3 or not all(words):
            words = re.split(rb'[ \t\x0b\x0c]+', line.strip(b' \t\x0b\x0c'))
            if len(words) != 3:
                raise Bad('request-line')
            self.may('request-line-whitespace')
        method, raw_target, version = words
        if any(c not in TCHAR for c in method):
            raise Bad('method')
        m = re.fullmatch(rb'HTTP/([0-9])\.([0-9])', version)
        if not m:
            raise Bad('version-syntax')
        if m.group(1) != b'1':
            raise Bad('version-major')
        minor = int(m.group(2))
        if minor > 1:
            self.may('version-minor')
            minor = 1
        self.authority = None
        target = self.target(method, raw_target)
        fields, pos = self.fields(pos, True)
        if pos - first > self.HEAD_LIMIT:
            self.may('limit-head')

        def named(name):
            return [v for n, v in fields if n.lower() == name]

        hosts = named(b'host')
        if len(hosts) > 1:
            raise Bad('host-multiple')
        if minor == 1 and not hosts:
            raise Bad('host-missing')
        if hosts and not host_ok(hosts[0]):
            raise Bad('host-invalid')
        codings_fields, lengths = named(b'transfer-encoding'), named(b'content-length')
        if codings_fields:
            if minor == 0:
                self.may('te-http10')
            if lengths:
                self.may('te-and-cl')
            codings = []
            for value in codings_fields:
                raw_elements = split_quoted_list(value)
                if raw_elements is None:
                    raise Bad('te-syntax')
                elements = [e.strip(OWS) for e in raw_elements]
                if any(not e for e in elements):
                    self.rules.append('list-empty-element')
                codings.extend(e for e in elements if e)
            if not all(coding_ok(c) for c in codings):
                raise Bad('te-syntax')
            if not codings or codings[-1].lower() != b'chunked':
                raise Bad('te-not-chunked-final')
            if any(c.lower() == b'chunked' for c in codings[:-1]):
                raise Unmodeled('te-chunked-twice')
            if len(codings) > 1:
                raise Unmodeled('te-unknown-coding')
            body, pos = self.chunked(pos)
        elif lengths:
            values = []
            for value in lengths:
                for element in value.split(b','):
                    element = element.strip(OWS)
                    if not element or any(c not in DIGIT for c in element):
                        raise Bad('cl-invalid')
                    values.append(int(element))
            if len(set(values)) > 1:
                raise Bad('cl-conflict')
            if len(lengths) > 1:
                self.may('cl-duplicate')
            elif len(values) > 1:
                self.may('cl-list')
            if values[0] > (1 << 64) - 1:
                raise Unmodeled('length-overflow')
            if values[0] > MAX_BODY:
                raise Unmodeled('limit-body')
            if len(b) - pos < values[0]:
                raise Need
            body = b[pos:pos + values[0]]
            pos += values[0]
        else:
            body = b''
        # Section 9.3: HTTP/1.1 persists unless `close` is a connection option; HTTP/1.0 persists only when the client
        # sent `keep-alive` and the server chooses to honor it.
        options = {t.strip(OWS).lower() for v in named(b'connection') for t in v.split(b',')}
        self.persist = ({False} if b'close' in options else {True} if minor == 1
                        else {True, False} if b'keep-alive' in options else {False})
        return dict(method=method, target=target, minor=minor, fields=routed(fields, self.authority), body=body,
                    consumed=pos)

    def chunked(self, pos):
        b = self.b
        body = b''
        while True:
            line, pos = self.line(pos, self.CHUNK_LINE_LIMIT)
            if len(line) > self.CHUNK_LINE_LIMIT:
                self.may('limit-chunk-line')
            m = re.match(rb'[0-9A-Fa-f]+', line)
            if not m:
                raise Bad('chunk-size')
            if not chunk_ext_ok(line[m.end():]):
                raise Bad('chunk-ext')
            size = int(m.group(), 16)
            if size == 0:
                break
            if size > (1 << 64) - 1:
                raise Unmodeled('length-overflow')
            if len(body) + size > MAX_BODY:
                raise Unmodeled('limit-body')
            if len(b) - pos < size:
                raise Need
            body += b[pos:pos + size]
            pos += size
            if b.startswith(b'\r\n', pos):
                pos += 2
            elif b.startswith(b'\n', pos):
                self.may('bare-lf')
                pos += 1
            elif len(b) - pos < 2 and b[pos:] in (b'', b'\r'):
                raise Need
            else:
                raise Bad('chunk-data-end')
        trailer_start = pos
        _, pos = self.fields(pos, False)
        if pos - trailer_start > self.HEAD_LIMIT:
            self.may('limit-head')
        return body, pos


# --- Running the judges ---

def batch(cmd, cases):
    data = b''.join(struct.pack('>I', len(c)) + c for c in cases)
    out = subprocess.run(cmd, input=data, capture_output=True, check=True).stdout.decode().splitlines()
    if len(out) != len(cases):
        raise ValueError(f'{cmd[0]}: {len(out)} results for {len(cases)} inputs')
    return [json.loads(line) for line in out]


def rust_verdict(r):
    """fireemu's Host guard answers before any body is read."""
    if 'host' in r and not r['host']:
        return 'host'
    return r['verdict']


def refusal(verdict):
    """A Host guard refusal is a refusal: the comparison is about framing, not about which refusal answers."""
    return 'refuse' if verdict == 'host' else verdict


def grouped(fields):
    """Field lines as hyper's HeaderMap holds them: lowercase names, grouped by first appearance."""
    order, values = [], {}
    for name, value in fields:
        key = name.lower()
        if key not in values:
            order.append(key)
            values[key] = []
        values[key].append(value)
    return [(k, v) for k in order for v in values[k]]


def c_framing(c):
    return dict(method=c['method'].encode(), target=c['target'].encode(), minor=c['minor'],
                fields=[(n.encode(), bytes.fromhex(v)) for n, v in c['headers']],
                body=bytes.fromhex(c['body']), consumed=c['consumed'])


def routed(fields, authority):
    """RFC 9112 section 3.2.2: the authority of an absolute-form target replaces Host, which HTTP/1.0 may omit."""
    if authority is None:
        return fields
    if not any(n.lower() == b'host' for n, v in fields):
        return fields + [(b'host', authority)]
    return [(n, authority if n.lower() == b'host' else v) for n, v in fields]


def rust_framing(r):
    target, authority = r['target'], None
    m = re.fullmatch(r'[A-Za-z][A-Za-z0-9+.-]*://([^/?]*)(.*)', target)
    if m:
        authority, target = m.group(1).encode(), m.group(2) or '/'
    return dict(method=r['method'].encode(), target=target.encode(), minor=1 if r['version'] == 'HTTP/1.1' else 0,
                fields=routed([(n.encode(), bytes.fromhex(v)) for n, v in r['headers']], authority),
                body=bytes.fromhex(r['body']))


def same_framing(a, b, *, consumed=True):
    keys = ['method', 'target', 'minor', 'body'] + (['consumed'] if consumed else [])
    return all(a[k] == b[k] for k in keys) and grouped(a['fields']) == grouped(b['fields'])


# --- Inputs ---

LLHTTP_DIGEST = 'cf6c4305994e1b02f558ada2ed9e26d16804ccd0a547cbd18b42e3053348d1d3'


def llhttp_decode(value):
    """llhttp test/md-test.ts: how a Markdown `http` block becomes the parser's input."""
    value = re.sub(r'\\(\r\n|\r|\n)', '', value)
    value = re.sub(r'\r\n|\r|\n', '\r\n', value)
    value = value.replace('\\r', '\r').replace('\\n', '\n').replace('\\t', '\t').replace('\\f', '\f')
    value = re.sub(r'\\x([0-9a-fA-F]+)', lambda m: chr(int(m.group(1), 16)), value)
    value = re.sub(r'\\([0-7]{1,3})', lambda m: chr(int(m.group(1), 8)), value)
    # `\xff` is one byte (sample.md: 255 ASCII in header value); other characters are sent as UTF-8.
    return b''.join(ch.encode('latin-1') if ord(ch) < 256 else ch.encode() for ch in value)


def llhttp_unescape(text):
    out = bytearray()
    i = 0
    while i < len(text):
        if text[i] == '\\' and i + 1 < len(text):
            nxt = text[i + 1]
            if nxt == 'x':
                out.append(int(text[i + 2:i + 4], 16))
                i += 4
                continue
            out.extend({'r': b'\r', 'n': b'\n', 't': b'\t', 'f': b'\f'}.get(nxt, nxt.encode('latin-1')))
            i += 2
            continue
        out.extend(text[i].encode('latin-1'))
        i += 1
    return bytes(out)


def llhttp_cases():
    """Strict request tests: type `request`, without pause or skipBody hooks, which change the callbacks only."""
    root = Path('test/external/llhttp/9.3.0')
    digest = hashlib.sha256()
    for path in sorted(root.rglob('*.md')):
        digest.update(path.relative_to(root).as_posix().encode() + b'\0' + path.read_bytes())
    if digest.hexdigest() != LLHTTP_DIGEST:
        raise ValueError('llhttp corpus changed')
    cases, skipped = [], Counter()
    for path in sorted((root / 'request').glob('*.md')):
        text = path.read_text()
        tests = []
        for m in re.finditer(r'<!-- meta=(\{.*?\}) -->', text):
            title = re.findall(r'^#+ (.*)$', text[:m.start()], re.M)[-1]
            raw = re.compile(r'```http\n(.*?)\n```', re.S).search(text, m.end())
            log = re.compile(r'```log\n(.*?)```', re.S).search(text, raw.end())
            tests.append((title, m.group(1), raw.group(1), log.group(1)))
        if len(tests) != text.count('```http'):
            raise ValueError(f'llhttp: unpaired blocks in {path.name}')
        for title, meta, raw, log in tests:
            meta = json.loads(meta)
            if meta['type'] != 'request' or 'pause' in meta or meta.get('skipBody'):
                skipped[meta['type'] if meta['type'] != 'request' else 'request+hook'] += 1
                continue
            data = llhttp_decode(raw)
            lines = log.splitlines()
            done = next((i for i, l in enumerate(lines) if l.endswith('message complete')), None)
            error = next((i for i, l in enumerate(lines) if ' error code=' in l), None)
            head = next((l for l in lines if ' headers complete ' in l), None)
            if head is not None:
                # Check the decoding against llhttp's own offsets.
                offset = int(re.match(r'off=(\d+)', head).group(1))
                if not re.search(rb'\n\r?\n$', data[:offset]) and not data[:offset].endswith(b'\n'):
                    raise ValueError(f'llhttp decoding: {path.name}: {title}')
            if done is not None and (error is None or done < error):
                verdict = 'accept'
                body = b''.join(llhttp_unescape(m) for l in lines[:done]
                                for m in re.findall(r'span\[body\]="(.*)"$', l))
            elif error is not None:
                verdict, body = 'refuse', None
            else:
                verdict, body = 'incomplete', None
            reason = re.search(r'reason="(.*)"', lines[error]).group(1) if error is not None else ''
            cases.append(dict(name=f'llhttp:{path.stem}:{title}', data=with_host(data), llhttp=verdict,
                              llhttp_body=body, llhttp_reason=reason))
    return cases, skipped


def with_host(data):
    """The product requires Host on HTTP/1.1 (RFC 9112 section 3.2); llhttp does not, so add one at the end of the
    head when there is none."""
    end = data.find(b'\r\n\r\n')
    head = data[:end] if end >= 0 else data
    if end < 0 or re.search(rb'\nhost:', head, re.I):
        return data
    return data[:end + 2] + b'Host: localhost\r\n' + data[end + 2:]


def request(head_fields=b'', body=b'', line=b'POST /p?q=1 HTTP/1.1', host=b'Host: localhost\r\n'):
    return line + b'\r\n' + host + head_fields + b'\r\n' + body


CHUNKED = b'Transfer-Encoding: chunked\r\n'


def named_cases():
    """Hand-written framing and field-line cases, RFC 9112 sections 2 to 7."""
    c = {}
    c['get'] = request(line=b'GET / HTTP/1.1')
    c['http10-no-host'] = b'GET / HTTP/1.0\r\n\r\n'
    c['host-missing'] = b'GET / HTTP/1.1\r\n\r\n'
    c['host-case'] = request(b'hOsT: localhost\r\n')
    c['host-twice-http10'] = request(b'Host: localhost\r\n', line=b'GET / HTTP/1.0')
    c['absolute-empty-query'] = request(line=b'GET https://localhost? HTTP/1.1')
    c['absolute-fragment'] = request(line=b'GET https://localhost/a#b HTTP/1.1')
    c['query-fragment'] = request(line=b'GET /a?b#c HTTP/1.1')
    c['escaped-fragment'] = request(line=b'GET /a%23b HTTP/1.1')
    c['te-custom'] = request(b'Transfer-Encoding: zstd, chunked\r\n', b'0\r\n\r\n')
    c['host-twice'] = request(b'Host: localhost\r\n')
    c['host-empty'] = request(host=b'Host:\r\n')
    c['host-port'] = request(host=b'Host: localhost:8080\r\n')
    c['host-bad-port'] = request(host=b'Host: localhost:80a\r\n')
    c['host-space'] = request(host=b'Host: local host\r\n')
    # The boundary between a malformed Host value (400) and a well-formed one the Host policy judges (RFC 9112 section
    # 3.2, RFC 3986 section 3.2.2): each pair differs in one byte or one group.
    for name, value in {
        'host-ipv6-seven': b'[1:2:3:4:5:6:7::]', 'host-ipv6-eight': b'[1::2:3:4:5:6:7:8]',
        'host-ipv4-mapped': b'[::ffff:127.0.0.1]', 'host-ipv4-mapped-zero': b'[::ffff:127.0.0.01]',
        'host-ipvfuture': b'[v1.x:y]', 'host-ipvfuture-no-version': b'[v.x]', 'host-ipv6-hex': b'[::g]',
        'host-ipv6-open': b'[::1', 'host-ipv6-trailing': b'[::1]x', 'host-ipv6-port': b'[::1]:80',
        'host-ipv6-bad-port': b'[::1]:8a', 'host-port-empty': b'localhost:', 'host-port-range': b'localhost:99999',
        'host-two-ports': b'localhost:80:1', 'host-pct': b'local%20host', 'host-pct-short': b'local%2',
        'host-pct-bad': b'local%2g', 'host-sub-delims': b"a_b~c!$&'()*+,;=", 'host-dquote': b'a"b',
        'host-slash': b'a/b', 'host-userinfo': b'user@localhost', 'host-utf8': 'b\u00fccher.de'.encode(),
        'host-a-label': b'xn--bcher-kva.de',
    }.items():
        c[name] = request(host=b'Host: ' + value + b'\r\n')
    # The same boundary for the authority of an absolute-form target, which must also be non-empty for http(s).
    for name, target in {
        'absolute-disallowed': b'http://example.com/', 'absolute-bad-port': b'http://localhost:80a/',
        'absolute-empty-port': b'http://localhost:/', 'absolute-open-bracket': b'http://[::1/',
        'absolute-ipv6': b'http://[::1]:80/', 'absolute-ipvfuture': b'http://[v1.x]/',
        'absolute-pct-bad': b'http://local%2g/', 'absolute-empty-authority': b'http:///',
        'absolute-empty-authority-query': b'https://?x', 'absolute-port-only': b'http://:80/',
    }.items():
        c[name] = request(line=b'GET ' + target + b' HTTP/1.1')
        c[name + '-http10'] = request(line=b'GET ' + target + b' HTTP/1.0', host=b'')
    # Request line, section 3.
    for name, line in {
        'line-double-space': b'GET  / HTTP/1.1', 'line-tab': b'GET\t/ HTTP/1.1', 'line-trailing-space': b'GET / HTTP/1.1 ',
        'line-leading-space': b' GET / HTTP/1.1', 'line-lower-version': b'GET / http/1.1', 'line-http12': b'GET / HTTP/1.2',
        'line-http20': b'GET / HTTP/2.0', 'line-http09': b'GET /', 'line-version-digits': b'GET / HTTP/01.1',
        'line-method-bad': b'G(T / HTTP/1.1', 'line-method-lower': b'get / HTTP/1.1', 'line-no-target': b'GET HTTP/1.1',
        'target-absolute': b'GET http://localhost/a?b HTTP/1.1', 'target-absolute-nopath': b'GET http://localhost HTTP/1.1',
        'target-absolute-upper': b'GET HTTP://localhost/x HTTP/1.1', 'target-absolute-ftp': b'GET ftp://localhost/x HTTP/1.1',
        'target-absolute-query-only': b'GET http://localhost?x HTTP/1.1',
        'target-asterisk': b'OPTIONS * HTTP/1.1', 'target-asterisk-get': b'GET * HTTP/1.1',
        'target-authority': b'CONNECT localhost:443 HTTP/1.1', 'target-relative': b'GET a/b HTTP/1.1',
        'target-fragment': b'GET /a#b HTTP/1.1', 'target-quote': b'GET /a"b HTTP/1.1', 'target-brace': b'GET /a{b} HTTP/1.1',
        'target-pipe': b'GET /a|b HTTP/1.1', 'target-backslash': b'GET /a\\b HTTP/1.1', 'target-caret': b'GET /a^b HTTP/1.1',
        'target-backtick': b'GET /a`b HTTP/1.1', 'target-lt': b'GET /a<b HTTP/1.1', 'target-utf8': 'GET /é HTTP/1.1'.encode(),
        'target-high': b'GET /a\xff HTTP/1.1', 'target-bad-pct': b'GET /a%zz HTTP/1.1', 'target-pct': b'GET /a%2Fb HTTP/1.1',
        'target-del': b'GET /a\x7fb HTTP/1.1', 'target-nul': b'GET /a\x00b HTTP/1.1', 'target-query-qmark': b'GET /a?b?c HTTP/1.1',
    }.items():
        c[name] = request(line=line)
    # Line endings, section 2.2.
    c['leading-crlf'] = b'\r\n' + request(line=b'GET / HTTP/1.1')
    c['leading-crlf-twice'] = b'\r\n\r\n' + request(line=b'GET / HTTP/1.1')
    c['leading-lf'] = b'\n' + request(line=b'GET / HTTP/1.1')
    c['bare-lf-all'] = b'GET / HTTP/1.1\nHost: localhost\n\n'
    c['bare-lf-line'] = b'GET / HTTP/1.1\nHost: localhost\r\n\r\n'
    c['bare-lf-field'] = b'GET / HTTP/1.1\r\nHost: localhost\nX: 1\r\n\r\n'
    c['bare-lf-end'] = b'GET / HTTP/1.1\r\nHost: localhost\r\n\n'
    c['bare-lf-end-incomplete'] = b'GET / HTTP/1.1\r\nHost: localhost\n'
    c['bare-cr-line'] = b'GET / HTTP/1.1\rX\r\nHost: localhost\r\n\r\n'
    c['bare-cr-value'] = request(b'X: a\rb\r\n')
    c['bare-cr-end'] = request(b'X: a\r\r\n')
    c['cr-cr-lf'] = b'GET / HTTP/1.1\r\r\nHost: localhost\r\n\r\n'
    # Field lines, section 5 and RFC 9110 section 5.5.
    for name, field in {
        'space-before-colon': b'X : v', 'tab-before-colon': b'X\t: v', 'no-colon': b'X v', 'empty-name': b': v',
        'name-bad': b'X@: v', 'name-high': b'X\xe9: v', 'name-quote': b'X": v', 'obs-fold': b'X: a\r\n b',
        'obs-fold-tab': b'X: a\r\n\tb', 'value-nul': b'X: a\x00b', 'value-ctl': b'X: a\x01b', 'value-del': b'X: a\x7fb',
        'value-esc': b'X: a\x1bb', 'value-high': b'X: caf\xe9', 'value-tab': b'X: a\tb', 'value-trailing-ws': b'X: a \t',
        'value-leading-ws': b'X:\t a', 'value-empty': b'X:', 'value-only-ws': b'X:   ', 'name-long': b'X' * 1000 + b': v',
    }.items():
        c['field-' + name] = request(field + b'\r\n')
    c['whitespace-after-start-line'] = b'GET / HTTP/1.1\r\n X: 1\r\nHost: localhost\r\n\r\n'
    c['fields-64'] = request(b''.join(b'X%d: v\r\n' % i for i in range(63)))
    c['fields-65'] = request(b''.join(b'X%d: v\r\n' % i for i in range(64)))
    c['fields-100'] = request(b''.join(b'X%d: v\r\n' % i for i in range(99)))
    # Head size around the product's 32 KiB limit: the head ends at byte n.
    for n in (32766, 32767, 32768, 32769, 32770):
        base = request(b'X: \r\n', line=b'GET / HTTP/1.1')
        c[f'head-{n}'] = request(b'X: ' + b'a' * (n - len(base)) + b'\r\n', line=b'GET / HTTP/1.1')
    c['target-8000'] = request(line=b'GET /' + b'a' * 7985 + b' HTTP/1.1')
    # Content-Length, section 6.3 and RFC 9110 section 8.6.
    for name, value in {
        'plain': b'5', 'zero': b'0', 'zeros': b'0005', 'zeros-25': b'0' * 24 + b'5', 'max': b'18446744073709551615',
        'overflow': b'18446744073709551616', 'huge': b'9' * 40, 'plus': b'+5', 'minus': b'-5', 'space-inside': b'5 5',
        'hex': b'0x5', 'empty': b'', 'list-same': b'5, 5', 'list-same-nospace': b'5,5', 'list-diff': b'5, 6',
        'list-empty': b'5,', 'list-leading': b',5', 'decimal': b'5.0', 'ws-around': b' \t5\t ', 'letters': b'five',
        'high': b'5\xb2',
    }.items():
        c['cl-' + name] = request(b'Content-Length: ' + value + b'\r\n', b'hello')
    c['cl-dup-same'] = request(b'Content-Length: 5\r\nContent-Length: 5\r\n', b'hello')
    c['cl-dup-diff'] = request(b'Content-Length: 5\r\nContent-Length: 6\r\n', b'hello!')
    c['cl-dup-zeros'] = request(b'Content-Length: 5\r\nContent-Length: 05\r\n', b'hello')
    c['cl-short'] = request(b'Content-Length: 6\r\n', b'hello')
    c['cl-long'] = request(b'Content-Length: 4\r\n', b'hello')
    c['cl-name-case'] = request(b'cOnTeNt-LeNgTh: 5\r\n', b'hello')
    c['cl-get'] = request(b'Content-Length: 5\r\n', b'hello', line=b'GET / HTTP/1.1')
    c['cl-http10'] = request(b'Content-Length: 5\r\n', b'hello', line=b'POST / HTTP/1.0', host=b'')
    c['cl-body-limit'] = request(b'Content-Length: %d\r\n' % (MAX_BODY + 1), b'x')
    # Transfer-Encoding, sections 6.1 and 7.
    body = b'5\r\nhello\r\n0\r\n\r\n'
    for name, value in {
        'chunked': b'chunked', 'upper': b'CHUNKED', 'mixed': b'ChUnKeD', 'ws': b' chunked \t', 'trailing-comma': b'chunked,',
        'leading-comma': b', chunked', 'commas': b',,chunked,,', 'gzip-chunked': b'gzip, chunked',
        'chunked-gzip': b'chunked, gzip', 'double': b'chunked, chunked', 'identity': b'identity', 'identity-chunked':
        b'identity, chunked', 'empty': b'', 'comma': b',', 'quoted': b'"chunked"', 'param': b'chunked;q=1',
        'param-gzip': b'gzip;level=1, chunked', 'param-quoted-comma': b'x;a="b,c", chunked',
        'param-escaped-quote': b'x;a="b\\"c", chunked', 'param-quoted-ctl': b'x;a="b\x01c", chunked',
        'bad-param': b'gzip;, chunked', 'space-inside': b'chun ked',
        'unknown': b'xyz', 'vertical': b'chunked\x0b', 'nul': b'chunked\x00',
    }.items():
        c['te-' + name] = request(b'Transfer-Encoding: ' + value + b'\r\n', body)
    c['te-two-lines'] = request(b'Transfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n', body)
    c['te-two-lines-chunked-first'] = request(b'Transfer-Encoding: chunked\r\nTransfer-Encoding: gzip\r\n', body)
    c['te-two-chunked-lines'] = request(CHUNKED + CHUNKED, body)
    c['te-empty-then-chunked'] = request(b'Transfer-Encoding:\r\n' + CHUNKED, body)
    c['te-cl'] = request(CHUNKED + b'Content-Length: 5\r\n', body)
    c['cl-te'] = request(b'Content-Length: 5\r\n' + CHUNKED, body)
    c['te-cl-bad'] = request(CHUNKED + b'Content-Length: x\r\n', body)
    c['te-http10'] = request(CHUNKED, body, line=b'POST / HTTP/1.0', host=b'')
    c['te-http10-cl'] = request(CHUNKED + b'Content-Length: 18\r\n', body, line=b'POST / HTTP/1.0', host=b'')
    c['te-get'] = request(CHUNKED, body, line=b'GET / HTTP/1.1')
    c['te-name-space'] = request(b'Transfer-Encoding : chunked\r\n', body)
    c['te-obs-fold'] = request(b'Transfer-Encoding:\r\n chunked\r\n', body)
    # Chunked coding, section 7.1.
    for name, chunks in {
        'size-lower': b'a\r\n0123456789\r\n0\r\n\r\n', 'size-upper': b'A\r\n0123456789\r\n0\r\n\r\n',
        'size-zeros': b'000a\r\n0123456789\r\n0\r\n\r\n', 'size-16': b'000000000000000a\r\n0123456789\r\n0\r\n\r\n',
        'size-17-zeros': b'0000000000000000a\r\n0123456789\r\n0\r\n\r\n',
        'size-40-zeros': b'0' * 39 + b'a\r\n0123456789\r\n0\r\n\r\n', 'size-overflow': b'10000000000000000\r\n',
        'size-max': b'ffffffffffffffff\r\n', 'size-missing': b'\r\nabc\r\n0\r\n\r\n', 'size-prefix': b'0x3\r\nabc\r\n0\r\n\r\n',
        'size-sign': b'+3\r\nabc\r\n0\r\n\r\n', 'size-leading-space': b' 3\r\nabc\r\n0\r\n\r\n',
        'size-trailing-space': b'3 \r\nabc\r\n0\r\n\r\n', 'size-trailing-tab': b'3\t\r\nabc\r\n0\r\n\r\n',
        'size-garbage': b'3g\r\nabc\r\n0\r\n\r\n', 'last-zeros': b'3\r\nabc\r\n000\r\n\r\n',
        'ext-flag': b'3;flag\r\nabc\r\n0\r\n\r\n', 'ext-token': b'3;a=b\r\nabc\r\n0;c=d\r\n\r\n',
        'ext-quoted': b'3;a="b c;\\"d"\r\nabc\r\n0\r\n\r\n', 'ext-many': b'3;a;b=c;d="e"\r\nabc\r\n0\r\n\r\n',
        'ext-bws': b'3 ;a\r\nabc\r\n0\r\n\r\n', 'ext-bws-all': b'3 ; a = b \t;\tc\r\nabc\r\n0\r\n\r\n',
        'ext-bws-tab': b'3\t;a\r\nabc\r\n0\r\n\r\n', 'ext-trailing-ws': b'3;a \r\nabc\r\n0\r\n\r\n',
        'ext-empty': b'3;\r\nabc\r\n0\r\n\r\n', 'ext-empty-name': b'3;=b\r\nabc\r\n0\r\n\r\n',
        'ext-empty-value': b'3;a=\r\nabc\r\n0\r\n\r\n', 'ext-unterminated': b'3;a="b\r\nabc\r\n0\r\n\r\n',
        'ext-bad-name': b'3;a@b\r\nabc\r\n0\r\n\r\n', 'ext-bad-value': b'3;a=b@c\r\nabc\r\n0\r\n\r\n',
        'ext-ctl': b'3;a=\x01\r\nabc\r\n0\r\n\r\n', 'ext-quoted-ctl': b'3;a="\x01"\r\nabc\r\n0\r\n\r\n',
        'ext-quoted-high': b'3;a="\xe9"\r\nabc\r\n0\r\n\r\n', 'ext-quoted-bad-escape': b'3;a="\\\x01"\r\nabc\r\n0\r\n\r\n',
        'ext-two-values': b'3;a=b=c\r\nabc\r\n0\r\n\r\n', 'ext-nul': b'3;a\x00\r\nabc\r\n0\r\n\r\n',
        'ext-long': b'3;' + b'a' * 300 + b'\r\nabc\r\n0\r\n\r\n', 'ext-120': b'3;' + b'a' * 120 + b'\r\nabc\r\n0\r\n\r\n',
        'data-short': b'3\r\nab\r\n0\r\n\r\n', 'data-long': b'3\r\nabcd\r\n0\r\n\r\n', 'data-cr-only': b'3\r\nabc\r0\r\n\r\n',
        'data-lf-only': b'3\r\nabc\n0\r\n\r\n', 'size-lf': b'3\nabc\r\n0\r\n\r\n', 'size-cr': b'3\rabc\r\n0\r\n\r\n',
        'last-lf': b'3\r\nabc\r\n0\n\r\n', 'end-lf': b'3\r\nabc\r\n0\r\n\n', 'no-last-chunk': b'3\r\nabc\r\n',
        'no-final-crlf': b'3\r\nabc\r\n0\r\n', 'trailer': b'0\r\nX-T: 1\r\n\r\n', 'trailers': b'0\r\nA: 1\r\nB: 2\r\n\r\n',
        'trailer-fold': b'0\r\nA: 1\r\n 2\r\n\r\n', 'trailer-space-colon': b'0\r\nA : 1\r\n\r\n',
        'trailer-no-colon': b'0\r\nA\r\n\r\n', 'trailer-ctl': b'0\r\nA: \x01\r\n\r\n', 'trailer-nul': b'0\r\nA: \x00\r\n\r\n',
        'trailer-cl': b'0\r\nContent-Length: 5\r\n\r\n', 'trailer-lf': b'0\r\nA: 1\n\r\n', 'trailer-empty-name': b'0\r\n: 1\r\n\r\n',
        'trailer-unterminated': b'0\r\nA: 1\r\n', 'trailer-large': b'0\r\n' + b'A: ' + b'b' * 9000 + b'\r\n\r\n',
        'empty': b'0\r\n\r\n', 'many': b''.join(b'1\r\n%c\r\n' % (97 + i % 26) for i in range(200)) + b'0\r\n\r\n',
    }.items():
        c['chunk-' + name] = request(CHUNKED, chunks)
    # Messages ending where they should: a second request follows.
    c['pipeline-cl'] = request(b'Content-Length: 5\r\n', b'hello') + request(line=b'GET /2 HTTP/1.1')
    c['pipeline-chunked'] = request(CHUNKED, body) + request(line=b'GET /2 HTTP/1.1')
    c['pipeline-get-body'] = request(line=b'GET / HTTP/1.1') + b'hello'
    # Truncated messages: valid prefixes must never be refused.
    whole = request(CHUNKED + b'X-A: 1\r\n', b'3;e="q"\r\nabc\r\n0\r\nT: 1\r\n\r\n')
    for cut in range(0, len(whole), 3):
        c[f'prefix-{cut}'] = whole[:cut]
    # Refusals visible before the message ends: a recipient may refuse at once or wait for the rest.
    c['open-cl-dup'] = request(b'Content-Length: 5\r\nContent-Length: 5\r\n', b'he')
    c['open-te-gzip'] = request(b'Transfer-Encoding: gzip\r\n' + CHUNKED, b'3\r\nab')
    c['open-target-relative'] = request(b'Content-Length: 3\r\n', line=b'PUT o HTTP/1.1')
    c['target-word'] = request(line=b'GET F HTTP/1.1')
    c['open-head-bad-method'] = b'G(T / HTTP/1.1\r\nHost: lo'
    c['open-fragment'] = request(CHUNKED, b'3\r\nab', line=b'POST /p?#=1 HTTP/1.1')
    c['open-no-host'] = b'POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nhe'
    c['open-te-twice'] = request(b'Transfer-Encoding: chunked, chunked\r\n', b'3\r\nab')
    c['open-te-cl'] = request(CHUNKED + b'Content-Length: 3\r\n', b'3\r\nab')
    c['open-te-empty-element'] = request(b'Transfer-Encoding: chunked,\r\n', b'3\r\nab')
    trailers = request(CHUNKED, b'3\r\nabc\r\n0\r\nT: 1\r\n')
    c['open-trailer-no-colon'] = trailers + b'T\r\n'
    c['open-trailer-fold'] = trailers + b' 2\r\n'
    return [dict(name='named:' + k, data=v) for k, v in c.items()]


def pict_cases():
    rows = [line.split('\t') for line in Path('verification/pict/http1-framing.tsv').read_text().splitlines()]
    header, rows = rows[0], rows[1:]
    assert header == ['Version', 'Framing', 'Length', 'Coding', 'Size', 'Ext', 'Trailer', 'Eol'], header
    cases = []
    for row in rows:
        version, framing, length, coding, size, ext, trailer, eol = row
        lines = [b'POST /pict HTTP/1.1' if version == 'one_one' else b'POST /pict HTTP/1.0', b'Host: localhost']
        content = b'0123456789'
        if framing in ('length', 'both'):
            lines += {
                'plain': [b'Content-Length: 10'], 'zeros': [b'Content-Length: 000010'],
                'list_same': [b'Content-Length: 10, 10'], 'dup_same': [b'Content-Length: 10', b'Content-Length: 10'],
                'dup_diff': [b'Content-Length: 10', b'Content-Length: 11'], 'signed': [b'Content-Length: +10'],
                'spaced': [b'Content-Length: 1 0'], 'overflow': [b'Content-Length: 99999999999999999999999'],
                'empty': [b'Content-Length:'],
            }[length]
        if framing in ('chunked', 'both'):
            lines += {
                'chunked': [b'Transfer-Encoding: chunked'], 'upper': [b'Transfer-Encoding: CHUNKED'],
                'trailing_comma': [b'Transfer-Encoding: chunked,'], 'leading_comma': [b'Transfer-Encoding: , chunked'],
                'gzip_chunked': [b'Transfer-Encoding: gzip, chunked'], 'chunked_gzip': [b'Transfer-Encoding: chunked, gzip'],
                'double': [b'Transfer-Encoding: chunked, chunked'], 'empty': [b'Transfer-Encoding:'],
                'quoted': [b'Transfer-Encoding: "chunked"'], 'param': [b'Transfer-Encoding: chunked; a=b'],
                'two_lines': [b'Transfer-Encoding: gzip', b'Transfer-Encoding: chunked'],
            }[coding]
        eol_bytes = {'crlf': b'\r\n', 'bare_lf': b'\n', 'bare_cr': b'\r\n'}[eol]
        head = b'\r\n'.join(lines[:-1]) + b'\r\n' + lines[-1] + eol_bytes + b'\r\n'
        if eol == 'bare_cr':
            head = head.replace(b'Host: localhost', b'Host: local\rhost')
        if framing in ('chunked', 'both'):
            digits = {'lower': b'a', 'upper': b'A', 'zeros': b'000a', 'long_zeros': b'0' * 20 + b'a',
                      'overflow': b'1' + b'0' * 16, 'missing': b'', 'hex_prefix': b'0xa'}[size]
            extension = {'none': b'', 'flag': b';flag', 'token': b';n=v', 'quoted': b';n="a; b"', 'bws': b' ; n = v',
                         'trailing_ws': b';n ', 'empty_name': b';=v', 'unterminated': b';n="v', 'ctl': b';n=\x01'}[ext]
            trailers = {'none': b'', 'one': b'X-T: 1\r\n', 'fold': b'X-T: 1\r\n 2\r\n', 'space_colon': b'X-T : 1\r\n',
                        'no_colon': b'X-T\r\n'}[trailer]
            chunk_eol = b'\n' if eol == 'bare_lf' else b'\r\n'
            body = digits + extension + chunk_eol + content + b'\r\n0\r\n' + trailers + b'\r\n'
        elif framing == 'length':
            body = content
        else:
            body = b''
        cases.append(dict(name='pict:' + ','.join(row), data=head + body))
    return cases


BASES = [
    request(line=b'GET /a/b?c=d HTTP/1.1'),
    request(b'Content-Length: 5\r\nContent-Type: text/plain\r\n', b'hello'),
    request(CHUNKED + b'X-A: 1\r\n', b'3;e=v\r\nabc\r\n10\r\n0123456789abcdef\r\n0\r\nT: 1\r\n\r\n'),
    b'GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n',
    request(b'Expect: 100-continue\r\nContent-Length: 3\r\n', b'xyz', line=b'PUT /o HTTP/1.1'),
]
ALPHABET = b' \t\r\n\x00\x01\x7f\x80\xff:;=",0aF-+/?%#*'
INSERTIONS = [b'Content-Length: 5\r\n', b'Content-Length: 05\r\n', b'Content-Length: 5, 5\r\n', b'Content-Length: x\r\n',
              b'Transfer-Encoding: chunked\r\n', b'Transfer-Encoding: gzip\r\n', b'Transfer-Encoding: chunked,\r\n',
              b'Host: localhost\r\n', b'Host: a b\r\n', b' folded\r\n', b'X : y\r\n', b'\r\n', b'\n', b'0\r\n\r\n',
              b'5\r\nhello\r\n', b';ext="v"', b' ;ext', b'Trailer: T\r\n']


def mutate(rng, data):
    data = bytearray(data)
    for _ in range(rng.choice((1, 1, 1, 2, 3))):
        op = rng.randrange(8)
        at = rng.randrange(len(data) + 1)
        if op == 0 and data:
            del data[min(at, len(data) - 1)]
        elif op == 1:
            data[at:at] = bytes([rng.choice(ALPHABET)])
        elif op == 2 and data:
            data[min(at, len(data) - 1)] = rng.choice(ALPHABET)
        elif op == 3:
            # Insert a whole field line at a line start.
            starts = [i + 1 for i, c in enumerate(data) if c == 0x0A]
            if starts:
                at = rng.choice(starts)
            data[at:at] = rng.choice(INSERTIONS)
        elif op == 4:
            data[at:at] = rng.choice(INSERTIONS)
        elif op == 5:
            del data[at:]
        elif op == 6 and data:
            # Change a byte's case, which matters only in names, codings and digits.
            i = min(at, len(data) - 1)
            data[i:i + 1] = bytes(data[i:i + 1]).swapcase()
        elif op == 7:
            # Duplicate a line.
            lines = bytes(data).split(b'\r\n')
            i = rng.randrange(len(lines))
            lines.insert(i, lines[i])
            data = bytearray(b'\r\n'.join(lines))
    return bytes(data)


def mutation_cases(count, seed=20261215):
    rng = random.Random(seed)
    return [dict(name=f'mutant:{i}', data=mutate(rng, rng.choice(BASES))) for i in range(count)]


# --- Comparison ---

DEFAULT_MUTANTS = 6000
# Every Host value of up to four bytes over these, a 400 from the product exactly when the value is not
# uri-host [":" port] (RFC 9112 section 3.2); the space is field OWS at either end and invalid inside.
HOST_ALPHABET = [b'[', b']', b':', b'.', b'%', b'1', b'a', b'v', b'g', b' ', b'@', b'_']
# Boundary checks of the default run: every accepted message after which the connection persists is followed by a
# second request, so a change in how many messages persist, or in which ones, shows here.
BOUNDARY_CHECKS = {'fixed': 121, 'mutant': 1518}


def rust_status(r):
    """The status fireemu's Rust stack answers a refusal with, or None when hyper refused without answering one (a body
    that failed to decode after the head reached the service)."""
    if r.get('host_status') is not None:
        return r['host_status']
    if 'host' in r and not r['host']:
        return 403
    return r.get('status')


def main(argv):
    mutants = int(argv[1]) if len(argv) > 1 else DEFAULT_MUTANTS
    exact = mutants == DEFAULT_MUTANTS
    corpus, skipped = llhttp_cases()
    named = named_cases()
    pict = pict_cases()
    cases = corpus + named + pict + mutation_cases(mutants)
    datas = [c['data'] for c in cases]
    c_results = batch([DRIVER], datas)
    rust_results = batch([ORACLE, 'http1-batch'], datas)
    known = [k for k in json.loads(KNOWN.read_text()) if 'http1' in k]
    if any(not k['reason'].strip() for k in known):
        raise ValueError('a pinned HTTP/1 difference has no reason')
    matched = [set() for _ in known]
    unexplained = []
    sentinel_runs = []
    boundary = Counter()
    rust_off_rfc = Counter()

    def explain(case, model, judge, c_verdict, other, extra_rules=()):
        for rule in model.rules + list(extra_rules) + [case['name']]:
            for index, k in enumerate(known):
                if k['http1'] == rule and k['c'] == c_verdict and k.get(judge) == other:
                    matched[index].add(case['name'])
                    return True
        return False

    def statuses(values):
        return ' '.join(str(v) for v in sorted(values))

    for case, c, rust in zip(cases, c_results, rust_results):
        model = Rfc9112(case['data'])
        case['model'] = model
        cv = c['verdict']
        policy = ['host-policy'] if cv == 'host' else []
        # 1. The product inside the RFC. A Host policy refusal stands for any refusal of an acceptable request.
        allowed = model.allowed | ({'host'} if not model.head_open() else set())
        if cv not in allowed:
            unexplained.append((case['name'], 'rfc', cv, sorted(model.allowed), model.rules, case['data'][:200]))
        elif cv == 'accept' and model.framing is not None and 'accept' in model.allowed:
            if not same_framing(c_framing(c), model.framing):
                unexplained.append((case['name'], 'rfc-framing', c, model.framing))
            if c['keep_alive'] not in model.persist:
                unexplained.append((case['name'], 'rfc-keep-alive', c['keep_alive'], sorted(model.persist)))
        # 1b. Which refusal: the status, input by input. A Host policy refusal of a request the RFC lets the server take
        # is the product's own 403; any other refusal carries a status the RFC names for one of the rules it breaks.
        if cv in ('refuse', 'host'):
            want = {403} if cv == 'host' and model.head_acceptable() else model.statuses()
            if c.get('status') not in want and not explain(case, model, 'rfc-status', str(c.get('status')),
                                                          statuses(want), policy):
                unexplained.append((case['name'], 'rfc-status', c.get('status'), sorted(want), model.rules,
                                    case['data'][:200]))
        # 2. The product against fireemu's Rust stack.
        rv = rust_verdict(rust)
        if rv not in allowed and not (rv == 'refuse' and 'head-open' in model.rules):
            rust_off_rfc[next((r for r in model.rules if r != 'head-open'), 'none')] += 1
        if refusal(cv) != refusal(rv):
            if not explain(case, model, 'rust', refusal(cv), refusal(rv), policy):
                unexplained.append((case['name'], 'rust', cv, rv, model.rules, case['data'][:200]))
        elif refusal(cv) == 'refuse':
            # Both refuse: with the same status, a Host policy 403 told apart from a syntax 400 or a 501.
            rs = rust_status(rust)
            if rs is not None and rs != c.get('status') and not explain(case, model, 'rust-status',
                                                                        str(c.get('status')), str(rs), policy):
                unexplained.append((case['name'], 'rust-status', c.get('status'), rs, model.rules, case['data'][:200]))
        elif cv == 'accept':
            if not same_framing(c_framing(c), rust_framing(rust), consumed=False):
                if not explain(case, model, 'rust', cv, 'framing'):
                    unexplained.append((case['name'], 'rust-framing', c, rust))
        # Where the message ends: cut at the product's end and followed by another request, hyper must serve that
        # request next. The RFC decides whether the connection persists; the product's own choice only adds checks.
        # (Where hyper refused the message, the difference is pinned above and there is no boundary to compare.)
        if cv == 'accept' and rv == 'accept' and (model.persist == {True} or c['keep_alive']):
            sentinel_runs.append(case['data'][:c['consumed']])
            boundary['mutant' if case['name'].startswith('mutant:') else 'fixed'] += 1
        # 3. llhttp's strict expectation, for its own corpus.
        if 'llhttp' in case:
            lv = case['llhttp']
            if lv not in model.allowed and not explain(case, model, 'llhttp-rfc', 'any', lv):
                unexplained.append((case['name'], 'llhttp-rfc', lv, sorted(model.allowed), model.rules))
            if refusal(cv) != lv and not explain(case, model, 'llhttp', refusal(cv), lv, policy):
                unexplained.append((case['name'], 'llhttp', cv, lv, case['llhttp_reason'], model.rules,
                                    case['data'][:200]))
            if cv == lv == 'accept' and bytes.fromhex(c['body']) != case['llhttp_body']:
                unexplained.append((case['name'], 'llhttp-body', c['body'], case['llhttp_body']))

    # The Host value boundary: a malformed value gets 400; a well-formed value is either accepted (if the wildcard Host
    # policy admits it) or refused by the Host policy with 403 (if it is syntactically valid per RFC 9112/3986 but not a
    # guard-admitted address/DNS name). Absolute-form authorities are checked against the same Host policy.
    host_values = [b''.join(t) for n in range(5) for t in itertools.product(HOST_ALPHABET, repeat=n)]
    authorities = [v for v in host_values if b' ' not in v]
    host_results = batch([DRIVER], [b'GET / HTTP/1.1\r\nHost: ' + v + b'\r\n\r\n' for v in host_values] +
                         [b'GET http://' + v + b'/ HTTP/1.1\r\nHost: localhost\r\n\r\n' for v in authorities])
    for kind, value, syntax_ok, policy_ok, c in zip(
        ['host'] * len(host_values) + ['authority'] * len(authorities),
        host_values + authorities,
        [host_ok(v.strip(OWS)) for v in host_values] + [b'@' not in v and authority_ok(v) for v in authorities],
        [host_policy_admits(v.strip(OWS)) for v in host_values] + [host_policy_admits(v) for v in authorities],
        host_results,
    ):
        if not syntax_ok:
            ok = c['verdict'] == 'refuse' and c.get('status') == 400
        elif policy_ok:
            ok = c['verdict'] == 'accept'
        else:
            ok = c['verdict'] == 'host' and c.get('status') == 403
        if not ok:
            unexplained.append(('host-syntax', kind, value, syntax_ok, policy_ok, c))
    ends = batch([ORACLE, 'http1-batch'], [data + SENTINEL for data in sentinel_runs])
    for data, end in zip(sentinel_runs, ends):
        if end.get('second') != '/__end' or end['verdict'] != 'accept':
            unexplained.append(('boundary', 'rust-boundary', end, data[:200]))
    for part, want in BOUNDARY_CHECKS.items():
        if (exact or part == 'fixed') and boundary[part] != want:
            unexplained.append(('boundary', 'count', part, boundary[part], want))

    # Every pin names the inputs it explains. An input it no longer explains, or one it newly does, fails the run: a
    # difference that went away leaves a stale entry, and a new one cannot hide behind a pin kept alive by another.
    # A run with another number of mutants checks the named, PICT and llhttp inputs only.
    stale = []
    for index, k in enumerate(known):
        pinned = set(k.get('inputs', ()))
        seen = matched[index]
        if not exact:
            pinned = {n for n in pinned if not n.startswith('mutant:')}
            seen = {n for n in seen if not n.startswith('mutant:')}
        gone, new = sorted(pinned - seen), sorted(seen - pinned)
        if gone or new or (exact and not matched[index]):
            stale.append((k['http1'], k['c'], {j: k[j] for j in k if j not in ('http1', 'c', 'reason', 'inputs')},
                          'gone', gone[:20], 'new', new[:20]))
    if os.environ.get('HTTP1_PIN_INPUTS'):
        # For a person updating the pins: the inputs each pin explained in this run, in the pin file's order.
        Path(os.environ['HTTP1_PIN_INPUTS']).write_text(json.dumps([sorted(m) for m in matched]))
    for item in unexplained[:int(os.environ.get('HTTP1_SHOW', '60'))]:
        print('UNEXPLAINED', *item)
    for item in stale:
        print('STALE', *item)
    verdicts = Counter((c['verdict'], rust_verdict(r)) for c, r in zip(c_results, rust_results))
    refusals = Counter((c.get('status'), rust_status(r)) for c, r in zip(c_results, rust_results)
                       if refusal(c['verdict']) == refusal(rust_verdict(r)) == 'refuse')
    print(f'llhttp request tests: {len(corpus)} strict, skipped {dict(skipped)}')
    print(f'Host values: {len(host_values)}, absolute-form authorities: {len(authorities)}')
    print(f'cases: llhttp {len(corpus)}, named {len(named)}, pict {len(pict)}, mutants {mutants}; '
          f'boundary checks {len(sentinel_runs)} ({dict(boundary)})')
    print('verdicts (C, Rust):', dict(sorted(verdicts.items())))
    print('statuses when both refuse (C, Rust):', dict(sorted(refusals.items(), key=str)))
    print('pinned:', {k['http1'] + '/' + k['c'] + '/' + next(str(k[j]) for j in k if j not in ('http1', 'c', 'reason',
                                                                                             'inputs')): len(matched[i])
                      for i, k in enumerate(known)})
    print('Rust outside RFC 9112 by first rule:', dict(rust_off_rfc))
    explained = sum(len(m) for m in matched)
    print(f'HTTP/1 framing: {len(cases)} inputs, {explained} known, {len(unexplained) + len(stale)} unexplained')
    return 1 if unexplained or stale else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
