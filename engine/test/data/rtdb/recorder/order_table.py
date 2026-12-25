#!/usr/bin/env python3
"""Turns the reference's recorded multi-path write orders into test/data/rtdb/multi-path-order.tsv.

usage: order_table.py <reference checkout> <out.tsv>

Sources (crates/fireemu-adapter-database/tests/fixtures): multi-path-order-official-emulator-4.11.2.json (`flat`,
`writes`, `production5`), multi-path-order-cases-official-emulator-4.11.2.json (`nested`, `flatIntegers`) and
scala-map-order-scala-2.12.12.json (`sets`), plus the rows of scala_map.rs's own tests. Each row is
`count<TAB>key...<TAB>written...`: the keys as sent and the paths in the order they are written (keys split at `/`,
empty segments dropped, joined by `/`), as scala_map.rs `write_order` gives them. Bytes below 0x20, 0x7f and above,
and the backslash are written \\xNN.
"""
import json
import os
import sys


def esc(text):
    out = []
    for b in text.encode('utf-8'):
        out.append('\\x%02x' % b if b < 0x20 or b >= 0x7f or b == 0x5c else chr(b))
    return ''.join(out)


def norm(key):
    return '/'.join(part for part in key.split('/') if part)


def main():
    ref, out_path = sys.argv[1], sys.argv[2]
    fixtures = os.path.join(ref, 'crates/fireemu-adapter-database/tests/fixtures')
    rows = []
    first = json.load(open(os.path.join(fixtures, 'multi-path-order-official-emulator-4.11.2.json')))
    for section in ('flat', 'writes'):
        rows += [(case['keys'], case['order']) for case in first[section]]
    # `nested` there is the fire order of onDisconnect registrations (on_disconnect.rs `fired`), not a write's.
    rows.append((first['production5']['registered'], first['production5']['order']))
    cases = json.load(open(os.path.join(fixtures, 'multi-path-order-cases-official-emulator-4.11.2.json')))
    rows += [(case['keys'], case['order']) for case in cases['nested'] + cases['flatIntegers']]
    table = json.load(open(os.path.join(fixtures, 'scala-map-order-scala-2.12.12.json')))
    rows += [(case['keys'], case['order']) for case in table['sets']]
    # scala_map.rs's own rows.
    rows += [
        (['e2', 'e3', 'e4', 'e5', 'e6', 'marker'], ['e6', 'e5', 'marker', 'e4', 'e3', 'e2']),
        (['p/a', 'q', 'r/x', 's', 't', 'u'], ['s', 't', 'u', 'q', 'p/a', 'r/x']),
        (['Aa', 'BB', 'x1', 'x2', 'x3', 'x4'], ['x3', 'Aa', 'BB', 'x2', 'x1', 'x4']),
        (['BB', 'Aa', 'x1', 'x2', 'x3', 'x4'], ['x3', 'BB', 'Aa', 'x2', 'x1', 'x4']),
        (['x1', 'x2', 'BB', 'x3', 'x4', 'Aa'], ['x3', 'BB', 'Aa', 'x2', 'x1', 'x4']),
        (['a/x', 'a/y', 'b', 'c', 'd'], ['a/y', 'a/x', 'b', 'c', 'd']),
        (['d', 'c', 'b', 'a/y', 'a/x'], ['a/y', 'a/x', 'b', 'c', 'd']),
        (['zz', 'a/x', 'a/y', 'a/z', 'a/w', 'a/v'], ['a/x', 'a/y', 'a/v', 'a/w', 'a/z', 'zz']),
        (['a/x', 'a/y', 'a/v', 'a/w', 'a/z', 'zz'], ['a/x', 'a/y', 'a/v', 'a/w', 'a/z', 'zz']),
        (['u//x', 'u/y', 'b', 'f', 'd'], ['u/x', 'u/y', 'f', 'b', 'd']),
        (['u/x', 'u/y', 'b', 'f', 'd'], ['f', 'u/y', 'u/x', 'b', 'd']),
    ]
    kept = 0
    with open(out_path, 'w') as out:
        out.write('# Recorded multi-path write orders of the official emulator (see test/data/rtdb/recorder/order_table.py).\n')
        for keys, order in rows:
            if len(keys) != len(order):
                continue  # a probe whose order lists fewer events than keys
            try:
                line = '\t'.join([str(len(keys))] + [esc(k) for k in keys] + [esc(norm(o)) for o in order])
            except UnicodeEncodeError:
                continue  # a lone surrogate: no UTF-8 text to send
            out.write(line + '\n')
            kept += 1
    print('rows kept %d of %d' % (kept, len(rows)))


if __name__ == '__main__':
    main()
