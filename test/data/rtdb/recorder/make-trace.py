#!/usr/bin/env python3
"""Turns the recorder's log (see recorder.patch) into test/data/rtdb/rest-reference.trace.

usage: make-trace.py <rec.log> <out.trace> [cap-per-test]

One sequence per database the reference's tests made, in the order they made them. Fields are separated by tabs; a
byte below 0x20, 0x7f and above, and the backslash are written \\xNN.
"""
import collections
import sys

OPEN_RULES = b'{"rules":{".read":true,".write":true}}'


def unhex(hexed):
    return b'' if hexed == '-' else bytes.fromhex(hexed)


def esc(hexed):
    raw = b'' if hexed == '-' else bytes.fromhex(hexed)
    out = []
    for b in raw:
        if b < 0x20 or b >= 0x7f or b == 0x5c:
            out.append('\\x%02x' % b)
        else:
            out.append(chr(b))
    return ''.join(out)


def main():
    log, out_path = sys.argv[1], sys.argv[2]
    cap = int(sys.argv[3]) if len(sys.argv) > 3 else 40
    dbs = collections.OrderedDict()
    for line in open(log):
        f = line.rstrip('\n').split('\t')
        if f[0] == 'D':
            dbs[f[1]] = {'label': f[2], 'head': f[3:], 'steps': []}
        else:
            dbs[f[1]]['steps'].append(f)
    seen = collections.Counter()
    kept = 0
    with open(out_path, 'w') as out:
        out.write('# REST requests and answers of the reference (fireemu-adapter-database), recorded from its own tests.\n')
        out.write('# D label seed default-ns rules strict verifier inspect shapes depth path string | I ns path spec |\n')
        out.write('# Q now peer method target n (name value)* body | A status n (name value)* body | S stream | B too big |\n')
        out.write('# X an untracked change | R the open rules were loaded (same as none without an evaluator)\n')
        for db in dbs.values():
            label = db['label']
            if not db['steps'] or not any(s[0] == 'Q' for s in db['steps']):
                continue
            seen[label] += 1
            if seen[label] > cap:
                continue
            head = db['head']
            head[1] = esc(head[1])
            out.write('D\t' + label + '\t' + '\t'.join(head) + '\n')
            kept += 1
            steps = db['steps']
            i = 0
            while i < len(steps):
                s = steps[i]
                kind = s[0]
                if kind == 'I':
                    out.write('I\t' + '\t'.join(esc(x) for x in s[2:5]) + '\n')
                elif kind == 'Q':
                    n = int(s[6])
                    fields = [s[2], s[3], esc(s[4]), esc(s[5]), s[6]] + [esc(x) for x in s[7:7 + 2 * n]] + [esc(s[7 + 2 * n])]
                    body = unhex(s[7 + 2 * n])
                    target = unhex(s[5])
                    # A load of the open rules: Q, X rules, A 200.
                    if (unhex(s[4]) == b'PUT' and b'.settings/rules.json' in target and body == OPEN_RULES
                            and i + 2 < len(steps) and steps[i + 1][0] == 'X' and steps[i + 1][2] == 'rules'
                            and steps[i + 2][0] == 'A' and steps[i + 2][2] == '200'):
                        out.write('R\n')
                        i += 3
                        continue
                    out.write('Q\t' + '\t'.join(fields) + '\n')
                elif kind == 'A':
                    n = int(s[3])
                    fields = [s[2], s[3]] + [esc(x) for x in s[4:4 + 2 * n]] + [esc(s[4 + 2 * n])]
                    out.write('A\t' + '\t'.join(fields) + '\n')
                elif kind == 'X':
                    out.write('X\t' + s[2] + '\n')
                else:
                    out.write(kind + '\n')
                i += 1
    print('sequences kept', kept, 'of', sum(seen.values()))


main()
