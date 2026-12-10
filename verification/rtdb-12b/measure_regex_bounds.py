#!/usr/bin/env python3
"""RTDB-12bの検証: 製品の正規表現の受け入れ判定（native/rtdb/femu_rtdb_rules_regex.c）に病的なリテラルを掛け、
Rulesファイル1つの読み込み（femu_cli diff-rtdb の ! 行、femu_rtdb_rules_load）ごとに答え・CPU時間・最大RSSを測る。
1件ずつ別プロセスで流す。製品の上限は読み込み1回で状態250,000・辺1,000,000・1億ステップ。

    python3 -I verification/rtdb-12b/measure_regex_bounds.py build/femu_cli [--max-cpu 秒] [名前...]

--max-cpuを付けると、CPU時間がそれを超えた読み込みがあれば終了コード1（既定は表を出すだけ）。
2026-12-10の実測（Apple Silicon、18コア）: 7ee36faでは`.{1,1000}{5,570}$`が約6.0〜6.4秒・269MiB、`.{1,50}{5,570}$`が約5.7秒・386MiB
（ソートの比較が歩数に入っていなかった）。90d497cで`.{1,N}{5,570}$`族は1.46〜1.88秒・97MiB以下。
"""
import argparse, re, subprocess, sys


def alt(n, unit='a'):
    return '|'.join(unit * (i + 1) for i in range(n))


F = {}
# (a|aa)* の入れ子
F['nest-ambig-3'] = ('^(((a|aa)*|(a|aa)*b)*c)*$', False)
F['nest-ambig-deep'] = ('^' + '(' * 30 + 'a|aa' + ')*' * 30 + '$', False)
F['blowup-20'] = ('^(a|b)*a(a|b){20}c$', False)
F['blowup-12'] = ('^(a|b)*a(a|b){12}c$', False)
F['blowup-unanch'] = ('a.{13}', False)
# 巨大な回数
F['count-max'] = ('^a{2147483647}$', False)
F['count-max-star'] = ('^(a*){2147483647}$', False)
F['count-max-empty'] = ('^(){2147483647}$', False)
F['count-max-min'] = ('^(a*b?){2147483647,}$', False)
F['count-4999'] = ('^a{4999}$', False)
F['opt-4990'] = ('^(a?){4990}$', False)
F['opt-4990-range'] = ('^(a?){0,4990}$', False)
F['opt2-2490'] = ('^(a?b?){2490}$', False)
F['class-opt-4990'] = ('^([a-c]?){4990}$', False)
F['nested-count'] = ('^((a{70}){70})$', False)
F['nested-count-opt'] = ('^((a?){70}){70}$', False)
F['nested-count-3'] = ('^(((a?){17}){17}){17}$', False)
# 文字種の多い /i
F['ci-wide-4990'] = ('^([À-�]?){4990}$', True)
F['ci-wide-4999'] = ('^[À-�]{4999}$', True)
F['ci-wide-neg-4999'] = ('^[^À-�]{4999}$', True)
F['ci-wide-star-chain'] = ('^' + '[À-�]' * 2000 + '$', True)
F['ci-two-wide'] = ('^([À-῿]?[ -�]?){2490}$', True)
F['nonword-4999'] = ('^[^\\w]{4999}$', False)
# 長大な選言
F['alt-100'] = ('^(' + alt(100) + ')$', False)
F['alt-3000-words'] = ('^(' + '|'.join('w%04d' % i for i in range(830)) + ')$', False)
F['alt-distinct-ci'] = ('^(' + '|'.join('k%03dZ' % i for i in range(700)) + ')$', True)
F['alt-star-200'] = ('^(' + alt(60) + ')*$', False)
F['alt-chars-5000'] = ('^(' + '|'.join(chr(0x4e00 + i) for i in range(4990)) + ')$', False)
# 連結を何度も決定化させる
F['chain-opt-groups'] = ('^' + '(a{0,60}b)?' * 80 + '$', False)
F['chain-big-parts'] = ('^' + '(a{2400}b?)?' * 2 + '$', False)
F['many-big-nodes'] = ('^' + '|'.join('(a?){%d}' % (4900 + i) for i in range(20)) + '$', False)
F['many-big-concat'] = ('^' + ''.join('((a?){4990}b)' for i in range(1)) + '$', False)
F['many-ci-nodes'] = ('^(' + '|'.join('([À-�]?){%d}%d' % (1200, i) for i in range(4)) + ')$', True)
F['long-literal-100k'] = ('^' + 'a' * 100000 + '$', False)
F['long-optional-chain'] = ('^' + 'a?' * 4990 + '$', False)
F['deep-10k'] = ('^' + '(' * 10000 + 'a' + ')' * 10000 + '$', False)
F['deep-star-2k'] = ('^' + '(' * 2000 + 'a' + ')*' * 2000 + '$', False)

# 回数指定の入れ子に全域クラス`.`を置いた族（1ステップが重い。検証で見つけた最悪の族）
for n in (20, 50, 100, 1000):
    F['dot-nested-%d' % n] = ('.{1,%d}{5,570}$' % n, False)
F['dot-nested-1000-i'] = ('.{1,1000}{5,570}$', True)
F['class-nested-1000'] = ('a{1,1000}{5,570}$', False)
F['dot-nested-x3'] = ('.{1,1000}{5,570}.{1,1001}{5,570}.{1,1002}{5,570}$', False)


def rules_text(pattern, ci):
    body = pattern.replace('\\', '\\\\').replace('"', '\\"')
    return '{"rules": {".read": true, ".write": true, "a": {".validate": "newData.val().matches(/%s/%s)"}}}' % (
        body, 'i' if ci else '')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('cli')
    ap.add_argument('--max-cpu', type=float, default=None)
    ap.add_argument('names', nargs='*')
    args = ap.parse_args()
    over = 0
    for name, (pattern, ci) in F.items():
        if args.names and name not in args.names:
            continue
        line = '!' + rules_text(pattern, ci).encode('utf-8').hex() + '\n'
        r = subprocess.run(['/usr/bin/time', '-l', args.cli, 'diff-rtdb'], input=line.encode(), capture_output=True,
                           timeout=600)
        cols = r.stdout.decode().strip().split('\t')
        answer = cols[0] if cols[0] else 'exit %d' % r.returncode
        if answer == 'err' and len(cols) > 2:
            text = bytes.fromhex(cols[2]).decode('utf-8', 'replace')
            answer = 'undecided' if 'could not decide' in text else 'resource' if 'determinize' in text else 'err'
        m = re.search(rb'(\d+)\s+maximum resident set size', r.stderr)
        u = re.search(rb'([\d.]+) user', r.stderr)
        rss = int(m.group(1)) / (1 << 20) if m else -1.0
        cpu = float(u.group(1)) if u else -1.0
        flag = ''
        if args.max_cpu is not None and cpu > args.max_cpu:
            over += 1
            flag = '  OVER'
        print('%-22s len=%-6d i=%d  %-10s user=%7.2fs rss=%8.1fMiB%s' % (name, len(pattern), ci, answer, cpu, rss, flag),
              flush=True)
    sys.exit(1 if over else 0)


if __name__ == '__main__':
    main()
