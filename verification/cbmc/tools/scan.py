# SSA中の「添字に `* <stride>l` を含む配列添字」を、添字を受ける側の式の種類で分類する
import re, sys, collections
mul = re.compile(r'\* (\d+)l')
norm = re.compile(r'!0@\d+#\d+|#\d+|!0@\d+')
# A direct read from an invalid object loses the JSON member pointer. A guarded
# alternative in a conditional expression is a different SSA shape.
lost_key = re.compile(r'^\(\d+\) \S+ == invalid_object(?:\$\d+)?!\d+#\d+\.\.key\.\.(ptr|len)$')
for path in sys.argv[1:]:
    cnt = collections.Counter()
    with open(path, errors='replace') as f:
        for line in f:
            if 'invalid_object' in line:
                key = lost_key.match(line)
                if key:
                    print(f"{path.split('/')[-1]}\tSUS\tKEY\t{key.group(1)}\t1\t{line.strip()!r}")
            if '* ' not in line: continue
            for m in mul.finditer(line):
                # 直近の未対応 '[' を探す
                depth = 0; i = m.start()
                while i >= 0:
                    c = line[i]
                    if c == ']': depth += 1
                    elif c == '[':
                        if depth == 0: break
                        depth -= 1
                    i -= 1
                if i < 0: continue
                pre = line[max(0, i-60):i]
                if pre.endswith(' WITH '): kind = 'WITH'
                else: kind = 'IDX'
                # 受け側: 末尾の識別子/閉じ括弧
                tail = norm.sub('', pre)[-45:]
                suspicious = bool(re.search(r'(\}|\]\]\.\.[A-Za-z_]\w*|\.[A-Za-z_]\w*)( WITH )?$', norm.sub('', pre)))
                cnt[(suspicious, kind, m.group(1), tail)] += 1
    for (sus, kind, st, tail), n in sorted(cnt.items(), key=lambda x: (-x[0][0], -x[1])):
        print(f"{path.split('/')[-1]}\t{'SUS' if sus else 'ok'}\t{kind}\t*{st}\t{n}\t{tail!r}")
