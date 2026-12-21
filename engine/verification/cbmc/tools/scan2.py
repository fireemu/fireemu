# List places where a struct-element member array (field-sensitive X[[n]]..m, or an array literal of its elements)
# is indexed with a non-constant subscript (single [ ]) or WITH [ ].
import re, sys, collections
norm = re.compile(r'!0@\d+#\d+|#\d+|!0@\d+')
memlit = re.compile(r'^\{ [^{}]*\[\[\d+\]\]\.\.\w+\[\[\d+\]\]')
def match_back(s, i, open_c, close_c):
    depth = 0
    while i >= 0:
        c = s[i]
        if c == close_c: depth += 1
        elif c == open_c:
            depth -= 1
            if depth == 0: return i
        i -= 1
    return -1
def match_fwd(s, i):
    depth = 0
    for j in range(i, len(s)):
        if s[j] == '[': depth += 1
        elif s[j] == ']':
            depth -= 1
            if depth == 0: return j
    return -1
for path in sys.argv[1:]:
    cnt = collections.Counter()
    with open(path, errors='replace') as f:
        for line in f:
            if '..' not in line: continue
            for m in re.finditer(r'(?<!\[)\[(?!\[)', line):
                i = m.start()
                if i > 0 and line[i-1] == '[': continue
                j = match_fwd(line, i)
                if j < 0: continue
                idx = line[i+1:j]
                if re.fullmatch(r'-?\d+l?', idx.strip()): continue
                pre = line[:i]
                kind = 'IDX'
                if pre.endswith(' WITH '):
                    kind = 'WITH'; pre = pre[:-6]
                recv = None
                mm = re.search(r'\[\[\d+\]\]\.\.\w+$', pre)
                if mm: recv = pre[-80:]
                elif pre.endswith('}'):
                    k = match_back(pre, len(pre)-1, '{', '}')
                    if k >= 0 and memlit.match(pre[k:]): recv = pre[k:k+80]
                if recv is None and kind == 'WITH':
                    lm = re.match(r'^\(\d+\) (\S*\[\[\d+\]\]\.\.\w+) == ', line)
                    if lm: recv = lm.group(1)
                if recv is None: continue
                cnt[(kind, norm.sub('', recv)[-60:], norm.sub('', idx)[:80])] += 1
    for (kind, recv, idx), n in sorted(cnt.items(), key=lambda x: -x[1]):
        print(f"{path.split('/')[-1]}\t{kind}\t{n}\t{recv!r}\t{idx!r}")
