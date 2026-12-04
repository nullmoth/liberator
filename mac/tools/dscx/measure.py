#!/usr/bin/env python3
"""measure.py <cache main> <image path>: classify every pointer and every cross-image code reference"""
import sys, struct, os, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dsc import *
c = Cache(sys.argv[1]); i = c.image_index(sys.argv[2]); mo = c.macho(c.images[i][0])
S = {s['name']: s for s in mo['segments']}
rng = [(s['vmaddr'], s['vmaddr'] + s['vmsize']) for n, s in S.items() if n != '__LINKEDIT']
inimg = lambda a: any(x <= a < y for x, y in rng)
img_starts = sorted((a, k) for k, (a, p) in enumerate(c.images))
import bisect
def owner(a):
    k = bisect.bisect_right(img_starts, (a, 1 << 30)) - 1
    return c.images[img_starts[k][1]][1].rsplit('/', 1)[-1] if k >= 0 else '?'
ver, lver, uses, got = c.patch_uses(i)
U = {a: (n, e, ad) for a, n, e, ad in uses}
print(f'patch table v{ver} locver {lver}: {len(uses)} uses by this image, {len(got)} uniqued GOT slots cache-wide')
P = {}
for n in ('__DATA_CONST', '__DATA'):
    s = S[n]; P.update(c.pointers(s['vmaddr'], s['vmaddr'] + s['vmsize']))
cls = collections.Counter(); ex = collections.defaultdict(list)
for a, t in P.items():
    if t == 0: k = 'null'
    elif inimg(t): k = 'rebase'
    elif a in U: k = 'bind(patch)'
    else: k = 'OUT:' + owner(t)
    cls[k] += 1
    if k.startswith('OUT') and len(ex[k]) < 2: ex[k].append(f'{a:#x}->{t:#x}')
print('pointer slots', len(P)); [print(f'  {v:6} {k} {" ".join(ex[k])}') for k, v in cls.most_common(14)]
notptr = [a for a in U if a not in P]; print('patch uses not at a slide pointer:', len(notptr), [hex(x) for x in notptr[:3]])
# code: rel32 call/jmp and rip-relative operands that land outside this image
T = S['__TEXT']; text = c.read(T['vmaddr'], T['vmsize']); tx = [x for x in T['sections'] if x['sect'] == '__text'][0]
lo = tx['addr'] - T['vmaddr']; hi = lo + tx['size']; calls = collections.Counter(); rip = collections.Counter()
for o in range(lo, hi - 5):
    op = text[o]
    if op in (0xe8, 0xe9):
        d = struct.unpack_from('<i', text, o + 1)[0]; tgt = T['vmaddr'] + o + 5 + d
        if not inimg(tgt) and c.where(tgt)[0] and tgt >= c.base: calls[owner(tgt)] += 1
    if op == 0xff and text[o+1] in (0x15, 0x25):
        d = struct.unpack_from('<i', text, o + 2)[0]; tgt = T['vmaddr'] + o + 6 + d
        if not inimg(tgt) and tgt in got: rip['ffgot'] += 1
    if op in (0x48, 0x4c) and text[o+1] == 0x8b and (text[o+2] & 0xc7) == 0x05:
        d = struct.unpack_from('<i', text, o + 3)[0]; tgt = T['vmaddr'] + o + 7 + d
        if not inimg(tgt):
            rip['movgot' if tgt in got else 'mov-out'] += 1
print('rel32 call/jmp into other images (byte scan, upper bound):', sum(calls.values()), calls.most_common(5))
print('rip-relative into other images:', dict(rip))
stubs = [x for x in T['sections'] if x['sect'] == '__stubs'][0]; sb = c.read(stubs['addr'], stubs['size'])
tg = collections.Counter()
for o in range(0, len(sb), 6):
    if sb[o:o+2] != b'\xff\x25': tg['not ff25'] += 1; continue
    d = struct.unpack_from('<i', sb, o + 2)[0]; slot = stubs['addr'] + o + 6 + d
    tg['own slot' if inimg(slot) else ('uniqued got' if slot in got else 'other')] += 1
print('stubs', len(sb) // 6, dict(tg))
