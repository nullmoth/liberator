#!/usr/bin/env python3
"""measure3.py <cache main> <image>: method lists (flags, where names/types/imps point), imageinfo, class cache fields, protocols"""
import sys, struct, os, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dsc import *
c = Cache(sys.argv[1]); i = c.image_index(sys.argv[2]); mo = c.macho(c.images[i][0])
S = {s['name']: s for s in mo['segments']}; secs = {x['sect']: x for s in mo['segments'] for x in s['sections']}
rng = [(s['vmaddr'], s['vmaddr'] + s['vmsize']) for n, s in S.items() if n != '__LINKEDIT']
inimg = lambda a: any(x <= a < y for x, y in rng)
oo = c.base + u64(c.main.m, H_OBJCOPTOFF); oh = c.read(oo, 80)
ver, fl = struct.unpack_from('<II', oh, 0); selbase = oo + struct.unpack_from('<q', oh, 48)[0]
selsz, typsz = struct.unpack_from('<QQ', oh, 56)
print(f'objc opt v{ver} flags {fl:#x} selector base {selbase:#x} sel buf {selsz:#x} types buf {typsz:#x}')
ml = secs['__objc_methlist']; b = c.read(ml['addr'], ml['size']); o = 0; fl = collections.Counter(); k = collections.Counter(); nlist = 0
while o + 8 <= len(b):
    es, n = struct.unpack_from('<II', b, o); size = es & 0xfffc
    if size != 12: k['entsize!=12 at %#x' % o] += 1; break
    fl[es & 0xffff0003] += 1; nlist += 1
    for j in range(n):
        e = o + 8 + j * 12; a = ml['addr'] + e
        no, to, io = struct.unpack_from('<iii', b, e)
        if es & 0x40000000: k['name direct (shared base)'] += 1
        else: k['name via selref' if inimg(a + no) else 'name OUT'] += 1
        k['types in image' if inimg(a + 4 + to) else 'types SHARED'] += 1
        k['imp in image' if inimg(a + 8 + io) else ('imp 0' if io == 0 else 'imp OUT')] += 1
    o += 8 + n * 12
print(f'{nlist} method lists, flags {dict((hex(x), v) for x, v in fl.items())}'); print(' ', dict(k))
ii = c.read(secs['__objc_imageinfo']['addr'], 8); print('imageinfo', struct.unpack('<II', ii))
# classes: cache / vtable fields of each class and metaclass
P = {}
for n in ('__DATA_CONST', '__DATA'): s = S[n]; P.update(c.pointers(s['vmaddr'], s['vmaddr'] + s['vmsize']))
ver_, lv, uses, got = c.patch_uses(i); U = {a: n for a, n, *_ in uses}
cl = secs['__objc_classlist']; f = collections.Counter(); flags = collections.Counter()
for j in range(cl['size'] // 8):
    k1 = P.get(cl['addr'] + j * 8)
    for cls in (k1, P.get(k1)):   # class, metaclass (isa)
        if not cls: continue
        f['cache=' + (U.get(cls + 16) or ('ptr-in' if inimg(P.get(cls + 16, 0)) else hex(P.get(cls + 16, 0))))] += 1
        raw = u64(c.read(cls + 24, 8), 0); f['vtable/mask raw ' + hex(raw)] += 1
        ro = P.get(cls + 32, 0) & ~7
        if ro: flags[hex(u32(c.read(ro, 4), 0))] += 1
print('class fields', dict(f.most_common(6))); print('ro flags', dict(flags.most_common(6)))
pl = secs['__objc_protolist']; pk = collections.Counter()
for j in range(pl['size'] // 8):
    t = P.get(pl['addr'] + j * 8); pk['protolist->' + ('own' if inimg(t) else 'shared')] += 1
print(dict(pk))
