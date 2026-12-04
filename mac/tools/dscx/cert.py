#!/usr/bin/env python3
"""cert.py <cache main> <image> <runtime list> [disasm]: the runtime's view of the rebuilt image must equal the cache's.
Arms: every class and method name the cache holds is what the ObjC runtime reports from the rebuilt file (no more,
no fewer); every shared GOT slot a real disassembly reaches is among the slots the rebuild bound."""
import sys, os, struct, re, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dsc import *
c = Cache(sys.argv[1]); me = c.image_index(sys.argv[2]); mo = c.macho(c.images[me][0])
S = {s['name']: s for s in mo['segments']}; secs = {x['sect']: x for s in mo['segments'] for x in s['sections']}
P = {}
for n in ('__DATA_CONST', '__DATA'): s = S[n]; P.update(c.pointers(s['vmaddr'], s['vmaddr'] + s['vmsize']))
oo = c.base + u64(c.main.m, H_OBJCOPTOFF); selbase = c.base + struct.unpack_from('<q', c.read(oo, 64), 48)[0]
def rd(a, n): return c.read(a, n)
def methods(ml):
    if not ml: return []
    es, n = struct.unpack_from('<II', rd(ml, 8)); out = []
    for j in range(n):
        e = ml + 8 + j * (es & 0xfffc)
        if es & 0x80000000:
            no = struct.unpack_from('<i', rd(e, 4))[0]
            sa = selbase + no if es & 0x40000000 else P.get(e + no)
        else: sa = P.get(e)
        out.append(rd(sa, 512).split(b'\0', 1)[0].decode())
    return out
exp = set()
cl = secs['__objc_classlist']
for j in range(cl['size'] // 8):
    k = P[cl['addr'] + j * 8]; meta = P.get(k)
    for obj, sign in ((k, '-'), (meta, '+')):
        ro = P[obj + 32] & ~7; name = rd(P[ro + 24], 512).split(b'\0', 1)[0].decode()
        for m in methods(P.get(ro + 32)): exp.add(f'M {name} {sign}{m}')
got = set(l.strip() for l in open(sys.argv[3]) if l.startswith('M '))
print(f'arm 1 - method names: cache {len(exp)}, runtime {len(got)}, missing {len(exp - got)}, extra {len(got - exp)}',
      'PASS' if exp == got else 'FAIL', list(exp - got)[:3], list(got - exp)[:3])
if len(sys.argv) > 4:
    ver, lv, uses, gmap = c.patch_uses(me); rng = [(s['vmaddr'], s['vmaddr'] + s['vmsize']) for s in mo['segments']]
    used = set()
    for line in open(sys.argv[4]):
        m = re.search(r'# 0x([0-9a-f]+)', line)
        if m and int(m.group(1), 16) in gmap: used.add(int(m.group(1), 16))
    bound = set(int(x, 16) for x in open(sys.argv[5]).read().split()) if len(sys.argv) > 5 else set()
    print(f'arm 2 - shared GOT slots: disassembly {len(used)}, rebuild bound {len(bound)}, missed {len(used - bound)}',
          'PASS' if used <= bound else 'FAIL')
