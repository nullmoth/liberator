#!/usr/bin/env python3
"""measure2.py <cache main> <image path> <disasm.txt>: where shared-data pointers sit; GOT pages; true cross-image calls"""
import sys, struct, os, collections, re, bisect
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dsc import *
c = Cache(sys.argv[1]); i = c.image_index(sys.argv[2]); mo = c.macho(c.images[i][0])
S = {s['name']: s for s in mo['segments']}
rng = [(s['vmaddr'], s['vmaddr'] + s['vmsize']) for n, s in S.items() if n != '__LINKEDIT']
inimg = lambda a: any(x <= a < y for x, y in rng)
secs = [x for s in mo['segments'] for x in s['sections']]
def sec(a):
    for x in secs:
        if x['addr'] <= a < x['addr'] + x['size']: return x['sect']
    return '?'
ver, lver, uses, got = c.patch_uses(i); U = {a for a, *_ in uses}
P = {}
for n in ('__DATA_CONST', '__DATA'):
    s = S[n]; P.update(c.pointers(s['vmaddr'], s['vmaddr'] + s['vmsize']))
def region(t):
    f, off, m = c.where(t)
    return f'{f.path[-3:]}map{f.maps.index(m)}p{m[3]}' if f else 'unmapped'
k = collections.Counter((sec(a), region(t)) for a, t in P.items() if t and not inimg(t) and a not in U)
print('shared-data pointers by (slot section, target mapping):'); [print(f'  {v:5} {s}') for s, v in k.most_common(10)]
# objc opt header: selector/protocol tables live there
oo = u64(c.main.m, H_OBJCOPTOFF); print('objc opts at', hex(c.base + oo), region(c.base + oo))
# true code refs from a real disassembly of the extracted image (same vmaddrs as the cache)
calls = collections.Counter(); gotrefs = set(); n = 0
for line in open(sys.argv[3]):
    m = re.search(r'^\s*([0-9a-f]+):.*\t(call|jmp|j\w+)\s+0x([0-9a-f]+)', line)
    if m:
        t = int(m.group(3), 16)
        if not inimg(t): calls[region(t)] += 1
    m = re.search(r'^\s*([0-9a-f]+):.*# 0x([0-9a-f]+)', line)
    if m:
        t = int(m.group(2), 16)
        if t in got: gotrefs.add(t)
        elif not inimg(t): calls['riprel-out ' + region(t)] += 1
print('direct code refs leaving the image:', dict(calls))
pages = sorted({g >> 12 for g in gotrefs}); runs = []
for p in pages:
    if runs and p - runs[-1][1] <= 1: runs[-1][1] = p
    else: runs.append([p, p])
print(f'uniqued GOT slots used by code: {len(gotrefs)} on {len(pages)} pages in {len(runs)} runs; span {(max(gotrefs)-min(gotrefs))/2**30:.2f} GB')
print('  runs:', ' '.join(f'{a<<12:#x}+{(b-a+1)}p' for a, b in runs[:12]))
