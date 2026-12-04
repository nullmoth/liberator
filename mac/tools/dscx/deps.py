#!/usr/bin/env python3
"""deps.py <cache main> <image>: direct dependencies, and the libraries that flat-namespace links come from"""
import sys, os, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dsc import *
import rebuild as R
c = Cache(sys.argv[1]); me = c.image_index(sys.argv[2]); mo = c.macho(c.images[me][0])
deps = [cstr(raw, u32(raw, 8)) for cmd, raw in mo['cmds'] if cmd in R.DYLIB_CMDS]
print('direct deps:', ' '.join(d.rsplit('/', 1)[-1] for d in deps))
def rex(p, seen):
    if p in seen: return seen
    seen.add(p)
    try: ix = c.image_index(p)
    except KeyError: return seen
    for cmd, raw in c.macho(c.images[ix][0])['cmds']:
        if cmd == R.LC_REEXPORT_DYLIB: rex(cstr(raw, u32(raw, 8)), seen)
    return seen
cl = set().union(*[rex(d, set()) for d in deps])
ver, lv, uses, got = c.patch_uses(me)
flat = collections.Counter(c.images[img][1] for a, nm, img, *_ in uses if c.images[img][1] not in cl and img != me)
print('patch-table links outside the dependency closure, by exporter:'); [print(f'  {v:5} {k}') for k, v in flat.most_common(8)]
for d in deps: print('DEP', d)
