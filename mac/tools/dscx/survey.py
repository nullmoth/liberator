#!/usr/bin/env python3
"""survey.py <cache main> <image path>: what a standalone rebuild of that image must fix"""
import sys, struct
sys.path.insert(0, __import__('os').path.dirname(__file__))
from dsc import *
c = Cache(sys.argv[1]); i = c.image_index(sys.argv[2]); addr = c.images[i][0]; mo = c.macho(addr)
print('files', len(c.files), 'images', len(c.images), 'image#', i, hex(addr))
for f in c.files:
    for m in f.maps:
        so = m[4]; ver = u32(f.m, so) if m[5] else None
        print(f'  map {f.path[-6:]} {m[0]:#x}+{m[1]:#x} prot {m[3]} slideinfo v{ver} size {m[5]:#x}')
rng = [(s['vmaddr'], s['vmaddr'] + s['vmsize']) for s in mo['segments']]
for s in mo['segments']:
    print(f"{s['name']:14} {s['vmaddr']:#x} {s['vmsize']:#9x} flags {s['flags']:#x}")
    for x in s['sections']:
        inside = any(a <= x['addr'] < b for a, b in rng)
        print(f"   {x['sect']:22} {x['addr']:#x} {x['size']:#8x} type {x['flags'] & 0xff:#x}{'' if inside else '  OUTSIDE IMAGE'}")
print('load cmds:', ' '.join(f'{c_:#x}' for c_, _ in mo['cmds']))
p = c.main.m; pa = u64(p, H_PATCHADDR); f, off, m = c.where(pa)
print('patch table version', u32(f.m, off) if f else None, 'objc opt off', hex(u64(p, H_OBJCOPTOFF)))
