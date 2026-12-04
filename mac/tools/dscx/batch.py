#!/usr/bin/env python3
"""batch.py <cache main> <out root> <regex>: rebuild every cache image whose path matches, into <out root><path>"""
import sys, os, re, time, io, contextlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dsc import Cache
import rebuild as R
c = Cache(sys.argv[1]); rx = re.compile(sys.argv[3]); bad = 0
for a, p in c.images:
    if not rx.search(p): continue
    out = sys.argv[2] + p; os.makedirs(os.path.dirname(out), exist_ok=True); t = time.time()
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf): rc = R.rebuild(sys.argv[1], p, out)
    except R.Fail as e: rc = 2; buf.write(f'FAIL: {e}\n')
    except Exception as e: rc = 3; buf.write(f'ERROR: {type(e).__name__}: {e}\n')
    bad += rc != 0
    print(f'rc={rc} {time.time()-t:5.1f}s {buf.getvalue().strip()[:400]}')
print('failed:', bad)
