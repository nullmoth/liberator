#!/usr/bin/env python3
"""rebuild.py <cache main> <image path> <out file> [--report]

Rebuilds one x86_64 image of a dyld shared cache as a standalone file that dyld can load from disk.
The cache keeps the image's code and data at fixed distances from each other, so every segment keeps its
original address; what the cache changed is put back:

  * pointers are stored in the cache's slide-chain encoding     -> plain addresses + rebase opcodes
  * uses of other images' exports are pre-bound                 -> bind opcodes, names from the cache's patch table
  * code reaches other images through GOT slots the cache       -> a segment at those slots' own addresses, bound
    shared between images (outside this image)                     by name (names also from the patch table)
  * selector references point into the cache-wide selector pool -> the same name in this image's own strings
  * relative method lists name methods by offset from that pool -> offsets to this image's selector references
  * protocol references point at the cache's canonical copies   -> this image's own protocol of the same name
  * image info / protocols are marked "optimized by dyld"        -> flags cleared so the runtime sets them up
  * __DATA_CONST holds selector refs the runtime must write      -> renamed __DATA_DIRTY (writable)

Anything this script cannot place is listed and the run fails (exit 2): an unplaced pointer is a crash later.
"""
import sys, os, struct, bisect, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dsc import Cache, u32, u64, cstr, H_OBJCOPTOFF

PAGE = 0x1000
LC_SEGMENT_64, LC_SYMTAB, LC_DYSYMTAB, LC_ID_DYLIB = 0x19, 0x2, 0xb, 0xd
LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LOAD_UPWARD_DYLIB = 0xc, 0x80000018, 0x8000001f, 0x80000023
LC_DYLD_INFO_ONLY, LC_DYLD_EXPORTS_TRIE, LC_DYLD_CHAINED_FIXUPS = 0x80000022, 0x80000033, 0x80000034
LC_FUNCTION_STARTS, LC_DATA_IN_CODE, LC_SEGMENT_SPLIT_INFO, LC_CODE_SIGNATURE = 0x26, 0x29, 0x1e, 0x1d
DYLIB_CMDS = (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LOAD_UPWARD_DYLIB)
MH_DYLIB_IN_CACHE = 0x80000000
OBJC_IMAGE_OPTIMIZED_BY_DYLD = 1 << 3
PROTOCOL_FLAG_MASK = 0xe0000000          # fixed-up (bits 30/31) and canonical (bit 29): set by the cache builder
ML_SMALL, ML_DIRECT_SEL = 0x80000000, 0x40000000

def uleb(v):
    o = bytearray()
    while True:
        b = v & 0x7f; v >>= 7
        if v: o.append(b | 0x80)
        else: o.append(b); return bytes(o)
def sleb(v):
    o = bytearray()
    while True:
        b = v & 0x7f; v >>= 7
        if (v == 0 and not b & 0x40) or (v == -1 and b & 0x40): o.append(b); return bytes(o)
        o.append(b | 0x80)
def pad(b, n): return b + b'\0' * (-len(b) % n)
def floor(a): return a & ~(PAGE - 1)
def ceil(a): return (a + PAGE - 1) & ~(PAGE - 1)

class Fail(Exception): pass

def rebuild(cache_path, image_path, out_path, report=False):
    c = Cache(cache_path)
    me = c.image_index(image_path); base = c.images[me][0]; mo = c.macho(base)
    segs = [s for s in mo['segments'] if s['name'] != '__LINKEDIT']
    le = [s for s in mo['segments'] if s['name'] == '__LINKEDIT'][0]
    assert segs[0]['name'] == '__TEXT' and segs[0]['vmaddr'] == base, 'expects __TEXT first, at the header'
    rng = [(s['vmaddr'], s['vmaddr'] + s['vmsize']) for s in segs]
    inimg = lambda a: any(x <= a < y for x, y in rng)
    secs = {(x['seg'], x['sect']): x for s in segs for x in s['sections']}
    sec = lambda n: next((x for (g, k), x in secs.items() if k == n), None)
    problems = collections.Counter(); examples = collections.defaultdict(list)
    def problem(kind, detail):
        problems[kind] += 1
        if len(examples[kind]) < 4: examples[kind].append(detail)

    # ---- segment contents (mutable) and an address -> (segment index, offset) helper
    data = {s['name']: bytearray(c.read(s['vmaddr'], s['vmsize'] if s['name'] != '__TEXT' else s['vmsize']))
            for s in segs}
    for s in segs:   # zero-fill sections (__bss/__common) are not in the cache file contents we want
        for x in s['sections']:
            if x['flags'] & 0xff in (0x1, 0xc):
                o = x['addr'] - s['vmaddr']; data[s['name']][o:o + x['size']] = b'\0' * x['size']
    def seg_of(a):
        for s in segs:
            if s['vmaddr'] <= a < s['vmaddr'] + s['vmsize']: return s
        return None
    def put64(a, v):
        s = seg_of(a); struct.pack_into('<Q', data[s['name']], a - s['vmaddr'], v)
    def get_bytes(a, n):
        s = seg_of(a)
        if s: return bytes(data[s['name']][a - s['vmaddr']:a - s['vmaddr'] + n])
        return c.read(a, n)

    # ---- dependencies: ordinal for an exporting image, following re-exports
    deps = []
    for cmd, raw in mo['cmds']:
        if cmd in DYLIB_CMDS:
            deps.append(cstr(raw, u32(raw, 8)))
    def reexports(path, seen):
        if path in seen: return seen
        seen.add(path)
        try: ix = c.image_index(path)
        except KeyError: return seen
        for cmd, raw in c.macho(c.images[ix][0])['cmds']:
            if cmd == LC_REEXPORT_DYLIB: reexports(cstr(raw, u32(raw, 8)), seen)
        return seen
    closure = [reexports(d, set()) for d in deps]
    def ordinal(img_ix):
        if img_ix == me: return 0
        p = c.images[img_ix][1]
        for k, cl in enumerate(closure):
            if p in cl: return k + 1
        return -2   # flat lookup: exported by an image this one does not link directly (still named exactly)

    # ---- every pointer slot in the data segments, decoded
    P = {}
    for s in segs[1:]:
        P.update(c.pointers(s['vmaddr'], s['vmaddr'] + s['vmsize']))
    ver, lver, uses, got = c.patch_uses(me)
    byslot = collections.defaultdict(list)
    for a, nm, img, addend, impl, weak in uses: byslot[a].append((nm, img, addend, impl, weak))
    binds = {}     # slot -> (ordinal, name, addend, weak)
    for a, cands in byslot.items():
        t = P.get(a)
        pick = next((x for x in cands if t is not None and x[3] + x[2] == t), cands[0])
        nm, img, addend, impl, weak = pick
        binds[a] = (ordinal(img), nm, addend, weak)
        if a not in P: problem('patch use not at a pointer slot', f'{a:#x} {nm}')

    # ---- ObjC: selector pool, own strings, own protocols
    oo = c.base + u64(c.main.m, H_OBJCOPTOFF); oh = c.read(oo, 80)
    selbase = c.base + struct.unpack_from('<q', oh, 48)[0]   # offset from the cache's start (DyldSharedCache.cpp)
    selsz = struct.unpack_from('<Q', oh, 56)[0]
    in_selpool = lambda t: selbase <= t < selbase + selsz
    own_str = {}
    for nm in ('__objc_methname', '__cstring', '__objc_classname', '__objc_methtype'):
        x = sec(nm)
        if not x: continue
        b = get_bytes(x['addr'], x['size']); o = 0
        while o < len(b):
            e = b.find(b'\0', o)
            if e < 0: break
            own_str.setdefault(b[o:e], x['addr'] + o); o = e + 1
    extra_strings = bytearray(); extra_str_at = {}       # placed later; offsets into the new section
    def string_addr(sbytes):
        """address of this string inside the rebuilt image (an own copy, or one appended to a new section)"""
        if sbytes in own_str: return ('own', own_str[sbytes])
        if sbytes not in extra_str_at:
            extra_str_at[sbytes] = len(extra_strings); extra_strings.extend(sbytes + b'\0')
        return ('extra', extra_str_at[sbytes])
    own_proto = {}
    pl = sec('__objc_protolist')
    if pl:
        for j in range(pl['size'] // 8):
            pa = P.get(pl['addr'] + j * 8)
            if pa and inimg(pa):
                nmp = P.get(pa + 8); own_proto[cstr(get_bytes(nmp, 512), 0).encode() if nmp else b''] = pa

    rebases = {}   # slot -> target (in the rebuilt image's own address space)
    late = {}      # slot -> ('extra', offset in extra strings) resolved once the section is placed
    for a, t in P.items():
        if a in binds: put64(a, 0); continue
        if t == 0: put64(a, 0); continue
        if inimg(t): put64(a, t); rebases[a] = t; continue
        if in_selpool(t):
            kind, v = string_addr(c.read(t, 1024).split(b'\0', 1)[0])
            if kind == 'own': put64(a, v); rebases[a] = v
            else: late[a] = v
            continue
        # a canonical protocol: name pointer at +8 (itself slide-encoded in the cache)
        np_ = c.pointers(t + 8, t + 16).get(t + 8)
        nm = c.read(np_, 512).split(b'\0', 1)[0] if np_ else None
        if nm is not None and nm in own_proto:
            put64(a, own_proto[nm]); rebases[a] = own_proto[nm]; continue
        problem('pointer to shared data with no own copy', f'{a:#x}->{t:#x} {nm}')

    # ---- selector references by name (after rewriting): needed by method lists
    selref_of = {}
    sr = sec('__objc_selrefs')
    if sr:
        for j in range(sr['size'] // 8):
            a = sr['addr'] + j * 8
            if a in rebases:
                selref_of.setdefault(get_bytes(rebases[a], 1024).split(b'\0', 1)[0], a)
            elif a in late:
                selref_of.setdefault(bytes(extra_strings[late[a]:]).split(b'\0', 1)[0], a)
    extra_selrefs = []   # names needing a new selector reference

    # ---- method lists: every list start any pointer names, inside __objc_methlist
    ml = sec('__objc_methlist'); lists = set()
    if ml:
        for a, t in list(rebases.items()):
            if ml['addr'] <= (t & ~3) < ml['addr'] + ml['size']:
                if t & 1: problem('relative list-of-lists (not handled)', f'{a:#x}->{t:#x}')
                else: lists.add(t)
    tseg = segs[0]; tb = data['__TEXT']
    fixups_after_layout = []   # (method name-field address, name) whose selref is a new one
    if os.environ.get('DSCX_NEGATIVE_CONTROL') == 'methlists': lists = set()   # certifier must catch this
    for L in sorted(lists):
        o = L - tseg['vmaddr']; es, n = struct.unpack_from('<II', tb, o)
        size = es & 0xfffc
        if not es & ML_SMALL: continue          # pointer-sized lists: names are pointers already handled
        if size != 12: problem('method list entsize', f'{L:#x} {es:#x}'); continue
        if es & ML_DIRECT_SEL:
            for j in range(n):
                e = L + 8 + j * 12; no = struct.unpack_from('<i', tb, e - tseg['vmaddr'])[0]
                name = c.read(selbase + no, 1024).split(b'\0', 1)[0]
                if name in selref_of:
                    struct.pack_into('<i', tb, e - tseg['vmaddr'], selref_of[name] - e)
                else:
                    if name not in extra_selrefs: extra_selrefs.append(name)
                    fixups_after_layout.append((e, name))
        struct.pack_into('<I', tb, o, (es & ~(ML_DIRECT_SEL | 3)))   # not direct, not "fixed up": runtime does it

    # ---- protocols: clear the cache builder's fixed-up / canonical bits
    for nm, pa in own_proto.items():
        s = seg_of(pa); fo = pa + 68 - s['vmaddr']
        f = struct.unpack_from('<I', data[s['name']], fo)[0]
        struct.pack_into('<I', data[s['name']], fo, f & ~PROTOCOL_FLAG_MASK)
    ii = sec('__objc_imageinfo')
    if ii:
        s = seg_of(ii['addr']); fo = ii['addr'] + 4 - s['vmaddr']
        f = struct.unpack_from('<I', data[s['name']], fo)[0]
        struct.pack_into('<I', data[s['name']], fo, f & ~OBJC_IMAGE_OPTIMIZED_BY_DYLD)

    # ---- shared GOT slots this image reaches: code, exception tables, compact-unwind personalities.
    # A byte scan over-approximates (any 4 bytes that happen to name a shared slot); extra slots are bound weak,
    # so a false hit costs one lookup and nothing else. A missed slot would crash: the certifier checks the scan
    # against a real disassembly.
    gotset = set(got); used_got = set()
    for nm in ('__text', '__stubs', '__auth_stubs', '__gcc_except_tab', '__eh_frame', '__const'):
        x = sec(nm)
        if not x: continue
        b = get_bytes(x['addr'], x['size']); va = x['addr']
        for o in range(0, len(b) - 3):
            d = struct.unpack_from('<i', b, o)[0]
            for t in (va + o + 4 + d, va + o + d, va + o + 5 + d, va + o + 8 + d):
                if t in gotset: used_got.add(t)
    uw = sec('__unwind_info')
    if uw:
        b = get_bytes(uw['addr'], uw['size']); po, pc = struct.unpack_from('<II', b, 12)
        for j in range(pc):
            t = base + u32(b, po + j * 4)
            if t in gotset: used_got.add(t)
            elif not inimg(t): problem('personality slot not found', hex(t))
    gotseg = None
    if used_got:
        lo, hi = floor(min(used_got)), ceil(max(used_got) + 8)
        if any(not (hi <= x or lo >= y) for x, y in [(floor(a), ceil(b)) for a, b in rng]):
            raise Fail(f'shared GOT range {lo:#x}-{hi:#x} overlaps the image')
        gotseg = dict(name='__DSCX_GOT', vmaddr=lo, vmsize=hi - lo, maxprot=3, initprot=3, flags=0, sections=[])
        data['__DSCX_GOT'] = bytearray(hi - lo)
        if os.environ.get('DSCX_GOTLIST'): open(os.environ['DSCX_GOTLIST'], 'w').write(' '.join(hex(t) for t in sorted(used_got)))
        for t in used_got:
            nm, img = got[t]; binds[t] = (ordinal(img), nm, 0, 1)

    # (the moved image info is copied from the already-cleared bytes, so its flag is cleared too)
    # ---- layout: original addresses; segments start on a page; file offsets congruent to addresses
    out_segs = []
    for s in segs:
        # an image with its own __DATA_DIRTY gets another writable name: dyld refuses repeated segment names
        dirty = any(x['name'] == '__DATA_DIRTY' for x in segs)
        ns = dict(s); ns['name'] = ('__DATA_CONSTW' if dirty else '__DATA_DIRTY') if s['name'] == '__DATA_CONST' else s['name']
        ns['sections'] = [dict(x, seg=ns['name']) for x in s['sections']]
        ns.setdefault('_key', s['name'])   # its bytes stay under the name it had in the cache
        ns['flags'] = 0
        out_segs.append(ns)
    if gotseg: out_segs.append(gotseg)
    # dyld reads __objc_imageinfo from the raw file BEFORE mapping segments (JustInTimeLoader ->
    # MachOAnalyzer::hasSwiftOrObjC), at "section address - __TEXT address", which assumes file offset == vm offset.
    # The cache put this image's data ~1 GB above its code, so that read lands past the end of the file (SIGSEGV
    # in dyld). The 8 bytes move into a small __DATA_CONST segment right after __TEXT, where file and vm agree.
    iisec = sec('__objc_imageinfo')
    if iisec:
        old = next(s for s in out_segs if any(x['sect'] == '__objc_imageinfo' for x in s['sections']))
        old['sections'] = [x for x in old['sections'] if x['sect'] != '__objc_imageinfo']
        t0 = out_segs[0]; at = ceil(t0['vmaddr'] + t0['vmsize'])
        if any(x <= at < y for x, y in rng if x != t0['vmaddr']) or (gotseg and gotseg['vmaddr'] < at + PAGE):
            raise Fail('no room for the image-info segment after __TEXT')
        ii_old = get_bytes(iisec['addr'], 8)
        data['__DSCX_IINFO'] = bytearray(ii_old)
        out_segs.append(dict(name='__DATA_CONST', vmaddr=at, vmsize=8, maxprot=3, initprot=3, flags=0x10, _key='__DSCX_IINFO',
                             sections=[dict(iisec, addr=at, seg='__DATA_CONST')]))
    datakey = lambda s: s.get('_key') or ('__DATA_CONST' if s['name'] == '__DATA_DIRTY' else s['name'])
    out_segs.sort(key=lambda s: s['vmaddr'])
    # new selector refs + new strings go after the last data segment's end, in that segment (it is writable)
    last = out_segs[-1]
    if extra_selrefs or extra_strings:
        if last['name'] in ('__TEXT', '__DSCX_GOT'): raise Fail('no data segment to extend')
        end = last['vmaddr'] + last['vmsize']; at = (end + 7) & ~7
        for nm in extra_selrefs:
            kind, v = string_addr(nm)
        sr_addr = at; at += 8 * len(extra_selrefs)
        str_addr = at; at += len(extra_strings)
        newsecs = []
        if extra_selrefs: newsecs.append(dict(sect='__objc_selrefs', seg=last['name'], addr=sr_addr, size=8 * len(extra_selrefs), offset=0, align=3, flags=0x10000005))
        if extra_strings: newsecs.append(dict(sect='__dscx_methname', seg=last['name'], addr=str_addr, size=len(extra_strings), offset=0, align=0, flags=0x2))
        # a segment may have one __objc_selrefs: only add one if this segment has none
        if extra_selrefs and any(x['sect'] == '__objc_selrefs' for x in last['sections']):
            raise Fail('last data segment already has __objc_selrefs; extra selector refs need another home')
        last['sections'] = last['sections'] + newsecs
        buf = data[datakey(last)]
        buf.extend(b'\0' * (sr_addr - end))
        sel_index = {nm: sr_addr + 8 * k for k, nm in enumerate(extra_selrefs)}
        for k, nm in enumerate(extra_selrefs):
            kind, v = string_addr(nm); tgt = v if kind == 'own' else str_addr + v
            buf.extend(struct.pack('<Q', tgt)); rebases[sr_addr + 8 * k] = tgt
        buf.extend(extra_strings)
        last['vmsize'] = at - last['vmaddr']
        for a, off in late.items():
            put64(a, str_addr + off) if seg_of(a) else None; rebases[a] = str_addr + off
        for e, nm in fixups_after_layout:
            struct.pack_into('<i', tb, e - tseg['vmaddr'], sel_index[nm] - e)
    elif late or fixups_after_layout:
        raise Fail('internal: late fixups without an extra section')

    # file layout: __TEXT at 0 (holds the header), then each segment page-aligned, then __LINKEDIT
    foff = 0; plan = []
    for s in out_segs:
        lo = floor(s['vmaddr']); lead = s['vmaddr'] - lo
        content = bytes(data[datakey(s)])
        fsz = lead + len(content)
        plan.append((s, lo, lead, foff, content))
        s['_vm'] = lo; s['_vmsize'] = ceil(s['vmaddr'] + s['vmsize']) - lo; s['_fileoff'] = foff; s['_filesize'] = ceil(fsz)
        foff += ceil(fsz)
    le_vm = ceil(max(s['_vm'] + s['_vmsize'] for s in out_segs))
    segindex = {id(s): k for k, s in enumerate(out_segs)}
    def segoff(a):
        for k, s in enumerate(out_segs):
            if s['_vm'] <= a < s['_vm'] + s['_vmsize']: return k, a - s['_vm']
        raise Fail(f'no segment for {a:#x}')

    # ---- fixup opcodes (classic dyld info: simple, and every dyld supports it)
    rb = bytearray([0x10 | 1])   # REBASE_OPCODE_SET_TYPE_IMM pointer
    for a in sorted(rebases):
        k, o = segoff(a); rb += bytes([0x20 | k]) + uleb(o) + bytes([0x50 | 1])   # SET_SEGMENT_AND_OFFSET_ULEB, DO_REBASE_IMM_TIMES 1
    rb += b'\0'
    bd = bytearray()
    for a in sorted(binds):
        ordl, nm, addend, weak = binds[a]; k, o = segoff(a)
        if ordl <= 0: bd += bytes([0x30 | (ordl & 0xf)])            # SET_DYLIB_SPECIAL_IMM (0 self, -2 flat)
        elif ordl < 16: bd += bytes([0x10 | ordl])                   # SET_DYLIB_ORDINAL_IMM
        else: bd += bytes([0x20]) + uleb(ordl)                       # SET_DYLIB_ORDINAL_ULEB
        bd += bytes([0x40 | (1 if weak else 0)]) + nm.encode() + b'\0'   # SET_SYMBOL_TRAILING_FLAGS_IMM
        bd += bytes([0x50 | 1])                                       # SET_TYPE_IMM pointer
        bd += bytes([0x60]) + sleb(addend)                            # SET_ADDEND_SLEB
        bd += bytes([0x70 | k]) + uleb(o) + bytes([0x90])             # SET_SEGMENT_AND_OFFSET_ULEB, DO_BIND
    bd += b'\0'

    # ---- __LINKEDIT: rebase, bind, exports, function starts, data in code, one-symbol string table
    def le_data(cmdtype):
        for cmd, raw in mo['cmds']:
            if cmd == cmdtype:
                off, size = struct.unpack_from('<II', raw, 8)
                return c.read(le['vmaddr'] + (off - le['fileoff']), size) if size else b''
        return None
    exports = le_data(LC_DYLD_EXPORTS_TRIE)
    if exports is None:   # older images keep the trie in LC_DYLD_INFO(_ONLY): export_off/size at +40/+44
        for cmd, raw in mo['cmds']:
            if cmd in (0x22, LC_DYLD_INFO_ONLY):
                off, size = struct.unpack_from('<II', raw, 40)
                exports = c.read(le['vmaddr'] + (off - le['fileoff']), size) if size else b''
    if exports is None:
        raise Fail('no exports trie (old cache format not handled)')
    fstarts = le_data(LC_FUNCTION_STARTS) or b''; dic = le_data(LC_DATA_IN_CODE) or b''
    blobs = [('rebase', pad(bytes(rb), 8)), ('bind', pad(bytes(bd), 8)), ('export', pad(exports, 8)),
             ('fstarts', pad(fstarts, 8)), ('dic', pad(dic, 8)), ('strtab', pad(b' \0', 8))]
    le_file = bytearray(); where = {}
    for nm, b in blobs: where[nm] = (foff + len(le_file), len(b)); le_file += b
    le_size = len(le_file)

    # ---- load commands
    lcs = []
    def seg_cmd(s):
        nsec = len(s['sections'])
        b = struct.pack('<II16sQQQQIIII', LC_SEGMENT_64, 72 + 80 * nsec, s['name'].encode(), s['_vm'], s['_vmsize'],
                        s['_fileoff'], s['_filesize'], s['maxprot'], s['initprot'], nsec, s['flags'])
        for x in s['sections']:
            fo = 0 if x['flags'] & 0xff in (0x1, 0xc) else s['_fileoff'] + (x['addr'] - s['_vm'])
            fl = x['flags']
            if fl & 0xff in (0x6, 0x7, 0x8): fl &= ~0xff   # stubs/GOT types need an indirect symbol table; none is kept
            b += struct.pack('<16s16sQQIIIIIIII', x['sect'].encode(), s['name'].encode(), x['addr'], x['size'], fo,
                             x['align'], 0, 0, fl, 0, 0, 0)
        return b
    for s in out_segs: lcs.append(seg_cmd(s))
    lcs.append(struct.pack('<II16sQQQQIIII', LC_SEGMENT_64, 72, b'__LINKEDIT', le_vm, ceil(le_size), foff, le_size, 1, 1, 0, 0))
    r, b_, e_ = where['rebase'], where['bind'], where['export']
    lcs.append(struct.pack('<12I', LC_DYLD_INFO_ONLY, 48, r[0], r[1], b_[0], b_[1], 0, 0, 0, 0, e_[0], e_[1]))
    st = where['strtab']
    lcs.append(struct.pack('<6I', LC_SYMTAB, 24, st[0], 0, st[0], st[1]))
    # no LC_DYSYMTAB: the symbol table is empty and dyld does not require one; the header has no room to spare
    for cmd, raw in mo['cmds']:
        if cmd in (LC_SEGMENT_64, LC_SYMTAB, LC_DYSYMTAB, LC_DYLD_EXPORTS_TRIE, LC_DYLD_CHAINED_FIXUPS, LC_DYLD_INFO_ONLY, 0x22,
                   LC_SEGMENT_SPLIT_INFO, LC_CODE_SIGNATURE, 0x2a): continue   # 0x2a LC_SOURCE_VERSION: informational
        if cmd == LC_FUNCTION_STARTS: raw = struct.pack('<IIII', cmd, 16, *where['fstarts'])
        elif cmd == LC_DATA_IN_CODE: raw = struct.pack('<IIII', cmd, 16, *where['dic'])
        lcs.append(raw)
    lc = b''.join(lcs)
    first_sec = min(x['addr'] for x in sec_list(out_segs[0])) if out_segs[0]['sections'] else base + PAGE
    room = first_sec - base - 32
    if len(lc) + 16 > room: raise Fail(f'load commands need {len(lc)} bytes + 16 for a code signature, header room is {room}')
    hdr = bytearray(c.read(base, 32))
    flags = u32(hdr, 24) & ~MH_DYLIB_IN_CACHE
    struct.pack_into('<III', hdr, 16, len(lcs), len(lc), flags)
    text = data['__TEXT']; text[0:32] = hdr; text[32:32 + room] = lc + b'\0' * (room - len(lc))

    # ---- write
    tmp = out_path + '.tmp'
    with open(tmp, 'wb') as f:
        for s, lo, lead, fo, content in plan:
            f.seek(fo); f.write(b'\0' * lead + (bytes(text) if s['name'] == '__TEXT' else content))
            f.seek(fo + s['_filesize'] - 1); f.write(b'\0') if s['_filesize'] else None
        f.seek(foff); f.write(le_file)
    os.replace(tmp, out_path)

    print(f'{image_path.rsplit("/", 1)[-1]}: {len(rebases)} rebases, {len(binds)} binds '
          f'({sum(1 for v in binds.values() if v[0] == -2)} flat), {len(used_got)} shared GOT slots, '
          f'{len(lists)} method lists, {len(extra_selrefs)} new selector refs, {len(extra_strings)} B new strings')
    if report:
        for s in out_segs: print(f"  {s['name']:14} vm {s['_vm']:#x}+{s['_vmsize']:#x} file {s['_fileoff']:#x}+{s['_filesize']:#x}")
    if problems:
        for k, v in problems.items(): print(f'  UNPLACED {v} {k}: {examples[k]}')
        return 2
    return 0

def sec_list(s): return s['sections']

if __name__ == '__main__':
    a = [x for x in sys.argv[1:] if not x.startswith('--')]
    try: sys.exit(rebuild(a[0], a[1], a[2], '--report' in sys.argv))
    except Fail as e: print('FAIL:', e); sys.exit(2)
