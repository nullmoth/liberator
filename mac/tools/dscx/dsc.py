#!/usr/bin/env python3
"""Read-only access to a dyld shared cache set (main file + numbered sub-caches), enough to rebuild one image
as a standalone file: mappings, slide info, image list, an image's load commands, and the patch table."""
import struct, mmap, os

def u32(b, o): return struct.unpack_from('<I', b, o)[0]
def u64(b, o): return struct.unpack_from('<Q', b, o)[0]
def cstr(b, o):
    e = b.find(b'\0', o); return bytes(b[o:e]).decode('utf-8', 'replace')

# dyld_cache_header field offsets (dyld-1378 include/mach-o/dyld_cache_format.h)
H_MAPOFF, H_MAPCNT = 16, 20
H_LOCALSYMOFF, H_LOCALSYMSIZE = 0x48, 0x50
H_UUID = 0x58
H_PATCHADDR, H_PATCHSIZE = 0x98, 0xa0
H_MWSOFF, H_MWSCNT = 0x138, 0x13c
H_SUBOFF, H_SUBCNT = 0x188, 0x18c
H_IMGOFF, H_IMGCNT = 0x1c0, 0x1c4
H_OBJCOPTOFF = 0x1d0

class File:
    def __init__(self, path):
        self.path = path; f = open(path, 'rb'); self.m = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ); f.close()
        b = self.m; assert b[:4] == b'dyld', path
        self.maps = []   # (addr, size, fileoff, maxprot, slideoff, slidesize, flags)
        mo, mc = u32(b, H_MWSOFF), u32(b, H_MWSCNT)
        for i in range(mc):
            o = mo + i * 56
            addr, size, foff, soff, ssz, flags, maxp, initp = struct.unpack_from('<QQQQQQII', b, o)
            self.maps.append((addr, size, foff, maxp, soff, ssz, flags))

class Cache:
    def __init__(self, main):
        self.main = File(main); b = self.main.m
        self.files = [self.main]
        so, sc = u32(b, H_SUBOFF), u32(b, H_SUBCNT)
        # dyld_subcache_entry (v2): uuid[16], cacheVMOffset u64, fileSuffix[32]
        for i in range(sc):
            o = so + i * 56
            suf = cstr(b, o + 24)
            p = main + suf
            if os.path.exists(p): self.files.append(File(p))
        self.base = self.main.maps[0][0]
        self.segs = sorted((m[0], m[1], f, m) for f in self.files for m in f.maps)
        self.images = []
        io, ic = u32(b, H_IMGOFF), u32(b, H_IMGCNT)
        for i in range(ic):
            addr, mt, ino, poff, pad = struct.unpack_from('<QQQII', b, io + i * 32)
            self.images.append((addr, cstr(b, poff)))

    def where(self, addr):
        for a, s, f, m in self.segs:
            if a <= addr < a + s: return f, m[2] + (addr - a), m
        return None, None, None

    def read(self, addr, n):
        f, off, m = self.where(addr)
        if f is None: raise KeyError(hex(addr))
        return bytes(f.m[off:off + n])

    def image_index(self, path):
        for i, (a, p) in enumerate(self.images):
            if p == path: return i
        raise KeyError(path)

    def macho(self, addr):
        """load commands of the image whose mach_header is at addr: segments with sections, other commands raw"""
        hdr = self.read(addr, 32); ncmds, sizeofcmds = u32(hdr, 16), u32(hdr, 20)
        lc = self.read(addr + 32, sizeofcmds); o = 0; segs = []; cmds = []
        for _ in range(ncmds):
            cmd, size = struct.unpack_from('<II', lc, o)
            if cmd == 0x19:
                name = lc[o+8:o+24].rstrip(b'\0').decode()
                vmaddr, vmsize, fileoff, filesize, maxp, initp, nsect, flags = struct.unpack_from('<QQQQIIII', lc, o + 24)
                secs = []
                for s in range(nsect):
                    so = o + 72 + s * 80
                    sn = lc[so:so+16].rstrip(b'\0').decode(); sg = lc[so+16:so+32].rstrip(b'\0').decode()
                    saddr, ssize, soff, salign, sreloff, snreloc, sflags = struct.unpack_from('<QQIIIII', lc, so + 32)
                    secs.append(dict(sect=sn, seg=sg, addr=saddr, size=ssize, offset=soff, align=salign, flags=sflags))
                segs.append(dict(name=name, vmaddr=vmaddr, vmsize=vmsize, fileoff=fileoff, filesize=filesize,
                                 maxprot=maxp, initprot=initp, flags=flags, sections=secs))
            cmds.append((cmd, bytes(lc[o:o+size])))
            o += size
        return dict(header=hdr, segments=segs, cmds=cmds)

    # ---- slide info v2 (x86_64): every pointer slot in a data mapping and the unslid address it holds
    def pointers(self, lo, hi):
        """{addr: target} for every pointer slot with lo <= addr < hi"""
        out = {}
        for f in self.files:
            for addr, size, foff, maxp, soff, ssz, flags in f.maps:
                if not ssz or addr + size <= lo or addr >= hi: continue
                b = f.m; ver, psz, pso, psc, peo, pec = struct.unpack_from('<IIIIII', b, soff)
                assert ver == 2, ver
                dmask, vadd = struct.unpack_from('<QQ', b, soff + 24)
                shift = (dmask & -dmask).bit_length() - 1 - 2
                first = max(0, (lo - addr) // psz); last = min(psc, (hi - addr + psz - 1) // psz)
                for pg in range(first, last):
                    st = struct.unpack_from('<H', b, soff + pso + pg * 2)[0]
                    if st == 0x4000: continue
                    starts = []
                    if st & 0x8000:
                        j = st & 0x3fff
                        while True:
                            e = struct.unpack_from('<H', b, soff + peo + j * 2)[0]
                            starts.append(e & 0x3fff); j += 1
                            if e & 0x8000: break
                    else: starts.append(st)
                    pbase = addr + pg * psz; pfile = foff + pg * psz
                    for s0 in starts:
                        o = s0 * 4
                        while True:
                            raw = u64(b, pfile + o); delta = (raw & dmask) >> shift
                            v = raw & ~dmask
                            if v: v += vadd
                            a2 = pbase + o
                            if lo <= a2 < hi: out[a2] = v
                            if not delta: break
                            o += delta
        return out

    # ---- patch table: for one client image, every use of another image's export
    def patch_uses(self, client_index):
        """[(addr_of_use, export_name, exporting_image_index, addend)] and the uniqued-GOT map {got_addr: (name, img)}"""
        b = self.main.m; pa = u64(b, H_PATCHADDR)
        hdr = self.read(pa, 160); ver = u32(hdr, 0); lver = u32(hdr, 4)
        (tA, tC, eA, eC, cA, cC, ceA, ceC, lA, lC, nA, nS) = struct.unpack_from('<12Q', hdr, 8)
        names = self.read(nA, nS)
        exps = self.read(eA, eC * 8)
        def ename(ix):
            w = u32(exps, ix * 8 + 4); return cstr(names, w & 0x0fffffff)
        def eoff(ix): return u32(exps, ix * 8)
        tbl = self.read(tA, tC * 16); clients = self.read(cA, cC * 12); cexp = self.read(ceA, ceC * 12)
        locs = self.read(lA, lC * 8)
        caddr = self.images[client_index][0]; uses = []
        for img in range(tC):
            cs, cn, es, en = struct.unpack_from('<IIII', tbl, img * 16)
            for k in range(cs, cs + cn):
                cdi, pes, pec = struct.unpack_from('<III', clients, k * 12)
                if cdi != client_index: continue
                for q in range(pes, pes + pec):
                    iei, pls, plc = struct.unpack_from('<III', cexp, q * 12)
                    nm = ename(iei)
                    for r in range(pls, pls + plc):
                        off, bits = struct.unpack_from('<II', locs, r * 8)
                        if ver >= 4: addend = 0 if bits & 1 else (bits >> 9) & 0x7fffff
                        else: addend = (bits >> 7) & 0x1f
                        weak = 0 if bits & 1 else (bits >> 8) & 1
                        uses.append((caddr + off, nm, img, addend, self.images[img][0] + eoff(iei), weak))
        got = {}
        if ver >= 3:
            gA, gC, geA, geC, glA, glC = struct.unpack_from('<6Q', hdr, 8 + 12 * 8)
            gtab = self.read(gA, gC * 8); gexp = self.read(geA, geC * 12)
            lsz = 16 if ver >= 4 else 12
            glocs = self.read(glA, glC * lsz)
            for img in range(gC):
                ps, pc = struct.unpack_from('<II', gtab, img * 8)
                for q in range(ps, ps + pc):
                    iei, pls, plc = struct.unpack_from('<III', gexp, q * 12)
                    nm = ename(iei)
                    for r in range(pls, pls + plc):
                        co = u64(glocs, r * lsz); got[self.base + co] = (nm, img)
        return ver, lver, uses, got
