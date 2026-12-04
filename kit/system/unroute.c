/* unroute: give back Apple's own program from a routed one.
 * A route is Apple's universal file with one extra Intel half added in front
 * (the interpreter, signed with the identifier ".a2xhost-mac"). Taking that half
 * out and laying the remaining halves down the way the linker tools do gives the
 * file Apple shipped, byte for byte.
 *   unroute --check FILE        prints: route <sha256 of Apple's file> | plain | other <why>
 *   unroute FILE OUT            writes Apple's file to OUT (never in place)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <arpa/inet.h>
#include <CommonCrypto/CommonDigest.h>

#define FAT_MAGIC_BE 0xcafebabeu
#define CPU_X86_64 0x01000007u
struct arch { uint32_t cputype, cpusubtype, offset, size, align; };

static int fail(const char *why) { printf("other %s\n", why); return 2; }

int main(int argc, char **argv) {
    int check = argc == 3 && !strcmp(argv[1], "--check");
    if (!check && argc != 3) { fprintf(stderr, "usage: unroute --check FILE | unroute FILE OUT\n"); return 64; }
    const char *in = check ? argv[2] : argv[1];
    int fd = open(in, O_RDONLY);
    if (fd < 0) return fail("cannot open");
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode)) return fail("not a regular file");
    if (st.st_size < 8) { puts("plain"); return 1; }
    const uint8_t *p = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    if (p == MAP_FAILED) return fail("cannot map");
    uint32_t magic, n;
    memcpy(&magic, p, 4); memcpy(&n, p + 4, 4);
    if (ntohl(magic) != FAT_MAGIC_BE) { puts("plain"); return 1; }
    n = ntohl(n);
    if (n < 2 || n > 16 || 8 + (uint64_t)n * 20 > (uint64_t)st.st_size) { puts("plain"); return 1; }
    struct arch a[16]; int route = -1;
    for (uint32_t i = 0; i < n; i++) {
        uint32_t w[5]; memcpy(w, p + 8 + i * 20, 20);
        a[i].cputype = ntohl(w[0]); a[i].cpusubtype = ntohl(w[1]); a[i].offset = ntohl(w[2]);
        a[i].size = ntohl(w[3]); a[i].align = ntohl(w[4]);
        if ((uint64_t)a[i].offset + a[i].size > (uint64_t)st.st_size || a[i].align > 20) return fail("bad arch table");
        if (a[i].cputype == CPU_X86_64 && a[i].size > 12 &&
            memmem(p + a[i].offset, a[i].size, ".a2xhost-mac", 13)) route = (int)i;
    }
    if (route < 0) { puts("plain"); return 1; }
    /* lay the remaining halves down in their order, each on its own alignment */
    uint32_t keep = n - 1, hdr = 8 + keep * 20;
    uint64_t cur = hdr, total = 0; uint32_t off[16];
    for (uint32_t i = 0; i < n; i++) {
        if ((int)i == route) continue;
        uint64_t al = 1ull << a[i].align;
        cur = (cur + al - 1) & ~(al - 1);
        off[i] = (uint32_t)cur; cur += a[i].size; total = cur;
    }
    if (total > 0xffffffffull) return fail("too large");
    uint8_t *out = calloc(1, (size_t)total);
    if (!out) return fail("no memory");
    uint32_t be = htonl(FAT_MAGIC_BE); memcpy(out, &be, 4);
    be = htonl(keep); memcpy(out + 4, &be, 4);
    uint32_t k = 0;
    for (uint32_t i = 0; i < n; i++) {
        if ((int)i == route) continue;
        uint32_t w[5] = { htonl(a[i].cputype), htonl(a[i].cpusubtype), htonl(off[i]), htonl(a[i].size), htonl(a[i].align) };
        memcpy(out + 8 + k * 20, w, 20); k++;
        memcpy(out + off[i], p + a[i].offset, a[i].size);
    }
    if (check) {
        unsigned char d[CC_SHA256_DIGEST_LENGTH];
        CC_SHA256(out, (CC_LONG)total, d);
        printf("route ");
        for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) printf("%02x", d[i]);
        putchar('\n');
        return 0;
    }
    int o = open(argv[2], O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (o < 0) return fail("cannot create the output (it must not exist)");
    for (uint64_t done = 0; done < total; ) {
        ssize_t wn = write(o, out + done, (size_t)(total - done));
        if (wn <= 0) { close(o); unlink(argv[2]); return fail("write failed"); }
        done += (uint64_t)wn;
    }
    if (fsync(o) || close(o)) { unlink(argv[2]); return fail("write failed"); }
    puts("route written");
    return 0;
}
