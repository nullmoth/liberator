#include <stdint.h>
#include <assert.h>
#include <stdio.h>
/* Measured NodeClientContext layout on 26B123. These are opaque ABI words;
 * this mock does not execute callbacks or link DesktopServicesPriv. */
typedef struct {
    uint64_t word[3];
} NodeClientContext;
_Static_assert(sizeof(NodeClientContext) == 24, "context size");
static const uint64_t token = UINT64_C(0x1234567800000000);
#ifdef NATIVE_CALLEE
uint64_t NodeCreateNewNodeQuery(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e,
                                NodeClientContext q) {
    assert(a == token + 1 && b == token + 2 && c == token + 3 && e == 0);
    assert(d == 0 || d == token + 4);
    for (unsigned i = 0; i < 3; i++)
        assert(q.word[i] == (d ? token + 10 + i : 0));
    return UINT64_C(0x8765432100000000) + d;
}
#else
extern uint64_t NodeCreateNewNodeQuery(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, NodeClientContext);
int main(void) {
    for (unsigned i = 0; i < 100; i++) {
        NodeClientContext q = {{token + 10, token + 11, token + 12}};
        assert(NodeCreateNewNodeQuery(token + 1, token + 2, token + 3, token + 4, 0, q) ==
               UINT64_C(0x8765432100000000) + token + 4);
        q = (NodeClientContext){{0, 0, 0}};
        assert(NodeCreateNewNodeQuery(token + 1, token + 2, token + 3, 0, 0, q) ==
               UINT64_C(0x8765432100000000));
    }
    puts("PASS: 200 node query calls, zero and nonzero 24-byte contexts");
}
#endif
