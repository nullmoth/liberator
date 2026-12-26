/* cc -I plugin tools/test_history.c -o test_history && ./test_history */
#include "nvmtl_slots.h"
#include <assert.h>

static nvmtl_mm_state mm;
static nvmtl_im_state im;
static nvmtl_vw_state vw;
static const void *handle(uintptr_t n) { return (const void *)(n << 8); }

static void record(uintptr_t key, uint32_t seq, int live)
{
    const void *h = handle(key);
    assert(nvmtl_mm_add(&mm, h, key == 1 ? 0 : 4096 * key, 4096, 0, "texture", seq));
    uint32_t id = nvmtl_im_add(&im, h, h, 0, 4096, h, 32, 32, 1, 0, 0, 0, seq);
    assert(id && !im.e[id - 1].layers);
    nvmtl_im_set_params(&im, id, 3, 1, 0, 1, 1, 4096);
    nvmtl_vw_add(&vw, h, h);
    assert(nvmtl_vw_find_live(&vw, h));
    if (!live) {
        nvmtl_mm_died(&mm, h, seq);
        nvmtl_im_died(&im, h, seq);
        nvmtl_vw_died(&vw, h, seq);
    }
}

int main(void)
{
    record(1, 1, 1);
    nvmtl_im_parked(&im, handle(1), 42);
    for (uint32_t i = 2; i <= 200000; i++) record(i, i, 0);
    assert(im.live == 1 && mm.live == 1 && mm.unbased == 1);
    assert(im.cap == 4096 && mm.cap == 4096 && vw.cap == 4096);
    assert(!nvmtl_im_by_img(&im, handle(2)) && !nvmtl_mm_by_mem(&mm, handle(2)));
    assert(!nvmtl_vw_find(&vw, handle(2)));
    assert(nvmtl_vw_find_live(&vw, handle(1)));
    assert(nvmtl_im_by_img(&im, handle(1))->parked == 42);
    assert(nvmtl_mm_by_mem(&mm, handle(1))->seq == 1);
    for (uint32_t i = 200001 - NVMTL_HISTORY_RECENT; i <= 200000; i++) {
        assert(nvmtl_im_by_img(&im, handle(i))->died == i);
        assert(nvmtl_vw_find(&vw, handle(i))->died == i);
        assert(!nvmtl_vw_find_live(&vw, handle(i)));
        assert(nvmtl_mm_at(&mm, 4096ull * i)->died == i);
    }
    /* Reused handle, then enough live objects to force real growth and index rebuilds. */
    for (uint32_t i = 200000; i < 210000; i++) record(i, i + 1, 1);
    assert(im.live == 10001 && mm.live == 10001 && mm.unbased == 1);
    for (uint32_t i = 200000; i < 210000; i++) {
        assert(nvmtl_im_by_img(&im, handle(i))->seq == i + 1);
        assert(nvmtl_vw_find_live(&vw, handle(i)) == nvmtl_vw_find(&vw, handle(i)));
        assert(nvmtl_mm_by_mem(&mm, handle(i))->seq == i + 1);
    }
    assert(nvmtl_im_by_view(&im, &vw, handle(1))->layers == 3);
    puts("PASS: 200000 creations, recent history, parked image, handle reuse, 10001 live resources");
    free(im.e); free(vw.e); free(mm.e);
    return 0;
}
