// A Swift-style relative jump table in a code page. Keep the following
// page in __text too, so the table is not on the last unsealed page.
.text
.p2align 12
.globl _choose
_choose:
    cmp     w0, #2
    csel    x16, x0, xzr, ls
    adrp    x17, Ltable@PAGE
    add     x17, x17, Ltable@PAGEOFF
    ldrsw   x16, [x17, x16, lsl #2]
Ldispatch:
    adr     x17, Ldispatch
    add     x16, x17, x16
    br      x16
Lzero:
    mov     w0, #7
    ret
Lone:
    mov     w0, #11
    ret
Ltwo:
    mov     w0, #19
    ret
.p2align 2
Ltable:
    .long   Lzero - Ldispatch
    .long   Lone - Ldispatch
    .long   Ltwo - Ldispatch

.p2align 12
.globl _signed_load
_signed_load:
    mov     x17, x0
    mov     x16, x1
    ldrsw   x16, [x17, x16, lsl #2]
    mov     x0, x16
    ret
