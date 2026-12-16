.text
.p2align 2
.globl _table_dispatch
_table_dispatch:
    mov x16, x0
    b Lbound
Lback:
    mov w0, #13
    ret
Lbound:
    cmp x16, #4
    csel x16, x16, xzr, ls
    adrp x17, Lwords@PAGE
    add x17, x17, Lwords@PAGEOFF
Lfetch:
    ldrsw x16, [x17, x16, lsl #2]
Lorigin:
    adr x17, Lorigin
    add x16, x17, x16
    br x16
Lfirst:
    mov w0, #11
    ret
Lsecond:
    mov w0, #27
    ret
Lthird:
    mov w0, #79
    ret
Lflags:
    cset w0, eq
    add w0, w0, #100
    ret
.p2align 2
Lwords:
    .long Lfirst-Lorigin
    .long Lsecond-Lorigin
    .long Lback-Lorigin
    .long Lthird-Lorigin
    .long Lflags-Lorigin
    .long Lback-Lorigin
.globl _outside_index
_outside_index:
    mov x16, #5
    adrp x17, Lwords@PAGE
    add x17, x17, Lwords@PAGEOFF
    b Lfetch
.globl _other_table
_other_table:
    mov x16, #0
    adrp x17, Lwords@PAGE
    add x17, x17, Lwords@PAGEOFF
    add x17, x17, #4
    b Lfetch
.globl _signed_word
_signed_word:
    mov x16, x1
    mov x17, x0
    ldrsw x16, [x17, x16, lsl #2]
    mov x0, x16
    ret

// Keep the dispatch table on a full text page, as in WindowManager.
.p2align 12
.space 8192
