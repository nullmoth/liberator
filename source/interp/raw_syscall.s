// raw_syscall.s - one x86_64 Darwin system call for a guest `svc`, with up to eight arguments.
//
//   int a2x_raw_syscall(unsigned long num, const unsigned long a[8], unsigned long out[2])
//
// num carries the x86_64 class bits (0x2000000 BSD, 0x1000000 Mach, 0x3000000 machdep). Arguments 1-6 go in
// rdi rsi rdx r10 r8 r9; 7 and 8 go on the user stack above a return-address slot, which is where the kernel's
// argument munger reads them (a libsystem stub is reached by `call`, so [rsp] is a return address). out[0..1]
// = rax, rdx after the call. Returns the carry flag: 1 = the call failed and out[0] is the errno.
    .text
    .globl _a2x_raw_syscall
    .p2align 4
_a2x_raw_syscall:
    pushq   %rbp
    movq    %rsp, %rbp
    pushq   %rbx
    pushq   %r12
    movq    %rdx, %r12          // out
    movq    %rsi, %rbx          // a
    movq    %rdi, %rax          // number
    subq    $8, %rsp            // 16-byte alignment across the three pushes below
    pushq   56(%rbx)            // argument 8
    pushq   48(%rbx)            // argument 7
    pushq   $0                  // the return-address slot
    movq    0(%rbx), %rdi
    movq    8(%rbx), %rsi
    movq    16(%rbx), %rdx
    movq    24(%rbx), %r10
    movq    32(%rbx), %r8
    movq    40(%rbx), %r9
    syscall
    setc    %cl
    addq    $32, %rsp
    movq    %rax, 0(%r12)
    movq    %rdx, 8(%r12)
    movzbl  %cl, %eax
    popq    %r12
    popq    %rbx
    popq    %rbp
    ret
