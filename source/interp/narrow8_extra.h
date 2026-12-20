/* Hand-kept rows for the 8-bit-return table (narrow8.h is generated and is not edited by hand).
   These include dispatch thunks and partial register writes the static scan cannot classify.
   Each row says how the width was established.
   Sorted in strcmp (byte) order: the lookup binary-searches. */
static const char *const NARROW8_EXTRA[] = {
    /* macOS 27.2 SpotlightIndex sets bl to 1 on success, clears ebx on failure,
       then returns ebx in eax. The upper bytes can still belong to the caller. */
    "SIMoveDirectories",
    "SIMoveFiles",
    /* 27.2 x86_64h body: `setne al` after a call, `xor eax,eax` only on the other path; no zeroing on the true path.
       Found by the imported-and-native census (tools/retwidth/census_native.py): mds family imports, N8, was unlisted. */
    /* mds does `mov w8, w0; sub x21, x8, #1` on the result and sends it to its client as the reply status; both
       return a BOOL (success is 1). A PC capture (rax = 0x....01 with a random upper word on every call) is the proof. */
    "SIPersistentIDStoreCheckAccessAndScopesForOIDs",
    "SIPersistentIDStoreCheckSandboxForOIDs",
    /* Body read from the 27.2 x86_64h SpotlightIndex (dyld cache dump, tools/corpus/fdump_natives.sh): the true path writes
       only `sete al` (IsLocal) or `mov al,1` (FastScoping) with no zeroing of eax on that path, so bits 8..63 of rax
       are whatever the caller left. The Check*ForOIDs rows above are `mov rax,[rdi+off]; jmp rax` thunks: the target
       is a per-store callback, so those two stay on the runtime evidence only. */
    /* Whole-body scan: `test r12,r12; sete al` at the only ret, no zeroing of eax. */
    "SIResultQueueSetWakeupTrigger",
    /* Same census. Every success path ends `mov al,1` straight after a call (rax upper bits are the call's), failure
       paths `xor eax,eax`: N8. */
    /* Whole-body scan (3477 bytes): the one ret is preceded by `mov al, byte ptr [rbp-0x71]` on every path. '_' sorts
       after the capitals, so this row stays last. */
    "_SISetAllMeNamesForIndex",
};
