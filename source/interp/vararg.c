// vararg.c — variadic calls across the two ABIs.
//
// THE ONE ABI DIFFERENCE THAT CANNOT BE PAPERED OVER. Apple's arm64 ABI passes EVERY variadic argument
//    on the stack, eight bytes each, doubles included. x86-64 SysV passes them in registers: integer-class in
//    rsi, rdx, rcx, r8, r9 then the stack, floating-class in xmm0..xmm7. So interpreted code calling printf
//    has carefully placed its arguments somewhere the native printf will never look, and the call "works"
//    while printing garbage — measured: argc came out as -1074791576 and a double as nan, while the function's
//    return value was correct, because only the variadic arguments are affected.
// THE FIX IS TO KNOW THE SHAPE. For the formatter family the format string itself says what the arguments
//    are, so each stack slot is routed to the integer or the floating sequence the callee will read it from.
// A function we do not recognise is NOT re-marshalled and says so under the trace, rather than guessing a
//    layout: a wrong guess here is silent corruption, and the whole point of this engine is that it is not.
#include <dlfcn.h>
#include <mach/mach_time.h>
#include "a64i.h"
#include <stdio.h>
#include <string.h>
#define A2X_VTAIL_IMPL
#include "vtail.h"            /* the native-variadic detector objc_bridge.c uses */
#include <stdlib.h>

/* the formatter family, with the zero-based index of the format argument */
static const struct { const char *name; int fmt_index; } VFMT[] = {
    {"printf", 0}, {"vprintf", -1},
    {"fprintf", 1}, {"dprintf", 1}, {"sprintf", 1},
    {"snprintf", 2},
    /* asprintf(char **strp, const char *fmt, ...) — the format is argument 1, NOT 2. It shared a
          line with snprintf and took its index; the fixup then read x2 as a char* and faulted inside
          itself (measured on identityservicesd: faulting address 0x400 == the value in x2). */
    {"asprintf", 1},
    {"syslog", 1}, {"warn", 0}, {"warnx", 0}, {"err", 1}, {"errx", 1},
    /* NSLog takes an NSString OBJECT, not a C string. It is listed here so the index is known,
          and fmt_is_object() below is what makes the format readable. */
    {"NSLog", 0},
    {"scanf", 0}, {"fscanf", 1}, {"sscanf", 1},     /* every argument is a pointer: all integer-class */
    /* THE CF FORMATTERS WERE MISSING, so their tail was whatever x3.. held. Measured: diskarbitrationd's
          CFStringCreateWithFormat(NULL, NULL, CFSTR("...%@..."), obj) faulted in objc_opt_respondsToSelector under
          __CFCopyFormattingDescription on a pointer that was never an object. Their format is a CFString (OBJFMT). */
    {"CFStringCreateWithFormat", 2}, {"CFStringAppendFormat", 2}, {"CFLog", 1},
    /* configd died in SCDynamicStoreKeyCreate(alloc, CFSTR("%@/%@"), ...) -> no network, no ssh */
    {"SCDynamicStoreKeyCreate", 1}, {"SCPreferencesPathKeyCreate", 1}, {"SCPrint", 2}, {"SCLog", 2},
    /* the _FORTIFY_SOURCE entries a release build calls instead of snprintf/sprintf, and the _l / c variants */
    {"__snprintf_chk", 4}, {"__sprintf_chk", 3},
    {"snprintf_l", 3}, {"sprintf_l", 2}, {"asprintf_l", 2}, {"printf_l", 1}, {"fprintf_l", 2},
    {"errc", 2}, {"warnc", 1}, {"asl_log", 3}, {"xpc_string_create_with_format", 0},
    /* dirhelper (27 crashes in t37): __os_log_simple(mh, uuid, uuid, subsys, type, fmt, ...) — the format
       is x6, so the tail starts at xs[7] then the overflow buffer. */
    {"_os_log_simple", 6},
    /* logind: DBLoggingLogWithFormat(ctx, CFString fmt, ...) — the format is an object */
    {"DBLoggingLogWithFormat", 1},
    /* IO80211.framework loggers: IO8Log(fmt, ...) and IO8Log2(level, fmt, ...) both end in __logv(level, fmt, va);
       airportd segfaulted in __CFCopyFormattingDescription from IO8Log2 with its %@ argument left on the arm64 stack */
    {"IO8Log", 0}, {"IO8Log2", 1},
    /* CoreUtils' print family, private so the SDK scan never saw it. sharingd crash-looped every ~11 s in
       NSAppendPrintF because its tail sat on the arm stack. Format positions read from each function's own x86 prologue,
       which saves the registers after the fixed arguments. */
    {"NSAppendPrintF", 1}, {"NSAppendPrintF_safe", 1}, {"NSPrintF", 0}, {"NSPrintF_safe", 0}, {"CFAppendPrintF", 1},
    {"AppendPrintF", 1}, {"ASPrintF", 1}, {"SNPrintF", 2}, {"SNPrintF_Add", 2}, {"MemPrintF", 2}, {"CPrintF", 2},
    {"FPrintF", 1}, {"FPrintF_safe", 1}, {"LogPrintF", 3}, {"LogPrintF_safe", 3},
    {0, 0}
};

/* THE REST OF THE FAMILY COMES FROM THE SDK, NOT FROM A LIST SOMEONE REMEMBERED. SCDynamicStoreKeyCreate
      (a CF formatter) was missing from the hand list above; AirPort Utility died in __CFAllocatorGetAllocator under
      __CFStringAppendFormatCore because its %@ arguments were read from registers that held garbage. vfmt_gen.h is
      every function the macOS SDK headers declare with a format attribute (printf / scanf / NSString / CFString),
      with the format index and whether the format is an object; interp/genfmt.py makes it by parsing clang's AST,
      never a regex. The hand table wins on a name in both, so no existing entry changes behaviour. A va_list form
      (attribute argument 0) is not in it: those are VALIST's. */
static const struct { const char *name; int fmt_index; int obj; int scan; } VFMTG[] = {
#include "vfmt_gen.h"
    {0, 0, 0, 0}
};
/* the zero-based format index for a name, -1 for a v-form, -2 when the name is not in either table */
static int vfmt_find(const char *n) {
    for (int k = 0; VFMT[k].name; k++) if (!strcmp(VFMT[k].name, n)) return VFMT[k].fmt_index;
    for (int k = 0; VFMTG[k].name; k++) if (!strcmp(VFMTG[k].name, n)) return VFMTG[k].fmt_index;
    return -2;
}

/* classify the conversions in a printf format, in order: 0 = integer-class, 1 = floating-class.
      Only the class matters — the callee itself decides how many bytes to read out of the register. */
/* CoreUtils has its own printf dialect (PrintFCore), and its print functions are the only ones that speak it:
   %a is an address, passed as a pointer (%.6a prints six bytes), never a double; %H takes a pointer, a length and
   a limit; %N (the time now) takes nothing; %V takes a format and an argument list; the ? flag takes an int of its
   own before the value. Read as C conversions, "Bluetooth address changed to: %.6a" put the pointer in a
   floating-point register and the native printer read whatever was in the integer one. */
static int vfmt_coreutils(const char *n) {
    static const char *const cu[] = { "NSAppendPrintF", "NSAppendPrintF_safe", "NSPrintF", "NSPrintF_safe",
        "CFAppendPrintF", "AppendPrintF", "ASPrintF", "SNPrintF", "SNPrintF_Add", "MemPrintF", "CPrintF", "FPrintF",
        "FPrintF_safe", "LogPrintF", "LogPrintF_safe", 0 };
    for (int k = 0; cu[k]; k++) if (!strcmp(cu[k], n)) return 1;
    return 0;
}
static int classify(const char *f, unsigned char *cls, int max, int cu) {
    int n = 0;
    for (; *f && n < max; f++) {
        if (*f != '%') continue;
        f++;
        if (*f == '%') continue;
        int is_double = 0, star = 0, extra = 0, none = 0;
        for (; *f; f++) {
            if (*f == '*') { star++; continue; }                 /* a * takes an int argument of its own */
            if (cu && *f == '?') { star++; continue; }           /* so does the CoreUtils ? flag */
            if (cu && *f == '~') continue;
            if (strchr("-+ #'0123456789.hlLqjzZt", *f)) continue;
            if (*f == '{') {
                /* {name}: an os_log annotation when a length or conversion letter follows (%{public}s), else a
                   CoreUtils extension that ends the spec (%#ll{flags}). CoreUtils %{flags} takes the value AND a
                   descriptor string: rapportd "Daemon info changed: %#ll{flags}" passed both, the old count of one
                   left the descriptor out and native PrintFWriteFlags read 0x80 (r14r). Every other extension in the
                   298 routes (mask dur error ptr pid xpc DateCF errnod uuid_t) takes one argument. */
                const char *e = strchr(f, '}');
                if (!e) break;    /* unterminated: one argument, as before r14r */
                if (e[1] && strchr("hlLqjztdiouxXcCsSpfFeEgGaA@", e[1])) { f = e; continue; }
                if (e - f - 1 == 5 && !memcmp(f + 1, "flags", 5)) extra = 1;
                f = e;
                break;
            }
            if (strchr(cu ? "eEfFgG" : "eEfFgGaA", *f)) is_double = 1;
            if (cu) {
                if (*f == 'H') extra = 2;
                else if (*f == 'V') extra = 1;
                else if (*f == 'N') none = 1;
            }
            break;
        }
        if (!*f) break;
        while (star-- > 0 && n < max) cls[n++] = 0;
        if (!none && n < max) cls[n++] = (unsigned char)is_double;
        while (extra-- > 0 && n < max) cls[n++] = 0;
    }
    return n;
}

/* scanf conversions take destination pointers, including %f. Suppressed conversions and %% take no argument.
   Reported by Raijin451 in #94 after Chess's engine overwrote its FILE while reading sjeng.rc. */
static int classify_scan(const char *f, unsigned char *cls, int max) {
    int n = 0;
    while (*f && n < max) {
        if (*f++ != '%') continue;
        if (*f == '%') { f++; continue; }
        int pos = 0, suppressed = 0;
        const char *digits = f;
        while (*f >= '0' && *f <= '9') {
            if (pos <= max) pos = pos * 10 + (*f - '0');
            f++;
        }
        if (*f == '$' && f != digits) f++;
        else { f = digits; pos = 0; }
        if (*f == '*') { suppressed = 1; f++; }
        while (*f && strchr("0123456789'hlLqjztm", *f)) f++;
        if (*f == '[') {
            f++;
            if (*f == '^') f++;
            if (*f == ']') f++;
            while (*f && *f != ']') f++;
        }
        if (!*f) break;
        f++;
        if (!suppressed) {
            int count = pos ? pos : n + 1;
            if (count > max) count = max;
            while (n < count) cls[n++] = 0;
        }
    }
    return n;
}

static int vfmt_is_scan(const char *name) {
    for (int k = 0; VFMTG[k].name; k++)
        if (!strcmp(VFMTG[k].name, name)) return VFMTG[k].scan;
    return 0;
}

/* Returns 1 when the call was re-marshalled. xs/vs are the register arrays the native door will pass. */
/* WHICH OF THE FAMILY TAKE AN OBJECT AS THE FORMAT. Kept as a list rather than a flag column so
      the table above stays readable as "name -> which argument is the format". */
static int fmt_is_object(const char *name) {
    static const char *const OBJFMT[] = { "NSLog", "CFStringCreateWithFormat", "CFStringAppendFormat", "CFLog",
                                          "SCDynamicStoreKeyCreate", "SCPreferencesPathKeyCreate", "SCPrint", "SCLog",
                                          "DBLoggingLogWithFormat", 0 };
    for (int k = 0; OBJFMT[k]; k++) if (!strcmp(OBJFMT[k], name)) return 1;
    for (int k = 0; VFMTG[k].name; k++) if (!strcmp(VFMTG[k].name, name)) return VFMTG[k].obj;   /* the SDK's NSString/CFString archetypes */
    return 0;
}

/* Copy an NSString/CFString's characters into buf as UTF-8. Returns 0 when it cannot.
    dlsym, not a link: vararg.c is host-independent C and is compiled for the arm64 truth side too,
      where a CoreFoundation link would not be wanted. A missing symbol is a refusal, never a guess. */
static int cfstring_to_c(const void *obj, char *buf, unsigned long len) {
    typedef unsigned char (*getcstr_t)(const void *, char *, long, unsigned int);
    /* The lookup is published only once it has an answer. It used to set a "tried" flag first and the function
          second, so a thread arriving between the two saw no function and refused the fixup: the format's object
          argument then stayed in a register the callee never fills, and Spotlight's mds formatted a stack address
          as an object (":EA:%@", class_respondsToSelector, exit 139) on nearly every start. Racing lookups all
          find the same address, so the store needs no lock. */
    static getcstr_t f;
    getcstr_t g = __atomic_load_n(&f, __ATOMIC_ACQUIRE);
    if (!g) {
        g = (getcstr_t)dlsym(RTLD_DEFAULT, "CFStringGetCString");
        if (g) __atomic_store_n(&f, g, __ATOMIC_RELEASE);
    }
    if (!g) return 0;
    buf[0] = 0;
    return g(obj, buf, (long)len, 0x08000100u /* kCFStringEncodingUTF8 */) && buf[0] != 0;
}

/* A va_list HANDED TO NATIVE CODE WAS THE RAW arm64 POINTER. Apple arm64 va_list is a `char *` into the
      8-byte-slot argument area; x86-64 SysV va_list is a pointer to {gp_offset, fp_offset, overflow_arg_area,
      reg_save_area}. Native vsnprintf / CFStringCreateWithFormatAndArguments read the first arm64 argument as two
      offsets and the second as the overflow pointer — Music and TV died inside CFStringCreateWithFormatAndArguments.
    THE FIX is the one the per-app bind (arm2x86.py va_conv) and objc_bridge.c arm_va2 already use: gp_offset 48 and
      fp_offset 176 say "no register arguments left", so every va_arg reads the overflow area, which IS the arm64 slot
      area (8 bytes per argument on both sides). Table: the 53 VALIST rows of the coverage sweep; in every one the
      va_list is the last fixed argument. Returns 1 when it swapped a register. */
extern FILE *a2x_errf(void);
struct a64_x86va { unsigned gp_offset, fp_offset; void *overflow_arg_area, *reg_save_area; };
static const struct { const char *name; int idx; } VALIST[] = {
    { "CFAppendPrintV", 2 },
    { "CFStringAppendFormatAndArguments", 3 },
    { "CFStringCreateStringWithValidatedFormatAndArguments", 5 },
    { "CFStringCreateWithFormatAndArguments", 3 },
    { "CGColorConversionInfoCreateFromListWithArguments", 4 },
    { "LogPrintV", 4 },
    { "NSAppendPrintV", 2 },
    { "NSErrorV", 3 },
    { "NSLogv", 1 },
    { "NSPrintV", 1 },
    { "Tcl_AppendResultVA", 1 },   /* r15b census */
    { "Tcl_AppendStringsToObjVA", 1 },   /* r15b census */
    { "Tcl_PanicVA", 1 },   /* r15b census */
    { "Tcl_SetErrorCodeVA", 1 },   /* r15b census */
    { "Tcl_VarEvalVA", 1 },   /* r15b census */
    { "VASPrintF", 2 },
    { "VCPrintF", 3 },
    { "VFPrintF", 2 },
    { "VSNPrintF", 3 },
    { "__svfscanf", 2 },
    { "__vsnprintf_chk", 5 },
    { "__vsprintf_chk", 4 },
    /* stock 27 launchd (PID 1) formats its log lines with _simple_vsnprintf: unconverted, the native
       side read the arm64 va_list as an x86 one and faulted in __simple_bprintf (initproc exit 139). */
    { "_simple_vdprintf", 2 },
    { "_simple_vesprintf", 3 },
    { "_simple_vsnprintf", 3 },
    { "_simple_vsprintf", 2 },
    /* libswiftos: (dso, return address, log, type, format, va_list) and (dso, return address, log, type, name, id,
       format, va_list). The Dock died in _os_log_encode 11 s after login with the arm64 list handed over as it was. */
    { "_swift_os_log", 5 },
    { "_swift_os_signpost_with_format", 7 },
    { "asl_vlog", 4 },
    { "clSetKernelArgsVaListAPPLE", 2 },   /* r15b census */
    { "com_err_va", 3 },   /* r15b census */
    { "curl_mvaprintf", 1 },   /* r15b census */
    { "curl_mvfprintf", 2 },   /* r15b census */
    { "curl_mvprintf", 1 },   /* r15b census */
    { "curl_mvsnprintf", 3 },   /* r15b census */
    { "curl_mvsprintf", 2 },   /* r15b census */
    { "dispatch_debugv", 2 },
    { "dsBuildListFromStringsAllocV", 3 },   /* r15b census */
    { "ippAddStringfv", 6 },
    { "ippSetStringfv", 4 },
    { "krb5_build_principal_alloc_va", 4 },   /* r15b census */
    { "krb5_build_principal_va", 4 },   /* r15b census */
    { "krb5_vset_error_message", 3 },   /* r15b census */
    { "pam_verror", 2 },   /* r15b census */
    { "pam_vinfo", 2 },   /* r15b census */
    { "pam_vprompt", 4 },   /* r15b census */
    { "snmp_vlog", 2 },   /* r15b census */
    { "sqlite3_vmprintf", 1 },   /* r15b census */
    { "vAEBuildAppleEvent", 10 },
    { "vAEBuildDesc", 3 },
    { "vAEBuildParameters", 3 },
    { "vasprintf", 2 },
    { "vasprintf_l", 3 },
    { "vasxprintf", 4 },   /* r15b census */
    { "vasxprintf_exec", 2 },   /* r15b census */
    { "vdprintf", 2 },
    { "vdprintf_l", 3 },
    { "vdxprintf", 4 },   /* r15b census */
    { "vdxprintf_exec", 2 },   /* r15b census */
    { "verr", 2 },
    { "verrc", 3 },
    { "verrx", 2 },
    { "vfprintf", 2 },
    { "vfprintf_l", 3 },
    { "vfscanf", 2 },
    { "vfscanf_l", 3 },
    { "vfwprintf", 2 },
    { "vfwprintf_l", 3 },
    { "vfwscanf", 2 },
    { "vfwscanf_l", 3 },
    { "vfxprintf", 4 },   /* r15b census */
    { "vfxprintf_exec", 2 },   /* r15b census */
    { "vprintf", 1 },
    { "vprintf_l", 2 },
    { "vscanf", 1 },
    { "vscanf_l", 2 },
    { "vsnprintf", 3 },
    { "vsnprintf_l", 4 },
    { "vsprintf", 2 },
    { "vsprintf_l", 3 },
    { "vsscanf", 2 },
    { "vsscanf_l", 3 },
    { "vswprintf", 3 },
    { "vswprintf_l", 4 },
    { "vswscanf", 2 },
    { "vswscanf_l", 3 },
    { "vsxprintf", 5 },   /* r15b census */
    { "vsxprintf_exec", 3 },   /* r15b census */
    { "vsyslog", 2 },
    { "vwarn", 1 },
    { "vwarnc", 2 },
    { "vwarnx", 1 },
    { "vwprintf", 1 },
    { "vwprintf_l", 2 },
    { "vwscanf", 1 },
    { "vwscanf_l", 2 },
    { "vxprintf", 3 },   /* r15b census */
    { "vxprintf_exec", 1 },   /* r15b census */
    { "xmlStrVPrintf", 3 },   /* r15b census */
    { "xmlTextWriterWriteVFormatAttribute", 3 },   /* r15b census */
    { "xmlTextWriterWriteVFormatAttributeNS", 5 },   /* r15b census */
    { "xmlTextWriterWriteVFormatCDATA", 2 },   /* r15b census */
    { "xmlTextWriterWriteVFormatComment", 2 },   /* r15b census */
    { "xmlTextWriterWriteVFormatDTD", 5 },   /* r15b census */
    { "xmlTextWriterWriteVFormatDTDAttlist", 3 },   /* r15b census */
    { "xmlTextWriterWriteVFormatDTDElement", 3 },   /* r15b census */
    { "xmlTextWriterWriteVFormatDTDInternalEntity", 4 },   /* r15b census */
    { "xmlTextWriterWriteVFormatElement", 3 },   /* r15b census */
    { "xmlTextWriterWriteVFormatElementNS", 5 },   /* r15b census */
    { "xmlTextWriterWriteVFormatPI", 3 },   /* r15b census */
    { "xmlTextWriterWriteVFormatRaw", 2 },   /* r15b census */
    { "xmlTextWriterWriteVFormatString", 2 },   /* r15b census */
    { "xpc_string_create_with_format_and_arguments", 1 },
};
int a64_valist_fixup(const char *name, unsigned long *xs, struct a64_x86va *va) {
    const char *n = name[0] == '_' ? name + 1 : name;
    unsigned lo = 0, hi = sizeof VALIST / sizeof VALIST[0];
    while (lo < hi) {
        unsigned mid = (lo + hi) / 2;
        int c = strcmp(VALIST[mid].name, n);
        if (c == 0) {
            int i = VALIST[mid].idx;
            if (i >= 8) {
                /* the va_list itself was passed on the arm64 stack; not rebuilt, and said so */
                fprintf(a2x_errf(), "[valist] %s: va_list is argument %d (on the stack), passed through unconverted\n", n, i);
                return 0;
            }
            if (!xs[i]) return 0;                      /* a NULL va_list stays NULL */
            va->gp_offset = 48; va->fp_offset = 176;
            va->overflow_arg_area = (void *)(uintptr_t)xs[i]; va->reg_save_area = 0;
            xs[i] = (unsigned long)(uintptr_t)va;
            return 1;
        }
        if (c < 0) lo = mid + 1; else hi = mid;
    }
    return 0;
}

/* CFGregorianDate CROSSES BY VALUE, AND THE TWO ABIs SPLIT IT DIFFERENTLY. The struct is
      {SInt32 year; SInt8 month, day, hour, minute; double second} = 16 bytes. arm64 carries it in TWO INTEGER
      registers (x0 = year..minute, x1 = the bits of `second`); x86-64 SysV classifies the second eightbyte SSE, so
      it is rdi + xmm0, and the next argument moves up to rsi. Measured: Music and TV handed the raw x1 (5.0 =
      0x4014000000000000) to CFGregorianDateGetAbsoluteTime as the time zone and died in objc_msgSend on it.
    Both directions are here because both are imported (Music, TV): GetAbsoluteTime takes it, GetGregorianDate
      returns it (arm64 x0:x1, x86 rax:xmm0). Returns 1 when it made the call; xs/vs then hold the arm64 result. */
struct a64_cfgdate { int32_t year; int8_t month, day, hour, minute; double second; };
int a64_cfgreg_door(const char *name, unsigned long tgt, unsigned long *xs, unsigned char *vs) {
    const char *n = name[0] == '_' ? name + 1 : name;
    if (!strcmp(n, "CFGregorianDateGetAbsoluteTime")) {
        struct a64_cfgdate g;
        memcpy(&g, &xs[0], 8); memcpy(&g.second, &xs[1], 8);
        double r = ((double (*)(struct a64_cfgdate, const void *))(uintptr_t)tgt)(g, (const void *)(uintptr_t)xs[2]);
        memset(vs, 0, 16); memcpy(vs, &r, 8);
        return 1;
    }
    if (!strcmp(n, "CFAbsoluteTimeGetGregorianDate")) {
        double at; memcpy(&at, vs, 8);
        struct a64_cfgdate g = ((struct a64_cfgdate (*)(double, const void *))(uintptr_t)tgt)(at, (const void *)(uintptr_t)xs[0]);
        memcpy(&xs[0], &g, 8); memcpy(&xs[1], &g.second, 8);
        return 1;
    }
    return 0;
}

/* VARIADIC ARGUMENTS PAST THE REGISTERS GO ON THE x86 STACK, IN ORDER. The C door passes x0-x5 in
      registers, then x6, x7, then stack slots read from __arm_sp. Integer arguments past the 8th were dropped and
      the door filled their slots from the raw arm stack (variadic slots 0, 1 again): snprintf("-%s%s%s%s%s%s%s",
      "1".."7") printed "-1234512", so stock 27 fsck lost -q -l and fsck_apfs refused (boot task exit 65).
      The overflow is built here and the door reads its stack arguments from it for this one call. */
/* AN INDIRECT RESULT IS x8 ON ARM64 AND rdi ON x86, WHICH SHIFTS EVERY INTEGER ARGUMENT. airportd:
      NSEnumerateMapTable(table) got rdi = x0 = the table as its result buffer and rsi = x1 = leftover junk as the
      table; x1 held an x86 function, so objc_msgSend read `55 48 89 e5 53 50` as an isa (fault 0x5053e5894868).
      sret_gen.h is measured, not remembered: every function imported by an on-disk arm64e binary whose real 27.0
      arm64e body reads x8 before writing it. Ruler: 0 of 2,209 typed scalar-return functions read x8. */
static const char *const A64_SRET[] = {
#include "sret_gen.h"
};
int a64_native_is_sret(const char *name) {
    if (!name || A2X_DBGENV("ARM2X86_NO_SRETDOOR")) return 0;
    for (int t = 0; t < 2; t++) {
        const char *n = name + t;
        if (t && name[0] != '_') break;
        unsigned lo = 0, hi = sizeof A64_SRET / sizeof A64_SRET[0];
        while (lo < hi) {
            unsigned mid = (lo + hi) / 2;
            int c = strcmp(A64_SRET[mid], n);
            if (!c) return 1;
            if (c < 0) lo = mid + 1; else hi = mid;
        }
    }
    return 0;
}

#define A64_VA_OVF_MAX 64
__thread unsigned long a64_va_ovf_buf[A64_VA_OVF_MAX];
__thread const unsigned long *a64_va_ovf;
/* fixed-arity variadics whose tail sits on the arm stack; file scope so a64_door_flags reads the same rows */
static const struct { const char *name; int nfixed, nvar; } VFIX[] = {
    {"open", 2, 1}, {"openat", 3, 1}, {"fcntl", 2, 1}, {"ioctl", 2, 1},
    {"shm_open", 2, 1}, {"sem_open", 2, 2}, {"semctl", 3, 1},
    {"open_dprotected_np", 4, 1}, {"openat_dprotected_np", 5, 1},
    /* token (as a pointer, see audit_abi.c), op, type, then up to 3 filter words */
    {"sandbox_check_by_audit_token", 3, 3},
    /* class scan (vscan.c): callees whose prologue saves no register before the al test, so B34 cannot count
       their fixed arguments. sandbox_check: logd, logd_helper, launchctl, log, apsd, wifip2pd read the path filter from
       x3, which held junk (ruler -1, native 0). execlp/execle: sshd-session, ssh, ssh-agent, ssh-keygen, edquota —
       nvar -1 = a NULL-terminated list, the 0 moves too. */
    {"sandbox_check", 3, 3}, {"reboot3", 1, 1}, {"execlp", 2, -1}, {"execle", 2, -1},
    {0, 0, 0}
};

/* WHICH OF THE FIXUPS ABOVE CAN POSSIBLY APPLY TO THIS CALLEE, decided from the name alone. The interpreter
      asked every one of them on every native call, and each answers by strcmp-ing the name against a table,
      so a plain strlen paid for ~100 string compares (34% of its samples). The name is fixed for an address,
      so the verdict is computed once per target and cached (a64_rt.c, door_lookup).
      bit0 va_list argument · bit1 CFGregorianDate by value · bit2 variadic (format, fixed-arity or object list).
    Each test mirrors the one inside the function it guards; a row added there must be added here.
      bit3 8-bit return: zero-extend al on the untyped door (narrow8.h, below). */
#include "narrow8.h"
#include "narrow8_extra.h"
/* One lookup for both tables. narrow8.h is generated from a static scan of native return widths; that scan cannot
   classify a function that is only an indirect jump (a thunk through a dispatch table), so rows for those are kept by
   hand in narrow8_extra.h. Both are sorted in strcmp order. */
static int narrow8_find(const char *const *tab, unsigned n, const char *name) {
    unsigned lo = 0, hi = n;
    while (lo < hi) {
        unsigned mid = lo + (hi - lo) / 2;
        int c = strcmp(tab[mid], name);
        if (!c) return 1;
        if (c < 0) lo = mid + 1; else hi = mid;
    }
    return 0;
}
static int narrow8_has(const char *n) {
    return narrow8_find(NARROW8, sizeof NARROW8 / sizeof NARROW8[0], n) ||
           narrow8_find(NARROW8_EXTRA, sizeof NARROW8_EXTRA / sizeof NARROW8_EXTRA[0], n);
}
unsigned a64_door_flags(const char *name) {
    if (!name) return 0;
    const char *n = name[0] == '_' ? name + 1 : name;
    unsigned f = 0;
    unsigned lo = 0, hi = sizeof VALIST / sizeof VALIST[0];
    while (lo < hi) {
        unsigned mid = (lo + hi) / 2;
        int c = strcmp(VALIST[mid].name, n);
        if (c == 0) { f |= 1; break; }
        if (c < 0) lo = mid + 1; else hi = mid;
    }
    if (!strcmp(n, "CFGregorianDateGetAbsoluteTime") || !strcmp(n, "CFAbsoluteTimeGetGregorianDate")) f |= 2;
    /* a64_variadic_fixup strips one underscore and then compares against the names below */
    const char *v = name[0] == '_' ? name + 1 : name;
    if (!strcmp(v, "syslog$DARWIN_EXTSN")) v = "syslog";
    if (!strcmp(v, "_NSDictionaryOfVariableBindings") || !strcmp(v, "NSDictionaryOfVariableBindings")) f |= 4;
    size_t bl = strcspn(v, "$");
    for (int k = 0; VFIX[k].name; k++)
        if (strlen(VFIX[k].name) == bl && !strncmp(VFIX[k].name, v, bl)) f |= 4;
    if (!strcmp(v, "ICKeyPathFromSelectors")) f |= 4;
    if (vfmt_find(v) >= 0) f |= 4;
    /* A PRIVATE BOOL COMES BACK IN al WITH GARBAGE ABOVE IT. Native _ISProcessIsRoot ends
          mov eax,[mem]; or al,cl; and al,1 — as uid 501 rax=0x2000, al=0. iconservicesagent's
          listener:shouldAcceptNewConnection: does `bl __ISProcessIsRoot; cbz w0` on all of w0, takes "root",
          then rejects every client above uid 500: no icon is ever rendered fresh and Safari's is blank.
          Same class as PRIVATE_BOOL_SPI (mksigtable.py) but for functions sigdb cannot type at all; the rows
          come from their own x86 code (retwidth.py), ruled against 2,050 typed functions with 0 int misreads. */
    if (narrow8_has(n)) f |= 8;
    return f;
}

/* The older Wi-Fi driver family (the one the renamed Broadcom stack brings) answers a scan-result request only when
   its length is exactly 0x48c; current Wi-Fi software asks with a longer record (2272 or 2280 bytes) and gets
   EINVAL, so a scan finds no networks. The two records are the same up to and including the information-element
   block at 0x8c (length at 0x8a); the newer one only has room for more elements and a few fields after them.
   So: when that family is present, ask with the length it wants and clear the part it will not write.
   Request layout: name[16], type at 16, length at 24, data pointer at 32. */
static int a2x_wl_old_family(void) {
    static int have = -1;
    if (have < 0) {
        void *(*match)(const char *) = (void *(*)(const char *))dlsym(RTLD_DEFAULT, "IOServiceMatching");
        unsigned (*get)(unsigned, void *) = (unsigned (*)(unsigned, void *))dlsym(RTLD_DEFAULT, "IOServiceGetMatchingService");
        int (*rel)(unsigned) = (int (*)(unsigned))dlsym(RTLD_DEFAULT, "IOObjectRelease");
        if (!match || !get) return 0;                /* IOKit not loaded yet: ask again next time */
        /* Only a yes is kept. The Wi-Fi daemon starts before the driver has finished loading; a no kept from then
           left scan results untranslated for the life of the process (no networks, no auto-join, until a restart). */
        static uint64_t next_ask;
        uint64_t now = mach_absolute_time();
        if (now < next_ask) return 0;
        unsigned svc = get(0, match("NMSkywalkNetworkBSDClient"));   /* consumes the dictionary */
        if (svc) { have = 1; if (rel) rel(svc); }
        else { next_ask = now + 2000000000ull; return 0; }          /* ask again after about 2 s */
    }
    return have;
}
static void a2x_wl_scan_result_len(unsigned long req, unsigned long arg) {
    if ((req & 0xffffffffUL) != 0xc02869c9UL || !arg) return;        /* SIOCGA80211 */
    struct { char name[16]; int type; int val; unsigned len; unsigned pad; void *data; } *r = (void *)(uintptr_t)arg;
    if (r->type != 11 || r->len <= 0x48c || r->len > 0x1000 || !r->data) return;
    if (!a2x_wl_old_family()) return;
    memset((char *)r->data + 0x48c, 0, r->len - 0x48c);
    r->len = 0x48c;
}
/* The request is made by the native Wi-Fi library inside the hosted program, not by guest code, so the library
   import of ioctl is pointed at a wrapper. Its stub is `jmp *[rip+d]`; the slot it jumps through is replaced when
   it holds ioctl. Every other request passes through untouched. */
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <sys/ioctl.h>
#include <stdarg.h>
#include <errno.h>
#include <unistd.h>
#include <time.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/kern_event.h>
/* Differences between the older driver family and what the current Wi-Fi library expects. Join: see below. Scan:
   - the library reads results the moment the scan request returns; the older driver scans in the background and
     posts a scan-done event, so the request waits here for that event, bounded (a read that still finds the
     driver busy waits too);
   - a second scan request while one runs is refused (ENXIO); it waits for the running one, bounded;
   - the end of the result list is the VALUE 5 returned by the request, where the older driver fails with EIO. */
/* The newest access point seen for each network name, noted from scan results as they pass through. Today's join
   request leaves the access-point address empty; the older family's key handshake needs it. */
#include <mach/mach_time.h>
#include <pthread.h>
static struct { unsigned char ssid[32], bssid[6]; unsigned char len; short rssi; } a2x_wl_ap[64];
static unsigned a2x_wl_nap; static pthread_mutex_t a2x_wl_mu = PTHREAD_MUTEX_INITIALIZER;
static void a2x_wl_note(const unsigned char *sr) {        /* one older-layout scan result */
    unsigned l = sr[0x60]; short rssi; memcpy(&rssi, sr + 0x16, 2);
    if (!l || l > 32) return;
    pthread_mutex_lock(&a2x_wl_mu);
    unsigned i;
    for (i = 0; i < a2x_wl_nap; i++) if (a2x_wl_ap[i].len == l && !memcmp(a2x_wl_ap[i].ssid, sr + 0x61, l)) break;
    if (i == a2x_wl_nap) { if (a2x_wl_nap < 64) a2x_wl_nap++; else i = 0; a2x_wl_ap[i].len = 0; }
    if (!a2x_wl_ap[i].len || rssi >= a2x_wl_ap[i].rssi || !memcmp(a2x_wl_ap[i].bssid, sr + 0x1c, 6)) {
        a2x_wl_ap[i].len = (unsigned char)l; memcpy(a2x_wl_ap[i].ssid, sr + 0x61, l);
        memcpy(a2x_wl_ap[i].bssid, sr + 0x1c, 6); a2x_wl_ap[i].rssi = rssi;
    }
    pthread_mutex_unlock(&a2x_wl_mu);
}
static int a2x_wl_find(const unsigned char *ssid, unsigned l, unsigned char *bssid) {
    int ok = 0;
    pthread_mutex_lock(&a2x_wl_mu);
    for (unsigned i = 0; i < a2x_wl_nap; i++)
        if (a2x_wl_ap[i].len == l && !memcmp(a2x_wl_ap[i].ssid, ssid, l)) { memcpy(bssid, a2x_wl_ap[i].bssid, 6); ok = 1; break; }
    pthread_mutex_unlock(&a2x_wl_mu);
    return ok;
}
static int a2x_wl_ioctl(int fd, unsigned long req, ...) {
    va_list ap; va_start(ap, req); void *arg = va_arg(ap, void *); va_end(ap);
    struct wlreq { char name[16]; int type; int val; unsigned len; unsigned pad; void *data; } *r = arg;
    unsigned long rq = req & 0xffffffffUL;
    if (!arg || (rq != 0xc02869c9UL && rq != 0x802869c8UL) || (r->type != 10 && r->type != 11 && r->type != 20 && r->type != 483 && r->type != 207) || !a2x_wl_old_family())
        return ioctl(fd, req, arg);
    if (r->type == 207) {
        /* Channel information. The older family has no such request; it answers the supported-channel list
           (type 27: version, count, then {version, channel, flags} per channel). Today's reader takes one array
           per property, 400 entries each: count at 12, channel numbers at 814, DFS at 1614, passive at 2014,
           40 MHz at 2414, 80 MHz at 2814, a 32-bit word per channel at 4816 and the 2.4 GHz mark at 6816. */
        if (rq != 0xc02869c9UL || r->len != 10016 || !r->data) return ioctl(fd, req, arg);
        struct { unsigned version, n; struct { unsigned version, channel, flags; } c[64]; } sup;
        memset(&sup, 0, sizeof sup); sup.version = 1;
        struct wlreq q = *r; q.type = 27; q.data = &sup; q.len = sizeof sup;
        int rc = ioctl(fd, req, &q);
        if (rc != 0) return rc;
        unsigned char *o = r->data; unsigned n = sup.n > 64 ? 64 : sup.n;
        memset(o, 0, r->len);
        o[0] = 1; o[12] = (unsigned char)n;
        for (unsigned i = 0; i < n; i++) {
            unsigned f = sup.c[i].flags;
            o[814 + i]  = (unsigned char)sup.c[i].channel;
            o[1614 + i] = (f & 0x100) != 0;
            o[2014 + i] = (f & 0x80) == 0;
            o[2414 + i] = (f & 0x4) != 0;
            o[2814 + i] = (f & 0x400) != 0;
            memcpy(o + 4816 + 4 * i, &f, 4);
            o[6816 + i] = (f & 0x8) != 0;
        }
        return 0;
    }
    if (r->type == 483) {
        /* A request the older family does not know. Today's join path stops when it is refused; the older family
           needs nothing done for it, so an "unsupported" answer is reported as done. */
        int rc = ioctl(fd, req, arg);
        if (rc != 0 && rq == 0x802869c8UL && (errno == EOPNOTSUPP || errno == ENOTSUP)) { errno = 0; return 0; }
        return rc;
    }
    if (rq == 0x802869c8UL) {                /* set */
        if (r->type == 20) {
            /* Join. Today's request (656 bytes) widened three 16-bit fields - mode, lower and upper
               authentication - to 32 bits and grew a tail, so every later field sits 4 bytes further on than
               the older family (548 bytes) reads it. Rebuilt in the older layout; the new tail is dropped. */
            if (r->len != 656 || !r->data) return ioctl(fd, req, arg);
            unsigned char old[0x224]; const unsigned char *n = r->data; unsigned v;
            memset(old, 0, sizeof old);
            memcpy(old, n, 4);
            memcpy(&v, n + 4, 4);  old[4] = (unsigned char)v; old[5] = (unsigned char)(v >> 8);
            memcpy(&v, n + 8, 4);  old[6] = (unsigned char)v; old[7] = (unsigned char)(v >> 8);
            memcpy(&v, n + 12, 4); old[8] = (unsigned char)v; old[9] = (unsigned char)(v >> 8);
            memcpy(old + 0xc, n + 0x10, sizeof old - 0xc);
            static const unsigned char zero[6];
            unsigned sl; memcpy(&sl, old + 0xc, 4);
            if (!memcmp(old + 0x30, zero, 6) && sl && sl <= 32) a2x_wl_find(old + 0x10, sl, old + 0x30);
            struct wlreq q = *r; q.data = old; q.len = sizeof old;
            return ioctl(fd, req, &q);
        }
        if (r->type != 10) return ioctl(fd, req, arg);
        int rc = -1;
        int ev = socket(PF_SYSTEM, SOCK_RAW, SYSPROTO_EVENT);     /* opened first so the event cannot be missed */
        if (ev >= 0) {
            struct kev_request kr = { KEV_VENDOR_APPLE, 6 /* Wi-Fi */, KEV_ANY_SUBCLASS };
            if (ioctl(ev, SIOCSKEVFILT, &kr) < 0) { close(ev); ev = -1; }
        }
        for (int i = 0; i < 80; i++) {       /* at most 8 s */
            rc = ioctl(fd, req, arg);
            if (rc == 0 || (errno != ENXIO && errno != EBUSY)) break;
            usleep(100000);
        }
        int e = errno;
        if (rc == 0 && ev >= 0) {            /* wait for this interface's scan-done event (code 10), at most 8 s */
            struct timespec t0, t; clock_gettime(CLOCK_MONOTONIC, &t0);
            for (;;) {
                clock_gettime(CLOCK_MONOTONIC, &t);
                long left = 8000 - ((t.tv_sec - t0.tv_sec) * 1000 + (t.tv_nsec - t0.tv_nsec) / 1000000);
                if (left <= 0) break;
                struct pollfd pf = { ev, POLLIN, 0 };
                if (poll(&pf, 1, (int)left) <= 0) break;
                char buf[1024]; ssize_t n = recv(ev, buf, sizeof buf, 0);
                const struct kern_event_msg *m = (const struct kern_event_msg *)buf;
                const char *d = (const char *)m->event_data;   /* the data is the interface name, 16 bytes */
                size_t nl = strnlen(r->name, 16);
                if (n < (ssize_t)((const char *)d - buf) + (ssize_t)nl) continue;
                if (m->event_code == 10 && nl && !strncmp(d, r->name, nl)) break;
            }
        }
        if (ev >= 0) close(ev);
        errno = e;
        return rc;
    }
    if (r->type != 11) return ioctl(fd, req, arg);
    unsigned len0 = r->len; int rc = -1;
    for (int i = 0; i < 100; i++) {          /* at most 10 s */
        r->len = len0;
        a2x_wl_scan_result_len(req, (unsigned long)(uintptr_t)arg);
        rc = ioctl(fd, req, arg);
        if (rc == 0) break;
        if (errno != EBUSY) break;
        usleep(100000);
    }
    if (rc == 0 && r->data && r->len >= 0x82) a2x_wl_note(r->data);
    if (rc == 0 && r->data && len0 >= 0x8d8) {
        /* Today's reader asks for 0x8e8 bytes and takes a 64-bit "last seen" time, in the system's continuous
           clock, at 0x8d0. The older family fills 0x48c bytes and gives an age in milliseconds at 0x84 instead.
           Left empty, every result looks as old as the uptime and is dropped as stale. */
        unsigned age; memcpy(&age, (char *)r->data + 0x84, 4);
        unsigned long long now = mach_continuous_time(), back = (unsigned long long)age * 1000000ULL;
        mach_timebase_info_data_t tb; mach_timebase_info(&tb);
        if (tb.numer && tb.denom) back = back * tb.denom / tb.numer;
        unsigned long long seen = now > back ? now - back : 0;
        memcpy((char *)r->data + 0x8d0, &seen, 8);
    }
    if (rc != 0 && errno == EIO) return 5;
    return rc;
}
static void a2x_wl_image(const struct mach_header *mh0, intptr_t slide) {
    static const char suffix[] = "/IO80211.framework/Versions/A/IO80211";
    Dl_info di;
    if (!dladdr(mh0, &di) || !di.dli_fname) return;
    size_t ln = strlen(di.dli_fname);
    if (ln < sizeof suffix - 1 || strcmp(di.dli_fname + ln - (sizeof suffix - 1), suffix)) return;
    const struct mach_header_64 *mh = (const struct mach_header_64 *)mh0;
    const struct load_command *lc = (const struct load_command *)(mh + 1);
    void *want = (void *)&ioctl;
    unsigned n = 0;
    for (uint32_t c = 0; c < mh->ncmds; c++, lc = (const struct load_command *)((const char *)lc + lc->cmdsize)) {
        if (lc->cmd != LC_SEGMENT_64) continue;
        const struct segment_command_64 *sg = (const struct segment_command_64 *)lc;
        if (strcmp(sg->segname, "__TEXT")) continue;
        const struct section_64 *sc = (const struct section_64 *)(sg + 1);
        for (uint32_t k = 0; k < sg->nsects; k++, sc++) {
            if ((sc->flags & SECTION_TYPE) != S_SYMBOL_STUBS) continue;
            const unsigned char *t = (const unsigned char *)(uintptr_t)(sc->addr + (uint64_t)slide);
            uint64_t step = sc->reserved2 ? sc->reserved2 : 6;
            for (uint64_t o = 0; o + 6 <= sc->size; o += step) {
                if (t[o] != 0xff || t[o + 1] != 0x25) continue;
                int32_t d; memcpy(&d, t + o + 2, 4);
                void **slot = (void **)(uintptr_t)(t + o + 6 + d);
                if (*slot != want) continue;
                mach_vm_address_t pg = (mach_vm_address_t)(uintptr_t)slot & ~(mach_vm_address_t)0xfff;
                if (mach_vm_protect(mach_task_self(), pg, 0x1000, 0, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY) != KERN_SUCCESS) {
                    fprintf(stderr, "[host] wifi: the ioctl slot could not be made writable\n"); continue;
                }
                *slot = (void *)a2x_wl_ioctl; n++;
            }
        }
    }
    if (!n) fprintf(stderr, "[host] wifi: no ioctl import found in the Wi-Fi library; scan results are not translated\n");
}
void a2x_wl_arm(void) { _dyld_register_func_for_add_image(a2x_wl_image); }

/* A nil Data made by translated code, read by the system's own Swift code.
   Optional<Data> keeps "nil" in the spare bits of the second word, and the two processor families do not have the
   same spare bits: translated code writes nil as 0xf0 in the top byte, the native libraries write and expect 0xff.
   Translated code tests the top four bits, so it reads a native nil correctly. Native code tests the whole byte, so
   it read a translated nil as a present, empty Data: every optional data field that was nil got saved as an empty
   one, and the program then failed to read its own file back.
   Generic native code asks Data's value witness table whether an optional holds a value. That witness is replaced
   with one that also recognises the translated nil. 0xf0 with nothing else set is not a valid Data in the native
   layout, so no real value is misread. Native code that tests an Optional<Data> it received directly in registers
   does not go through the witness and is not covered here. */
static unsigned (*a2x_dnil_orig)(const void *, unsigned, const void *);
static unsigned a2x_dnil_tag(const void *v, unsigned empty, const void *type) {
    if (empty) {
        /* Nested optionals use further patterns: translated code writes 0xf0, 0xb0, 0x70, 0x30 in the top byte for
           nil at depth one to four, native code 0xff, 0xbf, 0x7f, 0x3f. The native witness is asked about a copy
           that carries the native pattern, so it also answers which depth is nil. */
        uint64_t w[2]; memcpy(w, v, sizeof w);
        if (w[0] == 0 && (w[1] & 0x3fffffffffffffffULL) == 0x3000000000000000ULL) {
            w[1] |= 0x0f00000000000000ULL;
            return a2x_dnil_orig(w, empty, type);
        }
    }
    return a2x_dnil_orig(v, empty, type);
}
static void a2x_dnil_image(const struct mach_header *mh, intptr_t slide) {
    static int done; (void)slide;
    if (done) return;
    Dl_info di;
    if (!dladdr(mh, &di) || !di.dli_fname || !strstr(di.dli_fname, "Foundation")) return;
    void **md = dlsym(RTLD_DEFAULT, "$s10Foundation4DataVN");
    if (!md) return;
    done = 1;
    void **vwt = md[-1];
    /* slots: six copy/destroy witnesses, then getEnumTagSinglePayload, storeEnumTagSinglePayload, size, stride */
    if (!vwt || (uintptr_t)vwt[8] != 16 || (uintptr_t)vwt[9] != 16 || !vwt[6]) {
        fprintf(stderr, "[host] data-nil: Data's value witness table is not the expected shape; nil data is not translated\n");
        return;
    }
    mach_vm_address_t pg = (mach_vm_address_t)(uintptr_t)&vwt[6] & ~(mach_vm_address_t)0xfff;
    if (mach_vm_protect(mach_task_self(), pg, 0x1000, 0, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY) != KERN_SUCCESS) {
        fprintf(stderr, "[host] data-nil: the witness slot could not be made writable; nil data is not translated\n");
        return;
    }
    a2x_dnil_orig = (unsigned (*)(const void *, unsigned, const void *))vwt[6];
    vwt[6] = (void *)a2x_dnil_tag;
    /* The two processor families also give Data a different NUMBER of extra inhabitants: 12 on arm64 (the top
       four bits of the second word), 252 on x86_64 (the whole top byte). The runtime builds the layout of every
       translated struct that holds a Data (and of its optionals) from this count, while the translated program's
       own compiled enum-tag helpers test for the arm64 count: KeyAlignmentRecord's helper compares it with 12 and,
       on any other value, reads and writes "nil" in the Date field next to the Data. Optional<record> then read
       back wrong in native generic code (DispatchQueue.sync destroyed the real result and moved an unwritten
       one), and the stale copy's Data was released twice. Report the arm64 count, and correct Optional<Data>
       if it was laid out before this ran. Native code that knows Data's layout at compile time never reads it. */
    if (!getenv("A2X_DXI_OFF")) {
        uint32_t *xi = (uint32_t *)((char *)vwt + 0x54);
        mach_vm_address_t pg2 = (mach_vm_address_t)(uintptr_t)xi & ~(mach_vm_address_t)0xfff;
        if (pg2 == pg || mach_vm_protect(mach_task_self(), pg2, 0x1000, 0, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY) == KERN_SUCCESS) {
            if (*xi == 252) {
                *xi = 12;
                struct a2x_mdr { void **md; uintptr_t st; };
                struct a2x_mdr (*optacc)(uintptr_t, const void *) =
                    (struct a2x_mdr (*)(uintptr_t, const void *))dlsym(RTLD_DEFAULT, "$sSqMa");
                void **om = optacc ? optacc(0, md).md : 0;
                void **ovwt = om ? om[-1] : 0;
                uint32_t *oxi = ovwt ? (uint32_t *)((char *)ovwt + 0x54) : 0;
                if (oxi && *oxi == 251) {
                    mach_vm_address_t pg3 = (mach_vm_address_t)(uintptr_t)oxi & ~(mach_vm_address_t)0xfff;
                    if (mach_vm_protect(mach_task_self(), pg3, 0x1000, 0, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY) == KERN_SUCCESS)
                        *oxi = 11;
                }
                if (getenv("A2X_DNIL_LOG")) fprintf(stderr, "[host] data-xi: Data 12, Optional<Data> %u\n", oxi ? *oxi : 0);
            } else fprintf(stderr, "[host] data-xi: Data reports %u extra inhabitants, expected 252; left alone\n", *xi);
        } else fprintf(stderr, "[host] data-xi: the count could not be made writable; layouts keep the native count\n");
    }
    if (getenv("A2X_DNIL_LOG")) fprintf(stderr, "[host] data-nil: witness replaced\n");
}
/* A WebKit page process forwards every system notification its owner app observed by posting it again. On Apple
   hardware that second post stays inside the page process. Here it reaches the notification daemon, every WebKit
   app observes it and forwards it again, and the loop never ends (measured: one name posted 5.1 million times,
   about 4,400 a second, with the daemon and every WebKit app each holding a core). Listeners inside the page process
   already receive the original from the daemon, so the page process's own posts are dropped. A2X_NPOST_OFF=1 keeps
   them. */
void a2x_npost_arm(const char *gpath) {
    if (!gpath || !strstr(gpath, "/XPCServices/com.apple.WebKit.WebContent") || getenv("A2X_NPOST_OFF")) return;
    extern void *dlsym(void *, const char *);
    unsigned char *f = dlsym((void *)-2, "notify_post");
    static const unsigned char ret0[3] = { 0x31, 0xc0, 0xc3 };          /* xor eax, eax; ret */
    if (!f) { fprintf(stderr, "[npost] REFUSED: notify_post not found\n"); return; }
    mach_vm_address_t pg = (mach_vm_address_t)f & ~(mach_vm_address_t)0xfff;
    mach_vm_size_t len = (((mach_vm_address_t)f + sizeof ret0 - pg) + 0xfff) & ~(mach_vm_size_t)0xfff;
    if (mach_vm_protect(mach_task_self(), pg, len, 0, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY) != KERN_SUCCESS) {
        fprintf(stderr, "[npost] REFUSED: the page could not be made writable\n"); return; }
    memcpy(f, ret0, sizeof ret0);
    if (mach_vm_protect(mach_task_self(), pg, len, 0, VM_PROT_READ | VM_PROT_EXECUTE) != KERN_SUCCESS)
        fprintf(stderr, "[npost] the page could not be made executable again\n");
}
/* The system drawing library marks "the fragment shader can read the framebuffer" as available without asking the
   graphics card; its shaders carry a second path that reads the destination as a texture, chosen when the mark is
   clear. On a card without that ability the marked path draws blocks. The mark is one added constant in the encoder
   set-up; it is cleared here when the library loads. Refused unless the instruction run is found exactly once. */
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
static void a2x_rbfb_image(const struct mach_header *mh0, intptr_t slide) {
    static const unsigned char anchor[18] = { 0xb9,0xff,0x3f,0xff,0xff, 0x23,0x4b,0x50, 0xc1,0xe0,0x0e, 0x01,0xc8, 0x05,0x00,0x80,0x00,0x00 };
    static int done; if (done) return;
    Dl_info di; if (!dladdr(mh0, &di) || !di.dli_fname || !strstr(di.dli_fname, "/RenderBox.framework/")) return;
    done = 1;
    const struct mach_header_64 *mh = (const void *)mh0; const struct load_command *lc = (const void *)(mh + 1);
    for (uint32_t c = 0; c < mh->ncmds; c++, lc = (const void *)((const char *)lc + lc->cmdsize)) {
        const struct segment_command_64 *sg = (const void *)lc;
        if (lc->cmd != LC_SEGMENT_64 || strcmp(sg->segname, "__TEXT")) continue;
        unsigned char *t = (unsigned char *)(uintptr_t)(sg->vmaddr + (uint64_t)slide), *hit = 0; int n = 0;
        for (uint64_t o = 0; o + sizeof anchor <= sg->vmsize; o++) if (t[o] == 0xb9 && !memcmp(t + o, anchor, sizeof anchor)) { n++; hit = t + o; }
        if (n != 1) { fprintf(stderr, "[rbfb] REFUSED: the instruction run was found %d times\n", n); return; }
        unsigned char *b = hit + 15;
        mach_vm_address_t pg = (mach_vm_address_t)(uintptr_t)b & ~(mach_vm_address_t)0xfff;
        if (mach_vm_protect(mach_task_self(), pg, 0x1000, 0, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY) != KERN_SUCCESS) {
            fprintf(stderr, "[rbfb] REFUSED: the page could not be made writable\n"); return; }
        *b = 0;
        if (mach_vm_protect(mach_task_self(), pg, 0x1000, 0, VM_PROT_READ | VM_PROT_EXECUTE) != KERN_SUCCESS)
            fprintf(stderr, "[rbfb] the page could not be made executable again\n");
        if (getenv("A2X_RBFB_SAY")) fprintf(stderr, "[rbfb] framebuffer-read mark cleared\n");
        return;
    }
}
/* With the mark clear the shaders read the destination from a texture that the library itself never binds; the
   helper library binds it (a copy of the target before each draw that reads it). The drawing library is loaded
   here so that the mark is cleared and the helper is in place before the program draws anything. */
void a2x_rbfb_arm(void) {
    if (!getenv("A2X_RBFB")) return;
    _dyld_register_func_for_add_image(a2x_rbfb_image);
    if (!dlopen("/System/Library/PrivateFrameworks/RenderBox.framework/RenderBox", RTLD_NOW)) { fprintf(stderr, "[rbfb] the drawing library did not load\n"); return; }
    if (!dlopen("/Library/NullMoth/lib/rbdest.dylib", RTLD_NOW)) {
        fprintf(stderr, "[rbfb] helper not loaded (%s): drawing on the processor instead\n", dlerror());
        setenv("RB_DISABLE_GPU", "1", 1);
    }
}
void a2x_dnil_arm(void) { if (!getenv("A2X_DNIL_OFF")) _dyld_register_func_for_add_image(a2x_dnil_image); }
int a64_variadic_fixup(const char *name, const a64 *s, unsigned long *xs, unsigned char *vs) {
    if (!name) return 0;
    if (name[0] == '_') name++;
    /* Keep the actual native target; only its known variadic signature aliases. */
    if (!strcmp(name, "syslog$DARWIN_EXTSN")) name = "syslog";
    /* A NIL-TERMINATED OBJECT LIST HAS NO FORMAT, BUT IT HAS A TERMINATOR. macOS 27 Calendar died at
          start-up: "NSDictionaryOfVariableBindings failed because either one of the values is nil" for
          `firstDay, lastDay`. The macro is _NSDictionaryOfVariableBindings(@"a, b", a, b, nil): the first value
          is a fixed argument (x1) and the rest, nil included, sat on the arm stack where x86 never looks.
          Every one of them is an object, so they move slot for slot into the integer sequence after x1.
        Bounded by the six integer slots the door carries after the two fixed arguments. A longer list is
          refused out loud, never truncated. */
    if (!strcmp(name, "_NSDictionaryOfVariableBindings") || !strcmp(name, "NSDictionaryOfVariableBindings")) {
        const unsigned long *ol = (const unsigned long *)(uintptr_t)s->sp;
        int k = 0;
        while (k < 6 && ol[k]) k++;
        if (k == 6) {
            fprintf(stderr, "[xlat2] interp: %s object list longer than 6 values: NOT re-marshalled\n", name);
            return 0;
        }
        for (int j = 0; j <= k; j++) xs[2 + j] = ol[j];   /* the values, then the nil */
        return 1;
    }
    /* A NIL-TERMINATED SELECTOR LIST. ICKeyPathFromSelectors(SEL first, ..., nil) (NotesSupport) joins the
          selector names with dots. The tail sat on the arm stack, x86 read rsi.. instead, so the list never ended at
          the nil: Notes built "noteEditorController.setupAccessibility.<junk>" and KVO threw NSUnknownKeyException.
          Same shape as the object list above, one fixed argument (x0), five integer slots after it (rsi..r9).
        A longer list is refused out loud, never truncated. */
    if (!strcmp(name, "ICKeyPathFromSelectors")) {
        const unsigned long *ol = (const unsigned long *)(uintptr_t)s->sp;
        int k = 0;
        while (k < 5 && ol[k]) k++;
        if (k == 5) {
            fprintf(stderr, "[xlat2] interp: %s selector list longer than 5: NOT re-marshalled\n", name);
            return 0;
        }
        for (int j = 0; j <= k; j++) xs[1 + j] = ol[j];   /* the selectors, then the nil */
        return 1;
    }
    /* A VARIADIC WITH NO FORMAT STILL HAS ITS TAIL ON THE ARM STACK. ioctl/fcntl/open were "left to
          vararg.c" and vararg.c only knew format strings, so their third argument stayed at sp[0] while x86 read
          whatever was in x2. Measured: diskarbitrationd ioctl(fd, DKIOCGETBLOCKSIZE, &bs) wrote through that junk
          pointer -> nanov2 guard corruption in strdup on an NSXPC reply; under strict-size Guard Malloc it faulted
          in memmove on a 16-byte buffer the code had sized from bs. Every fcntl(F_SETFL), open(O_CREAT, mode) and
          ioctl in every guest took the same junk.
        Apple arm64 puts EVERY variadic argument in its own 8-byte stack slot, even with registers free, so the
          slots move into the integer registers after the fixed ones. Reading a slot the caller did not pass is
          harmless (it is the caller's stack) and the callee ignores it. */
    {
        size_t bl = strcspn(name, "$");           /* open$NOCANCEL, fcntl$NOCANCEL take the same arguments */
        for (int k = 0; VFIX[k].name; k++) {
            if (strlen(VFIX[k].name) != bl || strncmp(VFIX[k].name, name, bl)) continue;
            const unsigned long *va = (const unsigned long *)(uintptr_t)s->sp;
            int nv = VFIX[k].nvar;
            if (nv == -1) { nv = 0; while (nv < A64_VA_OVF_MAX + 8 && va[nv]) nv++; nv++; }   /* ... up to and with the 0 */
            /* x6, x7 are the callee's first two stack words (native_door.ll: 8 integers, then 16 stack words) — the
               format path fills them the same way; the old cap of six registers dropped them silently */
            if (VFIX[k].nfixed + nv > 8 + A64_VA_OVF_MAX) {
                fprintf(stderr, "[xlat2] interp: %s list of %d slot(s) is longer than the overflow area: NOT re-marshalled\n",
                        name, nv);
                return 0;
            }
            int novf = 0;
            for (int j = 0; j < nv; j++) {
                if (VFIX[k].nfixed + j < 8) xs[VFIX[k].nfixed + j] = va[j];
                else a64_va_ovf_buf[novf++] = va[j];
            }
            if (novf) a64_va_ovf = a64_va_ovf_buf;
            if (!strcmp(name, "ioctl")) a2x_wl_scan_result_len(xs[1], xs[2]);
            static int tf = -1;
            if (tf < 0) tf = A2X_DBGENV("ARM2X86_TRACE_INTERP") ? 1 : 0;
            if (tf) fprintf(stderr, "[xlat2] interp: %s fixed-arity variadic, %d slot(s) off the arm stack\n",
                            name, VFIX[k].nvar);
            return 1;
        }
    }
    int fi = vfmt_find(name);
    if (fi < 0) return 0;                        /* unknown, or a v-form that takes a va_list instead */

    /* Some of this family take the format as an NSString/CFString object. Read its characters out
          before classifying; the pointer itself is an object and scanning it finds nothing real. */
    char objfmt[1024];
    const char *fmt;
    if (fmt_is_object(name)) {
        const void *o = (const void *)(uintptr_t)s->x[fi];
        if (!o || !cfstring_to_c(o, objfmt, sizeof objfmt)) return 0;   /* never guess a layout */
        fmt = objfmt;
    } else {
        fmt = (const char *)(uintptr_t)s->x[fi];
        if (!fmt) return 0;
    }

    unsigned char cls[32];
    int n = vfmt_is_scan(name) ? classify_scan(fmt, cls, 32) : classify(fmt, cls, 32, vfmt_coreutils(name));
    if (!n) return 1;                            /* a format with no conversions needs no arguments */

    /* THE FIXED ARGUMENTS STAY WHERE THEY ARE and the variadic ones come off the arm stack in order.
          Apple's arm64 ABI starts the variadic area at sp, with each argument in its own 8-byte slot. */
    const unsigned long *va = (const unsigned long *)(uintptr_t)s->sp;
    int ngp = fi + 1;                            /* the next integer-class register slot to fill */
    int nsse = 0;
    int novf = 0;
    for (int k = 0; k < n; k++) {
        unsigned long slot = va[k];
        if (cls[k]) {
            if (nsse < 8) { memset(vs + 16 * nsse, 0, 16); memcpy(vs + 16 * nsse, &slot, 8); nsse++; }
            else if (novf < A64_VA_OVF_MAX) a64_va_ovf_buf[novf++] = slot;
        } else {
            if (ngp < 8) xs[ngp++] = slot;
            else if (novf < A64_VA_OVF_MAX) a64_va_ovf_buf[novf++] = slot;
        }
    }
    if (novf) a64_va_ovf = a64_va_ovf_buf;
    static int tr = -1;
    if (tr < 0) tr = A2X_DBGENV("ARM2X86_TRACE_INTERP") ? 1 : 0;
    if (tr) fprintf(stderr, "[xlat2] interp: %s variadic, %d args (%d integer, %d floating) off the arm stack\n",
                    name, n, ngp - fi - 1, nsse);
    return 1;
}

/* Private byte-return SPI lacks SDK declarations. Preserve its actual return width
   when the untyped C door receives unspecified high bits of the Intel register. */
int a64_native_return_is_u8(const char *name) {
    if (!name) return 0;
    const char *n = name[0] == '_' ? name + 1 : name;
    return narrow8_has(n);
}
