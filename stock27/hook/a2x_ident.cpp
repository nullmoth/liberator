/*
 * a2x_ident.cpp - the Apple board identity of this machine.
 *
 * Apple silicon Macs carry their board name in the device tree root as "target-type" (J775d) and
 * "target-sub-type" (J775dAP). Software Update asks Apple for updates by that name; with none, Apple offers
 * nothing. The name is given by the boot argument a2xtarget=<board>AP and published here once, at start.
 * Without the argument nothing is changed.
 */
#include <IOKit/IORegistryEntry.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOService.h>
#include <libkern/c++/OSIterator.h>
#include <pexpert/pexpert.h>
#include <string.h>
#include <sys/sysctl.h>
#include <sys/errno.h>
#include <i386/cpuid.h>

extern "C" int a2x_ident_start(void);

/* hw.target: the kernel answers it from a platform call that an Intel platform expert leaves empty, and the
 * system's own identity library reads the board name from this sysctl. The answer becomes the published name. */
static char a2x_target_name[32];

static int
a2x_hw_target(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2, struct sysctl_req *req)
{
	if (req->newptr != USER_ADDR_NULL)
		return EPERM;
	return SYSCTL_OUT(req, a2x_target_name, strlen(a2x_target_name) + 1);
}

/* The kernel's own hw.target entry is constant data. An entry registered later under the same name is found
 * first by a lookup by name, which is how the identity library asks. The hw node is found by walking the root
 * list (entries added at run time, then, behind the anchor entry, the kernel's own), because its list is not a
 * symbol a driver can link against. */
#define A2X_OID_ANCHOR ((int)0x80000000)

static struct sysctl_oid a2x_hw_target_oid = {
	.oid_parent = NULL,
	.oid_link = { NULL },
	.oid_number = OID_AUTO,
	.oid_kind = (int)(CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED | CTLFLAG_KERN | CTLFLAG_OID2),
	.oid_arg1 = NULL,
	.oid_arg2 = 0,
	.oid_name = "target",
	.oid_handler = a2x_hw_target,
	.oid_fmt = "A",
	.oid_descr = "board name",
	.oid_version = SYSCTL_OID_VERSION,
	.oid_refcnt = 0,
};

static struct sysctl_oid *
a2x_find_oid(struct sysctl_oid_list *list, const char *name)
{
	struct sysctl_oid *o = SLIST_FIRST(list), *rest = NULL;
	int n = 0;

	for (int pass = 0; pass < 2; pass++) {
		for (; o && n < 4096; o = SLIST_NEXT(o, oid_link), n++) {
			if (o->oid_number == A2X_OID_ANCHOR) {
				rest = o->oid_arg1 ? *(struct sysctl_oid **)o->oid_arg1 : NULL;
				continue;
			}
			if (o->oid_name && strcmp(o->oid_name, name) == 0)
				return o;
		}
		o = rest; rest = NULL;
	}
	return NULL;
}

static struct sysctl_oid_list *
a2x_find_hw(void)
{
	struct sysctl_oid *o = a2x_find_oid(&sysctl__children, "hw");

	return (o && (o->oid_kind & CTLTYPE) == CTLTYPE_NODE) ? (struct sysctl_oid_list *)o->oid_arg1 : NULL;
}

/* Test rigs only (boot argument a2xnovmm=1): a virtual machine tells Apple's update service it is one, and the
 * service then asks for updates under a name Apple has none for. With the argument, kern.hv_vmm_present reads 0
 * so a virtual test machine asks the way real hardware does. Real hardware never needs it. */
static void
a2x_hide_vmm(void)
{
	unsigned int on = 0;

	if (!PE_parse_boot_argn("a2xnovmm", &on, sizeof on) || on != 1)
		return;
	/* The kernel answers from its cached processor features. Start-up timing was settled with the hypervisor
	 * visible; only the cached bit is cleared, afterwards. */
	i386_cpu_info_t *ci = cpuid_info();
	if (ci && (ci->cpuid_features & CPUID_FEATURE_VMM)) {
		ci->cpuid_features &= ~CPUID_FEATURE_VMM;
		IOLog("a2x-ident: test rig, hypervisor flag hidden\n");
	} else {
		IOLog("a2x-ident: a2xnovmm given, no hypervisor flag\n");
	}
}

/* One 8-byte aligned store into read-only kernel data, with CR0.WP cleared and interrupts off - the same
 * way the exec hook patches live code. A handler pointer is 8 bytes and aligned, so the store cannot tear. */
static void
a2x_write_ptr(volatile void **dst, void *val)
{
	uint64_t flags, cr0;

	__asm__ volatile ("pushfq; popq %0; cli" : "=r" (flags) :: "memory");
	__asm__ volatile ("movq %%cr0, %0" : "=r" (cr0));
	__asm__ volatile ("movq %0, %%cr0" :: "r" (cr0 & ~(uint64_t)0x10000) : "memory");
	*dst = val;
	__asm__ volatile ("mfence" ::: "memory");
	__asm__ volatile ("movq %0, %%cr0" :: "r" (cr0) : "memory");
	if (flags & 0x200)
		__asm__ volatile ("sti" ::: "memory");
}

static int
a2x_take_hw_target(void)
{
	struct sysctl_oid_list *hw = a2x_find_hw();
	struct sysctl_oid *o;

	if (!hw)
		return 0;
	/*  ANSWER IN PLACE FIRST, the way machdep.cpu.brand_string is answered.
	    Registering a second "target" entry under hw is reachable by ENUMERATION ONLY: measured in the VM
	   on one boot, `sysctl -a | grep hw.target` printed J775dAP while `sysctl -n hw.target` stayed
	   EMPTY, and sysctlbyname("hw.target") is exactly what libMobileGestalt and the identity library call -
	   so the board name never reached the thing that asks for it. The kernel's own entry is a string whose
	   storage is a writable global, so writing the name there is seen by BOTH lookups, and it keeps us off
	   the hw OID list, which is read-only on macOS 27 (writing it was a page-fault panic). */
	o = a2x_find_oid(hw, "target");
	/* Diagnostic: the in-place write fell through on the first VM boot, so print what the kernel's entry
	   actually is before deciding how to answer it. CTLTYPE_STRING is 3; a SYSCTL_PROC has a handler and a
	   NULL arg1, which cannot be written into. */
	if (o)
		IOLog("a2x-ident: hw.target oid kind 0x%x type %d arg1 %p arg2 %d handler %p\n",
		    o->oid_kind, (int)(o->oid_kind & CTLTYPE), o->oid_arg1, o->oid_arg2, (void *)o->oid_handler);
	else
		IOLog("a2x-ident: hw.target oid NOT FOUND in the hw list\n");
	/*  The kernel's hw.target is CTLTYPE_STRING with a HANDLER and arg1 == NULL (measured in the VM,
: kind 0x84e00003, arg1 0, arg2 26). There is no buffer to write a name into, so the only way to
	   make sysctlbyname("hw.target") answer - which is what libMobileGestalt and the identity library call -
	   is to answer through our own handler. */
	if (o && (o->oid_kind & CTLTYPE) == CTLTYPE_STRING && !o->oid_arg1 && o->oid_handler) {
		a2x_write_ptr((volatile void **)&o->oid_handler, (void *)a2x_hw_target);
		if (o->oid_handler == a2x_hw_target)
			return 3;
	}
	if (o && (o->oid_kind & CTLTYPE) == CTLTYPE_STRING && o->oid_arg1) {
		size_t cap = o->oid_arg2 > 0 ? (size_t)o->oid_arg2 : sizeof a2x_target_name;
		if (strlen(a2x_target_name) + 1 <= cap) {
			strlcpy((char *)o->oid_arg1, a2x_target_name, cap);
			return 2;
		}
	}
	a2x_hw_target_oid.oid_parent = hw;
	sysctl_register_oid(&a2x_hw_target_oid);
	return 1;
}

/* a2x.board_id: the board name Software Update reports for this machine. On an Intel kernel the update service
 * reads it from the "board-id" property of the platform device, which the firmware tables fill with the name the
 * boot loader was given. Root writes the Apple board name here once the system is up, so the drivers that chose
 * their settings from the firmware's name at start keep them. Reading returns the name last written, or nothing. */

/* The internal-variant answer every Apple framework consults comes from kern.osvariant_status.
 * It is NOT writable from userspace (sysctl -w answers "Operation not permitted") and it does not
 * appear in the sysctl enumeration at all - by-name only, exactly like hw.target - so it is taken
 * the same way hw.target is.
 * The value is supplied by a boot-arg rather than invented here, because the useful value is not a
 * forged "internal" bit pattern: 0 means nothing has been determined, and that is what makes
 * libsystem fall back to its own filesystem checks. That fallback is the behaviour we want. */
static uint64_t a2x_osvariant_value;

static int
a2x_osvariant(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	return SYSCTL_OUT(req, &a2x_osvariant_value, sizeof a2x_osvariant_value);
}

static struct sysctl_oid_list *
a2x_find_kern(void)
{
	struct sysctl_oid *o = a2x_find_oid(&sysctl__children, "kern");

	return (o && (o->oid_kind & CTLTYPE) == CTLTYPE_NODE) ? (struct sysctl_oid_list *)o->oid_arg1 : NULL;
}

/* Returns 2 = the backing variable was written, 3 = the handler was replaced, 0 = not found,
 * -1 = the write did not stick. The caller logs which, so a silent no-op cannot look like success. */
static int
a2x_take_osvariant(void)
{
	struct sysctl_oid_list *kernlist = a2x_find_kern();
	struct sysctl_oid *o;

	if (!kernlist)
		return 0;
	o = a2x_find_oid(kernlist, "osvariant_status");
	if (!o)
		return 0;

	/* A quad sysctl backed by a variable: writing the variable is what every later reader sees.
	 * One aligned 8-byte store with CR0.WP cleared and interrupts off, the same way the exec hook
	 * patches live code - the datum is 8 bytes and aligned, so the store cannot tear. */
	if (o->oid_arg1) {
		volatile uint64_t *slot = (volatile uint64_t *)o->oid_arg1;
		uint64_t flags, cr0;

		__asm__ volatile ("pushfq; popq %0; cli" : "=r" (flags) :: "memory");
		__asm__ volatile ("movq %%cr0, %0" : "=r" (cr0));
		__asm__ volatile ("movq %0, %%cr0" :: "r" (cr0 & ~(uint64_t)0x10000) : "memory");
		*slot = a2x_osvariant_value;
		__asm__ volatile ("mfence" ::: "memory");
		__asm__ volatile ("movq %0, %%cr0" :: "r" (cr0) : "memory");
		if (flags & 0x200)
			__asm__ volatile ("sti" ::: "memory");
		return (*slot == a2x_osvariant_value) ? 2 : -1;
	}
	if (o->oid_handler) {
		a2x_write_ptr((volatile void **)&o->oid_handler, (void *)a2x_osvariant);
		return (o->oid_handler == a2x_osvariant) ? 3 : -1;
	}
	return 0;
}

extern "C" { extern struct sysctl_oid_list sysctl__a2x_children; }
static char a2x_board_name[16];

static int
a2x_board_id(struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2, struct sysctl_req *req)
{
	char t[16];
	int e;

	(void)oidp;
	if (req->newptr == USER_ADDR_NULL)
		return SYSCTL_OUT(req, a2x_board_name, strlen(a2x_board_name) + 1);
	if (req->newlen < 3 || req->newlen >= sizeof t)
		return EINVAL;
	memset(t, 0, sizeof t);
	e = SYSCTL_IN(req, t, req->newlen);
	if (e)
		return e;
	t[sizeof t - 1] = 0;
	size_t n = strlen(t);
	if (n < 3 || n > 15)
		return EINVAL;
	for (size_t i = 0; i < n; i++) {
		char c = t[i];
		if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '-'))
			return EINVAL;
	}
	IORegistryEntry *root = IORegistryEntry::fromPath("/", gIODTPlane);
	if (!root)
		return ENOENT;
	root->setProperty("board-id", (void *)t, (unsigned int)(n + 1));
	root->release();
	strlcpy(a2x_board_name, t, sizeof a2x_board_name);
	IOLog("a2x-ident: board-id set to %s\n", t);
	return 0;
}

static struct sysctl_oid a2x_board_id_oid = {
	.oid_parent = &sysctl__a2x_children,
	.oid_link = { NULL },
	.oid_number = OID_AUTO,
	.oid_kind = (int)(CTLTYPE_STRING | CTLFLAG_RW | CTLFLAG_LOCKED | CTLFLAG_OID2),
	.oid_arg1 = NULL,
	.oid_arg2 = 0,
	.oid_name = "board_id",
	.oid_handler = a2x_board_id,
	.oid_fmt = "A",
	.oid_descr = "board name reported to Software Update",
	.oid_version = SYSCTL_OID_VERSION,
	.oid_refcnt = 0,
};

/* a2x.identity: the Apple identity macOS 27 sees, written once by root early in the start (the keepalive):
 * "<model>|<serial>|<chip id>|<unique chip id>|<processor name>", e.g. "Mac17,15|ABCDEF1234|0x6050|0123456789abcdef|
 * Apple M5 Ultra". One boot-loader config serves Tahoe and macOS 27 on the same drive, so the Intel identity Tahoe
 * needs stays in the firmware tables and macOS 27 gets its own here, only while it runs:
 *   - the platform device's "model" and "IOPlatformSerialNumber", and the device tree root's "model": About This
 *     Mac named the PC an "iMac Pro (2017)" because the 12-character Intel serial decodes to one;
 *   - /chosen "chip-id" and "unique-chip-id": the sign-in daemon builds the device's identity from them and
 *     logged "Failed to get ChipID (0) or ECID (0) for secureDeviceId" on every Apple Account sign-in;
 *   - hw.model and machdep.cpu.brand_string, answered the way hw.target is (an entry registered later under the
 *     same name is found first). */
static char a2x_model[32], a2x_brand[64];
static int a2x_identity_set;

static int
a2x_sysctl_str(char *v, struct sysctl_req *req)
{
	if (req->newptr != USER_ADDR_NULL)
		return EPERM;
	return SYSCTL_OUT(req, v, strlen(v) + 1);
}

static bool a2x_plain(const char *t, size_t n, const char *extra)
{
	for (size_t i = 0; i < n; i++) {
		char c = t[i];
		if ((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) continue;
		if (extra && strchr(extra, c)) continue;
		return false;
	}
	return true;
}
static bool a2x_hex(const char *t, uint64_t *out)
{
	uint64_t v = 0; size_t n = 0;
	if (t[0] == '0' && (t[1] == 'x' || t[1] == 'X')) t += 2;
	for (; *t; t++, n++) {
		char c = *t; int d;
		if (c >= '0' && c <= '9') d = c - '0'; else if (c >= 'a' && c <= 'f') d = c - 'a' + 10; else if (c >= 'A' && c <= 'F') d = c - 'A' + 10; else return false;
		if (n >= 16) return false;
		v = (v << 4) | (uint64_t)d;
	}
	if (n == 0) return false;
	*out = v; return true;
}

static int
a2x_identity(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2, struct sysctl_req *req)
{
	char t[160], *f[5];
	int e, nf = 0;

	if (req->newptr == USER_ADDR_NULL)
		return SYSCTL_OUT(req, a2x_model, strlen(a2x_model) + 1);
	if (a2x_identity_set)
		return EBUSY;                                   /* once per start */
	if (req->newlen < 9 || req->newlen >= sizeof t)
		return EINVAL;
	memset(t, 0, sizeof t);
	if ((e = SYSCTL_IN(req, t, req->newlen)))
		return e;
	t[sizeof t - 1] = 0;
	for (char *p = t, *q; nf < 5 && p; p = q) { q = strchr(p, '|'); if (q) *q++ = 0; f[nf++] = p; }
	if (nf != 5) return EINVAL;
	size_t lm = strlen(f[0]), ls = strlen(f[1]), lb = strlen(f[4]);
	uint64_t chip = 0, ecid = 0;
	if (lm < 4 || lm >= sizeof a2x_model || !a2x_plain(f[0], lm, ",")) return EINVAL;
	if (ls < 10 || ls > 12 || !a2x_plain(f[1], ls, NULL)) return EINVAL;
	if (!a2x_hex(f[2], &chip) || chip == 0 || chip > 0xFFFF) return EINVAL;
	if (!a2x_hex(f[3], &ecid) || ecid == 0) return EINVAL;
	if (lb < 3 || lb >= sizeof a2x_brand || !a2x_plain(f[4], lb, " -")) return EINVAL;

	IORegistryEntry *pe = IORegistryEntry::fromPath("IOService:/");
	IORegistryEntry *dt = IORegistryEntry::fromPath("/", gIODTPlane);
	IORegistryEntry *ch = IORegistryEntry::fromPath("/chosen", gIODTPlane);
	if (!pe || !dt || !ch) { if (pe) pe->release(); if (dt) dt->release(); if (ch) ch->release(); return ENOENT; }
	pe->setProperty("model", (void *)f[0], (unsigned int)(lm + 1));
	if (OSString *sn = OSString::withCString(f[1])) { pe->setProperty("IOPlatformSerialNumber", sn); sn->release(); }
	dt->setProperty("model", (void *)f[0], (unsigned int)(lm + 1));
	uint32_t chip32 = (uint32_t)chip;
	ch->setProperty("chip-id", &chip32, sizeof chip32);
	ch->setProperty("unique-chip-id", &ecid, sizeof ecid);
	pe->release(); dt->release(); ch->release();
	strlcpy(a2x_model, f[0], sizeof a2x_model);
	strlcpy(a2x_brand, f[4], sizeof a2x_brand);
	/* The kernel's own sysctl lists (hw, machdep.cpu) live in read-only memory on macOS 27: adding an entry to them
	   from here was a page fault in sysctl_register_oid, a kernel panic the moment the identity was set (
	   reproduced in the VM). machdep.cpu.brand_string reads the processor record on every call, so the name is
	   written there. */
	i386_cpu_info_t *ci = cpuid_info();
	strlcpy(ci->cpuid_brand_string, f[4], sizeof ci->cpuid_brand_string);
	/* The graphics card's name in About This Mac and System Information is the PCI device's "model". On Apple silicon
	   the GPU is part of the chip and carries the chip's name, so every display-class PCI device gets the processor
	   name here; the card's own name is kept beside it as "nm-card-model" for reports. Only this string changes:
	   vendor-id, device-id and the Metal device name stay the card's, because drivers match on the IDs and apps
	   choose features by the Metal name. */
	if (OSDictionary *md = IOService::serviceMatching("IOPCIDevice")) {
		if (OSIterator *it = IOService::getMatchingServices(md)) {
			unsigned named = 0;
			while (IOService *d = OSDynamicCast(IOService, it->getNextObject())) {
				OSData *cc = OSDynamicCast(OSData, d->getProperty("class-code"));
				if (!cc || cc->getLength() < 4) continue;
				const uint8_t *c = (const uint8_t *)cc->getBytesNoCopy();
				if (c[2] != 0x03) continue;                                    /* base class 03: display controller */
				if (!d->getProperty("nm-card-model"))
					if (OSObject *old = d->getProperty("model")) d->setProperty("nm-card-model", old);
				d->setProperty("model", (void *)f[4], (unsigned int)(lb + 1));
				named++;
			}
			it->release();
			IOLog("a2x-ident: %u display device(s) named %s\n", named, f[4]);
		}
		md->release();
	}
	a2x_identity_set = 1;
	IOLog("a2x-ident: identity %s, chip 0x%llx, %s\n", f[0], (unsigned long long)chip, f[4]);
	return 0;
}

static struct sysctl_oid a2x_identity_oid = {
	.oid_parent = &sysctl__a2x_children, .oid_link = { NULL }, .oid_number = OID_AUTO,
	.oid_kind = (int)(CTLTYPE_STRING | CTLFLAG_RW | CTLFLAG_LOCKED | CTLFLAG_OID2),
	.oid_arg1 = NULL, .oid_arg2 = 0, .oid_name = "identity", .oid_handler = a2x_identity, .oid_fmt = "A",
	.oid_descr = "Apple identity macOS 27 sees", .oid_version = SYSCTL_OID_VERSION, .oid_refcnt = 0,
};

/* Apple's software update decides what kind of Mac it is on from the device tree: a node /chosen/iBoot means
 * Apple silicon, and only then does it look for the install variant named by hw.target. Without the node it looks
 * for the variant of an Intel Mac without a security chip, which macOS 27 updates do not carry, and stops with
 * "unknown variant for x86legacyap". The node carries no properties; its presence is the whole answer.
 * Behind the boot argument a2xiboot=1 until every other reader of the node has been checked. */
static void
a2x_publish_iboot(void)
{
	uint32_t on = 0;

	if (!PE_parse_boot_argn("a2xiboot", &on, sizeof on) || on != 1)
		return;
	IORegistryEntry *have = IORegistryEntry::fromPath("/chosen/iBoot", gIODTPlane);
	if (have) { have->release(); return; }
	IORegistryEntry *chosen = IORegistryEntry::fromPath("/chosen", gIODTPlane);
	if (!chosen) { IOLog("a2x-ident: no /chosen in the device tree, iBoot node not published\n"); return; }
	IORegistryEntry *node = new IORegistryEntry;
	if (node && node->init()) {
		node->setName("iBoot");
		if (node->attachToParent(chosen, gIODTPlane))
			IOLog("a2x-ident: published /chosen/iBoot\n");
		else
			IOLog("a2x-ident: /chosen/iBoot did not attach\n");
	} else {
		IOLog("a2x-ident: /chosen/iBoot could not be made\n");
	}
	if (node) node->release();
	chosen->release();
}

extern "C" int
a2x_ident_start(void)
{
	char t[32];

	sysctl_register_oid(&a2x_board_id_oid);
	sysctl_register_oid(&a2x_identity_oid);
	a2x_hide_vmm();
	a2x_publish_iboot();
	{
		/* PE_parse_boot_argn's numeric form is int-sized, so the 64-bit value is read as text
		 * and parsed here. Accepts decimal or 0x-hex. */
		char ovs[32];

		memset(ovs, 0, sizeof ovs);
		/* CALIBRATION: log the parse result either way. A silent block cannot be
		 * told apart from "the boot-arg was not seen", and that ambiguity already
		 * cost one VM boot. Both names are tried because a long boot-args line is
		 * a suspect in itself. */
		bool got = PE_parse_boot_argn("a2xosvariant", ovs, sizeof ovs) && ovs[0];
		if (!got) {
			memset(ovs, 0, sizeof ovs);
			got = PE_parse_boot_argn("a2xosv", ovs, sizeof ovs) && ovs[0];
			if (got)
				IOLog("a2x-ident: osvariant via short name a2xosv\n");
		}
		if (!got) {
			/* Stop guessing why the arg is invisible and print the command line the
			 * kernel actually handed us. Two hypotheses died here already (string
			 * length, then arg position), both of which this one line would have
			 * settled immediately. */
			extern char *PE_boot_args(void);
			const char *cl = PE_boot_args();
			char head[160];

			head[0] = 0;
			if (cl) {
				strlcpy(head, cl, sizeof head);
				IOLog("a2x-ident: PE_boot_args[0..159] = %s\n", head);
			} else {
				IOLog("a2x-ident: PE_boot_args() returned NULL\n");
			}
			IOLog("a2x-ident: osvariant boot-arg NOT SEEN\n");
		}
		if (got) {
			uint64_t v = 0;
			const char *q = ovs;
			int hex = 0;

			ovs[sizeof ovs - 1] = 0;
			if (q[0] == '0' && (q[1] == 'x' || q[1] == 'X')) { hex = 1; q += 2; }
			for (; *q; q++) {
				int d;
				if (*q >= '0' && *q <= '9') d = *q - '0';
				else if (hex && *q >= 'a' && *q <= 'f') d = *q - 'a' + 10;
				else if (hex && *q >= 'A' && *q <= 'F') d = *q - 'A' + 10;
				else break;
				v = hex ? ((v << 4) + (uint64_t)d) : (v * 10u + (uint64_t)d);
			}
			a2x_osvariant_value = v;
			int tov = a2x_take_osvariant();
			IOLog("a2x-ident: osvariant_status -> 0x%llx (%s)\n", v,
			    tov == 3 ? "handler replaced" : tov == 2 ? "written in place" :
			    tov == -1 ? "WRITE FAILED" : "not found");
		}
	}
	memset(t, 0, sizeof t);
	if (!PE_parse_boot_argn("a2xtarget", t, sizeof t) || t[0] == 0)
		return 0;
	t[sizeof t - 1] = 0;
	size_t n = strlen(t);
	/* board names are short and plain: letters and digits only */
	if (n < 3 || n > 15) { IOLog("a2x-ident: a2xtarget ignored (length)\n"); return -1; }
	for (size_t i = 0; i < n; i++) {
		char c = t[i];
		if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))) {
			IOLog("a2x-ident: a2xtarget ignored (character)\n"); return -1;
		}
	}
	IORegistryEntry *root = IORegistryEntry::fromPath("/", gIODTPlane);
	if (!root) { IOLog("a2x-ident: no device tree root\n"); return -1; }
	root->setProperty("target-sub-type", (void *)t, (unsigned int)(n + 1));
	strlcpy(a2x_target_name, t, sizeof a2x_target_name);
	int took = a2x_take_hw_target();
	if (t[n - 2] == 'A' && t[n - 1] == 'P') { t[n - 2] = 0; n -= 2; }
	root->setProperty("target-type", (void *)t, (unsigned int)(n + 1));
	root->release();
	IOLog("a2x-ident: board %s, hw.target %s\n", t, took == 3 ? "handler replaced" : took == 2 ? "in place" : took ? "added (enumeration only)" : "not found");
	return 1;
}
