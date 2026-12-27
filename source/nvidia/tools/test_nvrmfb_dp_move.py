#!/usr/bin/env python3
"""Exercise the actual DP move decision with a synthetic EDID and a stub modeset."""
import os
import pathlib
import subprocess
import tempfile

fb = pathlib.Path(__file__).resolve().parents[1] / "kexts/NVRMFB/fb"
src = (fb / "nvrm-fb.cpp").read_text()
start = src.index("NVRMNVDAFramebuffer *NVRMNVDAFramebuffer::moveDpDisplay(")
move = src[start:src.index("\n}", start) + 2]
scan = src[src.index("void NVRMNVDAFramebuffer::hotplugFire("):]
scan = scan[:scan.index("\n}")]
assert scan.index("offline[k] = true") < scan.index("moveDpDisplay(") < scan.index("gNDpy++")
assert "nPending == 1" in scan
assert "displays[0] = destination ? destination : fDisplay" in src

fixture = r"""
#include <cassert>
#include <cstring>
#include "nvrm-fb-safety.h"
using NvU32 = unsigned;
using NvKmsKapiDisplay = unsigned;
constexpr bool NV_TRUE = true;
constexpr int kMillisecondScale = 1;
#define FBLOG(...) ((void)0)
int OSAddAtomic(int, int *p) { return *p; }
void OSCompareAndSwap(int a, int b, int *p) { if (*p == a) *p = b; }
void clock_interval_to_deadline(int, int, int *) {}
struct NvKmsKapiDynamicDisplayParams {
    bool connected=true, overrideEdid=false, vrrSupported=false;
    unsigned handle=0x2000;
    struct { unsigned bufferSize=256; unsigned char buffer[256]={}; } edid;
};
struct NvKmsKapiStaticDisplayInfo {
    bool internal=false, isDpMST=false;
    unsigned connectorHandle=6, headMask=15;
};
struct Display {
    unsigned handle=0x200, connector=2, headMask=3, edidSize=256, hdaConnectorType=0x400;
    bool connected=false, internal=false, mst=false, vrr=false;
    unsigned char edid[256]={};
} gDpy[2];
int gNDpy=2, gNDpyBoot=2, gSurroundMaskOrig=0;
bool modeOK=true;
struct Kms {
    bool (*validateDisplayMode)(int,unsigned,int*) = [](int,unsigned d,int*) {
        assert(d==0x2000);
        return modeOK;
    };
} kms;
struct NVRMNVDAFramebuffer {
    unsigned fIndex=0, fHead=0, fDisplay=0x200, fConnector=2, submitted=0, bytes=0;
    bool fDpyLost=true, fHotplugBorn=false, fConnectNotify=true, fOwnsHead=true;
    bool fInternal=false, fHidden=false, fProxy=false, fConsoleAperture=false;
    bool fPowerOn=true, fHeadSlept=false, fSysSlept=false, fSubmissionFaulted=false;
    bool fModeSet=true, fHaveKmsMode=false, commit=false;
    int fStopping=0, fSurf=1, fDev=1, fMode=42, fKmsMode=0, fRefreshDpModes=0, fBlackLutDeadline=0;
    struct { bool proc=true; } fConnect;
    Kms *fKms=&kms;
    bool rmGpuReady() { return true; }
    bool reflip(unsigned d) {
        assert(fDpyLost && fDisplay==0x200 && gDpy[0].handle==fDisplay);
        submitted=d;
        return commit;
    }
    void takeEdid(const unsigned char *, unsigned n) { bytes=n; }
    static NVRMNVDAFramebuffer *moveDpDisplay(const NvKmsKapiDynamicDisplayParams &,
        const NvKmsKapiStaticDisplayInfo &, unsigned, const bool *);
} screen, *gFBs[]={&screen,nullptr};
"""
cases = r"""
int main() {
    NvKmsKapiDynamicDisplayParams d;
    NvKmsKapiStaticDisplayInfo s;
    bool down[]={false,false};
    auto move = [&] { return screen.moveDpDisplay(d, s, 0x400, down); };
    auto *e=d.edid.buffer;
    memset(e+1, 255, 6);
    e[126]=1; e[127]=5;
    e[128]=2; e[255]=254;
    assert(nvrmEdidValid(e,256));
    memcpy(gDpy[0].edid,e,256);
    gDpy[1].handle=0x100;
    gDpy[1].connected=true;
    assert(!move());                          // old output not confirmed offline this scan
    down[0]=true;
    s.isDpMST=true; assert(!move()); s.isDpMST=false;
    s.headMask=2; assert(!move()); s.headMask=15;
    screen.fSysSlept=true; assert(!move()); screen.fSysSlept=false;
    screen.fConnect.proc=false; assert(!move()); screen.fConnect.proc=true;
    d.overrideEdid=true; assert(!move()); d.overrideEdid=false;
    e[128]++; e[255]--;                       // valid, same base EDID, different extension
    assert(nvrmEdidValid(e,256) && !move());
    e[128]--; e[255]++;
    memcpy(gDpy[1].edid,e,256);
    assert(!move());                          // identical twin
    gDpy[1].edidSize=0;
    modeOK=false; assert(!move()); modeOK=true;
    assert(!screen.submitted);
    assert(move()==&screen && screen.submitted==0x2000);
    assert(screen.fDpyLost && !gDpy[0].connected && gDpy[0].handle==0x200);
    assert(screen.fDisplay==0x200 && screen.fConnector==2 && !screen.fRefreshDpModes);
    screen.commit=true;
    assert(move()==&screen);
    assert(gNDpy==2 && gDpy[0].connected && !screen.fDpyLost && screen.bytes==256);
    assert(screen.fDisplay==0x2000 && gDpy[0].handle==screen.fDisplay);
    assert(screen.fConnector==6 && gDpy[0].connector==6 && gDpy[0].headMask==15);
    assert(screen.fRefreshDpModes && screen.fHaveKmsMode && screen.fKmsMode==42);
    assert(gDpy[1].handle==0x100 && gDpy[1].connected);
}
"""
with tempfile.TemporaryDirectory() as tmp:
    test = pathlib.Path(tmp) / "move.cpp"
    test.write_text(fixture + move + cases)
    exe = test.with_suffix("")
    subprocess.run([os.environ.get("CXX", "clang++"), "-std=c++17", "-I", fb, test, "-o", exe], check=True)
    subprocess.run([exe], check=True)
print("PASS: SST DP move, full EDID, offline confirmation, mode and commit failures, original slot retained")
