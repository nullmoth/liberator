#!/usr/bin/env python3
"""Arms for accelerated_ids in nullmoth-golden-gate.sh: which chips count as running on an accelerator.
The function is taken out of the script and fed saved device trees; nothing on this machine is read."""
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "..", "Resources", "nullmoth-golden-gate.sh")
fails = 0


def arm(name, ok, detail=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name)
    if not ok:
        fails += 1
        print("     " + detail.replace("\n", "\n     "))


def function_text():
    src = open(SCRIPT).read()
    a = src.index("accelerated_ids() {")
    b = src.index("\n}\n", a) + 3
    return src[a:b]


def dev(depth, name, vendor, device, klass, children=()):
    pad = "  " * depth
    out = [f"{pad}+-o {name}  <class IOPCIDevice, id 0x1, registered, matched, active, busy 0, retain 9>",
           f"{pad}  | {{", f'{pad}  |   "vendor-id" = <{vendor}>', f'{pad}  |   "device-id" = <{device}>',
           f'{pad}  |   "class-code" = <{klass}>', f"{pad}  | }}"]
    for c, state in children:
        out.append(f"{pad}  +-o {c}  <class {c}, id 0x2, {state}, busy 0, retain 5>")
        out += [f"{pad}    | {{", f'{pad}    |   "IOClass" = "{c}"', f"{pad}    | }}"]
    return out


ON = "registered, matched, active"


def ids(lines):
    with tempfile.TemporaryDirectory() as td:
        tree = os.path.join(td, "tree.txt")
        open(tree, "w").write("\n".join(lines) + "\n")
        r = subprocess.run(["/bin/bash", "-c", function_text() + '\nACCELTREE="$1"; accelerated_ids', "x", tree],
                           capture_output=True, text=True, errors="replace")
        return r.stdout.split(), r.stderr


def main():
    vega = dev(1, "GFX0@0", "02100000", "d8150000", "00000300",
               [("AMDRadeonX5000_AMDRavenGraphicsAccelerator", ON), ("AMDFramebufferVIB", ON)])
    got, err = ids(vega)
    arm("Ryzen processor graphics with an accelerator attached counts (NootedRed)", got == ["1002:15D8"], f"{got} {err}")
    xe = dev(1, "IGPU@2", "86800000", "499a0000", "00000300", [("IntelAccelerator", ON)])
    got, err = ids(xe)
    arm("Intel Xe with an accelerator attached counts (WhateverXe)", got == ["8086:9A49"], f"{got} {err}")
    got, err = ids(dev(1, "IGPU@2", "86800000", "499a0000", "00000300", [("AppleIntelFramebuffer", ON)]))
    arm("a framebuffer alone does not count", got == [], f"{got} {err}")
    got, err = ids(dev(1, "IGPU@2", "86800000", "499a0000", "00000300", [("IntelAccelerator", "!registered, !matched, inactive")]))
    arm("an accelerator that did not start does not count", got == [], f"{got} {err}")
    got, err = ids(dev(1, "GFX0@0", "de100000", "052d0000", "00000300", [("NVAccel", ON)]))
    arm("an NVIDIA card on NullMoth's own driver does not count", got == [], f"{got} {err}")
    got, err = ids(dev(1, "GFX0@0", "02100000", "bf150000", "00000300", [("NMXAccelerator", ON)]))
    arm("an AMD chip on NullMoth's test driver does not count", got == [], f"{got} {err}")
    got, err = ids(dev(1, "XHC@14", "86800000", "ed7a0000", "30030c00", [("SomeAccelerator", ON)]))
    arm("a device that is not a display does not count", got == [], f"{got} {err}")
    both = dev(1, "PEG0@1", "86800000", "011c0000", "00040600") + dev(2, "GFX0@0", "02100000", "df730000", "00000300",
           [("AMDRadeonX6000_AMDNavi22GraphicsAccelerator", ON)]) + xe
    got, err = ids(both)
    arm("a card behind a bridge and built-in graphics are both found, and the bridge is not",
        got == ["1002:73DF", "8086:9A49"], f"{got} {err}")
    print("all passed" if not fails else f"{fails} failed")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
