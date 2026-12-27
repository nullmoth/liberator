#!/usr/bin/env python3
"""Build the ARM64 regression guest and run it with an isolated A2X host."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile


def xcrun(*args):
    return subprocess.check_output(["xcrun", *args], text=True).strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", type=Path, help="isolated a2xhost-mac executable")
    args = parser.parse_args()
    host = args.host.resolve(strict=True)
    here = Path(__file__).resolve().parent
    sdk = os.environ.get("HOST_SDK") or xcrun("--sdk", "macosx", "--show-sdk-path")
    swift = os.environ.get("SWIFTC") or xcrun("--find", "swiftc")
    clang = os.environ.get("CLANG") or xcrun("--find", "clang")
    # Swift's driver uses a Unix-domain socket. Keep its temporary path short.
    with tempfile.TemporaryDirectory(prefix="fs.", dir="/tmp") as tmp:
        out = Path(tmp)
        env = dict(os.environ, TMPDIR=tmp, SDKROOT=sdk)
        target = "arm64-apple-macosx27.2"
        def run(*cmd):
            subprocess.run(cmd, env=env, check=True)
        run(swift, "-sdk", sdk, "-target", target, "-module-cache-path", str(out/"cache"),
            "-import-objc-header", str(here/"shapes.h"), "-parse-as-library", "-O",
            "-c", str(here/"methods.swift"), "-o", str(out/"methods.o"))
        run(clang, "-target", target, "-isysroot", sdk, "-fobjc-arc",
            "-c", str(here/"main.m"), "-o", str(out/"main.o"))
        guest = out/"float_struct_args"
        run(swift, "-sdk", sdk, "-target", target, str(out/"methods.o"), str(out/"main.o"), "-o", str(guest))
        run("/usr/bin/codesign", "-fs", "-", str(guest))
        env["A2X_GUEST"] = str(guest)
        return subprocess.run([str(host)], env=env).returncode


if __name__ == "__main__":
    raise SystemExit(main())
