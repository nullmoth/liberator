# NullMoth Golden Gate: driver package (macOS 27.2, build 26B123)

Installs the NullMoth NVIDIA driver for macOS 27: the kernel extensions and their kernel collection, the loader that
hands the collection to the kernel at start-up, and the Metal driver with its Vulkan back end and settings.

1401 runs this for you in the last step of Golden Gate. By hand:

    sudo bash install-driver.sh              shows what it would do, changes nothing
    sudo bash install-driver.sh --apply      installs
    sudo bash install-driver.sh --uninstall  puts back every file it replaced and removes every file it added
    sudo bash install-driver.sh --system "/Volumes/X" --data "/Volumes/X - Data" [--local-ai] [--dry-run | --apply | --uninstall]

Every file is checked against MANIFEST before anything is touched. A replaced file is kept first under
`/Library/NullMoth/golden-gate/driver/orig`. It writes one log, `/Library/NullMoth/golden-gate/driver/install.log`.
It refuses any macOS build but 26B123.

Maxwell and Pascal cards (experimental, only when asked for): `--legacy-nvidia` installs a second collection in place
of the standard one: NVIDIA's own 387 resource manager behind NullMoth's bridge (NVRMLegacy). It is chosen only on a
machine with a Maxwell or Pascal card (device id 1340-1d7f) and no card the standard driver takes.

The kit cannot carry NVIDIA's web driver, so the collection is made on the user's machine. Golden Gate's finish step
does it from macOS 26 (macOS 27's kmutil does not link x86_64 collections) with `legacy-27.sh`:

- it downloads NVIDIA's package from NVIDIA and checks it against the pin (size and SHA-256);
- it takes the four resource-manager extensions;
- it sets NVIDIA's OS lock to the macOS 27 build;
- it links them with `legacy/NVRMLegacy.kext` (this package) and the six NullMoth extensions in `payload`.

The result goes into a private copy of this package as

    MANIFEST-legacy                 the same line format as MANIFEST
    payload-legacy/Library/KernelCollections/AuxiliaryKernelExtensions.kc
    payload-legacy/Library/Extensions/{NVDAStartupWeb,NVDAResmanWeb,NVDAGM100HalWeb,NVDAGP100HalWeb,NVRMLegacy}.kext/...

A package that carries those two already is used as it is. When the collection cannot be made, the standard driver is
installed instead, and so it is by install-driver.sh whenever the request finds no collection in the package.
MANIFEST-legacy may name only that collection and those five extensions. The choice is remembered
(`/Library/NullMoth/golden-gate/driver/legacy-nvidia`); `--no-legacy-nvidia` takes it back, and the next install then
removes the five extensions it placed. `--uninstall` removes whatever either list placed.

The auxiliary-collection loader runs under the kit's own names: job `com.nullmoth.auxkcload`
(`/System/Library/LaunchDaemons/com.nullmoth.auxkcload.plist`, which launchd starts early) and program
`/Library/NullMoth/bringup/auxkcload`. An earlier kit put them on Apple's names (`com.apple.kernelmanagement.auxkcload`,
`/usr/libexec/auxkcload`); an install removes those two files when, and only when, their content is the kit's own.
`auxkcload-job.sh` holds the shared logic.

## System Settings icons on the RTX 3080 and RTX 4070

On build 26B123 the CPU fallback can draw a coloured tile without its symbol. The installer lets
`iconservicesagent` use Metal when the only NVIDIA GPU is an RTX 3080 (`10de:2206`) or RTX 4070
(`10de:2786`). The matching audio function (`1aef` or `22bc`, respectively) is optional. Both cards
require the same stock rules and NVMTL and NVK checksums. The installer verifies the package,
then removes the exclusion from the installed copy of `nvmtl-allow.txt`. It preserves custom
rules and linked files on these configurations.

IconServices can still return an old tile after the new policy takes effect. Once the icon agent
is using Metal, run the following from the repository root as the logged-in user.

    clang -fobjc-arc -framework Foundation -framework CoreGraphics tests/native/settings_icons.m -o settings_icons
    ./settings_icons

The test requests 24 pt and 32 pt images at both 1x and 2x regardless of the current display.
Privacy & Security uses some of the same symbols as the sidebar under its own type identifiers.
For example, Network and Local Network have independent entries. A zero foreground count means
the white symbol is missing. A negative count indicates an invalid image or a failed lookup.

For zero counts, `./settings_icons --refresh-blank` asks IconServices to render only the affected
identifiers, sizes and scales again. Recheck with `./settings_icons` in a new process. No cache
removal is needed. Reopen System Settings on the affected display before checking Files and
Folders, Local Network, Bluetooth and FileVault in Privacy & Security, and Firewall in Network.
Moving an open window between displays can reuse an image from the previous scale. Also check
Safari, Maps and FaceTime in the Dock for transparent layered icons.

## Local AI (opt-in)

`--local-ai` also stages Local AI: **[Hackintosh-cuda](https://github.com/GeekAudio/Hackintosh-cuda) by
[GeekAudio](https://github.com/GeekAudio)**, which runs llama.cpp's CUDA backend on the NVIDIA card through the driver's
NVK. It is bundled with his permission and ships as he packaged it (`ai/Hackintosh-cuda-v3.3.0.zip`, with its own
LICENSE). 1401 asks before it passes the flag. The installer only copies the zip and `ai_install.sh` to
`/Library/NullMoth/ai` on the macOS 27 data volume. After macOS 27 starts with the driver, run
`/Library/NullMoth/ai/ai_install.sh` as yourself: it installs for your account and runs a short GPU test.
`--uninstall` removes what was staged; an install in your own Library stays.

`ai_install.sh` is the NVIDIA driver's own Local AI step, unchanged. When the kit is made,
`stage-ai.sh <this package folder> Hackintosh-cuda-v3.3.0.zip` copies the zip into `ai/` and pins its SHA-256 into the
package's `ai_install.sh`; without that pin the installer stages nothing and says so.
