# Why a machine does not work, and how to fix it

Every entry below comes from real logs people sent. Find the place your machine stops, read why, and do the fix. If yours
is not here, press **Send logs** (Mac app) or **Scan for logs and send them** (1401 for Windows) and post the report ID.

Before anything else: **use the newest 1401 and driver.** Most problems below are already fixed in a later version, and a
stick made by an old 1401 keeps the old problem until you make it again.

---

## 1. Making the stick (1401 for Windows)

| What you see | Why | Fix |
|---|---|---|
| "HTTP Error 502: Bad Gateway" from osrecovery.apple.com | A proxy or filter on your network breaks plain HTTP to Apple. | Fixed in 1.14 (1401 retries over HTTPS). Before that: a phone hotspot or another network. |
| "stream ended at 1048576 bytes", "HTTP Error 403/405", "could not reach osrecovery.apple.com" | Something between you and Apple cut the download: antivirus web scanning, a filtered network, or Apple refusing that network. | Turn off antivirus web scanning, or use a phone hotspot or a VPN, and press Next again. Or download `BaseSystem.dmg` and `BaseSystem.chunklist` with macrecovery on any computer and put them in the 1401\Recovery folder. |
| "EFI failed validation: ValidatorUnavailable: Windows application control blocked …" | Windows Smart App Control would not run OpenCore's validator. | Fixed in 1.14: 1401 checks the config against OpenCore's own sample instead. |
| "The only graphics card Windows reports is '…', with no maker or PCI ID" | Windows has no driver for the card, so the scan could not name it. | Fixed in 1.14 when the card's name says the maker (it builds with basic display). Otherwise install the card's Windows driver, restart, and run Check this PC again. |
| "Windows error 433", "the stick stopped accepting writes", "the disk is read-only", "could not erase the stick (diskpart)" | The USB stick or its port: a loose port, a failing or fake stick, or a lock switch. | Use a USB port on the back of the PC, another stick, and slide any lock switch off. |
| "Windows refused access to the stick (access denied)" | The stick is write-protected, or another program has it open (an Explorer window, Rufus, balenaEtcher, Ventoy, an antivirus scan). | Slide any lock switch off, close those programs, unplug the stick and plug it back in, then try again; if it still refuses, use another stick. |
| "this stick changed the macOS image after it was written" | The stick did not keep what was written (a failing or fake-capacity stick). At start-up this showed as "OCB: DMG has been altered". | Use another USB stick. 1.14 reads the image back to catch this before you boot. |
| "This PC has not been checked yet", "The build has no verified machine profile", "The scan changed after the EFI was built" | The steps ran out of order. | Run **Check this PC**, then **Build**, then **Create the stick**, in one go. |
| "VMware SVGA 3D" is the only graphics card | 1401 is running inside a virtual machine. | Run 1401 on the PC itself. |

## 2. Starting the stick or macOS

| What you see | Why | Fix |
|---|---|---|
| `EB.MM.AKM`, `STOP 0x16`, "StartImage failed - Aborted", "Couldn't allocate runtime area" (often Ryzen 7000/9000) | The firmware's memory map leaves boot.efi no room for macOS. | Make the stick again with the newest 1401: it builds Ryzen 7000/9000 with the right memory settings and, if one setting fails, tries the next. Restarting an old stick changes nothing. |
| Stops at `EXITBS:START` | macOS took over from the firmware and stopped before printing anything. On Intel 12th gen and newer and on AMD laptops this is usually the CPU core layout or the memory map. | Newest 1401 first. Then send the stick's `opencore-*.txt` (1401 offers to send it when the stick is plugged in). If a kernel panic shows, take a photo of the whole screen in verbose mode. |
| "This version of Mac OS X is not supported on this platform!" with a `Mac-…` code | The Mac model in the config is not one that macOS version installs on. macOS 26 refuses iMacPro1,1, and old models are refused by macOS 15. | 1.14 builds desktops with a graphics card as MacPro7,1, which runs both macOS 15 and 26. On your own EFI, 1401's "Check your EFI" names the problem. |
| The macOS install freezes about 19 minutes in (Caps Lock does nothing), Ryzen 7000/8000/9000 | These boards hang when the installer writes firmware settings. | Fixed in 1.14: make the stick again. On your own EFI: config.plist → Booter → Quirks → DisableVariableWrite = true. |
| The stick's boot hangs right after picking it, sometimes, and works after making the stick again | The stick or port is slow or failing while OpenCore reads the 900 MB recovery image. | Use a port on the back of the PC, or another stick. |
| "OCB: LoadImage failed - Unsupported", "Failed to retrieve boot file from DMG" | The recovery image on the stick is damaged. | Make the stick again on another USB stick (1.14 checks it after writing). |
| "OS.dmg.root_hash … Err(0xE)" | A stick made by an old 1401, or a recovery image for a different macOS. | Make the stick again with the newest 1401. |
| Stops at "PCI configuration" | Usually Resizable BAR or Above 4G Decoding settings. | In the BIOS: Above 4G Decoding on, CSM off. If it still stops, send the stick logs. |
| Loops at `AppleKeyStore` after installing the driver, GTX 16 / RTX 20 (Turing) | The card's firmware needed more time before the driver turned the display on. | Fixed in 1.13 (Setup adds `nvrmsettle=10000` on Turing). |
| macOS 26 installed, then a black screen with only the cursor where setup should start | Without a graphics driver macOS 26 cannot draw its first setup screens, and the driver is installed from macOS itself. | Start Recovery from the stick, open Utilities > Terminal and run `sh /Volumes/1401/NullMoth/finish-setup.sh`. It asks for an account name and password, makes the account and skips the setup screens; macOS then starts straight to the desktop, where the 1401 Mac app installs the driver. If `/Volumes/1401` is missing, run `diskutil list`, find the stick's small FAT32 partition (e.g. `disk5s1`) and `diskutil mount disk5s1`. |
| macOS 27 installed with "Set up as a new Mac", then it does not start on the next boot | macOS turns FileVault on during a new-Mac setup, and a start while the disk is still being encrypted has been reported to fail. | Reported fix (one user, not reproduced by us): start macOS 27 once, leave it running until the encryption finishes, then in System Settings > Privacy & Security turn FileVault off; if it switches itself back on, wait longer. Send logs if it still does not start. |

## 3. After installing the NVIDIA driver

| What you see | Why | Fix |
|---|---|---|
| The desktop shows for about a minute, then black with only the cursor | One minute after start-up the driver switched to showing frames straight from the card's memory. That is blank when the desktop is drawn on the Intel/AMD integrated GPU, or when the card's BAR is the small 256 MB window. | Fixed in 1.14 (the driver keeps the copy path on those machines). Before 1.14: add `-nvrmnoflip` to boot-args. |
| Black or flickering screen at 100–240 Hz, or after changing resolution or refresh rate | Fast modes above DisplayPort 1.4's bandwidth need compression (DSC), and macOS was not told. | 1.14 sends the compression settings. If it still happens, press **Send logs** while it happens: the app records the display path. |
| macOS 26 (Tahoe): black desktop | The macOS 26 version of the accelerator in the package was out of date. | Fixed in 1.14. |
| No picture after switching the monitor to another input and back | The driver only brought up displays it had not seen before. | Fixed in 1.14. Before that: unplug and replug the cable. |
| Black after about 100 s on an older Intel board without Resizable BAR (B150 and similar), log says "cannot hold … not placing" | The firmware lists no 64-bit PCI range, so the card's memory window had nowhere to go. | Fixed in 1.14. |
| The monitor stays on with a frozen picture when the display sleeps | The driver did not turn the display off. | Fixed in 1.14. |
| AMD (Ryzen) PC: the driver log shows `rm_init_adapter -> FAILED` and WindowServer loops | The AMD kernel patch set has two "Fix PAT" patches for `_mtrr_update_action`. The AMD_Vanilla authors say Shaneee's variant "can stop NVIDIA GPUs from booting" and that Algrey's is the one that works for all GPUs. | In `Kernel > Patch`, enable the Algrey / Zormeister `_mtrr_update_action` Fix PAT row for your macOS version and disable the Shaneee one (their note: [AMD_Vanilla, "Information on the fix PAT patch"](https://github.com/AMD-OSX/AMD_Vanilla)). One laptop reporter fixed `rm_init_adapter` this way. Do not enable both. Note: Hybrid laptop mode on Ryzen laptops asks for the opposite (Fix PAT off); follow the app's note there. |
| Windows go black or show an old picture until clicked; Preview shows images as blocks | An image's contents were marked up to date before the GPU had drawn them. | 1.14 includes the fix (community patch). Send logs if you still see it. |
| "Your browser does not support WebGL" | Some WebGL shaders failed to translate. | Fixed in 1.14. |
| Photos / face detection keeps crashing (mediaanalysisd) | A Metal object was freed twice in our driver. | Fixed in 1.14. |
| Hardware video encoding off on RTX 5070 Ti and similar cards | The card has no first encoder engine, and the encoder only tried that one. | Fixed in the encoder (it uses the first engine the card has). |
| "Quadro T1200 / T-series … is older than the driver supports" | The installer's list did not include every Turing workstation card. | Fixed in 1.14: every Turing or newer card is accepted. |
| The app edits the wrong OpenCore partition | Two OpenCore partitions on the macOS disk. | Fixed in 1.14 (the boot arguments decide which one started the Mac). |
| On macOS 27.2 (26B123) with A2X, About This Mac > More Info says no app can open `x-apple.systempreferences:` | LaunchServices may still list System Settings as unsupported. | From the repository root, run [`mac/tools/system-settings.sh`](../mac/tools/system-settings.sh) in the affected account without sudo. If it reports a stale entry, run `mac/tools/system-settings.sh --apply` to register just System Settings again. Retry More Info and check that General > About opens. |

## 4. Getting back in

- **Start once without the driver:** pick **1401: Start once without NVIDIA driver** in the OpenCore picker, press Y,
  then choose macOS or Recovery. The driver is back at the next start. (1.14)
- **Remove the driver:** pick **1401: Remove NVIDIA driver**, press Y, then choose macOS. It removes itself and restarts.
- **Boot logo:** disabled by default. Driver installation and updates disable an existing logo entry because it can
  prevent firmware from reaching the picker. Enable it only for a deliberate test. If the picker never appears, disable
  `NullMothLogo.efi` in the EFI configuration from another operating system; a boot argument cannot repair a pre-picker hang.

## 5. GPUs the driver does not cover yet

GTX 10 and older (Pascal, Kepler), AMD RX 7000/9000, Intel Iris Xe and Arc, and Ryzen AI graphics run macOS with basic
display (no graphics acceleration). To help support them, run **1401 Probe 2.1** on that machine: its GPU test records
what Linux's own driver does on your GPU, which is how support for a new GPU gets built.

## 6. Laptops, small memory windows, and reports

| What you see | Why | Fix |
|---|---|---|
| Laptop (muxless or "hybrid"): the NVIDIA card loads but macOS shows no NVIDIA Metal device, "0 connectors", heads 0, or `kapiInit failed` | On a laptop without a MUX switch the screen and every port are wired to the integrated GPU, so the NVIDIA card has no display output to start graphics on. | Turn on **Hybrid laptop** in the Mac app after the driver is installed (it adds a panel driver for the Intel or AMD graphics; the NVIDIA card renders and each frame goes to the screen through the integrated GPU). It is experimental: Send logs afterwards so it can be fixed. Intel Tiger Lake and newer, and Ryzen with Radeon graphics, are covered by it; if the screen stays dark, pick **1401: Start once without NVIDIA driver** in the OpenCore picker and turn it off. A BIOS Discrete GPU mode, where the laptop has one, is the other route. A monitor on a port wired to the NVIDIA card also works. |
| 1401 says Above 4G Decoding and Resizable BAR are required, and the BIOS has neither option | Some OEM firmware hides them. Without them the card's memory window can be as small as 256 MB. | Check for a BIOS update that adds them. Without them the driver runs a reduced-memory path that is slower and can flicker; it is not guaranteed to work. Do not edit boot settings by hand to force it: wrong BAR settings can stop the boot before the picker. Send logs and the report ID so the memory window can be read. |
| Metal shows as Metal 3 or unsupported for an NVIDIA card that computes fine, or a second GPU (iGPU) is listed beside it | macOS reports Metal support per GPU. The driver supplies Metal 3 for the NVIDIA card; an integrated GPU with no macOS driver is not a Metal device. | Check About This Mac > System Report > Graphics for the NVIDIA entry. If it shows Metal 3 there, nothing is wrong. If not, send logs. |
| "Driver install failed" or the download stops (1401 or the Mac app) | A blocked or filtered network, antivirus web scanning, or a file only half downloaded. | Use another network or a phone hotspot, turn off web scanning, delete the partly downloaded file, and try again with the newest version. If it still fails, send logs and post the report ID. |
| A report is empty or is only the issue template | Reports cannot be acted on without the machine's details. See CONTRIBUTING.md: unchecked reports are closed without review. | Write the report in your own words (what card, what macOS, what you see) and press **Send logs**, then post the report ID. |

### What to send for a driver problem

On the Mac, press **Send logs** in the Mac app while the problem is on screen. It records the driver-state report and the
driver's kernel log, which are what show whether the card started, what memory window it got and what the display path
did. On Windows, use **Scan for logs and send them**. Post the report ID. For a crash, also attach the `.ips` crash report
from Console > Crash Reports (or `~/Library/Logs/DiagnosticReports`).
