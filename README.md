<div align="center">

<img src="docs/logo.svg" width="112" height="112" alt="Floxif Offline Cleaner Logo" />

# Floxif Offline Cleaner (`WinRestore`)

**Bare-Metal Pre-Boot Virus Removal (`Win32/Floxif.H` / `FloodFix.7` / `Pioneer`) & Config-Safe Windows ISO System-File Recovery**

[![Language: Rust](https://img.shields.io/badge/Rust-no__std%20bare--metal-orange?logo=rust)](https://www.rust-lang.org/)
[![Architecture: x86_64](https://img.shields.io/badge/Arch-x86__64%20%28amd64%29-blue)](#workspace-architecture)
[![Boot: Legacy BIOS + UEFI Secure Boot](https://img.shields.io/badge/Boot-BIOS%20%2B%20UEFI%20Shim%2016.1%20%2F%20MOK-brightgreen)](#quick-start)
[![Suite: Windows 7-11 Native](https://img.shields.io/badge/Windows%20Tools-Win7%20SP1%20--%20Win11%20Native-0078D6)](#main-tools)
[![Latest Release](https://img.shields.io/github/v/release/david568303/Floxif-Offline-Cleaner?color=2EA043&label=Release)](https://github.com/david568303/Floxif-Offline-Cleaner/releases/latest)
[![Target: Win32/Floxif.H](https://img.shields.io/badge/Target-Win32%2FFloxif.H%20%7C%20FloodFix.7%20%7C%20Pioneer-red)](#target-virus-profile-win32floxifh)

</div>

---

**WinRestore** boots directly from USB in **Legacy BIOS** or **UEFI (with Secure Boot via Microsoft-signed Shim 16.1 + MOK)** so **Windows never loads during disinfection**. Because the OS kernel and user-mode processes never start, active malware API hooks (`WinVerifyTrust`, `CreateFileW`, `RegOpenKeyEx`, `KiUserExceptionDispatcher`), file locks, and process injection are completely bypassed while the disk is cleaned and factory Windows binaries are restored from an official Microsoft `.iso`.

> [!IMPORTANT]
> **Config-Safe Guarantee:** WinRestore restores **only existing modified Windows system binaries** (`C:\Windows\*`) from an official Windows `.iso` (`install.wim`). It **never** overwrites user files, `BCD`, `bootmgr`, `.cfg`/`.ini`/`.xml`/`.json`/`.dat`/`.reg` files, or legitimate registry settings—touching the registry **only** to surgically clear confirmed Floxif `AppInit_DLLs` (`symsrv.dll`) + `LoadAppInit_DLLs`.

---

## Main Tools

<div align="center">
<table>
  <tr>
    <td align="center" width="33%" valign="top">
      <br/>
      <a href="#all-in-one-usb-builder-winrestore-builderexe">
        <img src="docs/logo-builder.svg" width="84" height="84" alt="WinRestore-Builder USB Icon" />
      </a>
      <h4><code>WinRestore-Builder.exe</code></h4>
      <p><img src="https://img.shields.io/badge/Pre--Boot%20USB-BIOS%20%2B%20UEFI%20MOK-2F81F7?style=flat-square" alt="Pre-Boot USB" /></p>
      <p>Creates &amp; updates the bare-metal recovery USB (Legacy BIOS + UEFI Secure Boot Shim 16.1/MOK) with 7-layer hardware lock &amp; built-in vaccine.</p>
      <p><a href="#all-in-one-usb-builder-winrestore-builderexe"><b>Details</b></a> &nbsp;&middot;&nbsp; <a href="https://github.com/david568303/Floxif-Offline-Cleaner/releases/latest"><b>Download</b></a></p>
    </td>
    <td align="center" width="33%" valign="top">
      <br/>
      <a href="#live-drive-folder--file-disinfection-scanner-floxif-scannerexe">
        <img src="docs/logo-scanner.svg" width="84" height="84" alt="Floxif-Scanner Lupa Icon" />
      </a>
      <h4><code>Floxif-Scanner.exe</code></h4>
      <p><img src="https://img.shields.io/badge/Live%20Cleaner-Drive%20%7C%20Folder%20%7C%20File-2EA043?style=flat-square" alt="Live Cleaner" /></p>
      <p>Windows 7–11 GUI cleaner for drives, USBs, folders &amp; files: O(1)-RAM surgical repair, <code>.exe.dat</code> restore &amp; <code>.infected</code> quarantine.</p>
      <p><a href="#live-drive-folder--file-disinfection-scanner-floxif-scannerexe"><b>Details</b></a> &nbsp;&middot;&nbsp; <a href="https://github.com/david568303/Floxif-Offline-Cleaner/releases/latest"><b>Download</b></a></p>
    </td>
    <td align="center" width="33%" valign="top">
      <br/>
      <a href="#pure-2-layer-surgical-floxif-vaccine-floxif-vaccineexe--built-in">
        <img src="docs/logo-vaccine.svg" width="84" height="84" alt="Floxif-Vaccine Syringe Icon" />
      </a>
      <h4><code>Floxif-Vaccine.exe</code></h4>
      <p><img src="https://img.shields.io/badge/Permanent%20Patch-2--Layer%20Surgical-CF222E?style=flat-square" alt="Permanent Patch" /></p>
      <p>One-shot Win7–11 immunization (<code>symsrv.dll\</code> NTFS lock + signed-only <code>AppInit_DLLs</code>). Halts spreading on infected PCs; 0% CPU/RAM, reversible.</p>
      <p><a href="#pure-2-layer-surgical-floxif-vaccine-floxif-vaccineexe--built-in"><b>Details</b></a> &nbsp;&middot;&nbsp; <a href="https://github.com/david568303/Floxif-Offline-Cleaner/releases/latest"><b>Download</b></a></p>
    </td>
  </tr>
</table>
</div>

---

## Target Virus Profile: `Win32/Floxif.H`

Engineered against the parasitic 32-bit PE file-infecting virus tracked across security vendors as:

| Vendor | Detection Name |
|---|---|
| **Microsoft** | `Virus:Win32/Floxif.H` |
| **Dr.Web** | `Win32.FloodFix.7` |
| **Kaspersky** | `Virus.Win32.Pioneer.cz` |
| **Trend Micro** | `PE_FLOXIF.D` |
| **ESET** | `Win32/Floxif.H` |
| **Symantec** | `W32.Fixflo.B!inf` |
| **Elastic Security** | `Windows.Virus.Floxif` |

### How `Win32/Floxif.H` Infects & Persists (Observed Behavior)

![Win32/Floxif.H Infection & Runtime Behavior](docs/floxif-behavior.svg)

<details>
<summary><b>Reverse-Engineered Binary Layout of an Infected PE32 File (<code>0x3A / 0xC5 / 0xD6</code>)</b></summary>

```text
+----------------------------------------------------------------------+ 0x0000
| Original PE32 Headers                                                |
|  - DATA_DIRECTORY[5] (BaseReloc RVA & Size) -> ZEROED OUT            |
+----------------------------------------------------------------------+ code_raw_off
| 8,905 bytes in .text -> OVERWRITTEN with Position-Independent Stub   |
|  (contains inline PEB fs:[0x30] walk + 'GetP'/'rocA' API resolver)   |
+----------------------------------------------------------------------+ ep_file_off
| 5 bytes at Entry Point -> OVERWRITTEN with 0xE9 rel32 JMP to stub    |
+----------------------------------------------------------------------+ ...
| Remaining Original Host Sections + Original Authenticode Signature   |
+======================================================================+ orig_file_size
| [4 B] symsrv_len (69,337)                                            |
| [69,337 B] UPX-packed symsrv.dll (FloodFix/FloodFix2)  XOR 0xC5      |
| [4 B] saved_code_len (8,905)                                         |
| [8,905 B] Original displaced .text bytes               XOR 0xC5      |
| [5 B] Original 5 Entry Point bytes                     XOR 0xD6      |
| [24 B] 6 x u32 LE Footer (each value + 0x3A):                        |
|        [reloc_rva, reloc_size, ep_off, code_raw, code_rva, orig_sz]  |
+----------------------------------------------------------------------+ EOF (+78,279 B)
```

Reversing this exact layout restores infected files **bit-for-bit** back to their original publisher SHA-256 and `SignatureStatus::Intact` Authenticode digest—even when `.exe.dat` backups are missing.

</details>

---

## How WinRestore Scans & Cleans Files Offline

![WinRestore Offline Scanning & Disinfection Pipeline](docs/scan-pipeline.svg)

---

## Detection & Remediation Matrix

| Layer | Exact Indicator Looked For | Default Action (`Full Clean & Restore`) |
|---|---|---|
| **Rule A — Companion Exports** | PE Export Table contains `FloodFix` or `FloodFix2` (detects UPX-packed or renamed `symsrv.dll` anywhere on `C:\`) | Delete (system drop) or Quarantine `.infected` |
| **Rule A2 — Exact Floxif Footer** | 7-invariant verification across all 256 `k_add` keys (`k_xor = !k_add`), exact byte-length math, and embedded `symsrv.dll` (`MZ` + `PE\0\0`) | **Lossless O(1)-RAM surgical repair** (`0x3A/0xC5/0xD6` + rotated signed variants); `.infected` fallback if corrupted |
| **Rule A3 — PEB Shellcode Stub** | `0xE9` EP JMP landing on inline `mov eax, fs:[0x30]; mov eax, [eax+0x0C]` + `'GetP'` / `'rocA'` resolver (catches **unsigned** variants) | Quarantine `.infected` (non-Windows) |
| **Rule B — Explicit Markers** | `Common Files\System\symsrv.dll`, `FloodFix`, or `Global\SYS_E0A9138` in EP stub, last section, or overlay | Quarantine `.infected` |
| **Rule C — Broken Authenticode + EP Patch** | Signed PE whose recomputed SHA-1/SHA-256 Authenticode digest is `Tampered` AND Entry Point starts with `0xE9` JMP | Quarantine `.infected` (non-Windows) |
| **Rule D — Structural DLL Heuristic** | PE32 DLL with `0xE9` EP JMP into last section + zeroed `BaseReloc` + `>= 16 KiB` overlay | Optional quarantine (user-selectable; disabled in `System32`/`SysWOW64`) |
| **`.exe.dat` / `.dll.dat` Backups** | Clean PE backups (`.exe.dat`, `.dll.dat`, `.scr.dat`, `.ocx.dat`, `.cpl.dat`) with non-tampered Authenticode | Verify SHA-1 match -> Surgical clean or full restore -> Delete `.dat` after read-back verify |
| **Confirmed IOC Artifacts** | Unsigned/infected `Common Files\System\symsrv.dll*`, `Temp\A1D26E2`, `Temp\symsrv.dll*`, executable `autorun.inf`, tampered Appraiser XML | Delete + zero-wipe clusters |
| **Offline Startup Persistence** | `AppInit_DLLs`/`LoadAppInit_DLLs`, `Winlogon` (`Shell`/`Userinit`), `IFEO\*\Debugger`, `SYSTEM\Services\*\ImagePath`, `Run`/`RunOnce`, `Command Processor\AutoRun`, Startup folders, root Scheduled Tasks | **Auto-neutralizes** Floxif `AppInit_DLLs`; reports all other startup anomalies read-only |
| **Locked NTFS Permissions** | `$Secure::$SDS` (MFT #9) `ACCESS_DENIED_ACE` (`0x01`/`0x06`) or empty DACLs outside `C:\Windows` (skipping reparse points) | Resets `security_id` to clean parent/volume ID + clears `READONLY \| HIDDEN \| SYSTEM` |
| **Modified Windows OS Files** | Existing factory binaries in `C:\Windows\*` whose SHA-1 differs from official `install.wim` inside the `.iso` | Replaces with exact Microsoft factory binary + post-write SHA-1 read-back verify |

---

## All-in-One USB Builder (`WinRestore-Builder.exe`)

| Feature | Details |
|---|---|
| **Windows 7 SP1 – Windows 11 Native** | Pure `#![no_std]` Win32 GUI (`subsystem 6.01`) importing **only** `KERNEL32.dll`, `USER32.dll`, `GDI32.dll`, and `ADVAPI32.dll` (zero CRT / Win8+ APIs) |
| **Single Self-Verifying EXE** | Embeds Microsoft-signed Shim 16.1 (`shimx64.efi`), MokManager (`mmx64.efi`), signed WinRestore EFI (`.sbat`), `WinRestore-MOK.cer`, and Legacy BIOS Stage 1/2/kernel with **startup SHA-256 self-integrity verification** |
| **7-Layer Hardware Lock** | Excludes OS, internal, and self-hosted drives; logs full physical device identity (model, size, serial, UniqueId, bus, volumes); defaults format prompt to **No**; re-verifies hardware before every destructive write |
| **Direct Kernel Partitioner** | Uses `DeviceIoControl` (`IOCTL_DISK_IS_WRITABLE`, `IOCTL_DISK_CREATE_DISK`, `IOCTL_DISK_SET_DRIVE_LAYOUT_EX`, `FindFirstVolumeW`, `SetVolumeMountPointW`) + `format.com` — **zero `diskpart.exe` / `vds.exe` dependency**, cleanly wiping Linux/ISO-hybrid LiveUSBs |
| **OS-Aware USB Layout** | **Win10/11 & USB HDDs:** 2-partition Dual-Boot MBR (`128 MB FAT32 WINRESTORE` + `NTFS WINISOS` + BIOS gap). **Win7 removable USB sticks:** Single-Partition `NTFS WINISOS` + BIOS gap (bypasses Win7's 1-partition removable-USB limit so `>4 GiB` ISOs copy directly) |
| **Non-Destructive Updater** | **`Update Boot Files (Keep ISOs)`** updates BIOS/UEFI boot payloads on an existing WinRestore USB without erasing copied `.iso` files |
| **Built-In Surgical Floxif Vaccine** | One-click **`Immunize This PC`** (or `--immunize`) installs a 2-layer surgical vaccine on Windows 7–11 with **zero background process**, **zero global SRP/AutoPlay changes**, and **signed-driver preservation** (cleanly reversible via **`Undo Immunization`** / `--undo-immunize`) |

---

## Pure 2-Layer Surgical Floxif Vaccine (`Floxif-Vaccine.exe` & Built-In)

Available both **built into `WinRestore-Builder.exe`** and as a **tiny standalone 64 KB native Windows 7 SP1–11 executable (`build\Floxif-Vaccine.exe`)** you can run once as Admin on **clean PCs** (preventive patch) OR **already-infected PCs** (immediately halts spreading while you prepare the offline USB):

| Layer | OS-Native Mechanism | Why It Has Zero Side Effects |
|---|---|---|
| **1. Immutable `symsrv.dll\` Directory Vaccine** | Creates locked directories at `Common Files\System\symsrv.dll\` (64-bit & x86) containing `winrestore_vaccine.txt` with protected NTFS DACL `D:P(D;OICI;GWSDWDWODC;;;WD)(A;OICI;GRGX;;;WD)`. **On already-infected PCs:** verifies any live `symsrv.dll` file is NOT an intact non-Floxif signed DLL, takes ownership, renames it to `symsrv.dll.infected` (scheduling `MOVEFILE_DELAY_UNTIL_REBOOT` deletion even if loaded in memory), and immediately locks `symsrv.dll\` in its place. | Windows, Visual Studio, and WinDbg never place `symsrv.dll` inside `Common Files\System\`. `Everyone` keeps Read/Traverse so backups/AV never error, while Floxif's `CreateFile`/`DeleteFile`/`LoadLibrary` fails in the kernel. Offline WinRestore USB automatically skips our vaccine marker. |
| **2. Signed-Only `AppInit_DLLs`** | Sets `RequireSignedAppInit_DLLs = 1` (64-bit & `WOW6432Node`), surgically strips **only** `symsrv` tokens from `AppInit_DLLs`, and sets `LoadAppInit_DLLs = 0` **only** if `AppInit_DLLs` is empty. | Permanently blocks Floxif's unsigned `AppInit_DLLs` injection while preserving legitimately Authenticode-signed Windows 7 drivers (such as NVIDIA Optimus `nvinitx.dll`). Zero global SRP hooks, zero AutoPlay changes, zero background processes. |

**Standalone CLI (optional 1-shot deployment):**
- `Floxif-Vaccine.exe --apply` *(add `--silent` for silent install)*
- `Floxif-Vaccine.exe --undo` *(cleanly unlocks & removes both layers)*
- `WinRestore-Builder.exe --immunize` / `--undo-immunize`

> [!TIP]
> Running `Floxif-Vaccine.exe` on an **already-infected** PC stops Floxif from loading `symsrv.dll` and spreading further across drives, then reboot and run the **offline WinRestore USB (`Full Clean & Restore (Auto)`)** to losslessly disinfect already-infected `.exe`/`.dll` files.

---

## Live Drive, Folder & File Disinfection Scanner (`Floxif-Scanner.exe`)

Built as a lightweight **95.5 KB** Windows 7 SP1–11 native GUI (`ComCtl32 v6` Visual Styles, zero CRT dependencies) in `build\Floxif-Scanner.exe`, ideal for scanning & disinfecting secondary drives (`D:\`), external USB sticks, downloaded folders, or individual `.exe`/`.dll` files without rebooting:

- **Flexible Target Picker:** Quick-select any mounted Drive, `Browse Folder...`, `Browse File...`, or paste any path directly.
- **Read-Only Preview First:** Color-coded 4-column findings table (Status, Detection/Rule, Action, File Path) with 4 live summary counters (`PE Files Scanned`, `Repairable / Backups`, `Malware / Quarantine`, `Cleaned / Disinfected`).
- **O(1)-RAM Atomic Disinfection:** Reuses `recovery-core`'s exact streaming `PatchedFloxifView` surgical repair engine (verifies the clean temp file via Authenticode / SHA-1 **before** replacing the original), restores clean `.exe.dat` backups, removes verified redundant `.dat` files, and safely quarantines unrepairable malware as `.infected` with disarmed `MZ` headers.
- **Exportable Report:** Saves a complete `.txt` scan & disinfection log with SHA-1 verification digests.

---

## Quick Start

1. **Create the USB:** Run `build\WinRestore-Builder.exe` (auto-elevates as Admin) -> select your USB -> click **`Prepare USB Drive`**.
2. **Add Windows ISO(s):** Copy your official Windows `*.iso` file(s) onto the root of the **`WINISOS`** NTFS partition.
3. **Full Shutdown Target PC:** Hold **Shift + Click Shut down** in Windows so Fast Startup (`hiberfil.sys`) is disabled and the NTFS volume is clean.
4. **Boot From USB:**
   - **Legacy BIOS:** Choose the USB in Legacy/CSM boot mode from your motherboard boot menu.
   - **UEFI Secure Boot:** Choose `UEFI: <USB>`. On first boot, **MokManager** opens -> **`Enroll key from disk`** -> select **`WinRestore-MOK.cer`** on the USB root -> confirm & reboot.
5. **Disinfect & Restore:** Use **WASD / Arrow keys + Enter** -> select **`Full Clean & Restore (Auto)`** -> review the scan summary -> confirm **`Clean & Restore All Now`**.
6. **Immunize & Verify:** Reboot into Windows (WinRestore never chain-loads Windows), open `WinRestore-Builder.exe` -> click **`Immunize This PC`** (or run `WinRestore-Builder.exe --immunize`) to permanently lock out `Win32/Floxif.H`, run a second-opinion scan (Windows Defender Offline / Malwarebytes), and check any secondary drives (`D:\`, external USBs) that were plugged into the infected machine.

> [!WARNING]
> Because `Win32/Floxif` replicates across removable media (`T1091`), disconnect or separately scan any secondary drives/USBs that were previously attached to the infected PC before running executables from them.

---

## Workspace Architecture

| Path | Description |
|---|---|
| `crates/recovery-core` | `#![no_std]` offline engine: `floxif_pe.rs`, `authenticode.rs`, `ioc_cleaner.rs`, `ntfs.rs`, `ntfs_write.rs`, `ntfs_acl.rs`, `iso.rs`, `wim.rs`, `wim_decompress.rs`, `winver.rs`, `policy.rs`, `planner.rs`, `mbr.rs`, `sha1.rs`, `sha256.rs` |
| `crates/efi-app` | `x86_64-unknown-uefi` pre-boot console application with `.sbat` section for Shim 16.1 + MOK Secure Boot |
| `crates/bios-app` | `x86_64-unknown-none` Legacy BIOS Stage 1 MBR, Stage 2 long-mode trampoline, and 64-bit kernel (`INT 13h` + E820 heap) |
| `crates/media-builder` | `#![no_std]` Win32 GUI USB builder (`build\WinRestore-Builder.exe`), live Drive/Folder/File disinfector (`build\Floxif-Scanner.exe`), and standalone 64 KB surgical vaccine (`build\Floxif-Vaccine.exe`) |
| `build.ps1` / `build.bat` | One-command build, MOK Authenticode signing, payload embedding, and SHA-256 self-sealing |

---

## Building & Testing From Source

### Prerequisites
- Windows 10/11 host with Rust (`rustup`) and MSVC Build Tools
- Windows 10/11 SDK (`signtool.exe`) for UEFI MOK signing
- Microsoft-signed `shimx64.efi` and `mmx64.efi` in the repository root *(a local 4096-bit RSA MOK keypair `WinRestore-MOK.pfx` / `WinRestore-MOK.cer` is generated automatically on first build; `.pfx` private keys are strictly gitignored)*

### Run Unit Tests (`34` tests)
```powershell
cargo test -p recovery-core
```

### Build Everything (`build\WinRestore-Builder.exe`, `build\Floxif-Scanner.exe` & `build\Floxif-Vaccine.exe`)
```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
```
