//! Build script for `WinRestore-Builder.exe`:
//! 1. Embeds the compiled UEFI binary (`BOOTX64.EFI`) + its SHA-256 digest.
//! 2. Extracts flat raw binaries from Legacy BIOS ELFs (`bios-stage1`, `bios-stage2`, `bios-kernel`),
//!    patches `kernel_sectors` into Stage 2, and embeds BOTH MBR boot code + MBR-gap payload + SHA-256 digests.
//! 3. Embeds a native Windows UAC manifest (`requireAdministrator`) for elevation on startup.

extern crate alloc;

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

include!("src/sha256.rs");

fn extract_elf_flat(path: &Path, base_vaddr: u64) -> Vec<u8> {
    let data = fs::read(path).unwrap_or_else(|e| {
        panic!(
            "Could not read BIOS ELF '{}': {}.\nRun build.bat / build.ps1 to build BIOS + UEFI targets first.",
            path.display(),
            e
        )
    });
    if data.len() < 64 || &data[0..4] != b"\x7FELF" {
        panic!("'{}' is not a valid 64-bit ELF binary", path.display());
    }
    let entry = u64::from_le_bytes(data[24..32].try_into().unwrap());
    assert_eq!(
        entry, base_vaddr,
        "ELF '{}' entry {:#x} != expected base {:#x}",
        path.display(),
        entry,
        base_vaddr
    );

    let phoff = u64::from_le_bytes(data[32..40].try_into().unwrap()) as usize;
    let phentsize = u16::from_le_bytes(data[54..56].try_into().unwrap()) as usize;
    let phnum = u16::from_le_bytes(data[56..58].try_into().unwrap()) as usize;

    let mut segs: Vec<(usize, u64, usize)> = Vec::new();
    let mut end_vaddr = base_vaddr;

    for i in 0..phnum {
        let p = phoff + i * phentsize;
        let p_type = u32::from_le_bytes(data[p..p + 4].try_into().unwrap());
        let p_offset = u64::from_le_bytes(data[p + 8..p + 16].try_into().unwrap()) as usize;
        let p_vaddr = u64::from_le_bytes(data[p + 16..p + 24].try_into().unwrap());
        let p_filesz = u64::from_le_bytes(data[p + 32..p + 40].try_into().unwrap()) as usize;

        if p_type == 1 && p_vaddr >= base_vaddr && p_filesz > 0 {
            segs.push((p_offset, p_vaddr, p_filesz));
            let seg_end = p_vaddr + p_filesz as u64;
            if seg_end > end_vaddr {
                end_vaddr = seg_end;
            }
        }
    }

    let total = (end_vaddr - base_vaddr) as usize;
    let mut flat = vec![0u8; total];
    for (off, va, fsz) in segs {
        let dst = (va - base_vaddr) as usize;
        flat[dst..dst + fsz].copy_from_slice(&data[off..off + fsz]);
    }
    flat
}

fn format_sha256_array(digest: &[u8; 32]) -> String {
    let mut s = String::new();
    for (i, b) in digest.iter().enumerate() {
        if i > 0 {
            s.push_str(", ");
        }
        s.push_str(&format!("0x{:02X}", b));
    }
    s
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let workspace_root = manifest_dir.parent().unwrap().parent().unwrap();
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());

    // 1. UEFI binary (prefer Authenticode-signed winrestore-efi.signed.efi for Secure Boot Shim/MOK)
    let signed_efi_path = workspace_root
        .join("target")
        .join("x86_64-unknown-uefi")
        .join("release")
        .join("winrestore-efi.signed.efi");
    let raw_efi_path = workspace_root
        .join("target")
        .join("x86_64-unknown-uefi")
        .join("release")
        .join("winrestore-efi.efi");
    println!("cargo:rerun-if-changed={}", signed_efi_path.display());
    println!("cargo:rerun-if-changed={}", raw_efi_path.display());

    let efi_path = if signed_efi_path.exists() {
        signed_efi_path
    } else {
        raw_efi_path
    };

    let efi_bytes = fs::read(&efi_path).unwrap_or_else(|e| {
        panic!(
            "Could not read compiled UEFI binary at '{}': {}.\nRun build.bat / build.ps1 first.",
            efi_path.display(),
            e
        )
    });
    let efi_sha256 = Sha256::digest(&efi_bytes);
    fs::write(out_dir.join("BOOTX64.EFI"), &efi_bytes).expect("write OUT_DIR/BOOTX64.EFI");

    // 1b. Optional Secure Boot Shim + MokManager + MOK DER cert from workspace root
    let shim_path = workspace_root.join("shimx64.efi");
    let mm_path = workspace_root.join("mmx64.efi");
    let mok_cer_path = workspace_root.join("WinRestore-MOK.cer");
    println!("cargo:rerun-if-changed={}", shim_path.display());
    println!("cargo:rerun-if-changed={}", mm_path.display());
    println!("cargo:rerun-if-changed={}", mok_cer_path.display());

    let (shim_bytes, mm_bytes, mok_cer_bytes) =
        if shim_path.exists() && mm_path.exists() && mok_cer_path.exists() {
            (
                fs::read(&shim_path).expect("read shimx64.efi"),
                fs::read(&mm_path).expect("read mmx64.efi"),
                fs::read(&mok_cer_path).expect("read WinRestore-MOK.cer"),
            )
        } else {
            (Vec::new(), Vec::new(), Vec::new())
        };
    let shim_sha256 = Sha256::digest(&shim_bytes);
    let mm_sha256 = Sha256::digest(&mm_bytes);
    let mok_cer_sha256 = Sha256::digest(&mok_cer_bytes);
    fs::write(out_dir.join("shimx64.efi"), &shim_bytes).expect("write OUT_DIR/shimx64.efi");
    fs::write(out_dir.join("mmx64.efi"), &mm_bytes).expect("write OUT_DIR/mmx64.efi");
    fs::write(out_dir.join("WinRestore-MOK.cer"), &mok_cer_bytes)
        .expect("write OUT_DIR/WinRestore-MOK.cer");

    // 2. Legacy BIOS binaries (Stage 1 MBR + Stage 2 Loader/Trampoline + 64-bit bios-kernel)
    let bios_dir = workspace_root
        .join("target")
        .join("x86_64-unknown-none")
        .join("release");
    let s1_path = bios_dir.join("bios-stage1");
    let s2_path = bios_dir.join("bios-stage2");
    let kern_path = bios_dir.join("bios-kernel");
    println!("cargo:rerun-if-changed={}", s1_path.display());
    println!("cargo:rerun-if-changed={}", s2_path.display());
    println!("cargo:rerun-if-changed={}", kern_path.display());

    let mut stage1 = extract_elf_flat(&s1_path, 0x7C00);
    assert!(
        stage1.len() <= 440,
        "BIOS Stage 1 MBR code ({} bytes) exceeds 440-byte MBR limit!",
        stage1.len()
    );
    stage1.resize(440, 0);

    let mut stage2 = extract_elf_flat(&s2_path, 0x8000);
    assert!(
        stage2.len() <= 4096,
        "BIOS Stage 2 ({} bytes) exceeds 4096-byte (8 sector) window!",
        stage2.len()
    );
    assert_eq!(
        &stage2[4..8],
        b"WRB2",
        "BIOS Stage 2 missing WRB2 header magic at +4"
    );
    assert_eq!(
        &stage2[0x100..0x105],
        &[0xFA, 0x53, 0x55, 0x41, 0x54],
        "BIOS Stage 2 trampoline missing at 0x8100"
    );
    stage2.resize(4096, 0);

    let mut kernel = extract_elf_flat(&kern_path, 0x0010_0000);
    let pad_rem = kernel.len() % 512;
    if pad_rem != 0 {
        kernel.resize(kernel.len() + (512 - pad_rem), 0);
    }
    let kernel_sectors = (kernel.len() / 512) as u32;
    assert!(
        8 + kernel_sectors <= 2040,
        "BIOS payload ({} sectors) exceeds 2047-sector MBR gap before Partition 1!",
        8 + kernel_sectors
    );

    // Patch kernel_sectors (u32 LE at offset 0x10) and kernel_bytes (at 0x14) into Stage 2 header
    stage2[0x10..0x14].copy_from_slice(&kernel_sectors.to_le_bytes());
    stage2[0x14..0x18].copy_from_slice(&(kernel.len() as u32).to_le_bytes());

    let mut bios_gap = Vec::with_capacity(stage2.len() + kernel.len());
    bios_gap.extend_from_slice(&stage2);
    bios_gap.extend_from_slice(&kernel);

    let mbr_sha256 = Sha256::digest(&stage1);
    let gap_sha256 = Sha256::digest(&bios_gap);

    fs::write(out_dir.join("bios_mbr.bin"), &stage1).expect("write OUT_DIR/bios_mbr.bin");
    fs::write(out_dir.join("bios_gap.bin"), &bios_gap).expect("write OUT_DIR/bios_gap.bin");

    let generated = format!(
        "pub const EMBEDDED_EFI_BYTES: &[u8] = include_bytes!(concat!(env!(\"OUT_DIR\"), \"/BOOTX64.EFI\"));\n\
         pub const EMBEDDED_EFI_SHA256: [u8; 32] = [{}];\n\
         pub const EMBEDDED_SHIM_BYTES: &[u8] = include_bytes!(concat!(env!(\"OUT_DIR\"), \"/shimx64.efi\"));\n\
         pub const EMBEDDED_SHIM_SHA256: [u8; 32] = [{}];\n\
         pub const EMBEDDED_MM_BYTES: &[u8] = include_bytes!(concat!(env!(\"OUT_DIR\"), \"/mmx64.efi\"));\n\
         pub const EMBEDDED_MM_SHA256: [u8; 32] = [{}];\n\
         pub const EMBEDDED_MOK_CER_BYTES: &[u8] = include_bytes!(concat!(env!(\"OUT_DIR\"), \"/WinRestore-MOK.cer\"));\n\
         pub const EMBEDDED_MOK_CER_SHA256: [u8; 32] = [{}];\n\
         pub const EMBEDDED_BIOS_MBR_BYTES: &[u8] = include_bytes!(concat!(env!(\"OUT_DIR\"), \"/bios_mbr.bin\"));\n\
         pub const EMBEDDED_BIOS_MBR_SHA256: [u8; 32] = [{}];\n\
         pub const EMBEDDED_BIOS_GAP_BYTES: &[u8] = include_bytes!(concat!(env!(\"OUT_DIR\"), \"/bios_gap.bin\"));\n\
         pub const EMBEDDED_BIOS_GAP_SHA256: [u8; 32] = [{}];\n",
        format_sha256_array(&efi_sha256),
        format_sha256_array(&shim_sha256),
        format_sha256_array(&mm_sha256),
        format_sha256_array(&mok_cer_sha256),
        format_sha256_array(&mbr_sha256),
        format_sha256_array(&gap_sha256),
    );
    fs::write(out_dir.join("embedded_efi.rs"), generated).expect("write embedded_efi.rs");

    #[cfg(target_env = "msvc")]
    {
        // Locate Windows SDK rc.exe to compile bespoke per-tool icons (.ico -> .res)
        let kits_bin = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
        let mut rc_exe: Option<PathBuf> = None;
        if let Ok(entries) = fs::read_dir(kits_bin) {
            let mut versions: Vec<PathBuf> = entries
                .filter_map(|e| e.ok().map(|x| x.path()))
                .filter(|p| p.join("x64").join("rc.exe").exists())
                .collect();
            versions.sort();
            if let Some(latest) = versions.pop() {
                rc_exe = Some(latest.join("x64").join("rc.exe"));
            }
        }

        let compile_icon_res = |stem: &str| -> Option<PathBuf> {
            let rc_file = manifest_dir.join(format!("{}.rc", stem));
            let ico_file = workspace_root.join("assets").join(format!("{}.ico", stem));
            let res_file = out_dir.join(format!("{}.res", stem));
            println!("cargo:rerun-if-changed={}", rc_file.display());
            println!("cargo:rerun-if-changed={}", ico_file.display());
            if !ico_file.exists() || !rc_file.exists() {
                return None;
            }
            let rc = rc_exe.as_ref()?;
            let status = std::process::Command::new(rc)
                .arg("/nologo")
                .arg("/fo")
                .arg(&res_file)
                .arg(&rc_file)
                .status()
                .expect("failed to execute rc.exe");
            assert!(status.success(), "rc.exe failed compiling {}.rc", stem);
            Some(res_file)
        };

        let builder_res = compile_icon_res("builder");
        let vaccine_res = compile_icon_res("vaccine");
        let scanner_res = compile_icon_res("scanner");

        // WinRestore-Builder.exe: Windows 7+ native with ComCtl32 v6 Visual Styles + UAC manifest
        let builder_manifest = manifest_dir.join("builder.manifest");
        println!("cargo:rerun-if-changed={}", builder_manifest.display());
        println!("cargo:rustc-link-arg-bin=WinRestore-Builder=/NODEFAULTLIB");
        println!("cargo:rustc-link-arg-bin=WinRestore-Builder=/ENTRY:WinMainCRTStartup");
        println!("cargo:rustc-link-arg-bin=WinRestore-Builder=/SUBSYSTEM:WINDOWS,6.01");
        println!("cargo:rustc-link-arg-bin=WinRestore-Builder=kernel32.lib");
        println!("cargo:rustc-link-arg-bin=WinRestore-Builder=user32.lib");
        println!("cargo:rustc-link-arg-bin=WinRestore-Builder=gdi32.lib");
        println!("cargo:rustc-link-arg-bin=WinRestore-Builder=advapi32.lib");
        println!("cargo:rustc-link-arg-bin=WinRestore-Builder=comctl32.lib");
        if let Some(ref res) = builder_res {
            println!("cargo:rustc-link-arg-bin=WinRestore-Builder={}", res.display());
        }
        println!("cargo:rustc-link-arg-bin=WinRestore-Builder=/MANIFEST:EMBED");
        println!("cargo:rustc-link-arg-bin=WinRestore-Builder=/MANIFESTUAC:NO");
        println!(
            "cargo:rustc-link-arg-bin=WinRestore-Builder=/MANIFESTINPUT:{}",
            builder_manifest.display()
        );

        // Floxif-Vaccine.exe: Windows 7+ native with ComCtl32 v6 Visual Styles + UAC manifest
        let vaccine_manifest = manifest_dir.join("vaccine.manifest");
        println!("cargo:rerun-if-changed={}", vaccine_manifest.display());
        println!("cargo:rustc-link-arg-bin=Floxif-Vaccine=/NODEFAULTLIB");
        println!("cargo:rustc-link-arg-bin=Floxif-Vaccine=/ENTRY:WinMainCRTStartup");
        println!("cargo:rustc-link-arg-bin=Floxif-Vaccine=/SUBSYSTEM:WINDOWS,6.01");
        println!("cargo:rustc-link-arg-bin=Floxif-Vaccine=kernel32.lib");
        println!("cargo:rustc-link-arg-bin=Floxif-Vaccine=user32.lib");
        println!("cargo:rustc-link-arg-bin=Floxif-Vaccine=gdi32.lib");
        println!("cargo:rustc-link-arg-bin=Floxif-Vaccine=advapi32.lib");
        println!("cargo:rustc-link-arg-bin=Floxif-Vaccine=comctl32.lib");
        if let Some(ref res) = vaccine_res {
            println!("cargo:rustc-link-arg-bin=Floxif-Vaccine={}", res.display());
        }
        println!("cargo:rustc-link-arg-bin=Floxif-Vaccine=/MANIFEST:EMBED");
        println!("cargo:rustc-link-arg-bin=Floxif-Vaccine=/MANIFESTUAC:NO");
        println!(
            "cargo:rustc-link-arg-bin=Floxif-Vaccine=/MANIFESTINPUT:{}",
            vaccine_manifest.display()
        );

        // Floxif-Scanner.exe: Windows 7+ native with ComCtl32 v6 Visual Styles + UAC manifest
        let scanner_manifest = manifest_dir.join("scanner.manifest");
        println!("cargo:rerun-if-changed={}", scanner_manifest.display());
        println!("cargo:rustc-link-arg-bin=Floxif-Scanner=/NODEFAULTLIB");
        println!("cargo:rustc-link-arg-bin=Floxif-Scanner=/ENTRY:WinMainCRTStartup");
        println!("cargo:rustc-link-arg-bin=Floxif-Scanner=/SUBSYSTEM:WINDOWS,6.01");
        println!("cargo:rustc-link-arg-bin=Floxif-Scanner=kernel32.lib");
        println!("cargo:rustc-link-arg-bin=Floxif-Scanner=user32.lib");
        println!("cargo:rustc-link-arg-bin=Floxif-Scanner=gdi32.lib");
        println!("cargo:rustc-link-arg-bin=Floxif-Scanner=advapi32.lib");
        println!("cargo:rustc-link-arg-bin=Floxif-Scanner=comctl32.lib");
        println!("cargo:rustc-link-arg-bin=Floxif-Scanner=comdlg32.lib");
        println!("cargo:rustc-link-arg-bin=Floxif-Scanner=shell32.lib");
        println!("cargo:rustc-link-arg-bin=Floxif-Scanner=ole32.lib");
        if let Some(ref res) = scanner_res {
            println!("cargo:rustc-link-arg-bin=Floxif-Scanner={}", res.display());
        }
        println!("cargo:rustc-link-arg-bin=Floxif-Scanner=/MANIFEST:EMBED");
        println!("cargo:rustc-link-arg-bin=Floxif-Scanner=/MANIFESTUAC:NO");
        println!(
            "cargo:rustc-link-arg-bin=Floxif-Scanner=/MANIFESTINPUT:{}",
            scanner_manifest.display()
        );
    }
}
