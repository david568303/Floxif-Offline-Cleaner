# WinRestore — One-Click Dual-Boot (Legacy BIOS + UEFI Secure Boot Shim/MOK) Build Script
# 1. Builds UEFI binary (with mandatory .sbat section) & signs it with WinRestore-MOK.pfx
# 2. Builds Legacy BIOS binaries (Stage 1 MBR + Stage 2 Long-Mode Loader + 64-bit bios-kernel)
# 3. Builds single Windows 7-11 native WinRestore-Builder.exe embedding:
#    - Microsoft-signed shimx64.efi + mmx64.efi (from repo root)
#    - WinRestore-MOK.cer + Authenticode-signed winrestore-efi.signed.efi
#    - Legacy BIOS MBR + 64-bit kernel
# 4. Seals WinRestore-Builder.exe with its release SHA-256 self-integrity hash inside .\build\

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

Write-Host "=== WinRestore Dual-Boot (BIOS + UEFI Secure Boot Shim/MOK) Build ===" -ForegroundColor Cyan

# 1. Ensure both bare-metal Rust targets are installed
$installedTargets = rustup target list --installed
foreach ($t in @("x86_64-unknown-uefi", "x86_64-unknown-none")) {
    if (-not ($installedTargets -contains $t)) {
        Write-Host "[1/6] Installing $t Rust target..." -ForegroundColor Yellow
        rustup target add $t
        if ($LASTEXITCODE -ne 0) { throw "Failed to install $t target." }
    }
}
Write-Host "[1/6] Rust targets (x86_64-unknown-uefi, x86_64-unknown-none) are ready." -ForegroundColor Green

# 2. Build UEFI pre-boot binary (includes .sbat section for Shim 16.1)
Write-Host "[2/6] Building UEFI pre-boot binary (winrestore-efi.efi)..." -ForegroundColor Yellow
Remove-Item Env:RUSTFLAGS -ErrorAction SilentlyContinue
cargo build --package efi-app --target x86_64-unknown-uefi --release
if ($LASTEXITCODE -ne 0) { throw "Failed to build efi-app." }

# 3. Ensure persistent MOK signing keypair (.\WinRestore-MOK.pfx + .\WinRestore-MOK.cer) & sign EFI
Write-Host "[3/6] Signing UEFI binary for Secure Boot Shim + MOK..." -ForegroundColor Yellow
$mokPfx = Join-Path $PSScriptRoot "WinRestore-MOK.pfx"
$mokCer = Join-Path $PSScriptRoot "WinRestore-MOK.cer"
$mokPass = if ($env:WNR_MOK_PASS) { $env:WNR_MOK_PASS } else { "WinRestoreMOK" }

if (-not (Test-Path $mokPfx) -or -not (Test-Path $mokCer)) {
    Write-Host "  Generating persistent 4096-bit RSA MOK certificate (.\WinRestore-MOK.cer)..." -ForegroundColor Cyan
    $cert = New-SelfSignedCertificate `
        -Type CodeSigningCert `
        -Subject "CN=WinRestore Secure Boot MOK" `
        -KeyAlgorithm RSA `
        -KeyLength 4096 `
        -HashAlgorithm SHA256 `
        -KeyExportPolicy Exportable `
        -NotAfter (Get-Date).AddYears(15) `
        -CertStoreLocation "Cert:\CurrentUser\My"
    $secPass = ConvertTo-SecureString -String $mokPass -Force -AsPlainText
    Export-PfxCertificate -Cert $cert -FilePath $mokPfx -Password $secPass | Out-Null
    Export-Certificate -Cert $cert -FilePath $mokCer -Type CERT | Out-Null
    Remove-Item -Path $cert.PSPath -Force -ErrorAction SilentlyContinue
    Write-Host "  Created .\WinRestore-MOK.pfx and .\WinRestore-MOK.cer (DER)." -ForegroundColor Green
}

$signtool = Get-ChildItem "C:\Program Files (x86)\Windows Kits\10\bin\*\x64\signtool.exe" -ErrorAction SilentlyContinue |
    Sort-Object FullName -Descending | Select-Object -First 1
if (-not $signtool) {
    throw "signtool.exe not found in Windows 10/11 SDK."
}

$rawEfi = Join-Path $PSScriptRoot "target\x86_64-unknown-uefi\release\winrestore-efi.efi"
$signedEfi = Join-Path $PSScriptRoot "target\x86_64-unknown-uefi\release\winrestore-efi.signed.efi"
Copy-Item -Force $rawEfi $signedEfi
& $signtool.FullName sign /fd SHA256 /f $mokPfx /p $mokPass $signedEfi | Out-Null
if ($LASTEXITCODE -ne 0) { throw "signtool failed signing winrestore-efi.signed.efi." }
Write-Host "  Authenticode-signed winrestore-efi.signed.efi (SHA-256 MOK)." -ForegroundColor Green

foreach ($req in @("shimx64.efi", "mmx64.efi")) {
    if (-not (Test-Path (Join-Path $PSScriptRoot $req))) {
        throw "Missing $req in project root ($PSScriptRoot). Place Microsoft-signed shimx64.efi and mmx64.efi on the repo root."
    }
}

# 4. Build Legacy BIOS Stage 1 MBR, Stage 2 Loader/Trampoline, and 64-bit bios-kernel
Write-Host "[4/6] Building Legacy BIOS bootloader & 64-bit kernel..." -ForegroundColor Yellow
$env:RUSTFLAGS = "-C link-arg=-Tcrates/bios-app/stage1.ld -C relocation-model=static -C code-model=kernel"
cargo build --package bios-app --bin bios-stage1 --target x86_64-unknown-none --release
if ($LASTEXITCODE -ne 0) { throw "Failed to build bios-stage1." }

$env:RUSTFLAGS = "-C link-arg=-Tcrates/bios-app/stage2.ld -C relocation-model=static -C code-model=kernel"
cargo build --package bios-app --bin bios-stage2 --target x86_64-unknown-none --release
if ($LASTEXITCODE -ne 0) { throw "Failed to build bios-stage2." }

$env:RUSTFLAGS = "-C link-arg=-Tcrates/bios-app/kernel.ld -C relocation-model=static"
cargo build --package bios-app --bin bios-kernel --target x86_64-unknown-none --release
if ($LASTEXITCODE -ne 0) { throw "Failed to build bios-kernel." }

Remove-Item Env:RUSTFLAGS -ErrorAction SilentlyContinue

# 5. Build Win7-11 native EXEs (WinRestore-Builder.exe + Floxif-Vaccine.exe + Floxif-Scanner.exe)
Write-Host "[5/6] Building WinRestore-Builder.exe, Floxif-Vaccine.exe & Floxif-Scanner.exe..." -ForegroundColor Yellow
cargo build --package media-builder --release
if ($LASTEXITCODE -ne 0) { throw "Failed to build media-builder." }

# 6. Package into .\build\ and seal self-integrity SHA-256 hashes on both EXEs
Write-Host "[6/6] Packaging & sealing self-integrity SHA-256 in .\build\ ..." -ForegroundColor Yellow
$buildDir = Join-Path $PSScriptRoot "build"
New-Item -ItemType Directory -Force -Path $buildDir | Out-Null

Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path $buildDir "BOOTX64.EFI")
Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path $buildDir "winrestore-prep.exe")

function Seal-SelfIntegrityExe {
    param([string]$SrcPath, [string]$OutPath)
    Copy-Item -Force $SrcPath $OutPath
    $bytes = [System.IO.File]::ReadAllBytes($OutPath)
    $marker = [System.Text.Encoding]::ASCII.GetBytes("WRST_SELF_SHA256_SLOT_V1________")

    $matches = @()
    $searchPos = 0
    $limit = $bytes.Length - 64
    while ($searchPos -le $limit) {
        $hit = [System.Array]::IndexOf($bytes, $marker[0], $searchPos, ($limit - $searchPos + 1))
        if ($hit -lt 0) { break }
        $ok = $true
        for ($j = 1; $j -lt 32; $j++) {
            if ($bytes[$hit + $j] -ne $marker[$j]) {
                $ok = $false
                break
            }
        }
        if ($ok) { $matches += $hit }
        $searchPos = $hit + 1
    }

    if ($matches.Count -ne 1) {
        throw "Expected exactly 1 self-integrity marker in $OutPath, found $($matches.Count)."
    }

    $slotOffset = $matches[0] + 32
    for ($k = 0; $k -lt 32; $k++) {
        if ($bytes[$slotOffset + $k] -ne 0) {
            throw "Self-integrity hash slot is not zeroed before sealing in $OutPath."
        }
    }

    $sha = [System.Security.Cryptography.SHA256]::Create()
    $digest = $sha.ComputeHash($bytes)
    [System.Buffer]::BlockCopy($digest, 0, $bytes, $slotOffset, 32)
    [System.IO.File]::WriteAllBytes($OutPath, $bytes)

    $hex = ([System.BitConverter]::ToString($digest) -replace '-', '').ToLowerInvariant()
    Write-Host "  Sealed $(Split-Path -Leaf $OutPath) SHA-256: $hex" -ForegroundColor Green
}

Seal-SelfIntegrityExe "target\release\WinRestore-Builder.exe" (Join-Path $buildDir "WinRestore-Builder.exe")
Seal-SelfIntegrityExe "target\release\Floxif-Vaccine.exe" (Join-Path $buildDir "Floxif-Vaccine.exe")
Seal-SelfIntegrityExe "target\release\Floxif-Scanner.exe" (Join-Path $buildDir "Floxif-Scanner.exe")

Write-Host "`nBuild complete! Dual-Boot Builder + Surgical Vaccine + File Scanner in .\build\:" -ForegroundColor Green
Get-ChildItem $buildDir | Select-Object Name, @{Name='SizeKB';Expression={[math]::Round($_.Length/1KB,1)}} | Format-Table -AutoSize
