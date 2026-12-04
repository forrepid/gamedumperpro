# ============================================================================
# DumperPro - windows/sign.ps1  (v0.6.4 - RESEARCH.md bolum 4)
#
# Surucu imzalama yardimcisi (KERNEL.md sozlesmesini uygulayan surucu icin).
# Akis RESEARCH.md bolum 4: EV/OV kod imzalama sertifikasi VEYA test-signing;
# Windows 10/11 1607+ Hardware Dev Center "attestation signing" (HLK testi
# gerektirmeyen hizli akis) icin windows/make-cab.ps1 kullanilir.
#
# MODLAR:
#   -Mode TestCert                  : self-signed kod-imza sertifikasi uretir
#                                     (yalnizca test-signing akisi; makinede
#                                      bcdedit /set testsigning on gerektirir)
#   -Mode Sign   -Path <dosya|klasor> [-CertThumbprint <h> | -PfxFile <f>
#                                     [-PfxPassword <s>]]
#                                   : .sys/.cat/.dll dosyalarini signtool ile
#                                     imzalar (/fd SHA256 /td SHA256 /tr TSA /ds)
#   -Mode Verify -Path <dosya|klasor> : imza dogrulamasi (signtool verify)
#
# ONEMLI NOT (HVCI / Secure Boot): Sistem butunlugu acik (HVCI), Secure Boot
# veya Smart App Control hedeflerde test-signing YETERLI DEGILDIR; surucu
# Microsoft Hardware Dev Center "attestation signing" ile imzalanmalidir
# (WHQL'siz hizli akis). Bkz. windows/make-cab.ps1 + docs/KERNEL.md.
#
# Kullanim ornekleri:
#   powershell -ExecutionPolicy Bypass -File sign.ps1 -Mode TestCert
#   powershell -ExecutionPolicy Bypass -File sign.ps1 -Mode Sign -Path .\driver
#              -CertThumbprint ABCDEF...
#   powershell -ExecutionPolicy Bypass -File sign.ps1 -Mode Verify -Path .\driver
# ============================================================================

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [ValidateSet('TestCert', 'Sign', 'Verify')]
    [string]$Mode = 'Sign',

    [Parameter(Mandatory = $false)]
    [string]$Path = '',

    [Parameter(Mandatory = $false)]
    [string]$CertSubject = 'CN=DumperPro Test Driver',

    [Parameter(Mandatory = $false)]
    [string]$CertThumbprint = '',

    [Parameter(Mandatory = $false)]
    [string]$PfxFile = '',

    [Parameter(Mandatory = $false)]
    [string]$PfxPassword = '',

    [Parameter(Mandatory = $false)]
    [string]$TimestampUrl = 'http://timestamp.digicert.com'
)

$ErrorActionPreference = 'Stop'

function Find-Signtool {
    # WDK/SDK bin klasorlerini en yeniden eskiye tara
    $roots = @("${env:ProgramFiles(x86)}\Windows Kits\10\bin",
               "${env:ProgramFiles}\Windows Kits\10\bin") | Where-Object { Test-Path $_ }
    foreach ($root in $roots) {
        $hits = Get-ChildItem -Path $root -Filter 'signtool.exe' -Recurse -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -match 'x64|x86' } |
            Sort-Object FullName -Descending
        if ($hits) { return $hits[0].FullName }
    }
    $onPath = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($onPath) { return $onPath.Source }
    return $null
}

function Resolve-TargetFiles {
    param([string]$p)
    if ([string]::IsNullOrWhiteSpace($p)) {
        Write-Error "-Path bos: imzalanacak .sys/.cat/.dll dosya ya da klasoru verin"
    }
    if (Test-Path $p -PathType Leaf) { return @((Resolve-Path $p).Path) }
    if (Test-Path $p -PathType Container) {
        $files = Get-ChildItem -Path $p -Recurse -Include *.sys, *.cat, *.dll -File |
            ForEach-Object { $_.FullName }
        if (-not $files) {
            Write-Error "klasorde imzalanacak dosya yok (.sys/.cat/.dll): $p"
        }
        return $files
    }
    Write-Error "Path bulunamadi: $p"
}

Write-Host "DumperPro sign.ps1 (mod: $Mode)"

switch ($Mode) {

    'TestCert' {
        # self-signed kod imza sertifikasi: yalnizca test-signing akisi
        Write-Host "self-signed kod imza sertifikasi uretiliyor ($CertSubject)..."
        $cert = New-SelfSignedCertificate `
            -Subject $CertSubject `
            -Type CodeSigningCert `
            -KeyUsage DigitalSignature `
            -KeyUsageProperty Sign `
            -KeyLength 2048 `
            -HashAlgorithm SHA256 `
            -CertStoreLocation 'Cert:\CurrentUser\My' `
            -NotAfter (Get-Date).AddYears(3)
        Write-Host "sertifika uretildi: $CertSubject"
        Write-Host "Thumbprint : $($cert.Thumbprint)"
        Write-Host ""
        Write-Host "sonraki adimlar (test-signing akisi):"
        Write-Host "  1) sign.ps1 -Mode Sign -Path .\driver -CertThumbprint $($cert.Thumbprint)"
        Write-Host "  2) sertifikayi guvenilen kokler arasina ekle (LocalMachine):"
        Write-Host "     certutil -addstore -f Root <cer-dosyasi>"
        Write-Host "     certutil -addstore -f TrustedPeople <cer-dosyasi>"
        Write-Host "  3) bcdedit /set testsigning on   (sonra yeniden baslatma)"
        Write-Host ""
        Write-Host "UYARI: HVCI/acik Sistem butunlugu + Secure Boot hedeflerde test-signing"
        Write-Host "yeterli DEGILDIR; windows/make-cab.ps1 ile Dev Center attestation"
        Write-Host "imzasi icin paketleyin (docs/KERNEL.md bolum 5)."
        exit 0
    }

    'Sign' {
        $signtool = Find-Signtool
        if (-not $signtool) {
            Write-Error "signtool.exe bulunamadi: WDK/Windows SDK kurun ya da PATH'e ekleyin (Windows Kits\10\bin\*\x64\signtool.exe)"
        }
        Write-Host "signtool : $signtool"

        $files = Resolve-TargetFiles -p $Path
        Write-Host ("imzalanacak dosyalar: " + ($files -join ', '))

        foreach ($f in $files) {
            $sigArgs = @('sign', '/fd', 'SHA256', '/td', 'SHA256', '/tr', $TimestampUrl, '/ds')
            if ($PfxFile -ne '') {
                if ($PfxPassword -ne '') {
                    $sigArgs += @('/f', $PfxFile, '/p', $PfxPassword)
                } else {
                    $sigArgs += @('/f', $PfxFile)
                }
            } elseif ($CertThumbprint -ne '') {
                $sigArgs += @('/sha1', $CertThumbprint)
            } else {
                Write-Error "-CertThumbprint ya da -PfxFile verin (makinedeki sertifikayi secmek icin)"
            }
            $sigArgs += $f
            Write-Host "imzalanıyor: $f"
            & $signtool @sigArgs
            if ($LASTEXITCODE -ne 0) {
                Write-Error "signtool basarisiz (cikis $LASTEXITCODE): $f"
            }
        }
        Write-Host "imzalama tamam."
        exit 0
    }

    'Verify' {
        $signtool = Find-Signtool
        if (-not $signtool) {
            Write-Error "signtool.exe bulunamadi (WDK/Windows SDK kurun)"
        }
        $files = Resolve-TargetFiles -p $Path
        $failed = 0
        foreach ($f in $files) {
            Write-Host "dogrulaniyor: $f"
            & $signtool @('verify', '/pa', '/all', $f)
            if ($LASTEXITCODE -ne 0) { $failed++ }
        }
        if ($failed -gt 0) {
            Write-Error "$failed dosyanin imzasi dogrulanamadi"
        }
        Write-Host "tum imzalar gecerli."
        exit 0
    }
}
