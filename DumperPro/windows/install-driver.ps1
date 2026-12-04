# ============================================================================
# DumperPro - windows/install-driver.ps1  (v0.6.4 - RESEARCH.md bolum 4)
#
# Surucu yukleme yardimcisi (KERNEL.md sozlesmesini uygulayan surucu icin):
#   - test-signing akisi  : sertifikayi guvenilen depolara ekle + testsigning on
#                           + pnputil yukleme + sc create/start
#   - attestation akisi   : Microsoft tarafindan imzalanmis .sys/.cat dogrudan
#                           pnputil ile yuklenir (test-signing gerektirmez)
#
# YALNIZCA SAHIBI OLDUGUNUZ MAKINELERDE KULLANIN. Sistem geneline testsigning
# acmak bir guvenlik dengesidir; dokumantasyonu docs/KERNEL.md bolum 5.
#
# Kullanim:
#   # test-signing akisi:
#   powershell -ExecutionPolicy Bypass -File install-driver.ps1 -Path .\driver -CertFile .\test.cer -Mode TestSigning
#   # attestation imzali paket:
#   powershell -ExecutionPolicy Bypass -File install-driver.ps1 -Path .\driver -Mode Attestation
#   # kaldirma:
#   powershell -ExecutionPolicy Bypass -File install-driver.ps1 -ServiceName DumperProDrv -Uninstall
# ============================================================================

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$Path = '',

    [Parameter(Mandatory = $false)]
    [ValidateSet('TestSigning', 'Attestation')]
    [string]$Mode = 'Attestation',

    [Parameter(Mandatory = $false)]
    [string]$CertFile = '',

    [Parameter(Mandatory = $false)]
    [string]$ServiceName = 'DumperProDrv',

    [Parameter(Mandatory = $false)]
    [string]$DisplayName = 'DumperPro Memory Reader Driver',

    [Parameter(Mandatory = $false)]
    [switch]$Uninstall
)

$ErrorActionPreference = 'Stop'

function Assert-Admin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-Error "yönetici yetkisi gerekir (pnputil/sc/bcdedit); komut istemini admin olarak acin"
    }
}

function Resolve-Inf {
    param([string]$p)
    if ([string]::IsNullOrWhiteSpace($p)) { Write-Error "-Path gerekli (.inf dosyasi ya da klasoru)" }
    if (Test-Path $p -PathType Leaf) {
        if ($p -notmatch '\.inf$') { Write-Error "seçilen dosya .inf degil: $p" }
        return (Resolve-Path $p).Path
    }
    if (Test-Path $p -PathType Container) {
        $hit = Get-ChildItem -Path $p -Filter *.inf -File | Select-Object -First 1
        if (-not $hit) { Write-Error "klasorde .inf yok: $p" }
        return $hit.FullName
    }
    Write-Error "Path bulunamadi: $p"
}

# ---- uninstall akisi --------------------------------------------------------
if ($Uninstall) {
    Assert-Admin
    Write-Host "hiz durduruluyor: $ServiceName"
    & sc.exe stop $ServiceName | Out-Null
    & sc.exe delete $ServiceName | Out-Null
    Write-Host "hiz silindi: $ServiceName"
    Write-Host "pnp paketi kaldirma (yalnizca ihtiyac halinde, OEM kodu ile):"
    Write-Host "  pnputil /enum-drivers   (DumperPro paketini bulun, OEMxx.inf kodunu alin)"
    Write-Host "  pnputil /delete-driver OEMxx.inf /uninstall"
    exit 0
}

Assert-Admin
$infPath = Resolve-Inf -p $Path
$driverDir = Split-Path -Parent $infPath
Write-Host "surucu paketi : $infPath"
Write-Host "mod           : $Mode"

# ---- test-signing akisi ------------------------------------------------------
if ($Mode -eq 'TestSigning') {
    Write-Host ""
    Write-Host "UYARI: test-signing yalnizca sahibi oldugunuz makinede ozel hata ayiklama"
    Write-Host "icindir; HVCI/acik Sistem butunlugu + Secure Boot hedeflerde YETERLI DEGILDIR"
    Write-Host "(attestation icin windows/make-cab.ps1 + Dev Center akisini kullanin)."
    Write-Host ""

    if ([string]::IsNullOrWhiteSpace($CertFile)) {
        Write-Error "TestSigning modunda -CertFile gerekli (sign.ps1 TestCert cikti .cer)"
    }
    if (-not (Test-Path $CertFile)) {
        Write-Error "sertifika dosyasi bulunamadi: $CertFile"
    }
    Write-Host "sertifika guvenilen depolara ekleniyor (Root + TrustedPeople)..."
    & certutil.exe -addstore -f Root $CertFile | Out-Null
    if ($LASTEXITCODE -ne 0) { Write-Error "certutil Root ekleme basarisiz" }
    & certutil.exe -addstore -f TrustedPeople $CertFile | Out-Null
    if ($LASTEXITCODE -ne 0) { Write-Error "certutil TrustedPeople ekleme basarisiz" }

    $testsig = & bcdedit.exe /enum '{current}' | Select-String 'testsigning'
    Write-Host "testsigning durumu: $testsig"
    Write-Host "gerekirse: bcdedit /set testsigning on  (sonra yeniden baslatma)"
    Write-Host "not: yeniden baslatma olmadan kernel imza dogrulamasi guncel degildir"
}

# ---- pnp yukleme (her iki mod) ----------------------------------------------
Write-Host ""
Write-Host "pnputil ile paket kuruluyor..."
& pnputil.exe /add-driver $infPath /install
if ($LASTEXITCODE -ne 0) {
    Write-Error "pnputil basarisiz (cikis $LASTEXITCODE); sertifika/paket imzasini kontrol edin (sign.ps1 -Mode Verify)"
}

# ---- hizmet kaydi ------------------------------------------------------------
$sysFile = Get-ChildItem -Path $driverDir -Filter *.sys -File | Select-Object -First 1
if (-not $sysFile) { Write-Error ".sys dosyasi bulunamadi: $driverDir" }

$existing = & sc.exe query $ServiceName 2>$null
if ($LASTEXITCODE -eq 0) {
    Write-Host "hiz zaten var: $ServiceName - yeniden baslatiliyor"
    & sc.exe stop $ServiceName | Out-Null
    & sc.exe delete $ServiceName | Out-Null
}

Write-Host "hiz olusturuluyor: $ServiceName ($($sysFile.FullName))"
& sc.exe create $ServiceName type= kernel start= demand binPath= $sysFile.FullName DisplayName= $DisplayName
if ($LASTEXITCODE -ne 0) {
    Write-Error "sc create basarisiz (cikis $LASTEXITCODE)"
}

Write-Host "hiz baslatiliyor..."
& sc.exe start $ServiceName
Write-Host ""
Write-Host "durum:"
& sc.exe query $ServiceName
Write-Host ""
Write-Host "sonraki adimlar: DumperPro.exe --kernel ile baglanti testi (docs/KERNEL.md)"
Write-Host "kaldirma: install-driver.ps1 -ServiceName $ServiceName -Uninstall"
