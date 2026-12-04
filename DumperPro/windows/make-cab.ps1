# ============================================================================
# DumperPro - windows/make-cab.ps1  (v0.6.4 - RESEARCH.md bolum 4)
#
# Microsoft Hardware Dev Center "attestation signing" paketleyicisi
# (WHQL/HLK testi gerektirmeyen hizli akis). KERNEL.md sozlesmesini uygulayan
# surucun .inf/.sys/.cat dosyalarini Dev Center donanim gonderimine uygun
# tek .cab paketine alir.
#
# Akis (RESEARCH.md bolum 4):
#   1) make-cab.ps1 ile .cab uret
#   2) Hardware Dev Center -> Driver submission -> attestation signing
#      (partner merkez hesabi gereklidir; imza EV/OV sirket sertifikasiyla
#       yapilir; surucu, Dev Center tarafindan Microsoft sertifikasiyla
#       yeniden imzalanmis .sys/.cat olarak geri doner)
#   3) imzali paket: windows/install-driver.ps1 ile yukle (pnputil/sc)
#
# NOT: attestation imzali surucu; Secure Boot/HVCI (acik Sistem butunlugu)
# acik hedeflerde de yuklenir - test-signing bu hedeflerde YETERLI DEGILDIR.
#
# Kullanim:
#   powershell -ExecutionPolicy Bypass -File make-cab.ps1 -Path .\driver -OutName DumperProDrv
# ============================================================================

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Path,

    [Parameter(Mandatory = $false)]
    [string]$OutName = 'DumperProDrv',

    [Parameter(Mandatory = $false)]
    [string]$OutDir = (Get-Location).Path
)

$ErrorActionPreference = 'Stop'

function Find-CabTool {
    # once cabarc (WDK), sonra MakeCab (Windows yerlesik)
    $roots = @("${env:ProgramFiles(x86)}\Windows Kits\10\bin",
               "${env:ProgramFiles}\Windows Kits\10\bin") | Where-Object { Test-Path $_ }
    foreach ($root in $roots) {
        $hit = Get-ChildItem -Path $root -Filter 'cabarc.exe' -Recurse -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -match 'x64|x86' } |
            Sort-Object FullName -Descending |
            Select-Object -First 1
        if ($hit) { return @{ Tool = 'cabarc'; Exe = $hit.FullName } }
    }
    $mc = Get-Command makecab.exe -ErrorAction SilentlyContinue
    if ($mc) { return @{ Tool = 'makecab'; Exe = $mc.Source } }
    return $null
}

if (-not (Test-Path $Path -PathType Container)) {
    Write-Error "klasor bulunamadi: $Path"
}

# Dev Center gonderimi icin zorunlu icerik kontrolu
$inf = Get-ChildItem -Path $Path -Filter *.inf -File
$sys = Get-ChildItem -Path $Path -Filter *.sys -File
if (-not $inf) { Write-Error ".inf dosyasi yok (Dev Center gonderimi icin zorunlu): $Path" }
if (-not $sys) { Write-Error ".sys dosyasi yok: $Path" }

$files = Get-ChildItem -Path $Path -File | Where-Object {
    $_.Extension -in '.inf', '.sys', '.cat', '.dll'
}
Write-Host "paketlenecek dosyalar:"
$files | ForEach-Object { Write-Host ("  " + $_.Name + "  (" + $_.Length + " bayt)") }

$tool = Find-CabTool
if (-not $tool) {
    Write-Error "MakeCab bulunamadi (Windows yerlesiktir); cabarc.exe icin WDK kurun"
}
Write-Host "paket araci: $($tool.Tool) ($($tool.Exe))"

$cabPath = Join-Path $OutDir ($OutName + '.cab')

if ($tool.Tool -eq 'cabarc') {
    $fileArgs = @('N', $cabPath) + ($files | ForEach-Object { $_.FullName })
    & $tool.Exe @fileArgs
    if ($LASTEXITCODE -ne 0) {
        Write-Error "cabarc basarisiz (cikis $LASTEXITCODE)"
    }
} else {
    # MakeCab: DDF tanimi + tek cikti
    $ddfPath = Join-Path $OutDir ($OutName + '.ddf')
    $lines = @(
        '.OPTION EXPLICIT',
        '.Set CabinetNameTemplate=' + ($OutName + '.cab'),
        '.Set DiskDirectoryTemplate=' + $OutDir,
        '.Set CompressionType=MSZIP',
        '.Set Cabinet=on',
        '.Set Compress=on',
        '.Set UniqueFiles=ON',
        '.Set MaxDiskSize=CDROM',
        '.Set RptFileName=' + (Join-Path $OutDir ($OutName + '.rpt')),
        '.Set InfFileName=' + (Join-Path $OutDir ($OutName + '.inf.txt'))
    )
    $lines += ($files | ForEach-Object { '"%s"' -f $_.FullName })
    $lines | Set-Content -Path $ddfPath -Encoding ASCII
    Write-Host "DDF yazildi: $ddfPath"
    & $tool.Exe '/f' $ddfPath
    if ($LASTEXITCODE -ne 0) {
        Write-Error "MakeCab basarisiz (cikis $LASTEXITCODE)"
    }
    Remove-Item $ddfPath -ErrorAction SilentlyContinue
}

if (Test-Path $cabPath) {
    Write-Host ""
    Write-Host "paket hazir: $cabPath"
    Write-Host "sonraki adimlar:"
    Write-Host "  1) Hardware Dev Center (partner merkez) -> yeni donanim gonderimi"
    Write-Host "  2) submission turu: attestation signing (WHQL/HLK testi gerekmez)"
    Write-Host "  3) imzali .sys/.cat geri dondugunde install-driver.ps1 ile yukle"
} else {
    Write-Error "cab olusturulamadi: $cabPath"
}
