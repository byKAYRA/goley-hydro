# Goley Orijinal Istemci ve Sunucu Baslatici (All-in-One)
$ErrorActionPreference = "Continue"

# 1. Administrator Yetkisi Kontrolu ve Yukseltme
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "[!] Administrator yetkileri gerekiyor (UAC onayi bekleniyor)..." -ForegroundColor Yellow
    Start-Process powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`"" -WorkingDirectory (Split-Path $PSCommandPath) -Verb RunAs
    exit
}

Clear-Host
Write-Host "==========================================================" -ForegroundColor Green
Write-Host "     GOLEY ORIJINAL ISTEMCI VE SUNUCU BASLATICI           " -ForegroundColor Green
Write-Host "==========================================================" -ForegroundColor Green
Write-Host ""

$baseDir = "D:\goley\goley-reverse(takım paketi açılıyor)"
$serverExe = "$baseDir\Gemini\goley-server\APP\release\goley-server.exe"
if (-not (Test-Path $serverExe)) {
    $serverExe = "$baseDir\Gemini\goley-server\APP\CALENTON\release\goley-server.exe"
}

$bootDir = "$baseDir\Gemini_release\goley-client\APP\CALENTON\release"
$bootExe = "$bootDir\goley-boot.exe"
$shimDll = "$bootDir\goley_shim.dll"
$patchesToml = "$bootDir\patches.toml"

# ORIJINAL GOLEY ISTEMCISI (8.3 MB Joygame Orijinal BinaryTr.bin / BinaryTr.exe)
$clientExe = "C:\Joygame\Goley\BinaryTr\BinaryTr.bin"
if (-not (Test-Path $clientExe)) {
    $clientExe = "C:\Joygame\Goley\BinaryTr\BinaryTr.exe"
}
if (-not (Test-Path $clientExe)) {
    $clientExe = "D:\goley\Goley tüm dosyalarım\Goley tüm dosyalarım\Goley\BinaryTr\BinaryTr.bin"
}

Write-Host "[*] Orijinal Istemci Dosyasi : $clientExe" -ForegroundColor Cyan
$hash = (Get-FileHash -Path $clientExe -Algorithm SHA256).Hash
Write-Host "    SHA-256 Hash             : $hash" -ForegroundColor Gray
Write-Host ""

# 2. Eski Surecleri Temizle ve Guncel Sunucuyu Baslat
Write-Host "[1/3] Onceki sunucu ve istemci surecleri sonlandiriliyor..." -ForegroundColor Cyan
Stop-Process -Name "goley-server", "BinaryTr" -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 600

Write-Host "      Goley Sunucu Emulatoru yeni pencerede baslatiliyor..." -ForegroundColor Cyan
Start-Process -FilePath $serverExe -WorkingDirectory (Split-Path $serverExe)
Write-Host "      Sunucunun portlari dinlemesi icin bekleniyor (Auth:8000, Entry:2270, Lobby:2271, Battle:20260)..." -ForegroundColor Gray
Start-Sleep -Seconds 2

# 3. Istemci Ortam Degiskenleri (Resmi Joygame NMRunParam Protokolu)
Write-Host "[2/3] Resmi Joygame istemci ortami hazirlaniyor..." -ForegroundColor Cyan
$env:NMRunEnv_VER = '0'
$env:NMRunEnv_ENUM = 'NMRunEnv_DATA_1'
$env:NMRunEnv_DATA_1 = 'fc2329727b4856f29186165dcc4dfe822fa1c2959e48f21aa738aedfb42c1c2ccaaafb29cb7efa641dbe726dd07a810241ac4b6b5edb2c305d473a0f5f8b6386206d0f4b985160b36d662872e5537ea86f685615565cf9bd3739018742b38d23'

# 4. goley-boot ile Orijinal Istemciyi Baslatma (Themida Unpack + GameGuard Bypass + NetRedirect)
Write-Host "[3/3] Orijinal Goley Istemcisi baslatiliyor..." -ForegroundColor Cyan
Write-Host "      - Themida korumasi geciliyor (~3 saniye late-inject)..." -ForegroundColor Gray
Write-Host "      - GameGuard kosulsuz basari & Error99 baypas yamalari enjekte ediliyor..." -ForegroundColor Gray
Write-Host "      - Baglanti 127.0.0.1:2270 sunucusuna yonlendiriliyor..." -ForegroundColor Gray

& "$bootExe" run `
  --client "$clientExe" `
  --region TRAuth `
  --runparam-key NMRP20260816LOCALKEY0001 `
  --oep-rva 0x009374DB `
  --late-inject-ms 3000 `
  --shim "$shimDll" `
  --patches "$patchesToml" `
  --entry 127.0.0.1:2270 `
  --detach `
  --timeout 150 -vv

Write-Host ""
Write-Host "==========================================================" -ForegroundColor Green
Write-Host "[OK] Orijinal Goley istemcisi basariyla devreye alindi!" -ForegroundColor Green
Write-Host "     Oyun motoru (Gamebryo 2.3) ve grafik penceresi yaklasik" -ForegroundColor Yellow
Write-Host "     20-30 saniye icinde ekranda belirecektir." -ForegroundColor Yellow
Write-Host "==========================================================" -ForegroundColor Green
Write-Host ""
Write-Host "Bu pencereyi kapatabilirsiniz veya 10 saniye sonra otomatik kapanacaktir." -ForegroundColor Gray
Start-Sleep -Seconds 10
