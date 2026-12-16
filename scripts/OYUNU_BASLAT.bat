@echo off
title GOLEY ORIJINAL ISTEMCI VE SUNUCU BASLATICI
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0OYUNU_BASLAT.ps1"
if %ERRORLEVEL% NEQ 0 (
    echo.
    echo [HATA] Baslatma sirasinda bir sorun olustu. Hata kodu: %ERRORLEVEL%
    pause
)
