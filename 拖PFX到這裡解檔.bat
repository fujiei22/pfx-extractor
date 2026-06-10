@echo off
rem Drag-and-drop entry for Extract-Pfx.ps1
rem Keep this file ASCII-only: cmd.exe parses batch files with the legacy
rem codepage (CP950), so UTF-8 Chinese here breaks parsing.

if "%~1"=="" (
    echo.
    echo   Usage: drag a .pfx file onto this icon.
    echo.
    pause
    exit /b 1
)

where pwsh >nul 2>nul
if errorlevel 1 (
    echo.
    echo   PowerShell 7 ^(pwsh^) not found.
    echo   Install it with: winget install Microsoft.PowerShell
    echo.
    pause
    exit /b 1
)

pwsh -NoProfile -ExecutionPolicy Bypass -File "%~dp0Extract-Pfx.ps1" -PfxPath "%~1"
echo.
pause
