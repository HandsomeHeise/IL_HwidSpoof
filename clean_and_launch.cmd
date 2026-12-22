@echo off
setlocal EnableExtensions

rem ============================================================
rem Clean CEF/loader state and launch InfinityLoader.
rem Self-elevates if not already administrator.
rem ============================================================

:: --- self-elevate ---
net session >nul 2>&1
if errorlevel 1 (
    echo [*] Not elevated, re-launching as admin...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

set "SCRIPT_DIR=%~dp0"
set "IL_DIR=C:\Program Files (x86)\Infinity Loader"
set "CEF_DIR=%IL_DIR%\CefSharp"
set "USER_CEF=%LOCALAPPDATA%\CEF"
set "LAUNCHER=%SCRIPT_DIR%out\IL_Launcher.exe"
set "DLL=%SCRIPT_DIR%out\IL_HwidSpoof.dll"

echo.
echo === InfinityLoader state cleanup ===
echo.

echo [*] Killing any running InfinityLoader / CefSharp.BrowserSubprocess...
taskkill /F /T /IM InfinityLoader.exe             >nul 2>&1
taskkill /F /T /IM CefSharp.BrowserSubprocess.exe >nul 2>&1
timeout /t 1 /nobreak >nul

echo [*] Wiping user-local CEF profile (%USER_CEF%)...
if exist "%USER_CEF%" rmdir /s /q "%USER_CEF%"

echo [*] Wiping Program Files CefSharp mutable state...
if exist "%CEF_DIR%\Default"                rmdir /s /q "%CEF_DIR%\Default"
if exist "%CEF_DIR%\DeferredBrowserMetrics" rmdir /s /q "%CEF_DIR%\DeferredBrowserMetrics"
if exist "%CEF_DIR%\BrowserMetrics"         rmdir /s /q "%CEF_DIR%\BrowserMetrics"
if exist "%CEF_DIR%\GPUPersistentCache"     rmdir /s /q "%CEF_DIR%\GPUPersistentCache"
if exist "%CEF_DIR%\GrShaderCache"          rmdir /s /q "%CEF_DIR%\GrShaderCache"
if exist "%CEF_DIR%\ShaderCache"            rmdir /s /q "%CEF_DIR%\ShaderCache"
if exist "%CEF_DIR%\component_crx_cache"    rmdir /s /q "%CEF_DIR%\component_crx_cache"
if exist "%CEF_DIR%\lockfile"       del /f /q "%CEF_DIR%\lockfile"
if exist "%CEF_DIR%\Local State"    del /f /q "%CEF_DIR%\Local State"
if exist "%CEF_DIR%\Last Browser"   del /f /q "%CEF_DIR%\Last Browser"
if exist "%CEF_DIR%\chrome_debug.log" del /f /q "%CEF_DIR%\chrome_debug.log"

echo [*] Wiping SessionState (forces fresh HWID derivation)...
if exist "%IL_DIR%\Meta\SessionState" del /f /q "%IL_DIR%\Meta\SessionState"

echo [*] Clearing scoped_dir* scratch in Temp (CEF subprocess leftovers)...
for /d %%D in ("%LOCALAPPDATA%\Temp\scoped_dir*") do rmdir /s /q "%%D" >nul 2>&1

echo [*] Clearing old spoofer log...
if exist "C:\ProgramData\IL_HwidSpoof.log" del /f /q "C:\ProgramData\IL_HwidSpoof.log"

echo.
echo === Cleanup done. Choose launch mode: ===
echo    [1] Direct launch (no spoof) - test if loader works at all
echo    [2] Via IL_Launcher (with HWID spoof)
echo    [Q] Quit without launching
echo.

set "CHOICE="
set /p "CHOICE=> "
if /i "%CHOICE%"=="Q" goto :eof

if "%CHOICE%"=="1" (
    echo [*] Launching InfinityLoader.exe directly...
    start "" "%IL_DIR%\InfinityLoader.exe"
    goto :done
)

if "%CHOICE%"=="2" (
    if not exist "%LAUNCHER%" (
        echo [!] Launcher not found: %LAUNCHER%
        echo [!] Run build.bat first.
        pause
        exit /b 1
    )
    if not exist "%DLL%" (
        echo [!] DLL not found: %DLL%
        pause
        exit /b 1
    )
    echo [*] Launching via IL_Launcher.exe...
    start "" "%LAUNCHER%"
    goto :done
)

echo [!] Invalid choice.
goto :eof

:done
echo.
echo [*] Launched. Window should appear within ~5 seconds.
echo [*] If it doesn't, check C:\ProgramData\IL_HwidSpoof.log
echo.
pause
