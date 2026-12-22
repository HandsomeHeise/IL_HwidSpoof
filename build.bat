@echo off
setlocal

rem Build IL_Launcher.exe and IL_HwidSpoof.dll as x86 (Win32).
rem Requires MSVC with x86 toolchain. Tested with VS 2022/18 Community/Pro.

call set "VSWHERE=%%ProgramFiles(x86)%%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" (
    echo [!] vswhere.exe not found at "%VSWHERE%". Install Visual Studio with the Desktop C++ workload.
    exit /b 1
)

for /f "usebackq tokens=*" %%i in (`^""%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath^"`) do set "VSINSTALL=%%i"
if "%VSINSTALL%"=="" (
    echo [!] No VS install with x86/x64 tools found.
    exit /b 1
)

call "%VSINSTALL%\VC\Auxiliary\Build\vcvarsall.bat" x86 >nul
if errorlevel 1 ( echo [!] vcvarsall failed & exit /b 1 )

pushd "%~dp0"
if not exist out mkdir out
pushd out

echo [*] Compiling DLL ...
cl /nologo /EHsc /O2 /MT /W3 /std:c++17 /DUNICODE /D_UNICODE ^
   /LD ^
   /Fe:IL_HwidSpoof.dll ^
   ..\src\spoof.cpp ..\src\hwid_derive.cpp ..\src\inline_hook.cpp ^
   /link /SUBSYSTEM:WINDOWS /MACHINE:X86
if errorlevel 1 ( echo [!] DLL build failed & popd & popd & exit /b 1 )

echo [*] Compiling Launcher ...
cl /nologo /EHsc /O2 /MT /W3 /std:c++17 /DUNICODE /D_UNICODE ^
   /Fe:IL_Launcher.exe ^
   ..\src\launcher.cpp ^
   /link /SUBSYSTEM:CONSOLE /MACHINE:X86 user32.lib
if errorlevel 1 ( echo [!] Launcher build failed & popd & popd & exit /b 1 )

if not exist profile.txt (
    > profile.txt echo spraxy-profile-1
)

echo.
echo [OK] Built in: %cd%
dir /b *.exe *.dll *.txt
popd
popd
endlocal
