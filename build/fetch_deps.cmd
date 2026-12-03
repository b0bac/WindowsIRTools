@echo off
rem ---------------------------------------------------------------------------
rem Downloads and unpacks the WDK + matching SDK NuGet packages into .deps.
rem Needs no administrator rights and changes nothing outside the project folder.
rem Packages are SHA-256 pinned; the primary download is the China mirror of
rem nuget.org, with nuget.org itself as the fallback.
rem ---------------------------------------------------------------------------
setlocal EnableDelayedExpansion
for %%i in ("%~dp0..") do set "ROOT=%%~fi"
set "DEPS=%ROOT%\.deps"
set "WDKV=10.0.28000.3231"
set "SDKV=10.0.28000.3231"
set "V=10.0.28000.0"

if exist "%DEPS%\wdk\c\Include\%V%\km\wdm.h" if exist "%DEPS%\sdk\c\Include\%V%\shared\ntdef.h" if exist "%DEPS%\sdk\c\um\x64\kernel32.lib" (
  echo [deps] WDK/SDK already unpacked in .deps
  exit /b 0
)
if not exist "%DEPS%\wdk-nupkg" mkdir "%DEPS%\wdk-nupkg"
if not exist "%DEPS%\sdk-nupkg" mkdir "%DEPS%\sdk-nupkg"
if not exist "%DEPS%\wdk" mkdir "%DEPS%\wdk"
if not exist "%DEPS%\sdk" mkdir "%DEPS%\sdk"

set "M1=https://nuget.azure.cn/v3-flatcontainer"
set "M2=https://api.nuget.org/v3-flatcontainer"
call :fetch "wdk-nupkg\wdk-%WDKV%.nupkg" "%M1%/microsoft.windows.wdk.x64/%WDKV%/microsoft.windows.wdk.x64.%WDKV%.nupkg" "%M2%/microsoft.windows.wdk.x64/%WDKV%/microsoft.windows.wdk.x64.%WDKV%.nupkg" "47bba11323e1b3a5e2d3b2f1b055fd3baffb6d9a8f1055c325b714fb0a744666" || exit /b 1
call :fetch "sdk-nupkg\sdk-headers-%SDKV%.nupkg" "%M1%/microsoft.windows.sdk.cpp/%SDKV%/microsoft.windows.sdk.cpp.%SDKV%.nupkg" "%M2%/microsoft.windows.sdk.cpp/%SDKV%/microsoft.windows.sdk.cpp.%SDKV%.nupkg" "bd4d044d4ebde9841fcb89572f803ecf617f13740c433a87a5c1bab6e275fece" || exit /b 1
call :fetch "sdk-nupkg\sdk-libs-%SDKV%.nupkg" "%M1%/microsoft.windows.sdk.cpp.x64/%SDKV%/microsoft.windows.sdk.cpp.x64.%SDKV%.nupkg" "%M2%/microsoft.windows.sdk.cpp.x64/%SDKV%/microsoft.windows.sdk.cpp.x64.%SDKV%.nupkg" "283f33573d4a2208247400dec0a62b287d7f35777b4cd039ac09500ffc12b020" || exit /b 1

echo [deps] unpacking WDK headers and libraries...
tar -xf "%DEPS%\wdk-nupkg\wdk-%WDKV%.nupkg" -C "%DEPS%\wdk" "c/Include/%V%/km" "c/Include/%V%/shared" "c/Lib/%V%/km/x64" "LICENSE.txt" 2>nul
if not exist "%DEPS%\wdk\c\Include\%V%\km\wdm.h" tar --wildcards -xf "%DEPS%\wdk-nupkg\wdk-%WDKV%.nupkg" -C "%DEPS%\wdk" "c/Include/%V%/km*" "c/Include/%V%/shared" "c/Lib/%V%/km*" "LICENSE.txt"
echo [deps] unpacking SDK headers and libraries...
tar -xf "%DEPS%\sdk-nupkg\sdk-headers-%SDKV%.nupkg" -C "%DEPS%\sdk" "c/Include/%V%/shared" "c/Include/%V%/um" "c/Include/%V%/ucrt" "LICENSE.txt" 2>nul
if not exist "%DEPS%\sdk\c\Include\%V%\shared\ntdef.h" tar --wildcards -xf "%DEPS%\sdk-nupkg\sdk-headers-%SDKV%.nupkg" -C "%DEPS%\sdk" "c/Include/%V%/shared*" "c/Include/%V%/um*" "c/Include/%V%/ucrt*" "LICENSE.txt"
tar -xf "%DEPS%\sdk-nupkg\sdk-libs-%SDKV%.nupkg" -C "%DEPS%\sdk" "c/um/x64" "c/ucrt/x64" 2>nul
if not exist "%DEPS%\sdk\c\um\x64\kernel32.lib" tar --wildcards -xf "%DEPS%\sdk-nupkg\sdk-libs-%SDKV%.nupkg" -C "%DEPS%\sdk" "c/um*" "c/ucrt*"

if not exist "%DEPS%\wdk\c\Include\%V%\km\wdm.h" ( echo [deps] ERROR: WDK headers missing after unpacking. & exit /b 1 )
if not exist "%DEPS%\wdk\c\Lib\%V%\km\x64\ntoskrnl.lib" ( echo [deps] ERROR: ntoskrnl.lib missing after unpacking. & exit /b 1 )
if not exist "%DEPS%\sdk\c\Include\%V%\shared\ntdef.h" ( echo [deps] ERROR: SDK headers missing after unpacking. & exit /b 1 )
if not exist "%DEPS%\sdk\c\um\x64\kernel32.lib" ( echo [deps] ERROR: SDK libraries missing after unpacking. & exit /b 1 )
echo [deps] done.
exit /b 0

rem %1 = destination relative to DEPS, %2 = primary url, %3 = fallback url, %4 = sha256
:fetch
set "DEST=%DEPS%\%~1"
set "WANT=%~4"
if exist "%DEST%" (
  call :verifies "%DEST%" "%WANT%" && ( echo [deps] already downloaded: %~1 & exit /b 0 )
  del /q "%DEST%" 2>nul
)
echo [deps] downloading %~nx1 ...
curl -fsSL --retry 3 --connect-timeout 30 -o "%DEST%" "%~2"
if errorlevel 1 (
  echo [deps] primary source failed, trying nuget.org ...
  curl -fsSL --retry 3 --connect-timeout 30 -o "%DEST%" "%~3"
  if errorlevel 1 ( echo [deps] ERROR: download failed: %~1 & exit /b 1 )
)
call :verifies "%DEST%" "%WANT%" || ( echo [deps] ERROR: SHA-256 mismatch for %~1 & del /q "%DEST%" 2>nul & exit /b 1 )
exit /b 0

rem %1 = file, %2 = expected sha256
:verifies
set "GOT="
for /f "skip=1 delims=" %%h in ('certutil -hashfile "%~1" SHA256 ^| findstr /v /i "certutil"') do set "GOT=!GOT!%%h"
if /i "!GOT!"=="%~2" exit /b 0
exit /b 1
