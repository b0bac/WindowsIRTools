@echo off
rem ---------------------------------------------------------------------------
rem WinHunter - one-click build (kernel driver + GUI executable).
rem
rem   build.cmd            Release build with the requireAdministrator manifest
rem   build.cmd noadmin    Release build that runs without elevation (for testing)
rem   build.cmd debug      Debug build
rem
rem Requirements: Visual Studio 2026 with "Desktop development with C++" and the
rem v143 toolset (MSVC 14.44) - the last toolset that officially targets Win7.
rem WDK/SDK headers are fetched into .deps on first use (no admin rights needed).
rem Output: out\bin\WinHunter.exe, out\driver\WinHunterDrv.sys
rem ---------------------------------------------------------------------------
setlocal EnableDelayedExpansion
rem "%~dp0." resolves to the project directory without a trailing backslash.
for %%i in ("%~dp0.") do set "ROOT=%%~fi"
set "CONFIG=Release"
set "REQUIRE_ADMIN=ON"
:args
if "%~1"=="" goto run
if /i "%~1"=="noadmin" (set "REQUIRE_ADMIN=OFF") else if /i "%~1"=="debug" (set "CONFIG=Debug") else if /i "%~1"=="admin" (set "REQUIRE_ADMIN=ON") else ( echo Unknown option: %~1 & exit /b 2 )
shift
goto args

:run
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" ( echo ERROR: vswhere.exe not found - Visual Studio is not installed. & exit /b 1 )
set "VS="
for /f "usebackq delims=" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do if not defined VS set "VS=%%i"
if not defined VS ( echo ERROR: no Visual Studio with the C++ toolset found. & exit /b 1 )
echo [build] Visual Studio: %VS%

if not exist "%VS%\VC\Tools\MSVC\14.44*" (
  echo [build] ERROR: v143 toolset ^(MSVC 14.44^) is missing. Add "MSVC v143 - VS 2022 C++ x64/x86 build tools"
  echo         in the Visual Studio Installer ^(Individual components^); v145 cannot target Windows 7.
  exit /b 1
)

rem Use the v143 compiler regardless of the default toolset, and bundle CMake/Ninja shipped with VS.
call "%VS%\VC\Auxiliary\Build\vcvarsall.bat" x64 -vcvars_ver=14.44 >nul 2>&1
if errorlevel 1 ( echo [build] ERROR: failed to initialize the MSVC environment. & exit /b 1 )
set "PATH=%VS%\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin;%VS%\Common7\IDE\CommonExtensions\Microsoft\CMake\Ninja;%ProgramFiles(x86)%\Microsoft Visual Studio\Installer;%PATH%"
where cl >nul 2>&1 || ( echo [build] ERROR: cl.exe not found after vcvarsall. & exit /b 1 )
where cmake >nul 2>&1 || ( echo [build] ERROR: CMake not found. Add the "C++ CMake tools for Windows" component in the Visual Studio Installer. & exit /b 1 )

call "%ROOT%\build\fetch_deps.cmd" || exit /b 1

cd /d "%ROOT%" || exit /b 1
if not exist "%ROOT%\out" mkdir "%ROOT%\out"
if defined WH_BUILD_VERBOSE echo on
cmake -S "%ROOT%" -B "%ROOT%\out\cmake-%CONFIG%" -G Ninja -DCMAKE_BUILD_TYPE=%CONFIG% -DWH_REQUIRE_ADMIN=%REQUIRE_ADMIN% || exit /b 1
cmake --build "%ROOT%\out\cmake-%CONFIG%" || exit /b 1

echo.
echo [build] done.
echo [build]   exe: %ROOT%\out\bin\WinHunter.exe
echo [build]   sys: %ROOT%\out\driver\WinHunterDrv.sys
exit /b 0
