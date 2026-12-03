@echo off
rem ---------------------------------------------------------------------------
rem Builds the kernel driver with cl.exe/link.exe directly.
rem   %1 = project root, %2 = output .sys path, %3 = configuration, %4 = WDK version
rem
rem The caller (build.cmd) has already run "vcvarsall.bat x64 -vcvars_ver=14.44" so the
rem v143 compiler is on PATH. Headers and import libraries come from .deps (WDK + SDK
rem NuGet packages, unpacked by fetch_deps.cmd) so WDK and SDK versions always match.
rem ---------------------------------------------------------------------------
setlocal EnableDelayedExpansion
set "ROOT=%~1"
set "OUTSYS=%~2"
set "CONFIG=%~3"
set "V=%~4"
set "DEPS=%ROOT%\.deps"

if not exist "%DEPS%\wdk\c\Include\%V%\km\wdm.h" (
  echo [driver] ERROR: .deps\wdk not found. Run build\fetch_deps.cmd first.
  exit /b 1
)
if "%VCToolsInstallDir%"=="" (
  echo [driver] ERROR: compiler environment not initialized. Run build.cmd.
  exit /b 1
)
if "%CONFIG%"=="Debug" (set "OPT=/Od /Zi") else (set "OPT=/O2 /Zi")

set "INCLUDE=%VCToolsInstallDir%include;%DEPS%\sdk\c\Include\%V%\ucrt;%DEPS%\sdk\c\Include\%V%\shared;%DEPS%\wdk\c\Include\%V%\km;%DEPS%\wdk\c\Include\%V%\shared"
set "LIB="

set "OBJDIR=%ROOT%\out\driver\obj"
if not exist "%ROOT%\out\driver" mkdir "%ROOT%\out\driver"
if exist "%OBJDIR%" rmdir /s /q "%OBJDIR%"
mkdir "%OBJDIR%" 2>nul
if not exist "%OBJDIR%" exit /b 1

set "SRCS="
for %%f in ("%ROOT%\driver\*.c") do set "SRCS=!SRCS! "%%~f""
if not defined SRCS (
  echo [driver] ERROR: no driver sources found.
  exit /b 1
)

rem /kernel    : kernel-mode code generation
rem /GS        : buffer overrun protection (BufferOverflowK.lib supplies the handlers)
rem NTDDI_WIN7 : only declares DDIs that exist on Windows 7 SP1
cl /nologo /c /Zp8 /W4 /WX /GS /kernel /Gz /Gy /Fa"%OBJDIR%\\" /Fo"%OBJDIR%\\" %OPT% ^
   /D_AMD64_ /DAMD64 /D_WIN64 /D_WIN32_WINNT=0x0601 /DWINVER=0x0601 /DNTDDI_VERSION=0x06010000 ^
   /D_NT_TARGET_VERSION=0x601 /DDEPRECATE_DDI_FUNCTIONS=1 /D_WIN32_WINNT_MAXVER=0x0A00 ^
   /I"%ROOT%\common" /I"%ROOT%\driver" %SRCS%
if errorlevel 1 exit /b 1

link /nologo /DRIVER /SUBSYSTEM:NATIVE /ENTRY:GsDriverEntry /NODEFAULTLIB /RELEASE /INCREMENTAL:NO ^
      /OPT:REF /OPT:ICF /MERGE:_TEXT=.text /SECTION:INIT,d /PDB:"%OUTSYS:.sys=.pdb" ^
      /OUT:"%OUTSYS%" "%OBJDIR%\*.obj" /LIBPATH:"%DEPS%\wdk\c\Lib\%V%\km\x64" bufferoverflowk.lib wdmsec.lib ntoskrnl.lib hal.lib
if errorlevel 1 exit /b 1

rem Optional automatic test-signing when build\setup-testsign.ps1 has created .deps\testcert\WinHunterTest.pfx
set "PFX=%DEPS%\testcert\WinHunterTest.pfx"
set "PASSFILE=%DEPS%\testcert\WinHunterTest.pass"
if exist "%PFX%" (
  set "SIGNTOOL="
  for /f "delims=" %%s in ('where signtool.exe 2^>nul') do if not defined SIGNTOOL set "SIGNTOOL=%%s"
  if not defined SIGNTOOL (
    for /d %%d in ("C:\Program Files (x86)\Windows Kits\10\bin\10.*") do (
      if exist "%%~d\x64\signtool.exe" set "SIGNTOOL=%%~d\x64\signtool.exe"
    )
  )
  if defined SIGNTOOL (
    set "PASS=WinHunterTestCertPassword"
    if exist "%PASSFILE%" set /p PASS=<"%PASSFILE%"
    "!SIGNTOOL!" sign /q /fd SHA1 /f "%PFX%" /p "!PASS!" "%OUTSYS%" && ^
    "!SIGNTOOL!" sign /q /as /fd SHA256 /f "%PFX%" /p "!PASS!" "%OUTSYS%" && ^
    echo [driver] test-signed %OUTSYS%
  )
)

echo [driver] built %OUTSYS%
exit /b 0
