# Kernel driver: built by invoking cl.exe/link.exe directly (build/driver.cmd).
#
# The WDK's MSBuild projects refuse _NT_TARGET_VERSION < 0x0A00, i.e. they cannot target
# Windows 7. Compiling against the WDK headers with NTDDI_VERSION=NTDDI_WIN7 keeps every
# DDI used by the driver available on Win7 SP1 while still using the current WDK.
file(GLOB WH_DRIVER_SOURCES CONFIGURE_DEPENDS
  "${WH_ROOT}/driver/*.c"
  "${WH_ROOT}/driver/*.h"
  "${WH_ROOT}/common/*.h")

# WH_DRIVER_SYS is defined in the top-level CMakeLists.txt; the app embeds that file.

add_custom_command(
  OUTPUT "${WH_DRIVER_SYS}"
  COMMAND cmd.exe /c "${WH_ROOT}/build/driver.cmd" "${WH_ROOT}" "${WH_DRIVER_SYS}" "$<CONFIG>" "${WH_WDK_VERSION}"
  # cert.stamp makes the driver rebuild when build\setup-testsign.ps1 adds or replaces the
  # test-signing certificate, so driver.cmd re-signs the result.
  DEPENDS ${WH_DRIVER_SOURCES} "${WH_ROOT}/build/driver.cmd" "${WH_CERT_STAMP}"
  COMMENT "Building kernel driver WinHunterDrv.sys"
  VERBATIM)

# Tracks the test-signing certificate (see build/cert_sync.cmake) and regenerates the
# resource script that embeds the driver and the certificate into WinHunter.exe.
add_custom_command(
  OUTPUT "${WH_CERT_STAMP}" "${WH_EMBEDDED_RC}"
  COMMAND "${CMAKE_COMMAND}" "-DSTAMP=${WH_CERT_STAMP}" "-DPFX=${WH_ROOT}/.deps/testcert/WinHunterTest.pfx"
          "-DCER=${WH_ROOT}/.deps/testcert/WinHunterTest.cer" "-DRC=${WH_EMBEDDED_RC}" "-DDRIVER=${WH_DRIVER_SYS}"
          -P "${WH_ROOT}/build/cert_sync.cmake"
  COMMENT "Syncing test-signing certificate"
  VERBATIM)

add_custom_target(wh_driver ALL DEPENDS "${WH_DRIVER_SYS}")
add_custom_target(wh_cert_sync ALL DEPENDS "${WH_CERT_STAMP}" "${WH_EMBEDDED_RC}")
add_dependencies(wh_driver wh_cert_sync)
