# Keeps the build in sync with the optional test-signing certificate in .deps\testcert.
# Runs on every build (its outputs are only rewritten when something changed, so nothing
# downstream rebuilds needlessly):
#   - cert.stamp            changes whenever WinHunterTest.pfx appears, disappears or changes,
#                           which makes the driver rebuild (and test-sign itself) against it
#   - embedded_driver.rc    embeds WinHunterDrv.sys plus WinHunterTest.cer when it exists
if(STAMP STREQUAL "" OR PFX STREQUAL "" OR CER STREQUAL "" OR RC STREQUAL "" OR DRIVER STREQUAL "")
  message(FATAL_ERROR "cert_sync.cmake: STAMP, PFX, CER, RC and DRIVER are required")
endif()

set(desired "none\n")
if(EXISTS "${PFX}")
  file(SHA256 "${PFX}" cert_hash)
  set(desired "${cert_hash}\n")
endif()
set(current "")
if(EXISTS "${STAMP}")
  file(READ "${STAMP}" current)
endif()
if(NOT current STREQUAL desired)
  file(WRITE "${STAMP}" "${desired}")
endif()

set(rc "#include \"resource.h\"\nIDR_WH_DRIVER RCDATA \"${DRIVER}\"\n")
if(EXISTS "${CER}")
  string(APPEND rc "IDR_WH_TESTCERT RCDATA \"${CER}\"\n")
endif()
set(rcCurrent "")
if(EXISTS "${RC}")
  file(READ "${RC}" rcCurrent)
endif()
if(NOT rcCurrent STREQUAL rc)
  file(WRITE "${RC}" "${rc}")
endif()
