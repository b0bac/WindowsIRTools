cmake_minimum_required(VERSION 3.24)
project(WinHunter VERSION 1.0.0 LANGUAGES CXX)

if(NOT WIN32)
  message(FATAL_ERROR "WinHunter only builds on Windows.")
endif()
if(NOT MSVC)
  message(FATAL_ERROR "WinHunter must be built with MSVC - run build.cmd.")
endif()
if(NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
  message(FATAL_ERROR "WinHunter must be built for x64.")
endif()
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

set(WH_ROOT "${CMAKE_CURRENT_SOURCE_DIR}")
set(WH_OUT "${WH_ROOT}/out")
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${WH_OUT}/bin")
set(CMAKE_PDB_OUTPUT_DIRECTORY "${WH_OUT}/bin")
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

option(WH_REQUIRE_ADMIN "Embed a requireAdministrator manifest (recommended for releases)" ON)
set(WH_WDK_VERSION "10.0.28000.0" CACHE STRING "WDK/SDK version unpacked under .deps")
set(WH_DRIVER_SYS "${WH_OUT}/driver/WinHunterDrv.sys")  # built by driver/, embedded by app/
set(WH_CERT_STAMP "${WH_OUT}/driver/cert.stamp")       # written by build/cert_sync.cmake
set(WH_EMBEDDED_RC "${CMAKE_BINARY_DIR}/app/embedded_driver.rc")

add_subdirectory(driver)
add_subdirectory(app)
