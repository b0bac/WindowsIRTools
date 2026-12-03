#pragma once
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include "base/error.h"

namespace wh::sys {

// A loaded kernel module (.sys), from NtQuerySystemInformation(SystemModuleInformation).
struct KernelModule {
    uint64_t base = 0;      // 0: the system does not disclose kernel addresses to this process
    uint32_t size = 0;
    uint32_t loadOrder = 0;  // position in the loaded module list
    uint32_t initOrder = 0;  // 0 where the system does not report a separate init order
    uint32_t loadCount = 0;
    bool dumpStack = false;  // crash dump stack copy: "dump_" + the name of a driver that is loaded or on disk
    std::wstring ntPath;    // as the kernel reports it (\SystemRoot\system32\ntoskrnl.exe)
    std::wstring path;      // Win32 path when it can be converted
    std::wstring name;      // file name
};

Status QueryKernelModules(std::vector<KernelModule>& out);

// Size of the entries the last QueryKernelModules call met: 0x130 in the documented layout, 0x128 on
// Windows 11 build 26300, 0 when the layout was not recognised. Meant for the self-test.
size_t KernelModuleEntrySize() noexcept;

// Live object and handle counts of every kernel object type, from
// NtQuerySystemInformation(SystemObjectInformation). Comparing these totals with what the
// object directories list exposes hidden objects. Newer Windows 11 builds (26300 seen) no longer
// answer that class: the call then fails and the statistics row is left out.
struct ObjectTypeCount {
    std::wstring typeName;
    uint32_t objects = 0;
    uint32_t handles = 0;
};

Status QueryObjectTypeCounts(std::vector<ObjectTypeCount>& out);

struct ObjectDirectoryEntry {
    std::wstring name;
    std::wstring typeName;
};

// Lists the objects directly inside an object directory such as \Driver or \FileSystem.
Status QueryObjectDirectory(const wchar_t* directoryPath, std::vector<ObjectDirectoryEntry>& out);

// A DRIVER_OBJECT named in \Driver, \FileSystem or \FileSystem\Filters.
struct DriverObject {
    std::wstring name;        // object name without the directory
    std::wstring directory;   // \Driver, \FileSystem, \FileSystem\Filters
};

// Lists every driver object the object manager knows about.
Status QueryDriverObjects(std::vector<DriverObject>& out);

// A file system minifilter (or a legacy filter driver) together with its instances.
struct MinifilterInstance {
    std::wstring volume;    // \Device\HarddiskVolume2
    std::wstring name;      // instance name ("Default Instance")
    std::wstring altitude;  // "135000"
};

struct Minifilter {
    std::wstring name;          // service name of the filter
    uint32_t frameId = 0;       // anything but 0 is a filter loaded outside the default frame
    bool minifilter = true;     // false: legacy file system filter driver
    std::vector<MinifilterInstance> instances;
};

Status QueryMinifilters(std::vector<Minifilter>& out);

}  // namespace wh::sys
