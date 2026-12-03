#include "pch.h"
#include <fltuser.h>

#include "sys/kernel.h"

#include "base/handle.h"
#include "base/string_util.h"
#include "sys/native.h"
#include "sys/path_util.h"

namespace wh::sys {

namespace {

constexpr LONG kStatusMoreEntries = 0x00000105;

bool ValidStringIn(const void* base, size_t size, const nt::UString& text) {
    const auto* first = reinterpret_cast<const uint8_t*>(text.Buffer);
    return text.Buffer != nullptr && (text.Length % sizeof(wchar_t)) == 0 && first >= base &&
           first + text.Length <= reinterpret_cast<const uint8_t*>(base) + size;
}

std::wstring StringIn(const void* base, size_t size, const nt::UString& text) {
    if (!ValidStringIn(base, size, text)) {
        return std::wstring();
    }
    return std::wstring(text.Buffer, text.Length / sizeof(wchar_t));
}

// SYSTEM_OBJECT_INFORMATION (x64): one object, always preceded by its type's header.
struct SysObjectInfo {
    ULONG NextEntryOffset;
    ULONG Padding0;
    PVOID Object;
    ULONG HandleCount;
    ULONG PointerCount;
    ULONG Reserved[10];
    nt::UString Name;
    nt::UString Type;
};

// SYSTEM_OBJECTTYPE_INFORMATION (x64)
struct SysObjectTypeInfo {
    ULONG NextEntryOffset;
    ULONG NumberOfObjects;
    ULONG NumberOfHandles;
    ULONG TypeIndex;
    ULONG InvalidAttributes;
    GENERIC_MAPPING GenericMapping;
    ULONG ValidAccessMask;
    ULONG SecurityRequired;
    ULONG ObjectTypeFlags;
    ULONG Reserved[22];
    nt::UString TypeName;
};

static_assert(sizeof(nt::UString) == 0x10, "UNICODE_STRING");
static_assert(sizeof(SysObjectInfo) == 0x60, "SYSTEM_OBJECT_INFORMATION layout");
static_assert(offsetof(SysObjectTypeInfo, TypeName) == 0x88 && sizeof(SysObjectTypeInfo) == 0x98,
              "SYSTEM_OBJECTTYPE_INFORMATION layout");

bool CopyObjectString(const void* buffer, size_t size, DWORD offset, USHORT lengthBytes, std::wstring& out) {
    if (lengthBytes == 0) {
        out.clear();
        return true;
    }
    if (offset < sizeof(void*) || (lengthBytes & 1) != 0 || static_cast<size_t>(offset) + lengthBytes > size) {
        return false;
    }
    out.assign(reinterpret_cast<const wchar_t*>(static_cast<const uint8_t*>(buffer) + offset), lengthBytes / sizeof(wchar_t));
    return true;
}

// What the last query met: sizeof(SysModuleEntry) or sizeof(SysModuleEntryShort). Queries run on several threads.
std::atomic<size_t> g_entrySize{0};

// True when 'offset' into an entry's path is where its file name starts. A misread layout shows up here
// first: the offset lands in the middle of the text or beyond it.
bool FileNameStartsAt(const uint8_t* entry, size_t pathOffset, size_t pathCapacity, USHORT offset) {
    const char* path = reinterpret_cast<const char*>(entry) + pathOffset;
    return offset > 0 && offset < pathCapacity && path[offset - 1] == '\\' && path[offset] != '\0';
}

void QueryFilterInstances(const std::wstring& filterName, std::vector<MinifilterInstance>& instances) {
    HANDLE find = nullptr;
    BYTE buffer[4096];
    DWORD returned = 0;
    HRESULT result = FilterInstanceFindFirst(filterName.c_str(), InstanceFullInformation, buffer, sizeof(buffer), &returned, &find);
    while (SUCCEEDED(result)) {
        const auto* info = reinterpret_cast<const INSTANCE_FULL_INFORMATION*>(buffer);
        MinifilterInstance instance;
        const bool valid = returned >= sizeof(INSTANCE_FULL_INFORMATION) &&
                           CopyObjectString(buffer, returned, info->InstanceNameBufferOffset, info->InstanceNameLength, instance.name) &&
                           CopyObjectString(buffer, returned, info->AltitudeBufferOffset, info->AltitudeLength, instance.altitude) &&
                           CopyObjectString(buffer, returned, info->VolumeNameBufferOffset, info->VolumeNameLength, instance.volume);
        if (valid) {
            instances.push_back(std::move(instance));
        }
        result = FilterInstanceFindNext(find, InstanceFullInformation, buffer, sizeof(buffer), &returned);
    }
    if (find != nullptr) {
        FilterInstanceFindClose(find);
    }
}

}  // namespace

Status QueryKernelModules(std::vector<KernelModule>& out) {
    out.clear();
    std::vector<uint8_t> buffer;
    const Status status = nt::QuerySystemInfo(nt::SysInfoClass::ModuleInformation, buffer, 128 * 1024);
    if (status.Failed()) {
        return status;
    }
    constexpr size_t kHeader = offsetof(nt::SysModuleInfo, Modules);
    constexpr size_t kLongSize = sizeof(nt::SysModuleEntry);
    constexpr size_t kShortSize = sizeof(nt::SysModuleEntryShort);
    constexpr size_t kLongPath = offsetof(nt::SysModuleEntry, FullPathName);
    constexpr size_t kShortPath = offsetof(nt::SysModuleEntryShort, FullPathName);
    g_entrySize.store(0, std::memory_order_relaxed);
    if (buffer.size() < kHeader + kLongSize) {
        return Status::FromNt(0xC0000004);
    }
    // The system returns one of two entry layouts (see native.h). The first entry is aligned the same
    // way in both, so its offset to the file name tells which one: it has to land right after a separator.
    const uint8_t* const first = buffer.data() + kHeader;
    const bool shortEntries =
        FileNameStartsAt(first, kShortPath, kShortSize - kShortPath, reinterpret_cast<const nt::SysModuleEntryShort*>(first)->OffsetToFileName);
    const bool longEntries =
        FileNameStartsAt(first, kLongPath, kLongSize - kLongPath, reinterpret_cast<const nt::SysModuleEntry*>(first)->OffsetToFileName);
    if (!shortEntries && !longEntries) {
        return Status::FromNt(0xC000000D);  // STATUS_INVALID_PARAMETER: a layout that is not known here
    }
    const size_t entrySize = shortEntries ? kShortSize : kLongSize;
    const size_t pathOffset = shortEntries ? kShortPath : kLongPath;
    g_entrySize.store(entrySize, std::memory_order_relaxed);

    // The count the system names, unless it is implausible: the buffer can hold what it holds.
    const size_t room = (buffer.size() - kHeader) / entrySize + 1;
    const ULONG reported = *reinterpret_cast<const ULONG*>(buffer.data());
    const size_t count = reported > 0 && reported <= room ? reported : room - 1;

    out.reserve(count);
    for (size_t i = 0; i < count; ++i) {
        const size_t pathStart = kHeader + i * entrySize + pathOffset;
        const uint8_t* const raw = buffer.data() + (pathStart - pathOffset);
        const char* const path = reinterpret_cast<const char*>(buffer.data()) + pathStart;
        const size_t pathRoom = (std::min)(entrySize - pathOffset, buffer.size() - pathStart);
        if (pathRoom < 2) {
            break;
        }
        // The first 0x24 bytes (Section .. InitOrderIndex) are the same in both layouts.
        const auto& entry = *reinterpret_cast<const nt::SysModuleEntry*>(raw);
        USHORT fileNameOffset = 0;
        memcpy(&fileNameOffset, raw + (shortEntries ? offsetof(nt::SysModuleEntryShort, OffsetToFileName)
                                                     : offsetof(nt::SysModuleEntry, OffsetToFileName)),
               sizeof(fileNameOffset));
        if (!FileNameStartsAt(raw, pathOffset, pathRoom, fileNameOffset)) {
            break;  // not what we expect: stop here rather than list made-up modules
        }
        const size_t length = strnlen(path, pathRoom);
        KernelModule module;
        module.base = reinterpret_cast<uint64_t>(entry.ImageBase);
        module.size = entry.ImageSize;
        module.loadOrder = entry.LoadOrderIndex;
        module.initOrder = entry.InitOrderIndex;
        module.loadCount = entry.LoadCount;
        if (shortEntries) {  // LoadCount is a USHORT there and the list position is in the second index
            module.loadCount &= 0xFFFF;
            module.loadOrder = entry.InitOrderIndex;
            module.initOrder = 0;
        }
        module.ntPath = Utf8ToWide(std::string_view(path, length));
        module.name = Utf8ToWide(std::string_view(path + fileNameOffset, length - fileNameOffset));
        module.path = paths::NtToWin32(module.ntPath);
        out.push_back(std::move(module));
    }
    // To write a crash dump, the system loads in-memory copies of the storage drivers involved, named
    // "dump_" + the original. No file of that name exists on disk, which is no reason for alarm. The
    // original is either loaded too (a storage driver in use) or lies next to where the copy claims to
    // come from (diskdump.sys, dumpfve.sys are loaded in this form only).
    for (auto& module : out) {
        if (module.name.size() <= 5 || !IStartsWith(module.name, L"dump_")) {
            continue;
        }
        const std::wstring original = module.name.substr(5);
        bool known = false;
        for (const auto& other : out) {
            known = known || IEquals(other.name, original);
        }
        if (!known && module.path.size() > module.name.size()) {
            const std::wstring sibling = module.path.substr(0, module.path.size() - module.name.size()) + original;
            known = GetFileAttributesW(sibling.c_str()) != INVALID_FILE_ATTRIBUTES;
        }
        module.dumpStack = known;
    }
    return out.empty() ? Status::FromNt(0xC0000001) : Status::None();
}

size_t KernelModuleEntrySize() noexcept { return g_entrySize.load(std::memory_order_relaxed); }

Status QueryObjectTypeCounts(std::vector<ObjectTypeCount>& out) {
    out.clear();
    std::vector<uint8_t> buffer;
    const Status status = nt::QuerySystemInfo(static_cast<nt::SysInfoClass>(17) /*SystemObjectInformation*/, buffer, 1024 * 1024);
    if (status.Failed()) {
        return status;
    }
    // The buffer is a sequence of type headers, each followed by its objects' entries.
    size_t position = 0;
    while (position + sizeof(SysObjectTypeInfo) <= buffer.size()) {
        const auto* type = reinterpret_cast<const SysObjectTypeInfo*>(buffer.data() + position);
        if (type->NumberOfObjects > 100000000 || type->NumberOfHandles > 100000000) {
            break;  // not what we expect: refuse to produce garbage
        }
        ObjectTypeCount count;
        count.typeName = StringIn(buffer.data(), buffer.size(), type->TypeName);
        count.objects = type->NumberOfObjects;
        count.handles = type->NumberOfHandles;
        if (count.typeName.empty()) {
            break;
        }
        out.push_back(std::move(count));
        if (type->NextEntryOffset == 0) {
            break;
        }
        position += type->NextEntryOffset;
    }
    return out.empty() ? Status::FromNt(0xC0000001) : Status::None();
}

Status QueryObjectDirectory(const wchar_t* directoryPath, std::vector<ObjectDirectoryEntry>& out) {
    out.clear();
    const nt::NativeApi& api = nt::Nt();
    if (api.NtOpenDirectoryObject == nullptr || api.NtQueryDirectoryObject == nullptr) {
        return Status::FromNt(0xC0000002);
    }
    nt::UString name;
    nt::InitString(name, directoryPath);
    nt::ObjAttr attributes;
    nt::InitAttributes(attributes, &name, nt::ObjCaseInsensitive);
    HANDLE rawHandle = nullptr;
    const LONG openStatus = api.NtOpenDirectoryObject(&rawHandle, nt::DirectoryQueryAccess, &attributes);
    if (openStatus < 0) {
        return Status::FromNt(static_cast<uint32_t>(openStatus));
    }
    UniqueHandle directory(rawHandle);

    // One call returns as many entries as fit; grow the buffer until everything is in.
    std::vector<uint8_t> buffer(64 * 1024);
    ULONG returned = 0;
    for (int attempt = 0;; ++attempt) {
        ULONG context = 0;
        const LONG status = api.NtQueryDirectoryObject(directory.Get(), buffer.data(), static_cast<ULONG>(buffer.size()), FALSE,
                                                       TRUE, &context, &returned);
        if (status >= 0) {
            break;
        }
        if ((status == kStatusMoreEntries || status == 0xC0000023 || status == 0xC0000004) && attempt < 8 &&
            buffer.size() < 64 * 1024 * 1024) {
            buffer.resize(returned > buffer.size() ? returned + 16 * 1024 : buffer.size() * 2);
            continue;
        }
        return Status::FromNt(static_cast<uint32_t>(status));
    }

    using Entry = nt::ObjDirEntry;
    const size_t count = returned / sizeof(Entry);
    out.reserve(count);
    for (size_t i = 0; i < count; ++i) {
        const auto* entry = reinterpret_cast<const Entry*>(buffer.data()) + i;
        if (entry->Name.Length == 0 && entry->TypeName.Length == 0) {
            break;  // terminating entry
        }
        ObjectDirectoryEntry item;
        item.name = StringIn(buffer.data(), returned, entry->Name);
        item.typeName = StringIn(buffer.data(), returned, entry->TypeName);
        if (item.name.empty() || item.typeName.empty()) {
            break;
        }
        out.push_back(std::move(item));
    }
    return Status::None();
}

Status QueryDriverObjects(std::vector<DriverObject>& out) {
    out.clear();
    static const wchar_t* const kDirectories[] = {L"\\Driver", L"\\FileSystem", L"\\FileSystem\\Filters"};
    Status result = Status::None();
    for (const wchar_t* directory : kDirectories) {
        std::vector<ObjectDirectoryEntry> entries;
        const Status status = QueryObjectDirectory(directory, entries);
        if (status.Failed()) {
            result = status;
            continue;
        }
        for (auto& entry : entries) {
            if (IEquals(entry.typeName, L"Driver")) {
                out.push_back(DriverObject{std::move(entry.name), directory});
            }
        }
    }
    return result;
}

Status QueryMinifilters(std::vector<Minifilter>& out) {
    out.clear();
    HANDLE find = nullptr;
    BYTE buffer[4096];
    DWORD returned = 0;
    HRESULT result = FilterFindFirst(FilterFullInformation, buffer, sizeof(buffer), &returned, &find);
    while (SUCCEEDED(result)) {
        const auto* info = reinterpret_cast<const FILTER_FULL_INFORMATION*>(buffer);
        Minifilter filter;
        if (returned >= offsetof(FILTER_FULL_INFORMATION, FilterNameBuffer) &&
            CopyObjectString(buffer, returned, offsetof(FILTER_FULL_INFORMATION, FilterNameBuffer), info->FilterNameLength,
                             filter.name)) {
            filter.frameId = info->FrameID;
            QueryFilterInstances(filter.name, filter.instances);
            out.push_back(std::move(filter));
        }
        result = FilterFindNext(find, FilterFullInformation, buffer, sizeof(buffer), &returned);
    }
    if (find != nullptr) {
        FilterFindClose(find);
    }
    return out.empty() ? Status::FromWin32(static_cast<uint32_t>(result)) : Status::None();
}

}  // namespace wh::sys
