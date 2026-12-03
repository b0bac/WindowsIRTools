#include "pch.h"
#include "sys/process_detail.h"

#include <bcrypt.h>
#include <future>
#include <tlhelp32.h>

#include "base/handle.h"
#include "base/string_util.h"
#include "sys/native.h"
#include "sys/path_util.h"
#include "sys/process.h"
#include "sys/sid.h"

namespace wh::sys {

namespace {

std::wstring HexBytes(const uint8_t* data, size_t len, bool spaces = false) {
    static constexpr wchar_t kHex[] = L"0123456789abcdef";
    std::wstring out;
    out.reserve(len * (spaces ? 3 : 2));
    for (size_t i = 0; i < len; ++i) {
        if (spaces && i != 0) {
            out.push_back(L' ');
        }
        out.push_back(kHex[data[i] >> 4]);
        out.push_back(kHex[data[i] & 0x0F]);
    }
    return out;
}

struct Hasher {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    std::vector<uint8_t> object;
    DWORD hashLen = 0;

    bool Init(const wchar_t* algId) {
        if (BCryptOpenAlgorithmProvider(&alg, algId, nullptr, 0) < 0) {
            return false;
        }
        DWORD objLen = 0, cb = 0;
        if (BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objLen), sizeof(objLen), &cb, 0) < 0 ||
            BCryptGetProperty(alg, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&hashLen), sizeof(hashLen), &cb, 0) < 0) {
            return false;
        }
        object.resize(objLen);
        return BCryptCreateHash(alg, &hash, object.data(), objLen, nullptr, 0, 0) >= 0;
    }

    void Feed(const uint8_t* data, DWORD len) {
        if (hash != nullptr) {
            BCryptHashData(hash, const_cast<PUCHAR>(data), len, 0);
        }
    }

    std::wstring Finish() {
        if (hash == nullptr || hashLen == 0) {
            return std::wstring();
        }
        std::vector<uint8_t> digest(hashLen);
        if (BCryptFinishHash(hash, digest.data(), hashLen, 0) < 0) {
            return std::wstring();
        }
        return HexBytes(digest.data(), digest.size(), false);
    }

    ~Hasher() {
        if (hash != nullptr) BCryptDestroyHash(hash);
        if (alg != nullptr) BCryptCloseAlgorithmProvider(alg, 0);
    }
};

// Queries NtQueryObject(NameInformation) on a short-lived worker thread so blocking named
// pipe handles never freeze the caller.
std::wstring QueryObjectNameSafe(HANDLE handle) {
    auto promise = std::make_shared<std::promise<std::wstring>>();
    auto future = promise->get_future();
    std::thread([handle, promise] {
        std::vector<uint8_t> buf(1024);
        ULONG ret = 0;
        const LONG st = nt::Nt().NtQueryObject(handle, static_cast<ULONG>(nt::ObjectInfoClass::NameInformation), buf.data(),
                                               static_cast<ULONG>(buf.size()), &ret);
        std::wstring result;
        if (st >= 0) {
            const auto* us = reinterpret_cast<const nt::UString*>(buf.data());
            if (us->Buffer != nullptr && us->Length > 0) {
                result.assign(us->Buffer, us->Length / sizeof(wchar_t));
            }
        }
        promise->set_value(std::move(result));
    }).detach();
    if (future.wait_for(std::chrono::milliseconds(40)) == std::future_status::ready) {
        return future.get();
    }
    return L"（查询超时：可能为阻塞管道）";
}

bool IsBlockingPipeAccess(uint32_t access) {
    // Synchronous pipe access masks known to deadlock NtQueryObject(NameInformation).
    return access == 0x0012019F || access == 0x001A019F || access == 0x00120189 || access == 0x00100000;
}

const ProcessModule* FindModuleForAddress(const std::vector<ProcessModule>& modules, uint64_t address) {
    for (const auto& mod : modules) {
        if (address >= mod.base && address < mod.base + mod.size) {
            return &mod;
        }
    }
    return nullptr;
}

uint32_t RvaToFileOffset(const uint8_t* image, size_t fileSize, uint32_t rva, const IMAGE_SECTION_HEADER* sections, WORD count) {
    for (WORD i = 0; i < count; ++i) {
        const uint32_t va = sections[i].VirtualAddress;
        const uint32_t span = (std::max)(sections[i].Misc.VirtualSize, sections[i].SizeOfRawData);
        if (rva >= va && rva < va + span) {
            const uint32_t off = sections[i].PointerToRawData + (rva - va);
            return off < fileSize ? off : 0;
        }
    }
    (void)image;
    return 0;
}

bool IsRvaExecutable(uint32_t rva, const IMAGE_SECTION_HEADER* sections, WORD count) {
    for (WORD i = 0; i < count; ++i) {
        const uint32_t va = sections[i].VirtualAddress;
        const uint32_t span = (std::max)(sections[i].Misc.VirtualSize, sections[i].SizeOfRawData);
        if (rva >= va && rva < va + span) {
            return (sections[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
        }
    }
    return false;
}

const wchar_t* ClassifyHookPatch(const uint8_t* mem, const uint8_t* disk) {
    if (mem[0] == 0xE9 || mem[0] == 0xEB || (mem[0] == 0xFF && mem[1] == 0x25)) {
        return L"Inline JMP Hook";
    }
    if ((mem[0] == 0x48 || mem[0] == 0x49) && (mem[1] == 0xB8 || mem[1] == 0xBB)) {
        return L"64 位绝对跳转 Hook (MOV+JMP)";
    }
    if (mem[0] == 0x68 && mem[5] == 0xC3) {
        return L"PUSH+RET Hook";
    }
    if (mem[0] == 0xC3 || (mem[0] == 0x33 && mem[1] == 0xC0 && mem[2] == 0xC3) ||
        (mem[0] == 0x31 && mem[1] == 0xC0 && mem[2] == 0xC3) || (mem[0] == 0xB8 && mem[5] == 0xC3)) {
        return L"早期返回补丁（疑似 AMSI / ETW 绕过）";
    }
    if (mem[0] == 0xCC) {
        return L"软件断点 (INT3)";
    }
    (void)disk;
    return L"入口代码与磁盘映像不一致";
}

}  // namespace

Status ComputeFileHashes(const std::wstring& path, FileHashes& out) {
    out = FileHashes{};
    const UniqueHandle file(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                        OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr));
    if (!file) {
        return Status::FromWin32(GetLastError());
    }
    LARGE_INTEGER sz{};
    if (GetFileSizeEx(file.Get(), &sz)) {
        out.sizeBytes = static_cast<uint64_t>(sz.QuadPart);
    }
    Hasher md5, sha1, sha256;
    if (!md5.Init(BCRYPT_MD5_ALGORITHM) || !sha1.Init(BCRYPT_SHA1_ALGORITHM) || !sha256.Init(BCRYPT_SHA256_ALGORITHM)) {
        return Status::FromWin32(ERROR_INTERNAL_ERROR);
    }
    std::vector<uint8_t> buf(64 * 1024);
    DWORD read = 0;
    while (ReadFile(file.Get(), buf.data(), static_cast<DWORD>(buf.size()), &read, nullptr) && read != 0) {
        md5.Feed(buf.data(), read);
        sha1.Feed(buf.data(), read);
        sha256.Feed(buf.data(), read);
    }
    out.md5 = md5.Finish();
    out.sha1 = sha1.Finish();
    out.sha256 = sha256.Finish();
    return Status::None();
}

Status QueryProcessModules(uint32_t pid, std::vector<ProcessModule>& out) {
    out.clear();
    const UniqueHandle snap(CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid));
    if (!snap) {
        return Status::FromWin32(GetLastError());
    }
    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    if (!Module32FirstW(snap.Get(), &me)) {
        return Status::FromWin32(GetLastError());
    }
    std::unordered_set<uint64_t> seen;
    do {
        const uint64_t base = reinterpret_cast<uint64_t>(me.modBaseAddr);
        if (!seen.insert(base).second) {
            continue;
        }
        ProcessModule mod;
        mod.base = base;
        mod.size = me.modBaseSize;
        mod.name = me.szModule;
        mod.path = me.szExePath;
        out.push_back(std::move(mod));
    } while (Module32NextW(snap.Get(), &me));
    return Status::None();
}

Status QueryProcessThreads(uint32_t pid, const std::vector<ProcessModule>& modules, std::vector<ProcessThread>& out) {
    out.clear();
    std::vector<ProcessSnapshot> snaps;
    const Status st = QueryProcessSnapshot(snaps);
    if (st.Failed()) {
        return st;
    }
    const ProcessSnapshot* found = nullptr;
    for (const auto& s : snaps) {
        if (reinterpret_cast<ULONG_PTR>(s.pid) == pid) {
            found = &s;
            break;
        }
    }
    if (found == nullptr) {
        return Status::FromWin32(ERROR_NOT_FOUND);
    }
    out.reserve(found->threads.size());
    for (const auto& t : found->threads) {
        ProcessThread row;
        row.tid = static_cast<uint32_t>(reinterpret_cast<ULONG_PTR>(t.tid));
        row.priority = t.priority;
        row.basePriority = t.basePriority;
        row.state = t.state;
        row.waitReason = t.waitReason;
        row.createTime = t.createTime;
        row.cpuTime = t.kernelTime + t.userTime;
        row.startAddress = reinterpret_cast<uint64_t>(t.startAddress);

        const UniqueHandle thread(OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, row.tid));
        if (thread && nt::Nt().NtQueryInformationThread != nullptr) {
            PVOID win32Start = nullptr;
            if (nt::Nt().NtQueryInformationThread(thread.Get(), static_cast<ULONG>(nt::ThreadInfoClass::Win32StartAddress), &win32Start,
                                                  sizeof(win32Start), nullptr) >= 0 &&
                win32Start != nullptr) {
                row.startAddress = reinterpret_cast<uint64_t>(win32Start);
            }
            BOOLEAN hidden = FALSE;
            if (nt::Nt().NtQueryInformationThread(thread.Get(), static_cast<ULONG>(nt::ThreadInfoClass::HideFromDebugger), &hidden,
                                                  sizeof(hidden), nullptr) >= 0) {
                row.hideFromDebugger = hidden != FALSE;
            }
        }

        if (row.startAddress != 0) {
            if (const ProcessModule* mod = FindModuleForAddress(modules, row.startAddress)) {
                row.startSymbol = Format(L"%ls+0x%llX", mod->name.c_str(), row.startAddress - mod->base);
                row.modulePath = mod->path;
            } else {
                row.startSymbol = FormatPtr(row.startAddress);
                row.unbacked = !modules.empty();
            }
        }
        out.push_back(std::move(row));
    }
    return Status::None();
}

Status QueryProcessHandles(uint32_t pid, std::vector<ProcessHandle>& out, size_t maxCount) {
    out.clear();
    if (nt::Nt().NtQuerySystemInformation == nullptr) {
        return Status::FromWin32(ERROR_NOT_SUPPORTED);
    }
    std::vector<uint8_t> buf(4 * 1024 * 1024);
    ULONG ret = 0;
    LONG st = 0;
    for (int attempt = 0; attempt < 5; ++attempt) {
        st = nt::Nt().NtQuerySystemInformation(static_cast<ULONG>(nt::SysInfoClass::HandleInformationEx), buf.data(),
                                               static_cast<ULONG>(buf.size()), &ret);
        if (st >= 0) {
            break;
        }
        if (st == static_cast<LONG>(0xC0000004)) {  // STATUS_INFO_LENGTH_MISMATCH
            buf.resize((std::max)(static_cast<size_t>(ret) + 512 * 1024, buf.size() * 2));
            continue;
        }
        return Status::FromNt(static_cast<uint32_t>(st));
    }
    if (st < 0) {
        return Status::FromNt(static_cast<uint32_t>(st));
    }

    const UniqueHandle proc(OpenProcess(PROCESS_DUP_HANDLE, FALSE, pid));
    const auto* info = reinterpret_cast<const nt::SysHandleInfoEx*>(buf.data());
    std::unordered_map<uint16_t, std::wstring> typeCache;
    std::vector<uint8_t> typeBuf(512);

    for (ULONG_PTR i = 0; i < info->NumberOfHandles && out.size() < maxCount; ++i) {
        const nt::SysHandleEntry& entry = info->Handles[i];
        if (entry.UniqueProcessId != pid) {
            continue;
        }
        ProcessHandle h;
        h.value = static_cast<uint64_t>(entry.HandleValue);
        h.access = entry.GrantedAccess;
        h.typeIndex = entry.ObjectTypeIndex;

        HANDLE dup = nullptr;
        if (proc && nt::Nt().NtDuplicateObject != nullptr &&
            nt::Nt().NtDuplicateObject(proc.Get(), reinterpret_cast<HANDLE>(entry.HandleValue), GetCurrentProcess(), &dup, 0, 0, 0) >=
                0) {
            const UniqueHandle owned(dup);
            auto it = typeCache.find(entry.ObjectTypeIndex);
            if (it != typeCache.end()) {
                h.typeName = it->second;
            } else if (nt::Nt().NtQueryObject != nullptr) {
                ULONG used = 0;
                if (nt::Nt().NtQueryObject(owned.Get(), static_cast<ULONG>(nt::ObjectInfoClass::TypeInformation), typeBuf.data(),
                                           static_cast<ULONG>(typeBuf.size()), &used) >= 0) {
                    const auto* us = reinterpret_cast<const nt::UString*>(typeBuf.data());
                    if (us->Buffer != nullptr && us->Length > 0) {
                        h.typeName.assign(us->Buffer, us->Length / sizeof(wchar_t));
                    }
                }
                typeCache.emplace(entry.ObjectTypeIndex, h.typeName);
            }
            const bool interestingName =
                IEquals(h.typeName, L"File") || IEquals(h.typeName, L"Key") || IEquals(h.typeName, L"Mutant") ||
                IEquals(h.typeName, L"Section") || IEquals(h.typeName, L"Directory") || IEquals(h.typeName, L"SymbolicLink") ||
                IEquals(h.typeName, L"Event") || IEquals(h.typeName, L"ALPC Port");
            if (interestingName && !(IEquals(h.typeName, L"File") && IsBlockingPipeAccess(h.access))) {
                std::wstring rawName = QueryObjectNameSafe(owned.Get());
                if (IEquals(h.typeName, L"File") && IStartsWith(rawName, L"\\Device\\")) {
                    h.objectName = paths::NtToWin32(rawName);
                } else {
                    h.objectName = std::move(rawName);
                }
            }
        }
        out.push_back(std::move(h));
    }
    return Status::None();
}

Status QueryProcessWindows(uint32_t pid, std::vector<ProcessWindow>& out) {
    out.clear();
    struct Ctx {
        uint32_t pid;
        std::vector<ProcessWindow>* out;
    } ctx{pid, &out};
    EnumWindows(
        [](HWND hwnd, LPARAM lParam) -> BOOL {
            auto* c = reinterpret_cast<Ctx*>(lParam);
            DWORD owner = 0;
            GetWindowThreadProcessId(hwnd, &owner);
            if (owner != c->pid) {
                return TRUE;
            }
            ProcessWindow w;
            w.hwnd = reinterpret_cast<uint64_t>(hwnd);
            w.visible = IsWindowVisible(hwnd) != FALSE;
            w.enabled = IsWindowEnabled(hwnd) != FALSE;
            wchar_t title[256] = {};
            GetWindowTextW(hwnd, title, static_cast<int>(std::size(title)));
            w.title = title;
            wchar_t cls[128] = {};
            GetClassNameW(hwnd, cls, static_cast<int>(std::size(cls)));
            w.className = cls;
            RECT r{};
            if (GetWindowRect(hwnd, &r)) {
                w.left = r.left;
                w.top = r.top;
                w.width = r.right - r.left;
                w.height = r.bottom - r.top;
            }
            c->out->push_back(std::move(w));
            return TRUE;
        },
        reinterpret_cast<LPARAM>(&ctx));
    return Status::None();
}

Status QueryProcessMemory(uint32_t pid, std::vector<MemoryRegion>& out, size_t maxCount) {
    out.clear();
    const UniqueHandle proc(OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid));
    if (!proc) {
        return Status::FromWin32(GetLastError());
    }
    uint64_t addr = 0;
    constexpr uint64_t kMaxUserAddr = 0x00007FFFFFFFFFFFULL;
    MEMORY_BASIC_INFORMATION mbi{};
    std::vector<uint8_t> nameBuf(1024);

    while (addr < kMaxUserAddr && out.size() < maxCount) {
        if (VirtualQueryEx(proc.Get(), reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) == 0) {
            break;
        }
        const uint64_t regionBase = reinterpret_cast<uint64_t>(mbi.BaseAddress);
        const uint64_t regionSize = static_cast<uint64_t>(mbi.RegionSize);
        if (regionSize == 0 || regionBase + regionSize <= addr) {
            break;
        }
        addr = regionBase + regionSize;

        if (mbi.State != MEM_COMMIT) {
            continue;
        }
        const uint32_t p = mbi.Protect & 0xFF;
        const bool exec = p == PAGE_EXECUTE || p == PAGE_EXECUTE_READ || p == PAGE_EXECUTE_READWRITE || p == PAGE_EXECUTE_WRITECOPY;
        const bool rwx = p == PAGE_EXECUTE_READWRITE;
        const bool privExec = exec && mbi.Type == MEM_PRIVATE;

        // Focus on executable, image-backed, and mapped sections (skip thousands of plain RW heap blocks).
        if (!exec && mbi.Type == MEM_PRIVATE) {
            continue;
        }
        MemoryRegion reg;
        reg.base = regionBase;
        reg.size = regionSize;
        reg.state = mbi.State;
        reg.type = mbi.Type;
        reg.protect = mbi.Protect;
        reg.isRwx = rwx;
        reg.isPrivateExec = privExec;

        if ((mbi.Type == MEM_IMAGE || mbi.Type == MEM_MAPPED) && nt::Nt().NtQueryVirtualMemory != nullptr) {
            SIZE_T ret = 0;
            if (nt::Nt().NtQueryVirtualMemory(proc.Get(), reinterpret_cast<PVOID>(regionBase),
                                              static_cast<ULONG>(nt::MemoryInfoClass::MappedFilenameInformation), nameBuf.data(),
                                              nameBuf.size(), &ret) >= 0) {
                const auto* us = reinterpret_cast<const nt::UString*>(nameBuf.data());
                if (us->Buffer != nullptr && us->Length > 0) {
                    reg.mappedFile = paths::NtToWin32(std::wstring(us->Buffer, us->Length / sizeof(wchar_t)));
                }
            }
        }
        out.push_back(std::move(reg));
    }
    return Status::None();
}

Status ScanProcessHooks(uint32_t pid, const std::vector<ProcessModule>& modules, std::vector<InlineHook>& out) {
    out.clear();
    const UniqueHandle proc(OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid));
    if (!proc) {
        return Status::FromWin32(GetLastError());
    }
    static const wchar_t* const kTargets[] = {L"ntdll.dll", L"kernel32.dll", L"kernelbase.dll", L"amsi.dll", L"advapi32.dll"};

    for (const auto& mod : modules) {
        bool watched = false;
        for (const wchar_t* t : kTargets) {
            if (IEquals(mod.name, t)) {
                watched = true;
                break;
            }
        }
        if (!watched || mod.path.empty()) {
            continue;
        }
        const UniqueHandle file(CreateFileW(mod.path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                            OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr));
        if (!file) {
            continue;
        }
        LARGE_INTEGER fsize{};
        if (!GetFileSizeEx(file.Get(), &fsize) || fsize.QuadPart < 0x200 || fsize.QuadPart > 64 * 1024 * 1024) {
            continue;
        }
        std::vector<uint8_t> disk(static_cast<size_t>(fsize.QuadPart));
        DWORD read = 0;
        if (!ReadFile(file.Get(), disk.data(), static_cast<DWORD>(disk.size()), &read, nullptr) || read != disk.size()) {
            continue;
        }
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(disk.data());
        if (dos->e_magic != IMAGE_DOS_SIGNATURE || static_cast<size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) > disk.size()) {
            continue;
        }
        const auto* nt64 = reinterpret_cast<const IMAGE_NT_HEADERS64*>(disk.data() + dos->e_lfanew);
        if (nt64->Signature != IMAGE_NT_SIGNATURE || nt64->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
            continue;  // 64-bit PE only (skip WOW64 32-bit DLLs to avoid false reloc diffs)
        }
        const IMAGE_DATA_DIRECTORY expDir = nt64->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        if (expDir.VirtualAddress == 0 || expDir.Size < sizeof(IMAGE_EXPORT_DIRECTORY)) {
            continue;
        }
        const IMAGE_SECTION_HEADER* sections = IMAGE_FIRST_SECTION(nt64);
        const WORD secCount = nt64->FileHeader.NumberOfSections;
        const uint32_t expOff = RvaToFileOffset(disk.data(), disk.size(), expDir.VirtualAddress, sections, secCount);
        if (expOff == 0 || expOff + sizeof(IMAGE_EXPORT_DIRECTORY) > disk.size()) {
            continue;
        }
        const auto* exp = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(disk.data() + expOff);
        const uint32_t funcsOff = RvaToFileOffset(disk.data(), disk.size(), exp->AddressOfFunctions, sections, secCount);
        const uint32_t namesOff = RvaToFileOffset(disk.data(), disk.size(), exp->AddressOfNames, sections, secCount);
        const uint32_t ordsOff = RvaToFileOffset(disk.data(), disk.size(), exp->AddressOfNameOrdinals, sections, secCount);
        if (funcsOff == 0 || namesOff == 0 || ordsOff == 0) {
            continue;
        }
        const auto* funcs = reinterpret_cast<const uint32_t*>(disk.data() + funcsOff);
        const auto* names = reinterpret_cast<const uint32_t*>(disk.data() + namesOff);
        const auto* ords = reinterpret_cast<const uint16_t*>(disk.data() + ordsOff);

        const uint32_t nameCount = (std::min)(static_cast<uint32_t>(exp->NumberOfNames), 4096U);
        for (uint32_t i = 0; i < nameCount && out.size() < 200; ++i) {
            if (namesOff + (i + 1) * 4 > disk.size() || ordsOff + (i + 1) * 2 > disk.size()) break;
            const uint16_t ord = ords[i];
            if (ord >= exp->NumberOfFunctions || funcsOff + (ord + 1) * 4 > disk.size()) continue;
            const uint32_t funcRva = funcs[ord];
            // Skip forwarded exports (RVA points inside export directory) and non-executable data exports.
            if (funcRva >= expDir.VirtualAddress && funcRva < expDir.VirtualAddress + expDir.Size) continue;
            if (!IsRvaExecutable(funcRva, sections, secCount)) continue;
            const uint32_t funcOff = RvaToFileOffset(disk.data(), disk.size(), funcRva, sections, secCount);
            if (funcOff == 0 || funcOff + 12 > disk.size()) continue;

            uint8_t memBytes[12] = {};
            SIZE_T bytesRead = 0;
            const uint64_t targetAddr = mod.base + funcRva;
            if (!ReadProcessMemory(proc.Get(), reinterpret_cast<LPCVOID>(targetAddr), memBytes, sizeof(memBytes), &bytesRead) ||
                bytesRead < 8) {
                continue;
            }
            const uint8_t* diskBytes = disk.data() + funcOff;
            // Compare the first 6 bytes (covers E9 rel32, FF 25, C3/B8..C3 AMSI/ETW patches, 48 B8).
            if (memcmp(diskBytes, memBytes, 6) == 0) {
                continue;
            }
            // Windows patches CPU-optimized routines such as ntdll!memset/memcpy with a different
            // intra-module E9/EB jump offset; ignore JMP->JMP when the destination stays inside the same DLL.
            if (diskBytes[0] == 0xE9 && memBytes[0] == 0xE9) {
                int32_t rel = 0;
                memcpy(&rel, memBytes + 1, sizeof(rel));
                const uint64_t dest = static_cast<uint64_t>(static_cast<int64_t>(targetAddr) + 5 + rel);
                if (dest >= mod.base && dest < mod.base + mod.size) {
                    continue;
                }
            }
            if (diskBytes[0] == 0xEB && memBytes[0] == 0xEB) {
                const int8_t rel = static_cast<int8_t>(memBytes[1]);
                const uint64_t dest = static_cast<uint64_t>(static_cast<int64_t>(targetAddr) + 2 + rel);
                if (dest >= mod.base && dest < mod.base + mod.size) {
                    continue;
                }
            }
            // Ignore benign hotpatch/CFG/syscall-stub differences where neither is a branch/ret patch.
            const bool suspiciousOp = memBytes[0] == 0xE9 || memBytes[0] == 0xEB || memBytes[0] == 0xCC || memBytes[0] == 0xC3 ||
                                      (memBytes[0] == 0xFF && memBytes[1] == 0x25) ||
                                      ((memBytes[0] == 0x48 || memBytes[0] == 0x49) && (memBytes[1] == 0xB8 || memBytes[1] == 0xBB)) ||
                                      (memBytes[0] == 0x68 && memBytes[5] == 0xC3) ||
                                      (memBytes[0] == 0xB8 && memBytes[5] == 0xC3) ||
                                      ((memBytes[0] == 0x33 || memBytes[0] == 0x31) && memBytes[1] == 0xC0 && memBytes[2] == 0xC3);
            if (!suspiciousOp) {
                continue;
            }
            const uint32_t nameOff = RvaToFileOffset(disk.data(), disk.size(), names[i], sections, secCount);
            std::wstring fnName;
            if (nameOff != 0 && nameOff < disk.size()) {
                const char* rawName = reinterpret_cast<const char*>(disk.data() + nameOff);
                const size_t nlen = strnlen(rawName, (std::min)(static_cast<size_t>(128), disk.size() - nameOff));
                fnName = Utf8ToWide(std::string_view(rawName, nlen));
            }
            InlineHook hook;
            hook.moduleName = mod.name;
            hook.functionName = fnName;
            hook.address = targetAddr;
            hook.diskBytes = HexBytes(diskBytes, 8, true);
            hook.memoryBytes = HexBytes(memBytes, 8, true);
            hook.kind = ClassifyHookPatch(memBytes, diskBytes);
            out.push_back(std::move(hook));
        }
    }
    return Status::None();
}

Status QueryProcessTokenDetail(uint32_t pid, ProcessTokenDetail& out) {
    out = ProcessTokenDetail{};
    const UniqueHandle proc(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    if (!proc) {
        return Status::FromWin32(GetLastError());
    }
    HANDLE rawTok = nullptr;
    if (!OpenProcessToken(proc.Get(), TOKEN_QUERY, &rawTok)) {
        return Status::FromWin32(GetLastError());
    }
    const UniqueHandle tok(rawTok);

    auto readInfo = [&](TOKEN_INFORMATION_CLASS cls, std::vector<uint8_t>& buf) -> bool {
        DWORD needed = 0;
        GetTokenInformation(tok.Get(), cls, nullptr, 0, &needed);
        if (needed == 0) return false;
        buf.resize(needed);
        return GetTokenInformation(tok.Get(), cls, buf.data(), needed, &needed) != FALSE;
    };

    std::vector<uint8_t> buf;
    if (readInfo(TokenUser, buf)) {
        const auto* u = reinterpret_cast<const TOKEN_USER*>(buf.data());
        out.sid = SidToString(u->User.Sid);
        out.user = AccountFromSid(u->User.Sid);
    }
    if (readInfo(TokenIntegrityLevel, buf)) {
        const auto* lbl = reinterpret_cast<const TOKEN_MANDATORY_LABEL*>(buf.data());
        const UCHAR* c = GetSidSubAuthorityCount(lbl->Label.Sid);
        if (c != nullptr && *c > 0) {
            const DWORD rid = *GetSidSubAuthority(lbl->Label.Sid, static_cast<DWORD>(*c - 1));
            const wchar_t* level = rid >= SECURITY_MANDATORY_SYSTEM_RID   ? L"System"
                                   : rid >= SECURITY_MANDATORY_HIGH_RID   ? L"高（管理员）"
                                   : rid >= SECURITY_MANDATORY_MEDIUM_RID ? L"中（标准）"
                                   : rid >= SECURITY_MANDATORY_LOW_RID    ? L"低"
                                                                          : L"不受信任";
            out.integrity = Format(L"%ls (0x%04lX)", level, rid);
        }
    }
    TOKEN_ELEVATION_TYPE elevType = TokenElevationTypeDefault;
    DWORD cb = sizeof(elevType);
    if (GetTokenInformation(tok.Get(), TokenElevationType, &elevType, cb, &cb)) {
        out.elevation = elevType == TokenElevationTypeFull      ? L"已提升 (Full)"
                        : elevType == TokenElevationTypeLimited ? L"受限 (UAC 未提升)"
                                                                : L"默认";
    }
    if (readInfo(TokenPrivileges, buf)) {
        const auto* privs = reinterpret_cast<const TOKEN_PRIVILEGES*>(buf.data());
        for (DWORD i = 0; i < privs->PrivilegeCount; ++i) {
            wchar_t name[128] = {};
            DWORD nlen = static_cast<DWORD>(std::size(name));
            if (LookupPrivilegeNameW(nullptr, const_cast<PLUID>(&privs->Privileges[i].Luid), name, &nlen)) {
                TokenPrivilege p;
                p.name = name;
                p.enabled = (privs->Privileges[i].Attributes & SE_PRIVILEGE_ENABLED) != 0;
                p.enabledByDefault = (privs->Privileges[i].Attributes & SE_PRIVILEGE_ENABLED_BY_DEFAULT) != 0;
                out.privileges.push_back(std::move(p));
            }
        }
    }
    if (readInfo(TokenGroups, buf)) {
        const auto* grps = reinterpret_cast<const TOKEN_GROUPS*>(buf.data());
        for (DWORD i = 0; i < grps->GroupCount; ++i) {
            const std::wstring name = AccountFromSid(grps->Groups[i].Sid);
            const std::wstring sid = SidToString(grps->Groups[i].Sid);
            if (!name.empty()) {
                out.groups.push_back(name);
            } else if (!sid.empty()) {
                out.groups.push_back(sid);
            }
        }
    }
    return Status::None();
}

Status SuspendThreadById(uint32_t tid) {
    const UniqueHandle h(OpenThread(THREAD_SUSPEND_RESUME, FALSE, tid));
    if (!h) return Status::FromWin32(GetLastError());
    return SuspendThread(h.Get()) == static_cast<DWORD>(-1) ? Status::FromWin32(GetLastError()) : Status::None();
}

Status ResumeThreadById(uint32_t tid) {
    const UniqueHandle h(OpenThread(THREAD_SUSPEND_RESUME, FALSE, tid));
    if (!h) return Status::FromWin32(GetLastError());
    return ResumeThread(h.Get()) == static_cast<DWORD>(-1) ? Status::FromWin32(GetLastError()) : Status::None();
}

Status TerminateThreadById(uint32_t tid) {
    const UniqueHandle h(OpenThread(THREAD_TERMINATE, FALSE, tid));
    if (!h) return Status::FromWin32(GetLastError());
    return TerminateThread(h.Get(), 1) ? Status::None() : Status::FromWin32(GetLastError());
}

std::wstring MemoryProtectText(uint32_t protect) {
    std::wstring base;
    switch (protect & 0xFF) {
    case PAGE_NOACCESS: base = L"NOACCESS"; break;
    case PAGE_READONLY: base = L"R"; break;
    case PAGE_READWRITE: base = L"RW"; break;
    case PAGE_WRITECOPY: base = L"WC"; break;
    case PAGE_EXECUTE: base = L"X"; break;
    case PAGE_EXECUTE_READ: base = L"RX"; break;
    case PAGE_EXECUTE_READWRITE: base = L"RWX"; break;
    case PAGE_EXECUTE_WRITECOPY: base = L"WCX"; break;
    default: base = Format(L"0x%X", protect & 0xFF); break;
    }
    if (protect & PAGE_GUARD) base += L" +GUARD";
    return base;
}

std::wstring MemoryTypeText(uint32_t type) {
    switch (type) {
    case MEM_IMAGE: return L"映像 (Image)";
    case MEM_MAPPED: return L"映射 (Mapped)";
    case MEM_PRIVATE: return L"私有 (Private)";
    default: return L"—";
    }
}

}  // namespace wh::sys
