#include "pch.h"
#include "sys/process.h"

#include "base/handle.h"
#include "base/string_util.h"
#include "sys/sid.h"

namespace wh::sys {

namespace {

struct IntegrityName {
    ULONG rid;
    const wchar_t* name;
};
const IntegrityName kIntegrity[] = {
    {0x0000, L"Untrusted"}, {0x1000, L"Low"}, {0x2000, L"Medium"}, {0x2100, L"MediumPlus"}, {0x3000, L"High"},
    {0x4000, L"System"}, {0x5000, L"Protected"}, {0x6000, L"ProtectedLight"}, {0x7FFF, L"SecureSystem"},
};

const wchar_t* ProtectionSignerName(UCHAR signer) {
    switch (signer) {
    case 0: return L"";
    case 1: return L"Authenticode";
    case 2: return L"CodeGen";
    case 3: return L"Antimalware";
    case 4: return L"LSA";
    case 5: return L"Windows";
    case 6: return L"WinTcb";
    case 7: return L"CiHost";
    default: return L"?";
    }
}

std::wstring ProtectionText(UCHAR level) {
    const UCHAR type = level & 0x7;
    if (type == 0) {
        return std::wstring();
    }
    // Since Windows 11 22H2 the signer moved from bits 4-7 to bits 5-7 (bit 4 is the "filter" flag).
    const UCHAR signer = nt::OsBuildNumber() >= 22621 ? ((level >> 5) & 0x7) : ((level >> 4) & 0xF);
    const wchar_t* kind = type == 2 ? L"PP" : L"PPL";
    const wchar_t* signerName = ProtectionSignerName(signer);
    return Format(L"%s (%s)", kind, signerName[0] ? signerName : L"无签名者");
}

std::wstring QueryProcessImagePath(HANDLE process) {
    std::wstring path;
    uint8_t buffer[1024];
    ULONG returned = 0;
    if (nt::Nt().NtQueryInformationProcess != nullptr) {
        LONG status = nt::Nt().NtQueryInformationProcess(
            process, static_cast<ULONG>(nt::ProcessInfoClass::ImageFileNameWin32), buffer, sizeof(buffer), &returned);
        if (status == 0) {
            const auto* name = reinterpret_cast<const nt::UString*>(buffer);
            if (name->Buffer != nullptr && name->Length >= sizeof(wchar_t)) {
                const size_t chars = name->Length / sizeof(wchar_t);
                const size_t copy = (std::min)(chars, sizeof(buffer) / sizeof(wchar_t) - 1);
                path.assign(name->Buffer, copy);
            }
        }
    }
    if (path.empty()) {
        // Fallback: the Win32 image path.
        wchar_t wide[MAX_PATH * 2];
        const DWORD length = GetProcessImageFileNameW(process, wide, _countof(wide));
        if (length > 0) {
            path.assign(wide, length);
        }
    }
    // Kernel-only processes (Registry, MemCompression, Secure System) report a bare name
    // rather than a path: there is no image file to inspect.
    const bool rooted = path.size() >= 3 && path[1] == L':' && path[2] == L'\\';
    return rooted || IStartsWith(path, L"\\\\") ? path : std::wstring();
}

bool QueryCommandLineFromPeb(HANDLE process, bool wow64, std::wstring& out) {
    if (nt::Nt().NtQueryInformationProcess == nullptr) {
        return false;
    }
    if (wow64) {
        // 32-bit PEB: ProcessParameters at +0x10, CommandLine (UNICODE_STRING32) at +0x40
        ULONG32 peb = 0;
        if (nt::Nt().NtQueryInformationProcess(process, static_cast<ULONG>(nt::ProcessInfoClass::Wow64Information), &peb,
                                               sizeof(peb), nullptr) != 0 ||
            peb == 0) {
            return false;
        }
        ULONG32 parameters = 0;
        if (!ReadRemoteBytes(process, static_cast<uint64_t>(peb) + 0x10, &parameters, sizeof(parameters)) || parameters == 0) {
            return false;
        }
        struct UString32 {
            USHORT Length;
            USHORT MaximumLength;
            ULONG Buffer;
        } commandLine;
        if (!ReadRemoteBytes(process, static_cast<uint64_t>(parameters) + 0x40, &commandLine, sizeof(commandLine)) ||
            commandLine.Buffer == 0 || commandLine.Length == 0) {
            return false;
        }
        out.resize(commandLine.Length / sizeof(wchar_t));
        return ReadRemoteBytes(process, commandLine.Buffer, out.data(), commandLine.Length);
    }

    struct BasicInformation {
        LONG ExitStatus;
        PVOID PebBaseAddress;
        ULONG_PTR AffinityMask;
        LONG BasePriority;
        ULONG_PTR UniqueProcessId;
        ULONG_PTR InheritedFromUniqueProcessId;
    } pbi{};
    if (nt::Nt().NtQueryInformationProcess(process, static_cast<ULONG>(nt::ProcessInfoClass::BasicInformation), &pbi,
                                           sizeof(pbi), nullptr) != 0 ||
        pbi.PebBaseAddress == nullptr) {
        return false;
    }
    uint64_t parameters = 0;
    // 64-bit PEB: ProcessParameters at +0x20, CommandLine at +0x68
    if (!ReadRemoteBytes(process, reinterpret_cast<uint64_t>(pbi.PebBaseAddress) + 0x20, &parameters, sizeof(parameters)) ||
        parameters == 0) {
        return false;
    }
    return ReadRemoteUString(process, parameters + 0x68, out);
}

std::wstring QueryIntegrity(HANDLE token) {
    DWORD needed = 0;
    GetTokenInformation(token, TokenIntegrityLevel, nullptr, 0, &needed);
    std::vector<uint8_t> buffer(needed);
    if (needed == 0 || !GetTokenInformation(token, TokenIntegrityLevel, buffer.data(), needed, &needed)) {
        return std::wstring();
    }
    const auto* label = reinterpret_cast<const TOKEN_MANDATORY_LABEL*>(buffer.data());
    if (label->Label.Sid == nullptr || *GetSidSubAuthorityCount(label->Label.Sid) == 0) {
        return std::wstring();
    }
    const ULONG rid = *GetSidSubAuthority(label->Label.Sid, *GetSidSubAuthorityCount(label->Label.Sid) - 1);
    for (const auto& entry : kIntegrity) {
        if (entry.rid == rid) {
            return entry.name;
        }
    }
    return Format(L"0x%X", rid);
}

std::wstring QueryUser(HANDLE token) {
    DWORD needed = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &needed);
    if (needed == 0) {
        return std::wstring();
    }
    std::vector<uint8_t> buffer(needed);
    if (!GetTokenInformation(token, TokenUser, buffer.data(), needed, &needed)) {
        return std::wstring();
    }
    return AccountFromSid(reinterpret_cast<const TOKEN_USER*>(buffer.data())->User.Sid);
}

}  // namespace

bool ReadRemoteBytes(HANDLE process, uint64_t address, void* buffer, size_t size) {
    SIZE_T bytesRead = 0;
    return size == 0 || (ReadProcessMemory(process, reinterpret_cast<const void*>(address), buffer, size, &bytesRead) &&
                         bytesRead == size);
}

bool ReadRemoteUString(HANDLE process, uint64_t unicodeStringAddress, std::wstring& out) {
    nt::UString header{};
    if (!ReadRemoteBytes(process, unicodeStringAddress, &header, sizeof(header)) || header.Buffer == nullptr ||
        header.Length == 0 || header.Length > 64 * 1024) {
        return false;
    }
    out.resize(header.Length / sizeof(wchar_t));
    return ReadRemoteBytes(process, reinterpret_cast<uint64_t>(header.Buffer), out.data(), header.Length);
}

Status QueryProcessSnapshot(std::vector<ProcessSnapshot>& out) {
    std::vector<uint8_t> buffer;
    Status status = nt::QuerySystemInfo(nt::SysInfoClass::ProcessInformation, buffer, 1024 * 1024);
    if (status.Failed()) {
        return status;
    }
    out.clear();
    const uint8_t* base = buffer.data();
    const size_t size = buffer.size();
    size_t offset = 0;
    for (;;) {
        if (offset + sizeof(nt::SysProcessInfo) > size) {
            break;
        }
        const auto* info = reinterpret_cast<const nt::SysProcessInfo*>(base + offset);
        const size_t entrySize = offsetof(nt::SysProcessInfo, Threads) + sizeof(nt::SysThreadInfo) * info->NumberOfThreads;
        if (entrySize > size - offset) {
            break;
        }
        ProcessSnapshot process;
        process.pid = info->UniqueProcessId;
        process.parentPid = info->InheritedFromUniqueProcessId;
        process.createTime = static_cast<uint64_t>(info->CreateTime.QuadPart);
        process.kernelTime = static_cast<uint64_t>(info->KernelTime.QuadPart);
        process.userTime = static_cast<uint64_t>(info->UserTime.QuadPart);
        process.cycleTime = info->CycleTime;
        process.workingSet = info->WorkingSetSize;
        process.peakWorkingSet = info->PeakWorkingSetSize;
        process.privateBytes = info->PrivatePageCount;
        process.virtualBytes = info->VirtualSize;
        process.pagefileBytes = info->PagefileUsage;
        process.readBytes = static_cast<uint64_t>(info->ReadTransferCount.QuadPart);
        process.writeBytes = static_cast<uint64_t>(info->WriteTransferCount.QuadPart);
        process.otherBytes = static_cast<uint64_t>(info->OtherTransferCount.QuadPart);
        process.sessionId = info->SessionId;
        process.threadCount = info->NumberOfThreads;
        process.handleCount = info->HandleCount;
        process.pageFaults = info->PageFaultCount;
        process.basePriority = info->BasePriority;
        if (info->ImageName.Buffer != nullptr && info->ImageName.Length > 0) {
            const size_t length = info->ImageName.Length / sizeof(wchar_t);
            const auto* first = reinterpret_cast<const uint8_t*>(info->ImageName.Buffer);
            if (first >= base && first + info->ImageName.Length <= base + size) {
                process.imageName.assign(reinterpret_cast<const wchar_t*>(first), length);
            }
        }
        if (process.imageName.empty()) {
            const ULONG_PTR pidValue = reinterpret_cast<ULONG_PTR>(process.pid);
            process.imageName = pidValue == 0 ? L"System Idle Process" : pidValue == 4 ? L"System" : L"(无名)";
        }
        process.threads.reserve(info->NumberOfThreads);
        for (ULONG i = 0; i < info->NumberOfThreads; ++i) {
            const nt::SysThreadInfo& source = info->Threads[i];
            ThreadSnapshot thread;
            thread.pid = source.ClientId.UniqueProcess;
            thread.tid = source.ClientId.UniqueThread;
            thread.kernelTime = static_cast<uint64_t>(source.KernelTime.QuadPart);
            thread.userTime = static_cast<uint64_t>(source.UserTime.QuadPart);
            thread.createTime = static_cast<uint64_t>(source.CreateTime.QuadPart);
            thread.waitTime = source.WaitTime;
            thread.startAddress = source.StartAddress;
            thread.priority = source.Priority;
            thread.basePriority = source.BasePriority;
            thread.contextSwitches = source.ContextSwitchCount;
            thread.state = source.ThreadState;
            thread.waitReason = source.WaitReason;
            process.threads.push_back(thread);
        }
        out.push_back(std::move(process));
        if (info->NextEntryOffset == 0) {
            break;
        }
        offset += info->NextEntryOffset;
    }
    return Status::None();
}

Status QueryProcessBasic(HANDLE pid, ProcessBasic& out) {
    out = ProcessBasic{};
    UniqueHandle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, FALSE,
                                     static_cast<DWORD>(reinterpret_cast<ULONG_PTR>(pid))));
    if (!process) {
        out.openStatus = Status::FromWin32(GetLastError());
        process.Reset(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, static_cast<DWORD>(reinterpret_cast<ULONG_PTR>(pid))));
        if (!process) {
            return out.openStatus;
        }
    }
    out.openStatus = Status::None();

    // A finished process stays openable while other processes hold handles to it, but its address space
    // is gone: nothing can be read from it, and it is not in the process list.
    DWORD exitCode = STILL_ACTIVE;
    out.exited = GetExitCodeProcess(process.Get(), &exitCode) && exitCode != STILL_ACTIVE;

    out.path = QueryProcessImagePath(process.Get());

    BOOL wow64 = FALSE;
    IsWow64Process(process.Get(), &wow64);
    out.wow64 = wow64 != FALSE;

    // ProcessCommandLineInformation exists since Windows 8.1; older systems need the PEB.
    uint8_t buffer[4096];
    ULONG returned = 0;
    bool haveCommandLine = false;
    if (nt::Nt().NtQueryInformationProcess != nullptr) {
        LONG status = nt::Nt().NtQueryInformationProcess(
            process.Get(), static_cast<ULONG>(nt::ProcessInfoClass::CommandLineInformation), buffer, sizeof(buffer), &returned);
        if (status == 0) {
            const auto* commandLine = reinterpret_cast<const nt::UString*>(buffer);
            if (commandLine->Buffer != nullptr) {
                const size_t length = commandLine->Length / sizeof(wchar_t);
                const auto* first = reinterpret_cast<const uint8_t*>(commandLine->Buffer);
                if (first >= buffer && first + commandLine->Length <= buffer + sizeof(buffer)) {
                    out.commandLine.assign(reinterpret_cast<const wchar_t*>(first), length);
                    haveCommandLine = true;
                }
            }
        }
    }
    if (!haveCommandLine) {
        QueryCommandLineFromPeb(process.Get(), out.wow64, out.commandLine);
    }

    if (nt::Nt().NtQueryInformationProcess != nullptr && nt::OsBuildNumber() >= 9600) {
        struct {
            ULONG ProtectionLevel;
        } protection{};
        if (nt::Nt().NtQueryInformationProcess(process.Get(), static_cast<ULONG>(nt::ProcessInfoClass::ProtectionInformation),
                                               &protection, sizeof(protection), nullptr) == 0) {
            out.protection = ProtectionText(static_cast<UCHAR>(protection.ProtectionLevel & 0xFF));
        }
    }

    HANDLE rawToken = nullptr;
    if (OpenProcessToken(process.Get(), TOKEN_QUERY, &rawToken)) {
        UniqueHandle token(rawToken);
        out.user = QueryUser(token.Get());
        out.integrity = QueryIntegrity(token.Get());
    }
    return Status::None();
}

ProcessIndex::ProcessIndex() {
    if (QueryProcessSnapshot(processes_).Failed()) {
        processes_.clear();
    }
    index_.reserve(processes_.size() * 2);
    for (size_t i = 0; i < processes_.size(); ++i) {
        index_.emplace(static_cast<uint32_t>(reinterpret_cast<ULONG_PTR>(processes_[i].pid)), i);
    }
}

const ProcessSnapshot* ProcessIndex::Find(uint32_t pid) const noexcept {
    const auto found = index_.find(pid);
    return found == index_.end() ? nullptr : &processes_[found->second];
}

const ProcessBasic* ProcessIndex::Basic(uint32_t pid) {
    const auto found = basics_.find(pid);
    if (found != basics_.end()) {
        return found->second.get();
    }
    auto basic = std::make_unique<sys::ProcessBasic>();
    QueryProcessBasic(reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(pid)), *basic);
    if (basic->openStatus.Failed()) {
        basics_.emplace(pid, nullptr);
        return nullptr;
    }
    const ProcessBasic* result = basic.get();
    basics_.emplace(pid, std::move(basic));
    return result;
}

std::wstring ThreadStateText(uint32_t state, uint32_t waitReason) {
    static const wchar_t* const kStates[] = {
        L"已初始化", L"就绪", L"运行中", L"备用", L"已终止", L"等待", L"过渡", L"延迟就绪", L"门等待",
    };
    if (state != 5) {
        return state < _countof(kStates) ? kStates[state] : Format(L"%u", state);
    }
    static const wchar_t* const kReasons[] = {
        L"Executive", L"FreePage", L"PageIn", L"PoolAllocation", L"DelayExecution", L"挂起", L"用户请求", L"Executive",
        L"FreePage", L"PageIn", L"PoolAllocation", L"DelayExecution", L"挂起", L"用户请求", L"EventPair", L"队列",
        L"LPC 接收", L"LPC 应答", L"虚拟内存", L"PageOut", L"Rendezvous", L"内核", L"Resource", L"PushLock", L"Mutex",
        L"时间片结束", L"DispatchInt", L"被抢占", L"让出执行", L"FastMutex", L"GuardedMutex", L"Rundown",
        L"AlertByThreadId", L"DeferredPreempt", L"PhysicalFault", L"IoRing", L"MdlCache",
    };
    return waitReason < _countof(kReasons) ? Format(L"等待 (%s)", kReasons[waitReason]) : Format(L"等待 (%u)", waitReason);
}

}  // namespace wh::sys
