#include "pch.h"
#include "sys/filetools.h"

#include <restartmanager.h>
#include <tlhelp32.h>

#include "base/handle.h"
#include "base/string_util.h"
#include "sys/native.h"
#include "sys/path_util.h"
#include "sys/process.h"
#include "sys/process_detail.h"
#include "sys/registry.h"

namespace wh::sys {

namespace {

constexpr uint64_t kAutoHashLimitBytes = 128ULL * 1024ULL * 1024ULL;

std::wstring NormalizeFullPath(const std::wstring& input) {
    std::wstring trimmed = Trim(input);
    if (trimmed.size() >= 2 && trimmed.front() == L'"' && trimmed.back() == L'"') {
        trimmed = trimmed.substr(1, trimmed.size() - 2);
    }
    if (trimmed.empty()) {
        return trimmed;
    }
    wchar_t expanded[MAX_PATH * 2];
    const DWORD expLen = ExpandEnvironmentStringsW(trimmed.c_str(), expanded, _countof(expanded));
    const std::wstring src = (expLen > 0 && expLen < _countof(expanded)) ? std::wstring(expanded) : trimmed;

    wchar_t full[MAX_PATH * 2];
    const DWORD fullLen = GetFullPathNameW(src.c_str(), _countof(full), full, nullptr);
    std::wstring result = (fullLen > 0 && fullLen < _countof(full)) ? std::wstring(full, fullLen) : src;
    wchar_t longBuf[MAX_PATH * 2];
    const DWORD longLen = GetLongPathNameW(result.c_str(), longBuf, _countof(longBuf));
    if (longLen > 0 && longLen < _countof(longBuf)) {
        result.assign(longBuf, longLen);
    }
    return result;
}

std::wstring QueryProcessImagePathQuick(uint32_t pid) {
    HANDLE raw = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (raw == nullptr) {
        return {};
    }
    const UniqueHandle proc(raw);
    wchar_t buf[MAX_PATH * 2];
    DWORD len = _countof(buf);
    if (QueryFullProcessImageNameW(proc.Get(), 0, buf, &len) && len > 0) {
        return std::wstring(buf, len);
    }
    return {};
}

uint64_t FileTimeToU64(const FILETIME& ft) noexcept {
    return (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
}

bool CouldBeMappedModule(const std::wstring& path) {
    const size_t dot = path.rfind(L'.');
    if (dot == std::wstring::npos) {
        return false;
    }
    const std::wstring ext = ToLower(path.substr(dot));
    return ext == L".dll" || ext == L".exe" || ext == L".ocx" || ext == L".cpl" ||
           ext == L".ax" || ext == L".mui" || ext == L".scr" || ext == L".drv" || ext == L".ime";
}

// Reusable zero-allocation worker for GetFileType + NtQueryObject(ObjectNameInformation) with a
// tight timeout, so a synchronous pipe handle can never hang the scan.
class SafeHandleNameQuerier {
public:
    SafeHandleNameQuerier() = default;
    ~SafeHandleNameQuerier() { Shutdown(); }
    SafeHandleNameQuerier(const SafeHandleNameQuerier&) = delete;
    SafeHandleNameQuerier& operator=(const SafeHandleNameQuerier&) = delete;

    bool Query(HANDLE handle, std::wstring& outName, DWORD timeoutMs = 40) {
        outName.clear();
        if (abandoned_ >= 8) {
            return false;
        }
        if (!EnsureWorker()) {
            return false;
        }
        state_->handle = handle;
        state_->nameChars = 0;
        state_->ok = false;
        SetEvent(state_->reqEvent);
        const DWORD wait = WaitForSingleObject(state_->doneEvent, timeoutMs);
        if (wait == WAIT_OBJECT_0) {
            if (state_->ok && state_->nameChars > 0) {
                outName.assign(state_->nameBuf, state_->nameChars);
                return true;
            }
            return false;
        }
        // Timed out inside NtQueryObject: abandon this worker and spin up a fresh one next call.
        ++abandoned_;
        if (worker_ != nullptr) {
            TerminateThread(worker_, 1);
            CloseHandle(worker_);
            worker_ = nullptr;
        }
        CleanupState();
        return false;
    }

private:
    struct SharedState {
        HANDLE reqEvent = nullptr;
        HANDLE doneEvent = nullptr;
        HANDLE handle = nullptr;
        bool stop = false;
        bool ok = false;
        size_t nameChars = 0;
        wchar_t nameBuf[1024]{};
    };

    static DWORD WINAPI WorkerProc(void* param) {
        auto* s = static_cast<SharedState*>(param);
        BYTE raw[2048];
        for (;;) {
            if (WaitForSingleObject(s->reqEvent, INFINITE) != WAIT_OBJECT_0) {
                break;
            }
            if (s->stop) {
                break;
            }
            s->ok = false;
            s->nameChars = 0;
            // Reject pipes/char devices/sockets before NtQueryObject so synchronous named pipes
            // cannot deadlock the query thread.
            if (GetFileType(s->handle) == FILE_TYPE_DISK) {
                ULONG ret = 0;
                const LONG st = nt::Nt().NtQueryObject(s->handle, static_cast<ULONG>(nt::ObjectInfoClass::NameInformation),
                                                       raw, sizeof(raw), &ret);
                if (st >= 0) {
                    const auto* us = reinterpret_cast<const nt::UString*>(raw);
                    if (us->Buffer != nullptr && us->Length > 0) {
                        const size_t chars = (std::min)(static_cast<size_t>(us->Length / sizeof(wchar_t)),
                                                        _countof(s->nameBuf) - 1);
                        memcpy(s->nameBuf, us->Buffer, chars * sizeof(wchar_t));
                        s->nameBuf[chars] = L'\0';
                        s->nameChars = chars;
                        s->ok = true;
                    }
                }
            }
            SetEvent(s->doneEvent);
        }
        return 0;
    }

    bool EnsureWorker() {
        if (worker_ != nullptr) {
            return true;
        }
        state_ = std::make_unique<SharedState>();
        state_->reqEvent = CreateEventW(nullptr, FALSE, FALSE, nullptr);
        state_->doneEvent = CreateEventW(nullptr, FALSE, FALSE, nullptr);
        if (state_->reqEvent == nullptr || state_->doneEvent == nullptr) {
            CleanupState();
            return false;
        }
        worker_ = CreateThread(nullptr, 0, WorkerProc, state_.get(), 0, nullptr);
        if (worker_ == nullptr) {
            CleanupState();
            return false;
        }
        return true;
    }

    void CleanupState() {
        if (state_ != nullptr) {
            if (state_->reqEvent != nullptr) {
                CloseHandle(state_->reqEvent);
            }
            if (state_->doneEvent != nullptr) {
                CloseHandle(state_->doneEvent);
            }
            state_.reset();
        }
    }

    void Shutdown() {
        if (worker_ != nullptr && state_ != nullptr) {
            state_->stop = true;
            SetEvent(state_->reqEvent);
            if (WaitForSingleObject(worker_, 200) != WAIT_OBJECT_0) {
                TerminateThread(worker_, 0);
            }
            CloseHandle(worker_);
            worker_ = nullptr;
        }
        CleanupState();
    }

    std::unique_ptr<SharedState> state_;
    HANDLE worker_ = nullptr;
    unsigned abandoned_ = 0;
};

bool MatchesTargetNtPath(const std::wstring& handleNtPath, const std::wstring& targetNtPath, bool isDirectory) {
    if (handleNtPath.empty() || targetNtPath.empty()) {
        return false;
    }
    if (IEquals(handleNtPath, targetNtPath)) {
        return true;
    }
    if (isDirectory && handleNtPath.size() > targetNtPath.size() &&
        handleNtPath[targetNtPath.size()] == L'\\' &&
        _wcsnicmp(handleNtPath.c_str(), targetNtPath.c_str(), targetNtPath.size()) == 0) {
        return true;
    }
    return false;
}

void AppendUniqueLocker(std::vector<FileLocker>& out, FileLocker locker) {
    for (auto& existing : out) {
        if (existing.pid == locker.pid && existing.handleValue == locker.handleValue &&
            existing.source == locker.source) {
            return;
        }
        // If we already have a Restart Manager entry (handleValue == 0) and now found an exact
        // handle or module for the same PID, keep both or enrich the RM entry's path.
        if (existing.pid == locker.pid && existing.processPath.empty() && !locker.processPath.empty()) {
            existing.processPath = locker.processPath;
        }
    }
    out.push_back(std::move(locker));
}

bool TryPosixDelete(const std::wstring& path, bool isDirectory, DWORD& lastError) {
    struct FileDispositionInfoExLocal {
        DWORD Flags;
    };
    constexpr auto kFileDispositionInfoEx = static_cast<FILE_INFO_BY_HANDLE_CLASS>(21);
    constexpr DWORD kFlags = 0x00000001u | 0x00000002u;  // DELETE | POSIX_SEMANTICS

    const DWORD flags = isDirectory ? FILE_FLAG_BACKUP_SEMANTICS : FILE_ATTRIBUTE_NORMAL;
    HANDLE raw = CreateFileW(path.c_str(), DELETE,
                             FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             nullptr, OPEN_EXISTING, flags, nullptr);
    if (raw == INVALID_HANDLE_VALUE) {
        lastError = GetLastError();
        return false;
    }
    const UniqueHandle file(raw);
    FileDispositionInfoExLocal info{kFlags};
    if (!SetFileInformationByHandle(file.Get(), kFileDispositionInfoEx, &info, sizeof(info))) {
        lastError = GetLastError();
        return false;
    }
    lastError = ERROR_SUCCESS;
    return true;
}

}  // namespace

std::wstring FileAttributesText(uint32_t attributes) {
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        return L"—";
    }
    std::wstring s;
    if ((attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) s += L'D';
    if ((attributes & FILE_ATTRIBUTE_READONLY) != 0) s += L'R';
    if ((attributes & FILE_ATTRIBUTE_HIDDEN) != 0) s += L'H';
    if ((attributes & FILE_ATTRIBUTE_SYSTEM) != 0) s += L'S';
    if ((attributes & FILE_ATTRIBUTE_ARCHIVE) != 0) s += L'A';
    if ((attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) s += L'L';
    if ((attributes & FILE_ATTRIBUTE_COMPRESSED) != 0) s += L'C';
    if ((attributes & FILE_ATTRIBUTE_ENCRYPTED) != 0) s += L'E';
    return s.empty() ? L"普通" : s;
}

std::vector<std::pair<std::wstring, uint64_t>> EnumerateAlternateDataStreams(const std::wstring& path) {
    std::vector<std::pair<std::wstring, uint64_t>> out;
    WIN32_FIND_STREAM_DATA data;
    ZeroMemory(&data, sizeof(data));
    HANDLE find = FindFirstStreamW(path.c_str(), FindStreamInfoStandard, &data, 0);
    if (find == INVALID_HANDLE_VALUE) {
        return out;
    }
    do {
        std::wstring name = data.cStreamName;
        if (!IEquals(name, L"::$DATA")) {
            out.emplace_back(std::move(name), static_cast<uint64_t>(data.StreamSize.QuadPart));
        }
    } while (FindNextStreamW(find, &data));
    FindClose(find);
    return out;
}

Status QueryFileLockersFast(const std::wstring& path, std::vector<FileLocker>& out) {
    out.clear();
    const std::wstring fullPath = NormalizeFullPath(path);
    if (fullPath.empty()) {
        return Status::FromWin32(ERROR_INVALID_PARAMETER);
    }

    DWORD session = 0;
    WCHAR sessionKey[CCH_RM_SESSION_KEY + 1] = {};
    DWORD err = RmStartSession(&session, 0, sessionKey);
    if (err != ERROR_SUCCESS) {
        return Status::FromWin32(err);
    }

    PCWSTR filePtr = fullPath.c_str();
    err = RmRegisterResources(session, 1, &filePtr, 0, nullptr, 0, nullptr);
    if (err != ERROR_SUCCESS) {
        RmEndSession(session);
        return Status::FromWin32(err);
    }

    UINT needed = 0;
    UINT count = 0;
    DWORD reason = 0;
    std::vector<RM_PROCESS_INFO> infos;
    for (int attempt = 0; attempt < 4; ++attempt) {
        err = RmGetList(session, &needed, &count, infos.empty() ? nullptr : infos.data(), &reason);
        if (err == ERROR_MORE_DATA) {
            infos.resize(needed + 8);
            count = static_cast<UINT>(infos.size());
            continue;
        }
        break;
    }
    RmEndSession(session);
    if (err != ERROR_SUCCESS) {
        return Status::FromWin32(err);
    }

    for (UINT i = 0; i < count; ++i) {
        const auto& info = infos[i];
        FileLocker locker;
        locker.pid = info.Process.dwProcessId;
        locker.processPath = QueryProcessImagePathQuick(locker.pid);
        if (info.strAppName[0] != L'\0') {
            locker.processName = info.strAppName;
        } else if (!locker.processPath.empty()) {
            locker.processName = paths::FileName(locker.processPath);
        }
        if (info.strServiceShortName[0] != L'\0') {
            locker.objectName = Format(L"服务: %ls", info.strServiceShortName);
        }
        locker.source = L"Restart Manager";
        AppendUniqueLocker(out, std::move(locker));
    }
    return Status::None();
}

Status QueryFileLockersDeep(const std::wstring& path, std::vector<FileLocker>& out, CancellationToken& cancel) {
    out.clear();
    const std::wstring fullPath = NormalizeFullPath(path);
    if (fullPath.empty()) {
        return Status::FromWin32(ERROR_INVALID_PARAMETER);
    }

    const DWORD attrs = GetFileAttributesW(fullPath.c_str());
    const bool isDirectory = (attrs != INVALID_FILE_ATTRIBUTES) && ((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0);

    // 1. Restart Manager (only works for files, not directories).
    if (!isDirectory) {
        QueryFileLockersFast(fullPath, out);
    }
    if (cancel.Cancelled()) {
        return Status::FromWin32(ERROR_CANCELLED);
    }

    // Build PID -> name map from one snapshot.
    std::vector<ProcessSnapshot> procs;
    QueryProcessSnapshot(procs);
    std::unordered_map<uint32_t, std::wstring> procNames;
    procNames.reserve(procs.size());
    for (const auto& p : procs) {
        const auto pid = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(p.pid));
        procNames[pid] = p.imageName;
    }

    // 2. Loaded modules check for PE binaries (catches DLL/EXE mappings even if RM skips them).
    if (!isDirectory && CouldBeMappedModule(fullPath)) {
        for (const auto& p : procs) {
            if (cancel.Cancelled()) {
                return Status::FromWin32(ERROR_CANCELLED);
            }
            const auto pid = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(p.pid));
            if (pid == 0 || pid == 4) {
                continue;
            }
            HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
            if (snap == INVALID_HANDLE_VALUE) {
                continue;
            }
            MODULEENTRY32W me;
            me.dwSize = sizeof(me);
            if (Module32FirstW(snap, &me)) {
                do {
                    if (IEquals(me.szExePath, fullPath)) {
                        FileLocker locker;
                        locker.pid = pid;
                        locker.processName = p.imageName;
                        locker.processPath = QueryProcessImagePathQuick(pid);
                        locker.source = L"映射模块";
                        locker.objectName = me.szExePath;
                        AppendUniqueLocker(out, std::move(locker));
                        break;
                    }
                } while (Module32NextW(snap, &me));
            }
            CloseHandle(snap);
        }
    }

    // 3. System-wide handle table scan for File handles matching targetNtPath.
    const std::wstring targetNtPath = paths::Win32ToNt(fullPath);
    if (targetNtPath.empty()) {
        return Status::None();
    }

    // Open a probe File handle on our own image so we learn the OS's exact File ObjectTypeIndex.
    wchar_t selfExe[MAX_PATH * 2];
    const DWORD selfExeLen = GetModuleFileNameW(nullptr, selfExe, _countof(selfExe));
    HANDLE probeRaw = (selfExeLen > 0)
                          ? CreateFileW(selfExe, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                        nullptr, OPEN_EXISTING, 0, nullptr)
                          : INVALID_HANDLE_VALUE;
    const UniqueHandle probe(probeRaw == INVALID_HANDLE_VALUE ? nullptr : probeRaw);

    std::vector<uint8_t> buffer;
    const Status st = nt::QuerySystemInfo(nt::SysInfoClass::HandleInformationEx, buffer, 4 * 1024 * 1024);
    if (st.Failed() || buffer.size() < sizeof(nt::SysHandleInfoEx)) {
        return out.empty() ? st : Status::None();
    }

    const auto* table = reinterpret_cast<const nt::SysHandleInfoEx*>(buffer.data());
    const size_t maxEntries = (buffer.size() - offsetof(nt::SysHandleInfoEx, Handles)) / sizeof(nt::SysHandleEntry);
    const size_t count = (std::min)(static_cast<size_t>(table->NumberOfHandles), maxEntries);
    const uint32_t selfPid = GetCurrentProcessId();

    uint16_t fileTypeIndex = 0;
    bool haveFileType = false;
    if (probe) {
        const auto probeVal = reinterpret_cast<ULONG_PTR>(probe.Get());
        for (size_t i = 0; i < count; ++i) {
            const auto& e = table->Handles[i];
            if (e.UniqueProcessId == selfPid && e.HandleValue == probeVal) {
                fileTypeIndex = e.ObjectTypeIndex;
                haveFileType = true;
                break;
            }
        }
    }
    if (!haveFileType) {
        return Status::None();
    }

    // Group matching File handles by PID so each process is opened once.
    std::unordered_map<uint32_t, std::vector<const nt::SysHandleEntry*>> byPid;
    for (size_t i = 0; i < count; ++i) {
        const auto& e = table->Handles[i];
        if (e.ObjectTypeIndex != fileTypeIndex) {
            continue;
        }
        const auto pid = static_cast<uint32_t>(e.UniqueProcessId);
        if (pid == 0 || pid == 4) {
            continue;
        }
        if (pid == selfPid && e.HandleValue == reinterpret_cast<ULONG_PTR>(probe.Get())) {
            continue;
        }
        byPid[pid].push_back(&e);
    }

    SafeHandleNameQuerier querier;
    const HANDLE selfProc = GetCurrentProcess();
    std::wstring objName;

    for (const auto& pair : byPid) {
        if (cancel.Cancelled()) {
            return Status::FromWin32(ERROR_CANCELLED);
        }
        const uint32_t pid = pair.first;
        UniqueHandle srcProc;
        HANDLE srcHandle = selfProc;
        if (pid != selfPid) {
            HANDLE raw = OpenProcess(PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
            if (raw == nullptr) {
                continue;
            }
            srcProc.Reset(raw);
            srcHandle = raw;
        }

        std::wstring cachedPath;
        bool pathResolved = false;

        for (const nt::SysHandleEntry* e : pair.second) {
            if (cancel.Cancelled()) {
                return Status::FromWin32(ERROR_CANCELLED);
            }
            HANDLE dup = nullptr;
            if (!DuplicateHandle(srcHandle, reinterpret_cast<HANDLE>(e->HandleValue),
                                 selfProc, &dup, 0, FALSE, 0)) {
                continue;
            }
            const UniqueHandle dupGuard(dup);
            if (!querier.Query(dup, objName, 35)) {
                continue;
            }
            if (!MatchesTargetNtPath(objName, targetNtPath, isDirectory)) {
                continue;
            }
            if (!pathResolved) {
                cachedPath = QueryProcessImagePathQuick(pid);
                pathResolved = true;
            }
            FileLocker locker;
            locker.pid = pid;
            const auto nameIt = procNames.find(pid);
            locker.processName = (nameIt != procNames.end() && !nameIt->second.empty())
                                     ? nameIt->second
                                     : paths::FileName(cachedPath);
            locker.processPath = cachedPath;
            locker.handleValue = static_cast<uint64_t>(e->HandleValue);
            locker.access = e->GrantedAccess;
            locker.source = L"文件句柄";
            locker.objectName = paths::NtToWin32(objName);
            AppendUniqueLocker(out, std::move(locker));
        }
    }

    return Status::None();
}

Status AnalyzeFile(const std::wstring& path, bool deepHandleScan, FileAnalysis& out, CancellationToken& cancel) {
    out = FileAnalysis{};
    out.path = NormalizeFullPath(path);
    out.name = paths::FileName(out.path);
    if (out.name.empty()) {
        out.name = out.path;
    }
    if (out.path.empty()) {
        return Status::FromWin32(ERROR_INVALID_PARAMETER);
    }

    WIN32_FILE_ATTRIBUTE_DATA data;
    ZeroMemory(&data, sizeof(data));
    if (GetFileAttributesExW(out.path.c_str(), GetFileExInfoStandard, &data)) {
        out.exists = true;
        out.attributes = data.dwFileAttributes;
        out.isDirectory = (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        out.attributesText = FileAttributesText(out.attributes);
        out.sizeBytes = (static_cast<uint64_t>(data.nFileSizeHigh) << 32) | data.nFileSizeLow;
        out.createTime = FileTimeToU64(data.ftCreationTime);
        out.writeTime = FileTimeToU64(data.ftLastWriteTime);
        out.accessTime = FileTimeToU64(data.ftLastAccessTime);
    } else {
        out.exists = false;
        out.attributes = INVALID_FILE_ATTRIBUTES;
        out.attributesText = L"不存在";
    }

    out.scheduledRebootDelete = IsScheduledForRebootDelete(out.path);
    if (!out.exists) {
        return Status::None();
    }

    out.adsStreams = EnumerateAlternateDataStreams(out.path);

    if (!out.isDirectory) {
        if (out.sizeBytes <= kAutoHashLimitBytes) {
            FileHashes hashes;
            const Status hs = ComputeFileHashes(out.path, hashes);
            if (hs.Ok()) {
                out.md5 = std::move(hashes.md5);
                out.sha1 = std::move(hashes.sha1);
                out.sha256 = std::move(hashes.sha256);
            } else {
                out.hashNote = Format(L"计算哈希失败: %ls", hs.Message().c_str());
            }
        } else {
            out.hashNote = L"文件大于 128 MB，未自动计算哈希（可右键手动计算）";
        }
        out.fileInfo = FileVerService::Get().Get(out.path);
    }

    if (cancel.Cancelled()) {
        return Status::FromWin32(ERROR_CANCELLED);
    }

    out.deepScanned = deepHandleScan;
    if (deepHandleScan) {
        const Status ls = QueryFileLockersDeep(out.path, out.lockers, cancel);
        out.lockNote = ls.Ok() ? L"已完成深度句柄与模块扫描" : Format(L"深度扫描部分受限: %ls", ls.Message().c_str());
    } else if (!out.isDirectory) {
        const Status ls = QueryFileLockersFast(out.path, out.lockers);
        out.lockNote = ls.Ok() ? L"快速扫描 (Restart Manager)，可执行深度扫描获取句柄号"
                               : Format(L"Restart Manager 失败: %ls", ls.Message().c_str());
    } else {
        out.lockNote = L"目录需执行「深度查占用」以扫描子路径句柄";
    }
    return Status::None();
}

Status CloseRemoteHandle(uint32_t pid, uint64_t handleValue) {
    if (pid == 0 || handleValue == 0) {
        return Status::FromWin32(ERROR_INVALID_PARAMETER);
    }
    HANDLE raw = OpenProcess(PROCESS_DUP_HANDLE, FALSE, pid);
    if (raw == nullptr) {
        return Status::FromWin32(GetLastError());
    }
    const UniqueHandle proc(raw);
    HANDLE dup = nullptr;
    if (!DuplicateHandle(proc.Get(), reinterpret_cast<HANDLE>(static_cast<uintptr_t>(handleValue)),
                         GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_CLOSE_SOURCE)) {
        return Status::FromWin32(GetLastError());
    }
    if (dup != nullptr) {
        CloseHandle(dup);
    }
    return Status::None();
}

Status ClearFileAttributes(const std::wstring& path) {
    const DWORD attrs = GetFileAttributesW(path.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        return Status::FromWin32(GetLastError());
    }
    const DWORD stripped = attrs & ~(FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM);
    const DWORD next = stripped == 0 ? FILE_ATTRIBUTE_NORMAL : stripped;
    if (!SetFileAttributesW(path.c_str(), next)) {
        return Status::FromWin32(GetLastError());
    }
    return Status::None();
}

Status ForceDeleteFile(const std::wstring& path, bool closeHandlesFirst, std::wstring& methodUsed,
                       CancellationToken& cancel) {
    methodUsed.clear();
    const std::wstring fullPath = NormalizeFullPath(path);
    const DWORD attrs = GetFileAttributesW(fullPath.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        return Status::FromWin32(GetLastError());
    }
    const bool isDirectory = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;

    // Step 1: clear ReadOnly / Hidden / System attributes.
    ClearFileAttributes(fullPath);

    // Step 2: normal delete.
    if (isDirectory ? RemoveDirectoryW(fullPath.c_str()) : DeleteFileW(fullPath.c_str())) {
        methodUsed = L"常规删除";
        return Status::None();
    }
    DWORD lastErr = GetLastError();

    // Step 3: POSIX-semantics delete (Win10 1809+, unlinks even when opened with FILE_SHARE_DELETE).
    DWORD posixErr = 0;
    if (TryPosixDelete(fullPath, isDirectory, posixErr)) {
        if (GetFileAttributesW(fullPath.c_str()) == INVALID_FILE_ATTRIBUTES) {
            methodUsed = L"POSIX 语义强制删除";
            return Status::None();
        }
    }

    // Step 4: optionally locate and close remote file handles, then retry.
    if (closeHandlesFirst) {
        std::vector<FileLocker> lockers;
        QueryFileLockersDeep(fullPath, lockers, cancel);
        unsigned closed = 0;
        for (const auto& locker : lockers) {
            if (locker.handleValue != 0 && CloseRemoteHandle(locker.pid, locker.handleValue).Ok()) {
                ++closed;
            }
        }
        if (closed > 0) {
            ClearFileAttributes(fullPath);
            if (isDirectory ? RemoveDirectoryW(fullPath.c_str()) : DeleteFileW(fullPath.c_str())) {
                methodUsed = Format(L"关闭 %u 个占用句柄后删除", closed);
                return Status::None();
            }
            lastErr = GetLastError();
            if (TryPosixDelete(fullPath, isDirectory, posixErr) &&
                GetFileAttributesW(fullPath.c_str()) == INVALID_FILE_ATTRIBUTES) {
                methodUsed = Format(L"关闭 %u 个占用句柄后 POSIX 强制删除", closed);
                return Status::None();
            }
        }
    }

    return Status::FromWin32(lastErr);
}

Status ScheduleDeleteOnReboot(const std::wstring& path) {
    const std::wstring fullPath = NormalizeFullPath(path);
    if (!MoveFileExW(fullPath.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT)) {
        return Status::FromWin32(GetLastError());
    }
    return Status::None();
}

std::vector<std::wstring> QueryPendingRebootDeletes() {
    RegKey key;
    if (key.Open(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager", KEY_READ).Failed()) {
        return {};
    }
    DWORD type = 0;
    DWORD bytes = 0;
    if (RegQueryValueExW(key.Get(), L"PendingFileRenameOperations", nullptr, &type, nullptr, &bytes) != ERROR_SUCCESS ||
        type != REG_MULTI_SZ || bytes < sizeof(wchar_t) * 2) {
        return {};
    }
    std::vector<wchar_t> buf(bytes / sizeof(wchar_t) + 2, L'\0');
    if (RegQueryValueExW(key.Get(), L"PendingFileRenameOperations", nullptr, &type,
                         reinterpret_cast<BYTE*>(buf.data()), &bytes) != ERROR_SUCCESS) {
        return {};
    }
    const size_t total = bytes / sizeof(wchar_t);
    std::vector<std::wstring> out;
    size_t pos = 0;
    // PendingFileRenameOperations stores (source, destination) pairs where an empty destination
    // means "delete source on next boot". Standard REG_MULTI_SZ splitting would stop at the
    // first empty destination, so walk the raw wide buffer explicitly.
    while (pos < total) {
        const size_t srcLen = wcsnlen(buf.data() + pos, total - pos);
        if (srcLen == 0) {
            break;
        }
        std::wstring src(buf.data() + pos, srcLen);
        pos += srcLen + 1;
        if (pos >= total) {
            break;
        }
        const size_t dstLen = wcsnlen(buf.data() + pos, total - pos);
        pos += dstLen + 1;
        if (dstLen == 0) {
            if (IStartsWith(src, L"\\??\\")) {
                src.erase(0, 4);
            } else if (IStartsWith(src, L"!\\??\\")) {
                src.erase(0, 5);
            }
            out.push_back(std::move(src));
        }
    }
    return out;
}

bool IsScheduledForRebootDelete(const std::wstring& path) {
    const auto list = QueryPendingRebootDeletes();
    for (const auto& item : list) {
        if (IEquals(item, path)) {
            return true;
        }
    }
    return false;
}

}  // namespace wh::sys
