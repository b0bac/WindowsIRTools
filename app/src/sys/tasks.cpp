#include "pch.h"
#include "sys/tasks.h"

#include <algorithm>
#include <functional>
#include <thread>

#include <taskschd.h>

#include "base/com.h"
#include "base/string_util.h"
#include "sys/autostart.h"
#include "sys/command.h"
#include "sys/indirect.h"
#include "sys/path_util.h"

namespace wh::sys {

namespace {

std::wstring Take(BSTR text) {
    const std::wstring out = text != nullptr ? text : L"";
    SysFreeString(text);
    return out;
}

Status StatusFromHresult(HRESULT result) {
    // Win32 errors wrapped in an HRESULT are unwrapped, so Status::Message finds their text.
    if (HRESULT_FACILITY(result) == FACILITY_WIN32) {
        return Status::FromWin32(static_cast<uint32_t>(HRESULT_CODE(result)));
    }
    return Status::FromWin32(static_cast<uint32_t>(result));
}

// ---- time --------------------------------------------------------------------------------

uint64_t FileTimeOf(SYSTEMTIME& local) {
    SYSTEMTIME utc{};
    if (!TzSpecificLocalTimeToSystemTime(nullptr, &local, &utc)) {
        return 0;
    }
    FILETIME fileTime{};
    SystemTimeToFileTime(&utc, &fileTime);
    return (static_cast<uint64_t>(fileTime.dwHighDateTime) << 32) | fileTime.dwLowDateTime;
}

bool Digits(const std::wstring& text, size_t at, size_t count, uint32_t& out) {
    if (at + count > text.size()) {
        return false;
    }
    uint32_t value = 0;
    for (size_t i = 0; i < count; ++i) {
        const wchar_t c = text[at + i];
        if (c < L'0' || c > L'9') {
            return false;
        }
        value = value * 10 + static_cast<uint32_t>(c - L'0');
    }
    out = value;
    return true;
}

// "2026-03-07T16:59:27.7439123" (local time without a zone; "Z" or an offset when given).
uint64_t FileTimeFromIso(const std::wstring& text) {
    uint32_t year = 0, month = 0, day = 0, hour = 0, minute = 0, second = 0;
    if (!Digits(text, 0, 4, year) || text.size() < 19 || text[4] != L'-' || !Digits(text, 5, 2, month) || text[7] != L'-' ||
        !Digits(text, 8, 2, day) || text[10] != L'T' || !Digits(text, 11, 2, hour) || text[13] != L':' || !Digits(text, 14, 2, minute) ||
        text[16] != L':') {
        return 0;
    }
    // The seconds may be missing.
    if (text[17] >= L'0' && text[17] <= L'9') {
        if (!Digits(text, 17, 2, second)) {
            return 0;
        }
    }
    size_t zone = text[17] >= L'0' && text[17] <= L'9' ? 19 : 17;
    if (zone < text.size() && text[zone] == L'.') {
        zone = text.find_first_not_of(L"0123456789", zone + 1);
        if (zone == std::wstring::npos) {
            zone = text.size();
        }
    }
    SYSTEMTIME st{};
    st.wYear = static_cast<WORD>(year);
    st.wMonth = static_cast<WORD>(month);
    st.wDay = static_cast<WORD>(day);
    st.wHour = static_cast<WORD>(hour);
    st.wMinute = static_cast<WORD>(minute);
    st.wSecond = static_cast<WORD>(second);
    if (zone >= text.size()) {
        return FileTimeOf(st);  // local time
    }
    // "Z" or "+hh:mm": the value is UTC, possibly shifted by an offset.
    uint32_t offsetHour = 0, offsetMinute = 0;
    const bool plus = text[zone] == L'+';
    const bool minus = text[zone] == L'-';
    if ((plus || minus) && !(Digits(text, zone + 1, 2, offsetHour) && text[zone + 3] == L':' && Digits(text, zone + 4, 2, offsetMinute))) {
        return 0;
    }
    FILETIME utc{};
    SystemTimeToFileTime(&st, &utc);
    uint64_t ticks = (static_cast<uint64_t>(utc.dwHighDateTime) << 32) | utc.dwLowDateTime;
    const uint64_t offset = (static_cast<uint64_t>(offsetHour) * 60 + offsetMinute) * 60 * 10000000ui64;
    ticks = minus ? ticks + offset : ticks - (std::min)(ticks, offset);
    return ticks;
}

uint64_t FileTimeFromVariantDate(DATE date) {
    if (date == 0) {
        return 0;  // never run
    }
    SYSTEMTIME local{};
    return VariantTimeToSystemTime(date, &local) ? FileTimeOf(local) : 0;
}

// "PT5M", "PT1H30M", "P1DT2H" -> minutes.
uint32_t DurationMinutes(const std::wstring& text) {
    if (text.size() < 3 || text[0] != L'P') {
        return 0;
    }
    uint32_t minutes = 0;
    uint32_t number = 0;
    bool inTime = false;
    for (size_t i = 1; i < text.size(); ++i) {
        const wchar_t c = text[i];
        if (c >= L'0' && c <= L'9') {
            number = number * 10 + static_cast<uint32_t>(c - L'0');
            continue;
        }
        switch (c) {
        case L'T': inTime = true; break;
        case L'D': minutes += number * 24 * 60; break;
        case L'H': minutes += inTime ? number * 60 : 0; break;
        case L'M': minutes += inTime ? number : 0; break;
        default: break;
        }
        number = 0;
    }
    return minutes;
}

// "2026-12-02T20:30:00" -> "2026-12-02 20:30" (or only the time for repeating triggers).
std::wstring BoundaryText(const std::wstring& boundary, bool timeOnly) {
    if (boundary.size() < 16) {
        return boundary;
    }
    const std::wstring time = boundary.substr(11, 5);
    return timeOnly ? time : boundary.substr(0, 10) + L" " + time;
}

// The registration time when the XML records none: the creation time of the task's file
// (\System32\Tasks, readable by administrators only).
uint64_t TaskFileTime(const std::wstring& path) {
    const std::wstring file = paths::SystemDirectory() + L"\\Tasks" + path;
    WIN32_FILE_ATTRIBUTE_DATA data{};
    if (!GetFileAttributesExW(file.c_str(), GetFileExInfoStandard, &data)) {
        return 0;
    }
    return (static_cast<uint64_t>(data.ftCreationTime.dwHighDateTime) << 32) | data.ftCreationTime.dwLowDateTime;
}

// ---- reading -----------------------------------------------------------------------------

void ReadActions(ITaskDefinition* definition, TaskEntry& entry) {
    IActionCollection* rawCollection = nullptr;
    if (FAILED(definition->get_Actions(&rawCollection)) || rawCollection == nullptr) {
        return;
    }
    const ComPtr<IActionCollection> collection(rawCollection);
    LONG count = 0;
    collection->get_Count(&count);
    for (LONG index = 1; index <= count; ++index) {
        IAction* rawAction = nullptr;
        if (FAILED(collection->get_Item(index, &rawAction)) || rawAction == nullptr) {
            continue;
        }
        const ComPtr<IAction> action(rawAction);
        TASK_ACTION_TYPE type = TASK_ACTION_EXEC;
        action->get_Type(&type);
        TaskAction item;
        item.type = type;
        BSTR text = nullptr;
        switch (type) {
        case TASK_ACTION_EXEC: {
            IExecAction* rawExec = nullptr;
            if (SUCCEEDED(action->QueryInterface(IID_PPV_ARGS(&rawExec))) && rawExec != nullptr) {
                const ComPtr<IExecAction> exec(rawExec);
                exec->get_Path(&text);
                item.program = Take(text);
                exec->get_Arguments(&text);
                item.arguments = Take(text);
                exec->get_WorkingDirectory(&text);
                item.workingDirectory = Take(text);
            }
            break;
        }
        case TASK_ACTION_COM_HANDLER: {
            IComHandlerAction* rawHandler = nullptr;
            if (SUCCEEDED(action->QueryInterface(IID_PPV_ARGS(&rawHandler))) && rawHandler != nullptr) {
                const ComPtr<IComHandlerAction> handler(rawHandler);
                handler->get_ClassId(&text);
                item.comClass = Take(text);
                handler->get_Data(&text);
                item.comData = Take(text);
            }
            break;
        }
        case TASK_ACTION_SEND_EMAIL: {
            IEmailAction* rawMail = nullptr;
            if (SUCCEEDED(action->QueryInterface(IID_PPV_ARGS(&rawMail))) && rawMail != nullptr) {
                const ComPtr<IEmailAction> mail(rawMail);
                std::wstring server, subject, to;
                mail->get_Server(&text);
                server = Take(text);
                mail->get_Subject(&text);
                subject = Take(text);
                mail->get_To(&text);
                to = Take(text);
                item.detail = server + (to.empty() ? L"" : L" → " + to) + (subject.empty() ? L"" : L" “" + subject + L"”");
            }
            break;
        }
        case TASK_ACTION_SHOW_MESSAGE: {
            IShowMessageAction* rawMessage = nullptr;
            if (SUCCEEDED(action->QueryInterface(IID_PPV_ARGS(&rawMessage))) && rawMessage != nullptr) {
                const ComPtr<IShowMessageAction> message(rawMessage);
                message->get_Title(&text);
                item.detail = Take(text);
            }
            break;
        }
        default:
            break;
        }
        entry.actions.push_back(std::move(item));
    }
}

std::wstring TriggerText(ITrigger* trigger, uint32_t& repeatMinutes) {
    TASK_TRIGGER_TYPE2 type = TASK_TRIGGER_EVENT;
    trigger->get_Type(&type);
    BSTR text = nullptr;
    std::wstring description;
    switch (type) {
    case TASK_TRIGGER_EVENT: {
        IEventTrigger* rawEvent = nullptr;
        if (SUCCEEDED(trigger->QueryInterface(IID_PPV_ARGS(&rawEvent))) && rawEvent != nullptr) {
            const ComPtr<IEventTrigger> event(rawEvent);
            event->get_Subscription(&text);
            // "<QueryList>...<Subscription>...</Subscription>" is long: show the query text.
            std::wstring query = Take(text);
            const size_t select = IFind(query, L"Select ");
            const size_t close = IFind(query, L"</Select>");
            if (select != std::wstring::npos && close != std::wstring::npos && select < close) {
                query = query.substr(select, close - select);
            }
            description = L"事件：" + query;
        }
        break;
    }
    case TASK_TRIGGER_TIME: {
        ITimeTrigger* rawTime = nullptr;
        if (SUCCEEDED(trigger->QueryInterface(IID_PPV_ARGS(&rawTime))) && rawTime != nullptr) {
            const ComPtr<ITimeTrigger> time(rawTime);
            time->get_StartBoundary(&text);
            description = L"一次性 " + BoundaryText(Take(text), false);
        }
        break;
    }
    case TASK_TRIGGER_DAILY: {
        IDailyTrigger* rawDaily = nullptr;
        if (SUCCEEDED(trigger->QueryInterface(IID_PPV_ARGS(&rawDaily))) && rawDaily != nullptr) {
            const ComPtr<IDailyTrigger> daily(rawDaily);
            daily->get_StartBoundary(&text);
            description = BoundaryText(Take(text), true);
            SHORT days = 0;
            daily->get_DaysInterval(&days);
            description = days > 1 ? Format(L"每 %u 天 %ls", static_cast<unsigned>(days), description.c_str()) : L"每天 " + description;
        }
        break;
    }
    case TASK_TRIGGER_WEEKLY: {
        IWeeklyTrigger* rawWeekly = nullptr;
        if (SUCCEEDED(trigger->QueryInterface(IID_PPV_ARGS(&rawWeekly))) && rawWeekly != nullptr) {
            const ComPtr<IWeeklyTrigger> weekly(rawWeekly);
            weekly->get_StartBoundary(&text);
            std::wstring days;
            static const wchar_t* const kDayNames[] = {L"周日", L"周一", L"周二", L"周三", L"周四", L"周五", L"周六"};
            SHORT mask = 0;
            weekly->get_DaysOfWeek(&mask);
            for (int bit = 0; bit < 7; ++bit) {
                if ((mask & (1 << bit)) != 0) {
                    days += days.empty() ? L"" : L"、";
                    days += kDayNames[bit];
                }
            }
            description = days + L" " + BoundaryText(Take(text), true);
        }
        break;
    }
    case TASK_TRIGGER_MONTHLY: {
        IMonthlyTrigger* rawMonthly = nullptr;
        if (SUCCEEDED(trigger->QueryInterface(IID_PPV_ARGS(&rawMonthly))) && rawMonthly != nullptr) {
            const ComPtr<IMonthlyTrigger> monthly(rawMonthly);
            monthly->get_StartBoundary(&text);
            description = L"每月 " + BoundaryText(Take(text), true);
        }
        break;
    }
    case TASK_TRIGGER_MONTHLYDOW:
        description = L"每月（按星期）";
        break;
    case TASK_TRIGGER_IDLE:
        description = L"空闲时";
        break;
    case TASK_TRIGGER_REGISTRATION:
        description = L"注册任务时";
        break;
    case TASK_TRIGGER_BOOT:
        description = L"系统启动时";
        break;
    case TASK_TRIGGER_LOGON: {
        ILogonTrigger* rawLogon = nullptr;
        if (SUCCEEDED(trigger->QueryInterface(IID_PPV_ARGS(&rawLogon))) && rawLogon != nullptr) {
            const ComPtr<ILogonTrigger> logon(rawLogon);
            logon->get_UserId(&text);
            const std::wstring user = Take(text);
            description = user.empty() ? L"任意用户登录时" : L"用户登录时（" + user + L"）";
            logon->get_Delay(&text);
            const uint32_t delay = DurationMinutes(Take(text));
            if (delay != 0) {
                description += Format(L"，延迟 %u 分钟", delay);
            }
        }
        break;
    }
    case TASK_TRIGGER_SESSION_STATE_CHANGE: {
        ISessionStateChangeTrigger* rawSession = nullptr;
        if (SUCCEEDED(trigger->QueryInterface(IID_PPV_ARGS(&rawSession))) && rawSession != nullptr) {
            const ComPtr<ISessionStateChangeTrigger> session(rawSession);
            TASK_SESSION_STATE_CHANGE_TYPE change = TASK_CONSOLE_CONNECT;
            session->get_StateChange(&change);
            static const wchar_t* const kChanges[] = {L"连接到控制台", L"与控制台断开", L"远程连接", L"远程断开", L"?", L"?",
                                                      L"?", L"会话锁定", L"会话解锁"};
            const wchar_t* changeText = change <= TASK_SESSION_UNLOCK ? kChanges[change] : L"?";
            session->get_UserId(&text);
            const std::wstring user = Take(text);
            description = std::wstring(changeText) + (user.empty() ? L"（任意用户）" : L"（" + user + L"）");
        }
        break;
    }
    default:
        description = L"自定义触发器";
        break;
    }
    // Repetition: "every 5 minutes, for a day".
    IRepetitionPattern* rawPattern = nullptr;
    if (SUCCEEDED(trigger->get_Repetition(&rawPattern)) && rawPattern != nullptr) {
        const ComPtr<IRepetitionPattern> pattern(rawPattern);
        pattern->get_Interval(&text);
        const uint32_t interval = DurationMinutes(Take(text));
        if (interval != 0) {
            repeatMinutes = interval;
            description += interval % 60 == 0 ? Format(L"，每 %u 小时", interval / 60) : Format(L"，每 %u 分钟", interval);
            pattern->get_Duration(&text);
            const uint32_t duration = DurationMinutes(Take(text));
            if (duration != 0) {
                description += Format(L"（持续 %u 分钟）", duration);
            }
        }
    }
    VARIANT_BOOL enabled = VARIANT_TRUE;
    trigger->get_Enabled(&enabled);
    if (enabled == VARIANT_FALSE) {
        description += L"［触发器已停用］";
    }
    return description;
}

void ReadTriggers(ITaskDefinition* definition, TaskEntry& entry) {
    ITriggerCollection* rawCollection = nullptr;
    if (FAILED(definition->get_Triggers(&rawCollection)) || rawCollection == nullptr) {
        return;
    }
    const ComPtr<ITriggerCollection> collection(rawCollection);
    LONG count = 0;
    collection->get_Count(&count);
    for (LONG index = 1; index <= count; ++index) {
        ITrigger* rawTrigger = nullptr;
        if (FAILED(collection->get_Item(index, &rawTrigger)) || rawTrigger == nullptr) {
            continue;
        }
        const ComPtr<ITrigger> trigger(rawTrigger);
        TaskTrigger item;
        trigger->get_Type(reinterpret_cast<TASK_TRIGGER_TYPE2*>(&item.type));
        item.text = TriggerText(trigger.Get(), item.repeatMinutes);
        entry.triggers.push_back(std::move(item));
    }
}

void ReadTask(IRegisteredTask* task, TaskEntry& entry) {
    BSTR text = nullptr;
    task->get_Path(&text);
    entry.path = Take(text);
    TASK_STATE state = TASK_STATE_UNKNOWN;
    task->get_State(&state);
    entry.state = state;
    VARIANT_BOOL enabled = VARIANT_FALSE;
    task->get_Enabled(&enabled);
    entry.enabled = enabled != VARIANT_FALSE;
    DATE date = 0;
    task->get_LastRunTime(&date);
    entry.lastRunTime = FileTimeFromVariantDate(date);
    date = 0;
    task->get_NextRunTime(&date);
    entry.nextRunTime = FileTimeFromVariantDate(date);
    LONG result = 0;
    task->get_LastTaskResult(&result);
    entry.lastResult = static_cast<uint32_t>(result);
    text = nullptr;
    task->get_Xml(&text);
    entry.xml = Take(text);
    text = nullptr;
    if (SUCCEEDED(task->GetSecurityDescriptor(OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &text))) {
        entry.sddl = Take(text);
    }

    ITaskDefinition* rawDefinition = nullptr;
    if (FAILED(task->get_Definition(&rawDefinition)) || rawDefinition == nullptr) {
        return;
    }
    const ComPtr<ITaskDefinition> definition(rawDefinition);
    IRegistrationInfo* rawInfo = nullptr;
    if (SUCCEEDED(definition->get_RegistrationInfo(&rawInfo)) && rawInfo != nullptr) {
        const ComPtr<IRegistrationInfo> info(rawInfo);
        info->get_Author(&text);
        entry.author = Take(text);
        info->get_Description(&text);
        entry.description = Take(text);
        info->get_Source(&text);
        entry.source = ResolveIndirectString(Take(text));
        info->get_Date(&text);
        entry.date = FileTimeFromIso(Take(text));
        if (entry.date == 0) {
            entry.date = TaskFileTime(entry.path);
        }
    }
    IPrincipal* rawPrincipal = nullptr;
    if (SUCCEEDED(definition->get_Principal(&rawPrincipal)) && rawPrincipal != nullptr) {
        const ComPtr<IPrincipal> principal(rawPrincipal);
        principal->get_UserId(&text);
        entry.user = Take(text);
        TASK_LOGON_TYPE logon = TASK_LOGON_NONE;
        principal->get_LogonType(&logon);
        entry.logonType = logon;
        TASK_RUNLEVEL_TYPE level = TASK_RUNLEVEL_LUA;
        principal->get_RunLevel(&level);
        entry.runLevel = level;
    }
    ITaskSettings* rawSettings = nullptr;
    if (SUCCEEDED(definition->get_Settings(&rawSettings)) && rawSettings != nullptr) {
        const ComPtr<ITaskSettings> settings(rawSettings);
        VARIANT_BOOL hidden = VARIANT_FALSE;
        settings->get_Hidden(&hidden);
        entry.hidden = hidden != VARIANT_FALSE;
    }
    ReadActions(definition.Get(), entry);
    ReadTriggers(definition.Get(), entry);
}

// The program behind the task's first action, resolved the way a command line is.
bool IsScript(const std::wstring& text) {
    for (const wchar_t* extension : {L".bat", L".cmd", L".vbs", L".vbe", L".js", L".jse", L".wsf", L".wsh", L".ps1", L".hta"}) {
        if (IEndsWith(text, extension)) {
            return true;
        }
    }
    return false;
}

void FillTarget(TaskEntry& entry) {
    for (const auto& action : entry.actions) {
        if (action.type == kTaskActionExec && !action.program.empty()) {
            std::wstring program;
            std::wstring arguments;
            // The Command element is a path on its own; quoting keeps a name with blanks together.
            const std::wstring commandLine =
                action.program[0] == L'"' ? action.program + L" " + action.arguments : L"\"" + action.program + L"\" " + action.arguments;
            if (SplitCommandLine(commandLine, program, arguments)) {
                entry.imagePath = program;
                entry.arguments = arguments;
                // The payload is resolved relative to the program; variables are expanded so
                // the file can be checked on disk.
                entry.payload = NormalizeExecutablePath(ExpandEnvironment(ScriptPayload(program, arguments)));
            }
            return;
        }
        if (action.type == kTaskActionComHandler && !action.comClass.empty()) {
            sys::ComClassInfo info;
            if (sys::ResolveComClass(action.comClass, false, info)) {
                entry.extra = info.name.empty() ? action.comClass : info.name;
                if (!info.host.empty()) {
                    entry.extra += L"（" + info.host + L"）";
                }
                entry.imagePath = info.server;
                entry.arguments = info.arguments;
                entry.comPackage = info.package;
                if (IsScript(action.comData)) {  // a handler may be given a script to run
                    entry.payload = action.comData;
                }
            } else {
                entry.extra = L"COM 类未注册";
            }
            return;
        }
    }
}

void SplitTaskPath(const std::wstring& path, std::wstring& folderPath, std::wstring& name) {
    const size_t slash = path.rfind(L'\\');
    folderPath = slash == 0 || slash == std::wstring::npos ? L"\\" : path.substr(0, slash);
    name = slash == std::wstring::npos ? path : path.substr(slash + 1);
}

// ---- session -----------------------------------------------------------------------------

class Session {
public:
    Status Connect() {
        ITaskService* rawService = nullptr;
        const HRESULT hr = CoCreateInstance(CLSID_TaskScheduler, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&rawService));
        if (FAILED(hr) || rawService == nullptr) {
            return StatusFromHresult(hr);
        }
        service_.Reset(rawService);
        VARIANT empty;
        VariantInit(&empty);
        const HRESULT connected = service_->Connect(empty, empty, empty, empty);
        return FAILED(connected) ? StatusFromHresult(connected) : Status::None();
    }

    Status OpenFolder(const std::wstring& path, ComPtr<ITaskFolder>& folder) {
        ITaskFolder* rawFolder = nullptr;
        const BSTR text = SysAllocString(path.c_str());
        const HRESULT hr = service_->GetFolder(text, &rawFolder);
        SysFreeString(text);
        if (FAILED(hr) || rawFolder == nullptr) {
            return StatusFromHresult(hr);
        }
        folder.Reset(rawFolder);
        return Status::None();
    }

    // Opens the folder that holds the task and the task itself.
    Status OpenTask(const std::wstring& path, ComPtr<ITaskFolder>& folder, std::wstring& name, ComPtr<IRegisteredTask>& task) {
        std::wstring folderPath;
        SplitTaskPath(path, folderPath, name);
        const Status status = OpenFolder(folderPath, folder);
        if (status.Failed()) {
            return status;
        }
        IRegisteredTask* rawTask = nullptr;
        const BSTR text = SysAllocString(name.c_str());
        const HRESULT hr = folder->GetTask(text, &rawTask);
        SysFreeString(text);
        if (FAILED(hr) || rawTask == nullptr) {
            return StatusFromHresult(hr);
        }
        task.Reset(rawTask);
        return Status::None();
    }

private:
    ComPtr<ITaskService> service_;
};

// ---- queries and commands ----------------------------------------------------------------

Status QueryTasksInApartment(std::vector<TaskEntry>& out, std::wstring& note) {
    Session session;
    Status status = session.Connect();
    if (status.Failed()) {
        return status;
    }
    ComPtr<ITaskFolder> root;
    status = session.OpenFolder(L"\\", root);
    if (status.Failed()) {
        return status;
    }
    std::vector<std::pair<ComPtr<ITaskFolder>, std::wstring>> pending;
    pending.emplace_back(std::move(root), L"\\");
    unsigned unreadable = 0;
    while (!pending.empty()) {
        ComPtr<ITaskFolder> folder = std::move(pending.back().first);
        const std::wstring folderPath = std::move(pending.back().second);
        pending.pop_back();

        ITaskFolderCollection* rawFolders = nullptr;
        if (SUCCEEDED(folder->GetFolders(0, &rawFolders)) && rawFolders != nullptr) {
            const ComPtr<ITaskFolderCollection> folders(rawFolders);
            LONG count = 0;
            folders->get_Count(&count);
            for (LONG index = 1; index <= count; ++index) {
                VARIANT item;
                item.vt = VT_I4;
                item.lVal = index;
                ITaskFolder* rawChild = nullptr;
                if (FAILED(folders->get_Item(item, &rawChild)) || rawChild == nullptr) {
                    continue;
                }
                ComPtr<ITaskFolder> child(rawChild);  // moved into the pending list
                BSTR text = nullptr;
                child->get_Name(&text);
                pending.emplace_back(std::move(child), folderPath + (folderPath.back() == L'\\' ? L"" : L"\\") + Take(text));
            }
        }

        IRegisteredTaskCollection* rawTasks = nullptr;
        const HRESULT hr = folder->GetTasks(TASK_ENUM_HIDDEN, &rawTasks);
        if (FAILED(hr) || rawTasks == nullptr) {
            ++unreadable;
            continue;
        }
        const ComPtr<IRegisteredTaskCollection> tasks(rawTasks);
        LONG count = 0;
        tasks->get_Count(&count);
        for (LONG index = 1; index <= count; ++index) {
            VARIANT item;
            item.vt = VT_I4;
            item.lVal = index;
            IRegisteredTask* rawTask = nullptr;
            if (FAILED(tasks->get_Item(item, &rawTask)) || rawTask == nullptr) {
                continue;
            }
            const ComPtr<IRegisteredTask> task(rawTask);
            TaskEntry entry;
            ReadTask(task.Get(), entry);
            entry.folder = folderPath;
            const size_t slash = entry.path.rfind(L'\\');
            entry.name = slash == std::wstring::npos ? entry.path : entry.path.substr(slash + 1);
            FillTarget(entry);
            out.push_back(std::move(entry));
        }
    }
    std::sort(out.begin(), out.end(), [](const TaskEntry& a, const TaskEntry& b) { return NaturalLess(a.path, b.path); });
    if (unreadable != 0) {
        note += Format(L"有 %u 个任务文件夹无法读取", unreadable);
    }
    return Status::None();
}
}  // namespace

// ---- public API --------------------------------------------------------------------------

Status QueryTasks(std::vector<TaskEntry>& out, std::wstring& note) {
    return InMtaApartment([&] { return QueryTasksInApartment(out, note); });
}

Status SetTaskEnabled(const std::wstring& path, bool enabled) {
    return InMtaApartment([&]() -> Status {
        Session session;
        Status status = session.Connect();
        if (status.Failed()) {
            return status;
        }
        ComPtr<ITaskFolder> folder;
        std::wstring name;
        ComPtr<IRegisteredTask> task;
        status = session.OpenTask(path, folder, name, task);
        if (status.Failed()) {
            return status;
        }
        ITaskDefinition* rawDefinition = nullptr;
        const HRESULT hr = task->get_Definition(&rawDefinition);
        if (FAILED(hr) || rawDefinition == nullptr) {
            return StatusFromHresult(hr);
        }
        const ComPtr<ITaskDefinition> definition(rawDefinition);
        ITaskSettings* rawSettings = nullptr;
        if (FAILED(definition->get_Settings(&rawSettings)) || rawSettings == nullptr) {
            return Status::FromWin32(ERROR_NOT_SUPPORTED);
        }
        const ComPtr<ITaskSettings> settings(rawSettings);
        settings->put_Enabled(enabled ? VARIANT_TRUE : VARIANT_FALSE);

        // The definition is stored by registering it again for the task's own account; the
        // logon type must stay what it is, or a stored credential would be dropped.
        IPrincipal* rawPrincipal = nullptr;
        if (FAILED(definition->get_Principal(&rawPrincipal)) || rawPrincipal == nullptr) {
            return Status::FromWin32(ERROR_NOT_SUPPORTED);
        }
        const ComPtr<IPrincipal> principal(rawPrincipal);
        BSTR text = nullptr;
        principal->get_UserId(&text);
        const std::wstring user = Take(text);
        TASK_LOGON_TYPE logon = TASK_LOGON_NONE;
        principal->get_LogonType(&logon);
        VARIANT asUser, password, sddl;
        VariantInit(&asUser);
        VariantInit(&password);
        VariantInit(&sddl);
        if (!user.empty()) {
            asUser.vt = VT_BSTR;
            asUser.bstrVal = SysAllocString(user.c_str());
        }
        const BSTR taskName = SysAllocString(name.c_str());
        IRegisteredTask* rawUpdated = nullptr;
        const HRESULT updated =
            folder->RegisterTaskDefinition(taskName, definition.Get(), TASK_CREATE_OR_UPDATE, asUser, password, logon, sddl, &rawUpdated);
        SysFreeString(taskName);
        VariantClear(&asUser);
        if (rawUpdated != nullptr) {
            rawUpdated->Release();
        }
        return FAILED(updated) ? StatusFromHresult(updated) : Status::None();
    });
}

Status DeleteTask(const std::wstring& path) {
    return InMtaApartment([&]() -> Status {
        Session session;
        Status status = session.Connect();
        if (status.Failed()) {
            return status;
        }
        ComPtr<ITaskFolder> folder;
        std::wstring name;
        ComPtr<IRegisteredTask> task;
        status = session.OpenTask(path, folder, name, task);
        if (status.Failed()) {
            return status;
        }
        const BSTR taskName = SysAllocString(name.c_str());
        const HRESULT hr = folder->DeleteTask(taskName, 0);
        SysFreeString(taskName);
        return FAILED(hr) ? StatusFromHresult(hr) : Status::None();
    });
}

Status RunTask(const std::wstring& path) {
    return InMtaApartment([&]() -> Status {
        Session session;
        Status status = session.Connect();
        if (status.Failed()) {
            return status;
        }
        ComPtr<ITaskFolder> folder;
        std::wstring name;
        ComPtr<IRegisteredTask> task;
        status = session.OpenTask(path, folder, name, task);
        if (status.Failed()) {
            return status;
        }
        VARIANT params;
        VariantInit(&params);
        IRunningTask* rawRunning = nullptr;
        const HRESULT hr = task->Run(params, &rawRunning);
        if (rawRunning != nullptr) {
            rawRunning->Release();
        }
        return FAILED(hr) ? StatusFromHresult(hr) : Status::None();
    });
}

Status StopTask(const std::wstring& path) {
    return InMtaApartment([&]() -> Status {
        Session session;
        Status status = session.Connect();
        if (status.Failed()) {
            return status;
        }
        ComPtr<ITaskFolder> folder;
        std::wstring name;
        ComPtr<IRegisteredTask> task;
        status = session.OpenTask(path, folder, name, task);
        if (status.Failed()) {
            return status;
        }
        const HRESULT hr = task->Stop(0);
        return FAILED(hr) ? StatusFromHresult(hr) : Status::None();
    });
}

Status RegisterTaskXml(const std::wstring& path, const std::wstring& xml) {
    return InMtaApartment([&]() -> Status {
        Session session;
        Status status = session.Connect();
        if (status.Failed()) {
            return status;
        }
        std::wstring folderPath, name;
        SplitTaskPath(path, folderPath, name);
        ComPtr<ITaskFolder> folder;
        status = session.OpenFolder(folderPath, folder);
        if (status.Failed()) {
            return status;
        }
        const BSTR taskName = SysAllocString(name.c_str());
        const BSTR text = SysAllocStringLen(xml.data(), static_cast<UINT>(xml.size()));
        VARIANT user, password, sddl;  // empty: the calling user, no stored credential
        VariantInit(&user);
        VariantInit(&password);
        VariantInit(&sddl);
        IRegisteredTask* rawTask = nullptr;
        const HRESULT hr =
            folder->RegisterTask(taskName, text, TASK_CREATE_OR_UPDATE, user, password, TASK_LOGON_INTERACTIVE_TOKEN, sddl, &rawTask);
        SysFreeString(taskName);
        SysFreeString(text);
        if (rawTask != nullptr) {
            rawTask->Release();
        }
        return FAILED(hr) ? StatusFromHresult(hr) : Status::None();
    });
}

Status QueryTaskState(const std::wstring& path, int& state, bool& enabled) {
    state = 0;
    enabled = false;
    return InMtaApartment([&]() -> Status {
        Session session;
        Status status = session.Connect();
        if (status.Failed()) {
            return status;
        }
        ComPtr<ITaskFolder> folder;
        std::wstring name;
        ComPtr<IRegisteredTask> task;
        status = session.OpenTask(path, folder, name, task);
        if (status.Failed()) {
            return status;
        }
        TASK_STATE value = TASK_STATE_UNKNOWN;
        task->get_State(&value);
        state = value;
        VARIANT_BOOL flag = VARIANT_FALSE;
        task->get_Enabled(&flag);
        enabled = flag != VARIANT_FALSE;
        return Status::None();
    });
}

const wchar_t* TaskStateName(int state) {
    switch (state) {
    case kTaskStateDisabled: return L"已禁用";
    case 2: return L"已排队";
    case 3: return L"就绪";
    case kTaskStateRunning: return L"正在运行";
    default: return L"未知";
    }
}

const wchar_t* TaskLogonTypeName(int logonType) {
    switch (logonType) {
    case 0: return L"不存储凭据";
    case 1: return L"存储密码";
    case 2: return L"S4U（无论用户是否登录都运行）";
    case 3: return L"交互式登录";
    case 4: return L"组";
    case 5: return L"服务账户";
    case 6: return L"交互式登录或存储密码";
    default: return L"未知";
    }
}

std::wstring TaskResultText(uint32_t result) {
    if (result == 0) {
        return L"成功";
    }
    static const struct {
        uint32_t code;
        const wchar_t* text;
    } kKnown[] = {
        {0x41300, L"就绪"},
        {0x41301, L"正在运行"},
        {0x41302, L"已禁用"},
        {0x41303, L"尚未运行"},
        {0x41304, L"没有更多的计划运行"},
        {0x41306, L"任务已被终止"},
        {0x8004131F, L"实例已被忽略（已有实例在运行）"},
        {0x800710E0, L"请求被操作员或管理员拒绝"},
    };
    for (const auto& known : kKnown) {
        if (known.code == result) {
            return Format(L"%ls (0x%X)", known.text, result);
        }
    }
    // The system message table covers Win32 codes inside an HRESULT and the scheduler's own codes.
    const std::wstring message = Win32ErrorMessage(result);
    if (!message.empty()) {
        return Format(L"%ls (0x%X)", message.c_str(), result);
    }
    return Format(L"0x%X", result);
}

std::wstring TaskActionText(const TaskAction& action) {
    switch (action.type) {
    case kTaskActionExec: return (action.program.empty() ? std::wstring() : action.program) +
                                    (action.arguments.empty() ? L"" : L" " + action.arguments);
    case kTaskActionComHandler:
        return L"COM 处理程序 " + action.comClass + (action.comData.empty() ? L"" : L" " + action.comData);
    case kTaskActionEmail: return L"发送邮件：" + action.detail;
    case kTaskActionMessage: return L"显示消息：" + action.detail;
    default: return Format(L"操作类型 %d", action.type);
    }
}

}  // namespace wh::sys
