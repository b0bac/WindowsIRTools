#pragma once
#include <cstdint>
#include <string>
#include <vector>

#include "base/error.h"

namespace wh::sys {

// ---- Scheduled tasks (计划任务) ---------------------------------------------------------

// Values of the Task Scheduler API's enumerations, for code that does not include taskschd.h.
constexpr int kTaskActionExec = 0;         // run a program
constexpr int kTaskActionComHandler = 5;   // load a COM class
constexpr int kTaskActionEmail = 6;
constexpr int kTaskActionMessage = 7;
constexpr int kTaskTriggerEvent = 0;
constexpr int kTaskTriggerTime = 1;        // once
constexpr int kTaskTriggerDaily = 2;
constexpr int kTaskTriggerWeekly = 3;
constexpr int kTaskTriggerRegistration = 7;
constexpr int kTaskTriggerBoot = 8;
constexpr int kTaskTriggerLogon = 9;
constexpr int kTaskTriggerSessionChange = 11;  // lock / unlock / console connect ...
constexpr int kTaskStateDisabled = 1;
constexpr int kTaskStateQueued = 2;
constexpr int kTaskStateReady = 3;
constexpr int kTaskStateRunning = 4;
constexpr int kTaskLogonInteractive = 3;
constexpr int kTaskLogonServiceAccount = 5;
constexpr int kTaskRunLevelHighest = 1;

// One action of a task; the value is TASK_ACTION_* from the Task Scheduler API.
struct TaskAction {
    int type = 0;
    std::wstring program;         // exec: the command
    std::wstring arguments;
    std::wstring workingDirectory;
    std::wstring comClass;        // COM handler: the CLSID
    std::wstring comData;         // COM handler: data handed to the handler
    std::wstring detail;          // e-mail / message actions
};

struct TaskTrigger {
    int type = 0;                 // TASK_TRIGGER_*
    std::wstring text;            // human readable summary
    uint32_t repeatMinutes = 0;   // repetition interval of the trigger, 0 when none
};

struct TaskEntry {
    std::wstring path;            // "\Microsoft\Windows\..."
    std::wstring name;
    std::wstring folder;          // "\Microsoft\Windows"
    std::wstring author;
    std::wstring description;
    std::wstring source;          // program that registered the task, when recorded
    uint64_t date = 0;            // registration time (FILETIME), 0 when unknown
    int state = 0;                // TASK_STATE_*
    bool enabled = true;
    bool hidden = false;
    uint64_t lastRunTime = 0;
    uint32_t lastResult = 0;
    uint64_t nextRunTime = 0;
    std::vector<TaskAction> actions;
    std::vector<TaskTrigger> triggers;
    std::wstring user;            // account, group or SID the task runs as
    int logonType = 0;            // TASK_LOGON_*
    int runLevel = 0;             // TASK_RUNLEVEL_*
    std::wstring sddl;            // security descriptor of the task when readable

    // The program behind the first action (an EXE, or the DLL/EXE serving a COM handler),
    // resolved like a command line; 'payload' is a script or DLL an interpreter was told to run.
    std::wstring imagePath;
    std::wstring arguments;
    std::wstring payload;
    std::wstring extra;           // COM class name, the service or app package hosting it, ...
    std::wstring comPackage;      // full name of the app package behind a packaged COM handler
    std::wstring xml;             // definition as XML
};

// Lists every task the calling account can read, hidden ones included.
Status QueryTasks(std::vector<TaskEntry>& out, std::wstring& note);

const wchar_t* TaskStateName(int state);
const wchar_t* TaskLogonTypeName(int logonType);
// "成功", "尚未运行", or the result code with its message.
std::wstring TaskResultText(uint32_t result);
// Command line of one action as shown in lists.
std::wstring TaskActionText(const TaskAction& action);

// Task Scheduler operations. Tasks of other accounts (most of \Microsoft\) need elevation.
Status SetTaskEnabled(const std::wstring& path, bool enabled);
Status DeleteTask(const std::wstring& path);
Status RunTask(const std::wstring& path);
Status StopTask(const std::wstring& path);
// Registers task XML under 'path' for the calling user, replacing a task of that name.
Status RegisterTaskXml(const std::wstring& path, const std::wstring& xml);
// Reads the state (TASK_STATE_*) and the enabled switch of one task.
Status QueryTaskState(const std::wstring& path, int& state, bool& enabled);

}  // namespace wh::sys
