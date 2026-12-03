#pragma once
// Shared by the two translation units of the host baseline checks.
#include <string>
#include <utility>
#include <vector>

#include "sys/baseline.h"
#include "sys/network.h"
#include "sys/process.h"
#include "sys/registry.h"
#include "sys/services.h"

namespace wh::sys::baseline {

using Field = std::pair<std::wstring, std::wstring>;

enum Category { Network = 0, Remote = 1, Logon = 2, Hardening = 3, Protection = 4 };

// Collects the checks of one run. The reference Add() returns is valid until the next Add().
class Builder {
public:
    explicit Builder(std::vector<CheckItem>& out) : out_(out) {}
    CheckItem& Add(int category, const wchar_t* name);
    // A check that could not be made.
    void Unverified(int category, const wchar_t* name, const wchar_t* why, const wchar_t* value = L"—");
    // Drops the check added last (one that turned out not to apply to this system).
    void RemoveLast() { out_.pop_back(); }

private:
    std::vector<CheckItem>& out_;
};

// Data that several checks share, read once per run.
struct Context {
    std::vector<ServiceEntry> services;
    std::vector<Connection> connections;
    std::vector<ProcessSnapshot> processes;
    uint32_t build = 0;  // Windows build number (7601, 19045, ...)
    const ServiceEntry* Service(const wchar_t* name) const;
    std::wstring ProcessName(uint32_t pid) const;
};

// Raises the level of 'item' and appends the reason to its advice.
void Flag(CheckItem& item, CheckLevel level, const std::wstring& text);
// Adds a detail line when the text is not empty.
void AddField(CheckItem& item, const std::wstring& label, const std::wstring& text);

bool Read(RegKey& key, const wchar_t* name, uint32_t& value);
uint32_t ReadOr(RegKey& key, const wchar_t* name, uint32_t fallback);
std::wstring Read(RegKey& key, const wchar_t* name);

// "5 分钟", "1 小时 30 分钟", "从不" (0), "-" when unknown.
std::wstring DurationText(uint32_t seconds);
// "name (PID n)".
std::wstring ProcessText(const Context& cx, uint32_t pid);
// Full image path of a process, "" when it cannot be opened.
std::wstring ImagePathOf(uint32_t pid);
// Elements joined by 'separator'.
std::wstring Join(const std::vector<std::wstring>& parts, const wchar_t* separator);
// Current time as a FILETIME value.
uint64_t Now();
// Whether a servicing package whose name starts with 'prefix' is installed; 'installed'
// receives the newest installation time among them.
bool PackageInstalled(const wchar_t* prefix, uint64_t* installed);

void CheckNetwork(Builder& out, const Context& cx);       // baseline.cpp
void CheckRemoteAccess(Builder& out, const Context& cx);  // baseline.cpp
void CheckLogon(Builder& out, const Context& cx);         // baseline_system.cpp
void CheckHardening(Builder& out, const Context& cx);     // baseline_system.cpp
// Talks to the antivirus products; the slowest part of the baseline.
void CheckProtection(Builder& out, const Context& cx, std::wstring& note);  // baseline_system.cpp

}  // namespace wh::sys::baseline
