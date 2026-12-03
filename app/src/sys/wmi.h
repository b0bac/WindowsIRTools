#pragma once
#include <cstdint>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include <wbemcli.h>

#include "base/com.h"
#include "base/error.h"

namespace wh::sys {

// ---- Windows Management Instrumentation ---------------------------------------------------

// An instance of a WMI class with its properties rendered as text.
struct WmiInstance {
    std::wstring className;  // __CLASS
    std::wstring path;       // __PATH: identifies the instance (deletion, references)
    std::unordered_map<std::wstring, std::wstring> values;
    // Property text, "" when the instance has no such property.
    const std::wstring& Get(const wchar_t* property) const;
};

// Connection to one WMI namespace.
class WmiConnection {
public:
    Status Connect(const std::wstring& namespacePath);
    bool IsValid() const noexcept { return static_cast<bool>(services_); }
    const std::wstring& Namespace() const noexcept { return namespacePath_; }
    // Semisynchronous query; the system properties (__CLASS, __PATH, __RELPATH) are included.
    Status Query(const wchar_t* wql, std::vector<WmiInstance>& out) const;
    Status DeleteInstance(const std::wstring& path) const;
    // Creates an instance of 'className' with the given string properties.
    Status PutInstance(const wchar_t* className, const std::vector<std::pair<std::wstring, std::wstring>>& properties) const;

private:
    ComPtr<IWbemServices> services_;
    std::wstring namespacePath_;
};

// ---- Permanent event subscriptions (root\subscription) ------------------------------------

// What a consumer does when its filter matches.
constexpr int kWmiConsumerCommand = 0;   // runs a command line
constexpr int kWmiConsumerScript = 1;    // runs VBScript / JScript text or a script file
constexpr int kWmiConsumerEventLog = 2;  // writes to the event log (NTEventLogEventConsumer)
constexpr int kWmiConsumerNtLog = 3;     // NTLogEventEventConsumer
constexpr int kWmiConsumerSmtp = 4;      // sends mail
constexpr int kWmiConsumerLogFile = 5;   // appends to a file
constexpr int kWmiConsumerOther = 6;

struct WmiSubscription {
    bool bound = true;           // a filter-to-consumer binding; false for a filter or consumer without one
    bool orphanIsFilter = false;
    std::wstring filterName;
    std::wstring query;          // the filter's WQL, with runs of blanks collapsed
    std::wstring eventNamespace;
    std::wstring consumerName;
    std::wstring consumerClass;  // consumer subclass (__CLASS)
    int consumerKind = kWmiConsumerOther;
    std::wstring command;        // command line / script text / what is written or sent
    std::wstring imagePath;      // program behind a command consumer
    std::wstring arguments;
    std::wstring payload;        // script file a consumer runs
    std::wstring extra;          // script engine, event source, mail server ...
    std::wstring creatorSid;     // SID of the account that created the objects (S-1-5-...)
    std::vector<std::pair<std::wstring, std::wstring>> properties;  // everything else, for details
    // Object paths to remove, binding first: deleting them removes the subscription.
    std::vector<std::wstring> paths;
};

Status QueryWmiSubscriptions(std::vector<WmiSubscription>& out, std::wstring& note);
// Deletes instances (bindings, filters, consumers, providers) of root\subscription... or of
// any namespace their path names.
Status DeleteWmiObjects(const std::vector<std::wstring>& paths, std::wstring& note);

// ---- WMI providers: DLLs that the WMI host process loads ----------------------------------

struct WmiProvider {
    std::wstring name;
    std::wstring namespacePath;
    std::wstring clsid;
    std::wstring hostingModel;   // "LocalSystemHost", "Decoupled:NonCOM", ...
    std::wstring imagePath;      // DLL/EXE serving the provider's COM class, when registered
    std::wstring extra;          // COM class name, or why none was found
    std::wstring path;           // __PATH
};

Status QueryWmiProviders(std::vector<WmiProvider>& out, std::wstring& note);

}  // namespace wh::sys
