#include "pch.h"
#include "sys/wmi.h"

#include <algorithm>
#include <chrono>
#include <deque>
#include <mutex>
#include <oleauto.h>
#include <thread>

#include "base/string_util.h"
#include "sys/autostart.h"
#include "sys/command.h"
#include "sys/indirect.h"
#include "sys/path_util.h"
#include "sys/sid.h"

namespace wh::sys {

namespace {

constexpr wchar_t kSubscriptionNamespace[] = L"root\\subscription";

Status HresultStatus(HRESULT result) {
    return Status::FromWin32(static_cast<uint32_t>(result));
}

// A BSTR for the WMI interfaces, which take real length-prefixed strings.
class Bstr {
public:
    explicit Bstr(const wchar_t* text) : value_(SysAllocString(text)) {}
    ~Bstr() { SysFreeString(value_); }
    Bstr(const Bstr&) = delete;
    Bstr& operator=(const Bstr&) = delete;
    BSTR Get() const noexcept { return value_; }
    explicit operator bool() const noexcept { return value_ != nullptr; }

private:
    BSTR value_ = nullptr;
};

// Any property value as text: strings as they are, numbers in decimal, TRUE/FALSE, arrays
// (a SID, a list of strings) element by element.
std::wstring VariantText(const VARIANT& value) {
    switch (value.vt) {
    case VT_EMPTY:
    case VT_NULL:
        return std::wstring();
    case VT_BSTR:
        return value.bstrVal != nullptr ? value.bstrVal : L"";
    case VT_BOOL:
        return value.boolVal ? L"TRUE" : L"FALSE";
    default:
        break;
    }
    if ((value.vt & VT_ARRAY) != 0 && value.parray != nullptr) {
        LONG lower = 0;
        LONG upper = -1;
        if (FAILED(SafeArrayGetLBound(value.parray, 1, &lower)) || FAILED(SafeArrayGetUBound(value.parray, 1, &upper))) {
            return std::wstring();
        }
        const VARTYPE elementType = value.vt & VT_TYPEMASK;
        const bool strings = elementType == VT_BSTR;
        std::wstring text;
        const auto add = [&](const std::wstring& part) {
            if (!text.empty()) {
                text += strings ? L", " : L" ";
            }
            text += part;
        };
        // SafeArrayGetElement copies the element itself to the address it is given.
        for (LONG index = lower; index <= upper; ++index) {
            ULONGLONG element = 0;
            switch (elementType) {
            case VT_BSTR: {
                BSTR part = nullptr;
                if (SUCCEEDED(SafeArrayGetElement(value.parray, &index, &part))) {
                    add(part != nullptr ? part : L"");
                }
                SysFreeString(part);
                break;
            }
            case VT_UI1:
            case VT_I1:
            case VT_UI2:
            case VT_I2:
            case VT_UI4:
            case VT_I4:
            case VT_UINT:
            case VT_INT:
            case VT_UI8:
            case VT_I8:
                // All of these are little-endian integers; the buffer is zero-filled first.
                if (SUCCEEDED(SafeArrayGetElement(value.parray, &index, &element))) {
                    LONGLONG signedValue = static_cast<LONGLONG>(element);
                    switch (elementType) {
                    case VT_I1: signedValue = static_cast<signed char>(element); break;
                    case VT_I2: signedValue = static_cast<SHORT>(element); break;
                    case VT_I4:
                    case VT_INT: signedValue = static_cast<LONG>(element); break;
                    default: break;
                    }
                    add(std::to_wstring(signedValue));
                }
                break;
            case VT_BOOL:
                if (SUCCEEDED(SafeArrayGetElement(value.parray, &index, &element))) {
                    add(element ? L"TRUE" : L"FALSE");
                }
                break;
            default: break;  // objects and exotic types are not shown
            }
        }
        return text;
    }
    if ((value.vt & VT_BYREF) != 0 || value.vt == VT_UNKNOWN) {
        return std::wstring();  // references and embedded objects are not shown as text
    }
    VARIANT copy;
    VariantInit(&copy);
    std::wstring text;
    if (SUCCEEDED(VariantCopy(&copy, &value)) && SUCCEEDED(VariantChangeType(&copy, &copy, 0, VT_BSTR)) && copy.bstrVal != nullptr) {
        text = copy.bstrVal;
    }
    VariantClear(&copy);
    return text;
}

// Runs of blanks and line breaks collapsed to single blanks.
std::wstring OneLine(const std::wstring& text) {
    std::wstring out;
    bool blank = false;
    for (const wchar_t c : text) {
        if (iswspace(c)) {
            blank = true;
            continue;
        }
        if (blank && !out.empty()) {
            out += L' ';
        }
        blank = false;
        out += c;
    }
    return out;
}

// The quoted string at 'at' of an object path, where quotes and backslashes are doubled.
std::wstring QuotedPathText(const std::wstring& text, size_t at) {
    std::wstring out;
    for (size_t i = at; i < text.size(); ++i) {
        if (text[i] == L'"') {
            if (i + 1 < text.size() && text[i + 1] == L'"') {
                out += L'"';
                ++i;
                continue;
            }
            break;
        }
        if (text[i] == L'\\' && i + 1 < text.size() && text[i + 1] == L'\\') {
            ++i;
        }
        out += text[i];
    }
    return out;
}

// The Name key of a reference such as `__EventFilter.Name="SCM Event Log Filter"`.
std::wstring NameOf(const std::wstring& reference) {
    const size_t key = IFind(reference, L"Name=\"");
    return key == std::wstring::npos ? reference : QuotedPathText(reference, key + 6);
}

std::wstring SidFromNumbers(const std::wstring& text) {
    std::vector<BYTE> bytes;
    for (const auto& number : Split(text, L' ')) {
        uint64_t value = 0;
        if (ParseUint(number, value) && value <= 255) {
            bytes.push_back(static_cast<BYTE>(value));
        }
    }
    return bytes.size() < 8 ? std::wstring() : SidToString(bytes.data());
}

// Adds the non-system properties of an instance to the details of a row.
void AddProperties(const WmiInstance& instance, std::vector<std::pair<std::wstring, std::wstring>>& properties) {
    std::vector<std::pair<std::wstring, std::wstring>> own;
    for (const auto& value : instance.values) {
        if (!value.first.empty() && value.first[0] != L'_') {
            own.emplace_back(value.first, value.second);
        }
    }
    std::sort(own.begin(), own.end());
    properties.insert(properties.end(), own.begin(), own.end());
}

// What the consumer does when its filter matches.
void FillConsumer(const WmiInstance& consumer, WmiSubscription& row) {
    row.consumerName = consumer.Get(L"Name");
    row.consumerClass = consumer.className;
    if (row.creatorSid.empty()) {
        row.creatorSid = SidFromNumbers(consumer.Get(L"CreatorSID"));
    }
    AddProperties(consumer, row.properties);

    const std::wstring className = ToLower(consumer.className);
    if (className == L"commandlineeventconsumer") {
        row.consumerKind = kWmiConsumerCommand;
        row.command = OneLine(consumer.Get(L"CommandLineTemplate"));
        std::wstring program = consumer.Get(L"ExecutablePath");
        std::wstring arguments;
        if (SplitCommandLine(program, program, arguments) && !program.empty()) {
            row.imagePath = program;
            row.arguments = row.command;
        } else {
            // The program is the first word of the template unless a placeholder stands there.
            if (SplitCommandLine(row.command, program, arguments) && program.find(L'\\') != std::wstring::npos &&
                IFind(program, L"%") == std::wstring::npos) {
                row.imagePath = program;
                row.arguments = arguments;
            }
        }
        if (!row.imagePath.empty()) {
            row.imagePath = NormalizeExecutablePath(ExpandEnvironment(row.imagePath));
        }
    } else if (className == L"active_scripteventconsumer") {
        row.consumerKind = kWmiConsumerScript;
        row.command = OneLine(consumer.Get(L"ScriptText"));
        row.extra = consumer.Get(L"ScriptingEngine");
        row.payload = NormalizeExecutablePath(ExpandEnvironment(consumer.Get(L"ScriptFileName")));
    } else if (className == L"nteventlogeventconsumer") {
        row.consumerKind = kWmiConsumerEventLog;
        row.extra = consumer.Get(L"SourceName");
        row.command = consumer.Get(L"InsertionStringTemplates");
    } else if (className == L"ntlogeventconsumer") {
        row.consumerKind = kWmiConsumerNtLog;
        row.extra = consumer.Get(L"SourceName");
        row.command = consumer.Get(L"InsertionStringTemplates");
    } else if (className == L"smtpeventconsumer") {
        row.consumerKind = kWmiConsumerSmtp;
        row.extra = consumer.Get(L"SMTPServer");
        row.command = consumer.Get(L"Subject");
    } else if (className == L"logfileeventconsumer") {
        row.consumerKind = kWmiConsumerLogFile;
        row.extra = consumer.Get(L"Name");  // the key names the log file
        row.command = consumer.Get(L"Text");
    } else {
        row.consumerKind = kWmiConsumerOther;
        for (const auto& value : row.properties) {
            row.command += value.first + L" = " + value.second + L"；";
        }
    }
}

void FillFilter(const WmiInstance& filter, WmiSubscription& row) {
    row.filterName = filter.Get(L"Name");
    row.query = OneLine(filter.Get(L"Query"));
    row.eventNamespace = filter.Get(L"EventNamespace");
    if (row.creatorSid.empty()) {
        row.creatorSid = SidFromNumbers(filter.Get(L"CreatorSID"));
    }
    AddProperties(filter, row.properties);
}

// The namespace an object path belongs to: `\\SERVER\root\cimv2:Class.Key="x"` -> root\cimv2.
std::wstring NamespaceOfPath(const std::wstring& path) {
    std::wstring text = path;
    if (IStartsWith(text, L"\\\\")) {
        const size_t end = text.find(L'\\', 2);
        if (end == std::wstring::npos) {
            return kSubscriptionNamespace;
        }
        text = text.substr(end + 1);
    }
    const size_t colon = text.find(L':');
    return colon == std::wstring::npos ? kSubscriptionNamespace : text.substr(0, colon);
}

// Walks the namespace tree and reads the providers of every namespace on several threads
// at once. A namespace the account may not open needs about five seconds to refuse, so the
// scan stops waiting after a short budget; the remaining workers finish on their own and
// their results are dropped (state is shared, so it outlives the caller).
class ProviderScan : public std::enable_shared_from_this<ProviderScan> {
public:
    // A readable namespace answers in well under a second; only refusals are slow.
    static constexpr ULONGLONG kBudgetMs = 4000;
    static constexpr ULONGLONG kStallMs = 1000;

    Status Run(std::vector<WmiProvider>& out, unsigned& unreadable) {
        WmiConnection root;
        Status status = root.Connect(L"root");
        if (status.Failed()) {
            return status;
        }
        std::vector<WmiInstance> children, providers;
        root.Query(L"SELECT Name FROM __Namespace", children);
        root.Query(L"SELECT * FROM __Win32Provider", providers);
        const ULONGLONG started = GetTickCount64();
        {
            std::lock_guard<std::mutex> lock(mutex_);
            for (const auto& child : children) {
                queue_.push_back(L"root\\" + child.Get(L"Name"));
            }
            pending_ = queue_.size();
            lastProgress_ = started;
            Append(providers, L"root");
        }
        // Plenty of workers: each namespace that will refuse the call pins a worker for some
        // seconds, and the readable ones must not wait behind them.
        const unsigned workers = 16;
        for (unsigned index = 0; index < workers; ++index) {
            std::thread([scan = shared_from_this()] { scan->Work(); }).detach();
        }
        bool timedOut = false;
        {
            std::unique_lock<std::mutex> lock(mutex_);
            // Done when nothing is left, or when no worker has finished anything for a while
            // (the rest are stuck waiting for a refusal) or the budget is spent.
            while (pending_ != 0) {
                const ULONGLONG now = GetTickCount64();
                if (now - lastProgress_ >= kStallMs || now - started >= kBudgetMs) {
                    timedOut = true;
                    break;
                }
                idle_.wait_for(lock, std::chrono::milliseconds(100));
            }
            if (timedOut) {
                stopped_ = true;  // workers leave the rest alone
            }
            out.assign(std::make_move_iterator(providers_.begin()), std::make_move_iterator(providers_.end()));
            unreadable = unreadable_;
        }
        std::sort(out.begin(), out.end(), [](const WmiProvider& a, const WmiProvider& b) {
            const int space = NaturalCompare(a.namespacePath, b.namespacePath);
            return space != 0 ? space < 0 : NaturalLess(a.name, b.name);
        });
        return timedOut ? Status::FromWin32(WAIT_TIMEOUT) : Status::None();
    }

    static std::shared_ptr<ProviderScan> Create() { return std::shared_ptr<ProviderScan>(new ProviderScan); }

private:
    ProviderScan() = default;

    void Append(const std::vector<WmiInstance>& instances, const std::wstring& space) {
        for (const auto& instance : instances) {
            WmiProvider provider;
            provider.name = instance.Get(L"Name");
            provider.namespacePath = space;
            provider.clsid = instance.Get(L"CLSID");
            provider.hostingModel = instance.Get(L"HostingModel");
            provider.path = instance.path;
            if (provider.clsid.empty() || IStartsWith(provider.hostingModel, L"Decoupled")) {
                // A decoupled provider: registered at run time by whatever process serves it.
                provider.extra = L"分离式提供程序（由运行中的进程注册，没有 DLL）";
            } else {
                ComClassInfo info;
                if (ResolveComClass(provider.clsid, false, info)) {
                    provider.imagePath = info.server;
                    provider.extra = info.name.empty() ? provider.clsid : info.name;
                    if (!info.host.empty()) {
                        provider.extra += L"（" + info.host + L"）";
                    }
                } else {
                    provider.extra = L"COM 类未注册";
                }
            }
            providers_.push_back(std::move(provider));
        }
    }

    void Work() {
        const ComScope scope;  // WMI objects are created and released on this thread
        std::unique_lock<std::mutex> lock(mutex_);
        for (;;) {
            if (stopped_ || pending_ == 0) {
                idle_.notify_all();
                return;
            }
            if (queue_.empty()) {
                idle_.wait(lock, [this] { return stopped_ || pending_ == 0 || !queue_.empty(); });
                continue;
            }
            const std::wstring space = std::move(queue_.front());
            queue_.pop_front();
            lock.unlock();

            std::vector<WmiInstance> children, providers;
            bool connected = false;
            {
                WmiConnection connection;
                if (connection.Connect(space).Ok()) {
                    connected = connection.Query(L"SELECT Name FROM __Namespace", children).Ok() &&
                                connection.Query(L"SELECT * FROM __Win32Provider", providers).Ok();
                }
            }

            lock.lock();
            if (!connected) {
                ++unreadable_;
            } else if (!stopped_) {
                Append(providers, space);
                for (const auto& child : children) {
                    queue_.push_back(space + L"\\" + child.Get(L"Name"));
                    ++pending_;
                }
            }
            --pending_;
            lastProgress_ = GetTickCount64();
            idle_.notify_all();
        }
    }

    std::mutex mutex_;
    std::condition_variable idle_;
    std::deque<std::wstring> queue_;
    std::vector<WmiProvider> providers_;
    size_t pending_ = 0;  // namespaces queued or being read
    ULONGLONG lastProgress_ = 0;
    unsigned unreadable_ = 0;
    bool stopped_ = false;
};

}  // namespace

const std::wstring& WmiInstance::Get(const wchar_t* property) const {
    static const std::wstring empty;
    const auto found = values.find(property);
    return found == values.end() ? empty : found->second;
}

// ---- WmiConnection ------------------------------------------------------------------------

Status WmiConnection::Connect(const std::wstring& namespacePath) {
    services_.Reset();
    namespacePath_.clear();
    IWbemLocator* rawLocator = nullptr;
    HRESULT hr = CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&rawLocator));
    if (FAILED(hr) || rawLocator == nullptr) {
        return HresultStatus(hr);
    }
    const ComPtr<IWbemLocator> locator(rawLocator);
    const Bstr name(namespacePath.c_str());
    IWbemServices* rawServices = nullptr;
    hr = locator->ConnectServer(name.Get(), nullptr, nullptr, nullptr, 0, nullptr, nullptr, &rawServices);
    if (FAILED(hr) || rawServices == nullptr) {
        return HresultStatus(hr);
    }
    services_.Reset(rawServices);
    // WMI expects an explicit authentication level on its proxies; the strongest one works everywhere.
    hr = CoSetProxyBlanket(services_.Get(), RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr, RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
                           RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);
    if (FAILED(hr)) {
        services_.Reset();
        return HresultStatus(hr);
    }
    namespacePath_ = namespacePath;
    return Status::None();
}

Status WmiConnection::Query(const wchar_t* wql, std::vector<WmiInstance>& out) const {
    if (!services_) {
        return Status::FromWin32(ERROR_NOT_READY);
    }
    const Bstr language(L"WQL");
    const Bstr query(wql);
    IEnumWbemClassObject* rawEnumerator = nullptr;
    HRESULT hr = services_->ExecQuery(language.Get(), query.Get(), WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, nullptr,
                                      &rawEnumerator);
    if (FAILED(hr) || rawEnumerator == nullptr) {
        return HresultStatus(hr);
    }
    const ComPtr<IEnumWbemClassObject> enumerator(rawEnumerator);
    for (;;) {
        IWbemClassObject* rawObject = nullptr;
        ULONG returned = 0;
        hr = enumerator->Next(WBEM_INFINITE, 1, &rawObject, &returned);
        if (FAILED(hr)) {
            return HresultStatus(hr);
        }
        if (returned == 0 || rawObject == nullptr) {
            return Status::None();
        }
        const ComPtr<IWbemClassObject> object(rawObject);
        WmiInstance instance;
        object->BeginEnumeration(0);
        for (;;) {
            BSTR name = nullptr;
            VARIANT value;
            VariantInit(&value);
            hr = object->Next(0, &name, &value, nullptr, nullptr);
            if (hr != WBEM_S_NO_ERROR) {
                break;
            }
            if (name != nullptr) {
                instance.values[std::wstring(name)] = VariantText(value);
            }
            SysFreeString(name);
            VariantClear(&value);
        }
        object->EndEnumeration();
        // The system properties are not enumerated; they are read one by one.
        for (const wchar_t* property : {L"__CLASS", L"__PATH", L"__RELPATH"}) {
            VARIANT value;
            VariantInit(&value);
            if (SUCCEEDED(object->Get(property, 0, &value, nullptr, nullptr))) {
                instance.values[property] = VariantText(value);
            }
            VariantClear(&value);
        }
        instance.className = instance.Get(L"__CLASS");
        instance.path = instance.Get(L"__PATH");
        if (instance.path.empty()) {
            instance.path = namespacePath_ + L":" + instance.Get(L"__RELPATH");
        }
        out.push_back(std::move(instance));
    }
}

Status WmiConnection::DeleteInstance(const std::wstring& path) const {
    if (!services_) {
        return Status::FromWin32(ERROR_NOT_READY);
    }
    const Bstr object(path.c_str());
    const HRESULT hr = services_->DeleteInstance(object.Get(), 0, nullptr, nullptr);
    return FAILED(hr) ? HresultStatus(hr) : Status::None();
}

Status WmiConnection::PutInstance(const wchar_t* className, const std::vector<std::pair<std::wstring, std::wstring>>& properties) const {
    if (!services_) {
        return Status::FromWin32(ERROR_NOT_READY);
    }
    const Bstr name(className);
    IWbemClassObject* rawClass = nullptr;
    HRESULT hr = services_->GetObject(name.Get(), 0, nullptr, &rawClass, nullptr);
    if (FAILED(hr) || rawClass == nullptr) {
        return HresultStatus(hr);
    }
    const ComPtr<IWbemClassObject> klass(rawClass);
    IWbemClassObject* rawInstance = nullptr;
    hr = klass->SpawnInstance(0, &rawInstance);
    if (FAILED(hr) || rawInstance == nullptr) {
        return HresultStatus(hr);
    }
    const ComPtr<IWbemClassObject> instance(rawInstance);
    for (const auto& property : properties) {
        VARIANT value;
        VariantInit(&value);
        value.vt = VT_BSTR;
        value.bstrVal = SysAllocString(property.second.c_str());
        hr = instance->Put(property.first.c_str(), 0, &value, 0);
        VariantClear(&value);
        if (FAILED(hr)) {
            return HresultStatus(hr);
        }
    }
    hr = services_->PutInstance(instance.Get(), WBEM_FLAG_CREATE_OR_UPDATE, nullptr, nullptr);
    return FAILED(hr) ? HresultStatus(hr) : Status::None();
}

// ---- subscriptions -----------------------------------------------------------------------

Status QueryWmiSubscriptions(std::vector<WmiSubscription>& out, std::wstring& note) {
    return InMtaApartment([&]() -> Status {
        WmiConnection connection;
        Status status = connection.Connect(kSubscriptionNamespace);
        if (status.Failed()) {
            return status;
        }
        std::vector<WmiInstance> filters, consumers, bindings;
        status = connection.Query(L"SELECT * FROM __EventFilter", filters);
        if (status.Failed()) {
            return status;
        }
        status = connection.Query(L"SELECT * FROM __EventConsumer", consumers);
        if (status.Failed()) {
            return status;
        }
        status = connection.Query(L"SELECT * FROM __FilterToConsumerBinding", bindings);
        if (status.Failed()) {
            return status;
        }

        std::unordered_map<std::wstring, size_t> filterByName, consumerByName;
        std::vector<bool> filterBound(filters.size(), false), consumerBound(consumers.size(), false);
        for (size_t index = 0; index < filters.size(); ++index) {
            filterByName[ToLower(filters[index].Get(L"Name"))] = index;
        }
        for (size_t index = 0; index < consumers.size(); ++index) {
            consumerByName[ToLower(consumers[index].Get(L"Name"))] = index;
        }

        unsigned dangling = 0;
        for (const auto& binding : bindings) {
            WmiSubscription row;
            row.filterName = NameOf(binding.Get(L"Filter"));
            row.consumerName = NameOf(binding.Get(L"Consumer"));
            row.creatorSid = SidFromNumbers(binding.Get(L"CreatorSID"));
            AddProperties(binding, row.properties);
            row.paths.push_back(binding.path);
            const auto filter = filterByName.find(ToLower(row.filterName));
            if (filter != filterByName.end()) {
                FillFilter(filters[filter->second], row);
                filterBound[filter->second] = true;
            }
            const auto consumer = consumerByName.find(ToLower(row.consumerName));
            if (consumer != consumerByName.end()) {
                FillConsumer(consumers[consumer->second], row);
                consumerBound[consumer->second] = true;
                row.paths.push_back(consumers[consumer->second].path);
            }
            if (filter != filterByName.end()) {
                row.paths.push_back(filters[filter->second].path);
            }
            dangling += filter == filterByName.end() || consumer == consumerByName.end();
            out.push_back(std::move(row));
        }
        // A filter or consumer without a binding does nothing; it is usually left behind.
        for (size_t index = 0; index < filters.size(); ++index) {
            if (filterBound[index]) {
                continue;
            }
            WmiSubscription row;
            row.bound = false;
            row.orphanIsFilter = true;
            FillFilter(filters[index], row);
            row.paths.push_back(filters[index].path);
            out.push_back(std::move(row));
        }
        for (size_t index = 0; index < consumers.size(); ++index) {
            if (consumerBound[index]) {
                continue;
            }
            WmiSubscription row;
            row.bound = false;
            FillConsumer(consumers[index], row);
            row.paths.push_back(consumers[index].path);
            out.push_back(std::move(row));
        }
        if (dangling != 0) {
            note += Format(L"有 %u 个绑定引用的筛选器或消费者不存在", dangling);
        }
        std::sort(out.begin(), out.end(), [](const WmiSubscription& a, const WmiSubscription& b) {
            if (a.bound != b.bound) {
                return a.bound;  // live subscriptions first
            }
            return NaturalLess(a.consumerName + L"\\" + a.filterName, b.consumerName + L"\\" + b.filterName);
        });
        return Status::None();
    });
}

Status DeleteWmiObjects(const std::vector<std::wstring>& paths, std::wstring& note) {
    return InMtaApartment([&]() -> Status {
        // One connection per namespace, in the order given (the binding goes before its ends).
        std::vector<std::pair<std::wstring, std::vector<size_t>>> groups;
        for (size_t index = 0; index < paths.size(); ++index) {
            const std::wstring space = NamespaceOfPath(paths[index]);
            const auto group = std::find_if(groups.begin(), groups.end(), [&space](const auto& entry) { return IEquals(entry.first, space); });
            if (group == groups.end()) {
                groups.emplace_back(space, std::vector<size_t>{index});
            } else {
                group->second.push_back(index);
            }
        }
        Status last = Status::None();
        for (const auto& group : groups) {
            WmiConnection connection;
            const Status status = connection.Connect(group.first);
            if (status.Failed()) {
                last = status;
                note += Format(L"无法连接命名空间 %ls：%ls；", group.first.c_str(), status.Message().c_str());
                continue;
            }
            for (const size_t index : group.second) {
                const Status removed = connection.DeleteInstance(paths[index]);
                if (removed.Failed()) {
                    last = removed;
                    note += Format(L"%ls：%ls；", paths[index].c_str(), removed.Message().c_str());
                }
            }
        }
        return last;
    });
}

// ---- providers ---------------------------------------------------------------------------

Status QueryWmiProviders(std::vector<WmiProvider>& out, std::wstring& note) {
    return InMtaApartment([&]() -> Status {
        const std::shared_ptr<ProviderScan> scan = ProviderScan::Create();
        unsigned unreadable = 0;
        const Status status = scan->Run(out, unreadable);
        if (status.Failed() && status.code != WAIT_TIMEOUT) {
            return status;
        }
        if (unreadable != 0) {
            note += Format(L"有 %u 个 WMI 命名空间无法读取", unreadable);
        }
        if (status.code == WAIT_TIMEOUT) {
            note += note.empty() ? L"部分 WMI 命名空间连接超时（无权限的命名空间要等待数秒才被拒绝），已跳过" : L"；部分 WMI 命名空间连接超时，已跳过";
        }
        return Status::None();
    });
}

}  // namespace wh::sys