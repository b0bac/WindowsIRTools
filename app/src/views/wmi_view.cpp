#include "pch.h"
#include "views/wmi_view.h"

#include <algorithm>
#include <set>

#include "app.h"
#include "base/string_util.h"
#include "sys/path_util.h"
#include "sys/privilege.h"
#include "sys/sid.h"
#include "ui/text_view.h"
#include "ui/ui.h"
#include "views/common.h"

namespace wh::views {

namespace {

enum Column {
    ColCategory = 0,
    ColName,
    ColQuery,
    ColConsumer,
    ColAction,
    ColCreator,
    ColNamespace,
    ColSigner
};

enum Command {
    CmdProperties = kCmdUser + 0,
    CmdDelete,
};

bool IsMicrosoft(const sys::FileInfo& file) {
    return file.signature == sys::SignatureStatus::Trusted && IContains(ToLower(file.signer), L"microsoft");
}

bool IsDrivePath(const std::wstring& text) {
    return text.size() >= 3 && text[1] == L':';
}

bool IsScript(const std::wstring& path) {
    for (const wchar_t* extension : {L".vbs", L".vbe", L".js", L".jse", L".wsf", L".wsh", L".ps1", L".bat", L".cmd", L".hta"}) {
        if (IEndsWith(path, extension)) {
            return true;
        }
    }
    return false;
}

const wchar_t* ConsumerKindName(int kind) {
    switch (kind) {
    case sys::kWmiConsumerCommand: return L"命令行";
    case sys::kWmiConsumerScript: return L"脚本";
    case sys::kWmiConsumerEventLog: return L"事件日志";
    case sys::kWmiConsumerNtLog: return L"事件日志 (NT)";
    case sys::kWmiConsumerSmtp: return L"邮件";
    case sys::kWmiConsumerLogFile: return L"日志文件";
    default: return L"其他";
    }
}

// What the filter waits for.
const wchar_t* TriggerName(const std::wstring& query) {
    const std::wstring lower = ToLower(query);
    if (IContains(lower, L"win32_processstarttrace") ||
        (IContains(lower, L"__instancecreationevent") && IContains(lower, L"win32_process"))) {
        return L"进程启动时";
    }
    if (IContains(lower, L"win32_threadstarttrace")) {
        return L"线程启动时";
    }
    if (IContains(lower, L"__timerevent") || IContains(lower, L"win32_localtime") || IContains(lower, L"win32_utctime")) {
        return L"到达指定时刻";
    }
    if (IContains(lower, L"__instancecreationevent") && IContains(lower, L"win32_service")) {
        return L"服务创建时";
    }
    if (IContains(lower, L"__instancedeletionevent")) {
        return L"实例删除时";
    }
    if (IContains(lower, L"__instancecreationevent")) {
        return L"实例创建时";
    }
    if (IContains(lower, L"__instancemodificationevent")) {
        return L"实例修改时";
    }
    if (IContains(lower, L"__instanceoperationevent")) {
        return L"实例变化时";
    }
    return L"其他事件";
}

// Script text that hides what it does: dynamic execution fed with character codes or decoded data.
bool IsObfuscatedScript(const std::wstring& text) {
    const std::wstring lower = ToLower(text);
    const bool dynamic = IContains(lower, L"execute") || IContains(lower, L"eval(");
    const bool hidden = IContains(lower, L"chr(") || IContains(lower, L"chr (") || IContains(lower, L"char(") ||
                        IContains(lower, L"frombase64") || IContains(lower, L"unescape(") || IContains(lower, L"decode(");
    if (dynamic && hidden) {
        return true;
    }
    // Character codes glued together make long chains of string concatenations.
    return dynamic && std::count(lower.begin(), lower.end(), L'&') > 12;
}

std::wstring ProgramOf(const WmiItem& item) {
    return item.kind == WmiItem::Kind::Provider ? item.provider.imagePath : item.sub.imagePath;
}

std::wstring CreatorText(const sys::WmiSubscription& sub) {
    if (sub.creatorSid.empty()) {
        return std::wstring();
    }
    const std::wstring account = sys::AccountFromSidString(sub.creatorSid);
    return account.empty() || IEquals(account, sub.creatorSid) ? sub.creatorSid : account + L" (" + sub.creatorSid + L")";
}

std::wstring NameOf(const WmiItem& item) {
    switch (item.kind) {
    case WmiItem::Kind::Provider: return item.provider.name;
    case WmiItem::Kind::Filter: return item.sub.filterName;
    case WmiItem::Kind::Consumer: return item.sub.consumerName;
    default: return item.sub.filterName + L" → " + item.sub.consumerName;
    }
}

std::wstring ActionOf(const WmiItem& item) {
    if (item.kind != WmiItem::Kind::Provider) {
        return item.sub.command.empty() ? item.sub.extra : item.sub.command;
    }
    return item.provider.imagePath.empty() ? item.provider.extra : item.provider.imagePath;
}

// Everything known about a row, for the text viewer.
std::wstring PropertiesText(const WmiItem& item) {
    if (item.kind == WmiItem::Kind::Provider) {
        const sys::WmiProvider& provider = item.provider;
        return Format(L"提供程序: %ls\r\n命名空间: %ls\r\nCOM 类: %ls\r\n托管模型: %ls\r\n程序: %ls\r\n说明: %ls\r\n对象路径: %ls\r\n",
                      provider.name.c_str(), provider.namespacePath.c_str(), provider.clsid.c_str(), provider.hostingModel.c_str(),
                      provider.imagePath.c_str(), provider.extra.c_str(), provider.path.c_str());
    }
    const sys::WmiSubscription& sub = item.sub;
    std::wstring text =
        Format(L"事件筛选器: %ls\r\n筛选器命名空间: %ls\r\n触发时机: %s\r\n事件消费者: %ls (%ls)\r\n操作: %ls\r\n创建者: %ls\r\n\r\n属性:\r\n",
               sub.filterName.c_str(), sub.eventNamespace.c_str(), TriggerName(sub.query), sub.consumerName.c_str(),
               sub.consumerClass.c_str(), sub.command.c_str(), CreatorText(sub).c_str());
    for (const auto& property : sub.properties) {
        text += Format(L"  %ls = %ls\r\n", property.first.c_str(), property.second.c_str());
    }
    for (const auto& path : sub.paths) {
        text += Format(L"\r\n对象路径: %ls", path.c_str());
    }
    return text;
}

// The program behind a row: existence, signature, location.
void ProgramRisk(RiskAccumulator& risk, const WmiItem& item, const std::wstring& path) {
    if (item.fileMissing) {
        risk.Add(ui::Risk::High, L"程序文件不存在（已被删除、改名，或路径无法访问）");
    } else if (item.file != nullptr) {
        AddSignatureRisk(risk, item.file.get(), path, false, false);
        if (paths::IsUserWritableLocation(path) && item.file->signature == sys::SignatureStatus::Trusted && !IsMicrosoft(*item.file)) {
            risk.Add(ui::Risk::Medium, L"程序位于用户可写目录（签名者：" + item.file->signer + L"）");
        }
    }
}

void EvaluateWmiRisk(const WmiItem& item, RiskAccumulator& risk) {
    if (item.kind == WmiItem::Kind::Provider) {
        const sys::WmiProvider& provider = item.provider;
        // No DLL to judge: a decoupled provider, or a class nobody registered (which cannot be loaded at all).
        if (provider.imagePath.empty()) {
            return;
        }
        ProgramRisk(risk, item, provider.imagePath);
        if (item.file != nullptr && !IsMicrosoft(*item.file)) {
            // WmiPrvSE.exe runs as a service account, so a provider DLL is system-level code.
            risk.Add(ui::Risk::Medium, L"非 Microsoft 的 WMI 提供程序会被加载进 WMI 主机进程 (WmiPrvSE.exe)");
        }
        return;
    }

    const sys::WmiSubscription& sub = item.sub;
    const bool code = sub.consumerKind == sys::kWmiConsumerCommand || sub.consumerKind == sys::kWmiConsumerScript;
    if (code) {
        risk.Add(ui::Risk::Medium, L"WMI 永久事件订阅执行程序或脚本（常被用作隐蔽的持久化手段）");
    }
    ProgramRisk(risk, item, sub.imagePath);
    if (IsDrivePath(sub.payload)) {
        if (item.payloadMissing) {
            risk.Add(ui::Risk::High, L"事件消费者引用的脚本文件不存在");
        } else if (item.payloadFile != nullptr) {
            AddSignatureRisk(risk, item.payloadFile.get(), sub.payload, false, false);
        }
    }
    if (sub.consumerKind == sys::kWmiConsumerScript && !sub.command.empty()) {
        if (IsObfuscatedScript(sub.command)) {
            risk.Add(ui::Risk::High, L"脚本内容经过混淆（字符拼接或编码解码）");
        } else if (IContains(ToLower(sub.command), L"execute") || IContains(ToLower(sub.command), L"eval(")) {
            risk.Add(ui::Risk::Medium, L"脚本使用动态执行 (Execute / Eval)");
        }
    }
    std::wstring reason;
    risk.Add(CommandLineRisk(sub.command, reason), reason);
    const wchar_t* trigger = TriggerName(sub.query);
    if (code && (IEquals(trigger, L"进程启动时") || IEquals(trigger, L"线程启动时"))) {
        risk.Add(ui::Risk::Medium, L"在进程启动时触发（典型的“监控指定进程后执行”手法）");
    }
    if (!sub.bound) {
        risk.Cap(ui::Risk::Low, L"筛选器与消费者未绑定，不会执行");
    }
}

// The write paths, on a temporary event filter that has no consumer and therefore does
// nothing; only administrators may write to root\subscription.
std::wstring WmiWriteTest() {
    if (!sys::IsElevated()) {
        return L"  write test: skipped (需要管理员权限)\n";
    }
    std::wstring path;
    std::wstring created = L"(not reached)", deleted = L"(not reached)";
    unsigned found = 0;
    unsigned remaining = 0;
    const Status result = InMtaApartment([&]() -> Status {
        sys::WmiConnection connection;
        const Status status = connection.Connect(L"root\\subscription");
        if (status.Failed()) {
            return status;
        }
        created = connection
                      .PutInstance(L"__EventFilter",
                                   {{L"Name", L"WinHunterSelfTest"}, {L"Query", L"SELECT * FROM __TimerEvent"}, {L"QueryLanguage", L"WQL"}})
                      .Hex();
        std::vector<sys::WmiInstance> instances;
        connection.Query(L"SELECT * FROM __EventFilter WHERE Name=\"WinHunterSelfTest\"", instances);
        found = static_cast<unsigned>(instances.size());
        if (!instances.empty()) {
            path = instances.front().path;
            deleted = connection.DeleteInstance(path).Hex();
        }
        instances.clear();
        connection.Query(L"SELECT * FROM __EventFilter WHERE Name=\"WinHunterSelfTest\"", instances);
        remaining = static_cast<unsigned>(instances.size());
        return Status::None();
    });
    return Format(L"  write test: connect=%ls create=%ls found=%u path=<%ls> delete=%ls remaining=%u\n", result.Hex().c_str(),
                  created.c_str(), found, path.c_str(), deleted.c_str(), remaining);
}

}  // namespace

void WmiView::Load(std::vector<WmiItem>& items, CancellationToken& token) {
    std::wstring note;
    std::vector<sys::WmiSubscription> subscriptions;
    Status status = sys::QueryWmiSubscriptions(subscriptions, note);
    if (status.Failed()) {
        note += Format(L"无法读取 WMI 事件订阅：%ls", status.Message().c_str());
    }
    for (auto& sub : subscriptions) {
        WmiItem item;
        item.kind = !sub.bound ? (sub.orphanIsFilter ? WmiItem::Kind::Filter : WmiItem::Kind::Consumer) : WmiItem::Kind::Subscription;
        item.fileMissing = FileMissing(sub.imagePath);
        item.payloadMissing = IsDrivePath(sub.payload) && FileMissing(sub.payload);
        item.sub = std::move(sub);
        items.push_back(std::move(item));
    }
    std::vector<sys::WmiProvider> providers;
    status = sys::QueryWmiProviders(providers, note);
    if (status.Failed()) {
        note += Format(L"无法读取 WMI 提供程序：%ls", status.Message().c_str());
    }
    for (auto& provider : providers) {
        if (token.Cancelled()) {
            break;
        }
        WmiItem item;
        item.kind = WmiItem::Kind::Provider;
        item.fileMissing = FileMissing(provider.imagePath);
        item.provider = std::move(provider);
        items.push_back(std::move(item));
    }
    if (!note.empty()) {
        SetLoadNote(std::move(note));
    }
}

std::vector<ui::Column> WmiView::DefineColumns() const {
    return {
        {L"类别", 130}, {L"名称", 250}, {L"事件筛选器 / 托管模型", 300}, {L"消费者类型", 90}, {L"操作", 300},
        {L"创建者 / COM 类名", 190}, {L"命名空间", 150}, {L"签名者", 170},
    };
}

std::wstring WmiView::CountText(size_t count) const { return Format(L"%u 个 WMI 对象", static_cast<unsigned>(count)); }

std::wstring WmiTraits::Path(const WmiItem& item) { return ProgramOf(item); }

std::wstring WmiTraits::Key(const WmiItem& item) {
    if (item.kind == WmiItem::Kind::Provider) {
        return L"P:" + item.provider.path;
    }
    return item.sub.paths.empty() ? NameOf(item) : L"S:" + item.sub.paths.front();
}

std::wstring WmiTraits::Text(const WmiItem& item, int column, const Model&) {
    const bool provider = item.kind == WmiItem::Kind::Provider;
    switch (column) {
    case ColCategory:
        switch (item.kind) {
        case WmiItem::Kind::Provider: return L"WMI 提供程序";
        case WmiItem::Kind::Filter: return L"事件筛选器（未绑定）";
        case WmiItem::Kind::Consumer: return L"事件消费者（未绑定）";
        default: return L"事件订阅";
        }
    case ColName: return NameOf(item);
    case ColQuery: return provider ? item.provider.hostingModel : item.sub.query;
    case ColConsumer: return provider ? std::wstring() : std::wstring(ConsumerKindName(item.sub.consumerKind));
    case ColAction: return ActionOf(item);
    case ColCreator: return provider ? item.provider.extra : CreatorText(item.sub);
    case ColNamespace: return provider ? item.provider.namespacePath : std::wstring(L"root\\subscription");
    case ColSigner: return item.file ? item.file->SignatureText() : std::wstring();
    default: return std::wstring();
    }
}

ui::Risk WmiTraits::RiskOf(const WmiItem& item) {
    RiskAccumulator risk;
    EvaluateWmiRisk(item, risk);
    return risk.Level();
}

std::wstring WmiRiskText(const WmiItem& item) {
    RiskAccumulator risk;
    EvaluateWmiRisk(item, risk);
    return risk.Text();
}

std::wstring WmiTraits::Details(const WmiItem& item, const Model&) {
    RiskAccumulator risk;
    EvaluateWmiRisk(item, risk);
    DetailText text;
    risk.Describe(text);
    if (item.kind == WmiItem::Kind::Provider) {
        const sys::WmiProvider& provider = item.provider;
        text.Add(L"提供程序", provider.name);
        text.Add(L"命名空间", provider.namespacePath);
        text.Add(L"COM 类", provider.clsid);
        text.Add(L"COM 类名", provider.extra);
        text.Add(L"托管模型", provider.hostingModel);
        text.Add(L"程序", provider.imagePath);
    } else {
        const sys::WmiSubscription& sub = item.sub;
        text.Add(L"事件筛选器", sub.filterName);
        text.Add(L"筛选器命名空间", sub.eventNamespace);
        text.Add(L"触发时机", TriggerName(sub.query));
        text.Add(L"事件消费者", sub.consumerName + L"（" + sub.consumerClass + L"，" + ConsumerKindName(sub.consumerKind) + L"）");
        text.Add(L"操作", sub.command);
        text.Add(L"程序", sub.imagePath);
        text.Add(L"参数", sub.arguments);
        text.Add(L"脚本文件", sub.payload);
        text.Add(L"说明", sub.extra);
        text.Add(L"创建者", CreatorText(sub));
        text.Add(L"命名空间", L"root\\subscription");
    }
    if (item.file != nullptr) {
        text.Add(L"公司", item.file->company);
        text.Add(L"文件版本", item.file->fileVersion);
        text.Add(L"签名", item.file->SignatureText() + (item.file->fromCatalog ? L"（目录签名）" : L""));
    }
    return text.Build();
}

bool WmiTraits::LessThan(size_t a, size_t b, int column, const Model& model) {
    // Subscriptions first, then providers; inside a group by the text of the column.
    if (column == ColCategory) {
        if (model.Item(a).kind != model.Item(b).kind) {
            return model.Item(a).kind == WmiItem::Kind::Subscription;
        }
    }
    return ui::NaturalCellLess(model, a, b, column);
}

void WmiTraits::FillContextMenu(HMENU, const Model& model, const std::vector<size_t>& rows) {
    ui::ContextMenu& menu = model.Menu();
    const WmiItem& item = model.Item(rows[0]);
    menu.Add(CmdProperties, L"查看全部属性…");
    if (!item.sub.imagePath.empty() && item.kind != WmiItem::Kind::Provider) {
        menu.AddOpenLocation(item.sub.imagePath);
        menu.AddFileProperties(item.sub.imagePath);
    }
    if (item.kind == WmiItem::Kind::Provider && !item.provider.imagePath.empty()) {
        menu.AddOpenLocation(item.provider.imagePath);
        menu.AddFileProperties(item.provider.imagePath);
    }
    if (item.kind == WmiItem::Kind::Provider) {
        menu.AddCopy(L"提供程序名称", item.provider.name);
    } else {
        menu.AddCopy(L"名称", NameOf(item));
        menu.AddCopy(L"事件筛选器", item.sub.query);
        menu.AddCopy(L"操作", item.sub.command);
    }
    menu.Separator();
    switch (item.kind) {
    case WmiItem::Kind::Provider: menu.Add(CmdDelete, L"删除 WMI 提供程序…"); break;
    case WmiItem::Kind::Filter: menu.Add(CmdDelete, L"删除事件筛选器…"); break;
    case WmiItem::Kind::Consumer: menu.Add(CmdDelete, L"删除事件消费者…"); break;
    default: menu.Add(CmdDelete, L"删除事件订阅…"); break;
    }
}

bool WmiTraits::InvokeCommand(int command, Model& model, const std::vector<size_t>& rows) {
    const HWND window = OwnerWindow();
    const WmiItem item = model.Item(rows[0]);  // copied: the page may reload meanwhile
    switch (command) {
    case CmdProperties:
        ui::ShowTextView(window, L"WMI 对象：" + NameOf(item), PropertiesText(item));
        return true;
    case CmdDelete: {
        std::wstring message;
        if (item.kind == WmiItem::Kind::Provider) {
            message = Format(L"确定要删除 WMI 提供程序“%ls”吗？\n\n命名空间：%ls\n程序：%ls\n\n删除后依赖它的 WMI 类将无法使用，此操作无法撤消。",
                             item.provider.name.c_str(), item.provider.namespacePath.c_str(), item.provider.imagePath.c_str());
        } else {
            message = Format(L"确定要删除%s“%ls”吗？\n\n事件筛选器：%ls\n操作：%ls\n\n%s", item.sub.bound ? L"事件订阅" : L"该对象",
                             NameOf(item).c_str(), item.sub.query.c_str(), item.sub.command.c_str(),
                             item.sub.bound ? L"事件筛选器、事件消费者以及两者的绑定将一并删除。" : L"删除后无法恢复。");
        }
        if (!App::Confirm(window, message, L"删除 WMI 对象")) {
            return true;
        }
        std::vector<std::wstring> paths = item.kind == WmiItem::Kind::Provider ? std::vector<std::wstring>{item.provider.path}
                                                                               : item.sub.paths;
        const std::wstring name = NameOf(item);
        RunOffUiThread(L"删除 WMI 对象", [paths = std::move(paths), name] {
            std::wstring note;
            const Status status = sys::DeleteWmiObjects(paths, note);
            return status.Failed() ? Format(L"删除“%ls”失败：%ls%ls%ls", name.c_str(), status.Message().c_str(),
                                            note.empty() ? L"" : L"\n\n", note.c_str())
                                   : std::wstring();
        });
        return true;
    }
    default:
        return false;
    }
}

bool WmiView::OnActivate(WmiItem& item, Model&) {
    ui::ShowTextView(OwnerWindow(), L"WMI 对象：" + NameOf(item), PropertiesText(item));
    return true;
}

void WmiView::OnItemsSet() {
    VerifyFileSignatures(&WmiItem::file);
    RequestSignatures(&WmiItem::payloadFile,
                      [](const WmiItem& item) { return item.kind == WmiItem::Kind::Subscription ? item.sub.payload : std::wstring(); });
}

void WmiSelfTest(std::wstring& report) {
    // ---- subscriptions ----
    ULONGLONG start = GetTickCount64();
    std::vector<sys::WmiSubscription> subscriptions;
    std::wstring note;
    Status status = sys::QueryWmiSubscriptions(subscriptions, note);
    report += Format(L"[wmi-subscriptions] status=%ls count=%u time=%ums note=<%ls>\n", status.Hex().c_str(),
                     static_cast<unsigned>(subscriptions.size()), static_cast<unsigned>(GetTickCount64() - start), note.c_str());
    for (const auto& sub : subscriptions) {
        WmiItem item;
        item.kind = !sub.bound ? (sub.orphanIsFilter ? WmiItem::Kind::Filter : WmiItem::Kind::Consumer) : WmiItem::Kind::Subscription;
        item.fileMissing = FileMissing(sub.imagePath);
        item.sub = sub;
        if (IsDrivePath(sub.imagePath)) {
            item.file = sys::FileVerService::Get().Get(sub.imagePath);
        }
        RiskAccumulator risk;
        EvaluateWmiRisk(item, risk);
        report += Format(L"  %ls | filter=<%ls> | query=<%ls> | consumer=%ls (%ls) | command=<%ls> | image=<%ls> | creator=<%ls>%s\n",
                         item.kind == WmiItem::Kind::Subscription ? L"bound" : (sub.orphanIsFilter ? L"filter" : L"consumer"),
                         sub.filterName.c_str(), sub.query.c_str(), sub.consumerName.c_str(), sub.consumerClass.c_str(),
                         sub.command.c_str(), sub.imagePath.c_str(), sub.creatorSid.c_str(), risk.Flagged() ? L" | RISK" : L"");
        if (risk.Flagged()) {
            report += Format(L"      RISK(%u) %ls\n", static_cast<unsigned>(risk.Level()), risk.Text().c_str());
        }
        std::wstring properties;
        for (const auto& property : sub.properties) {
            properties += property.first + L"=<" + property.second + L"> ";
        }
        report += Format(L"      paths=%u properties: %ls\n", static_cast<unsigned>(sub.paths.size()), properties.c_str());
    }
    report += WmiWriteTest();

    // ---- providers ----
    start = GetTickCount64();
    std::vector<sys::WmiProvider> providers;
    note.clear();
    status = sys::QueryWmiProviders(providers, note);
    unsigned withClass = 0, unresolved = 0, flagged = 0;
    std::set<std::wstring> namespaces;
    for (const auto& provider : providers) {
        namespaces.insert(ToLower(provider.namespacePath));
        withClass += !provider.clsid.empty();
        unresolved += provider.extra == L"COM 类未注册";
    }
    report += Format(L"[wmi-providers] status=%ls count=%u namespaces=%u withClass=%u unresolved=%u time=%ums note=<%ls>\n",
                     status.Hex().c_str(), static_cast<unsigned>(providers.size()), static_cast<unsigned>(namespaces.size()), withClass,
                     unresolved, static_cast<unsigned>(GetTickCount64() - start), note.c_str());
    sys::FileVerService& files = sys::FileVerService::Get();
    for (const auto& provider : providers) {
        WmiItem item;
        item.kind = WmiItem::Kind::Provider;
        item.provider = provider;
        item.fileMissing = FileMissing(provider.imagePath);
        if (IsDrivePath(provider.imagePath)) {
            item.file = files.Get(provider.imagePath);
        }
        RiskAccumulator risk;
        EvaluateWmiRisk(item, risk);
        if (risk.Flagged()) {
            ++flagged;
            report += Format(L"  RISK(%u) %ls | %ls | %ls | %ls | %ls: %ls\n", static_cast<unsigned>(risk.Level()),
                             provider.namespacePath.c_str(), provider.name.c_str(), provider.hostingModel.c_str(), provider.clsid.c_str(),
                             provider.imagePath.c_str(), risk.Text().c_str());
        }
    }
    report += Format(L"  flagged=%u\n", flagged);
}

}  // namespace wh::views
