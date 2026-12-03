#pragma once
#include <memory>
#include <string>

#include "sys/network.h"
#include "ui/list_model.h"
#include "views/common.h"
#include "views/list_page.h"

namespace wh::views {

// ---- 网络连接: TCP/UDP endpoints with their owning process.
struct ConnectionItem {
    sys::Connection connection;
    std::wstring processName;
    std::wstring processPath;
    std::wstring commandLine;
    std::wstring user;
    std::wstring hostName;   // PTR record of the DNS cache for the remote address
    std::shared_ptr<const sys::FileInfo> file;
    bool fileMissing = false;
    bool processGone = false;     // owning PID has exited (its connections may outlive it)
    bool hiddenProcess = false;   // PID is alive and opens fine, but is missing from the process list
};

struct ConnectionTraits {
    using Model = ui::TListModel<ConnectionItem, ConnectionTraits>;
    static std::wstring Text(const ConnectionItem& item, int column, const Model& model);
    static ui::Risk RiskOf(const ConnectionItem& item);
    static std::wstring Details(const ConnectionItem& item, const Model& model);
    static bool LessThan(size_t rowIndexA, size_t rowIndexB, int column, const Model& model);
    static std::wstring Key(const ConnectionItem& item);
    static std::wstring Path(const ConnectionItem& item) { return item.processPath; }
    static void FillContextMenu(HMENU menu, const Model& model, const std::vector<size_t>& rows);
    static bool InvokeCommand(int command, Model& model, const std::vector<size_t>& rows);
};
using ConnectionModel = ConnectionTraits::Model;
void EvaluateConnectionRisk(const ConnectionItem& item, RiskAccumulator& risk);

class ConnectionView final : public ListPage<ConnectionView, ConnectionItem, ConnectionTraits> {
public:
    static void Load(std::vector<ConnectionItem>& items, CancellationToken& token);

protected:
    std::vector<ui::Column> DefineColumns() const override;
    std::wstring CountText(size_t count) const override;
    std::wstring EmptyText() const override { return L"没有网络连接"; }
    void OnItemsSet() override { VerifyFileSignatures(&ConnectionItem::file); }
    bool OnActivate(ConnectionItem& item, ConnectionModel& model) override;
};

// ---- DNS 缓存
struct DnsTraits {
    using Model = ui::TListModel<sys::DnsEntry, DnsTraits>;
    static std::wstring Text(const sys::DnsEntry& item, int column, const Model& model);
    static ui::Risk RiskOf(const sys::DnsEntry&) { return ui::Risk::None; }
    static std::wstring Details(const sys::DnsEntry& item, const Model& model);
    static std::wstring Key(const sys::DnsEntry& item) { return item.name + L"|" + std::to_wstring(item.type); }
};

class DnsCacheView final : public ListPage<DnsCacheView, sys::DnsEntry, DnsTraits> {
public:
    static void Load(std::vector<sys::DnsEntry>& items, CancellationToken& token);

protected:
    std::vector<ui::Column> DefineColumns() const override;
    std::wstring CountText(size_t count) const override;
    std::wstring EmptyText() const override { return L"DNS 缓存为空"; }
};

// ---- Winsock 目录: base providers, layered providers (LSP) and namespace providers.
struct WinsockItem {
    sys::WinsockEntry entry;
    std::shared_ptr<const sys::FileInfo> file;
    bool fileMissing = false;
};

struct WinsockTraits {
    using Model = ui::TListModel<WinsockItem, WinsockTraits>;
    static std::wstring Text(const WinsockItem& item, int column, const Model& model);
    static ui::Risk RiskOf(const WinsockItem& item);
    static std::wstring Details(const WinsockItem& item, const Model& model);
    static std::wstring Key(const WinsockItem& item);
    static std::wstring Path(const WinsockItem& item) { return item.entry.dllPath; }
};

void EvaluateWinsockRisk(const WinsockItem& item, RiskAccumulator& risk);

class WinsockView final : public ListPage<WinsockView, WinsockItem, WinsockTraits> {
public:
    static void Load(std::vector<WinsockItem>& items, CancellationToken& token);

protected:
    std::vector<ui::Column> DefineColumns() const override;
    std::wstring CountText(size_t count) const override;
    void OnItemsSet() override { VerifyFileSignatures(&WinsockItem::file); }
};

// ---- 网络适配器
struct AdapterTraits {
    using Model = ui::TListModel<sys::Adapter, AdapterTraits>;
    static std::wstring Text(const sys::Adapter& item, int column, const Model& model);
    static ui::Risk RiskOf(const sys::Adapter& item);
    static std::wstring Details(const sys::Adapter& item, const Model& model);
    static std::wstring Key(const sys::Adapter& item) { return item.name; }
};

class AdapterView final : public ListPage<AdapterView, sys::Adapter, AdapterTraits> {
public:
    static void Load(std::vector<sys::Adapter>& items, CancellationToken& token);

protected:
    std::vector<ui::Column> DefineColumns() const override;
    std::wstring CountText(size_t count) const override;
};

// ---- 共享文件夹、网络会话与远程打开的文件
struct ShareItem {
    enum class Kind : uint8_t { Share, Session, File };
    Kind kind = Kind::Share;
    sys::Share share;
    sys::ShareSession session;
    sys::SharedFile file;
};

struct ShareTraits {
    using Model = ui::TListModel<ShareItem, ShareTraits>;
    static std::wstring Text(const ShareItem& item, int column, const Model& model);
    static ui::Risk RiskOf(const ShareItem& item);
    static std::wstring Details(const ShareItem& item, const Model& model);
    static std::wstring Key(const ShareItem& item);
};

void EvaluateShareRisk(const ShareItem& item, RiskAccumulator& risk);

class ShareView final : public ListPage<ShareView, ShareItem, ShareTraits> {
public:
    static void Load(std::vector<ShareItem>& items, CancellationToken& token);

protected:
    std::vector<ui::Column> DefineColumns() const override;
    std::wstring CountText(size_t count) const override;
};

void NetworkSelfTest(std::wstring& report);

}  // namespace wh::views
