#include "pch.h"
#include "views/kernel_views.h"

#include "base/string_util.h"
#include "sys/native.h"
#include "sys/path_util.h"
#include "sys/privilege.h"
#include "ui/context_menu.h"
#include "ui/util.h"
#include "views/common.h"

namespace wh::views {

namespace {

std::unordered_map<std::wstring, size_t> IndexServices(const std::vector<sys::ServiceEntry>& services) {
    std::unordered_map<std::wstring, size_t> index;
    index.reserve(services.size() * 2);
    for (size_t i = 0; i < services.size(); ++i) {
        index.emplace(ToLower(services[i].name), i);
    }
    return index;
}

void AddDriverLocationRisk(RiskAccumulator& risk, const std::wstring& path) {
    if (path.empty()) {
        return;
    }
    if (paths::IsUserWritableLocation(path)) {
        risk.Add(ui::Risk::High, L"驱动文件位于用户可写目录");
    } else if (!paths::IsSystemOwned(path)) {
        risk.Add(ui::Risk::Medium, L"驱动文件不在系统目录中");
    }
}

// Finds the loaded module for a driver: by its service image, or by its own name.
bool FindDriverModule(const std::vector<sys::KernelModule>& modules, const std::wstring& objectName,
                      const std::wstring& imagePath, std::wstring& moduleName, uint64_t& base) {
    std::vector<std::wstring> candidates;
    if (!imagePath.empty()) {
        candidates.push_back(ToLower(paths::FileName(imagePath)));
    }
    for (const wchar_t* extension : {L".sys", L".exe", L".dll"}) {
        candidates.push_back(ToLower(objectName) + extension);
    }
    for (const auto& module : modules) {
        const std::wstring name = ToLower(module.name);
        for (const auto& candidate : candidates) {
            if (name == candidate) {
                moduleName = module.name;
                base = module.base;
                return true;
            }
        }
    }
    return false;
}

// ---- 驱动模块 ----------------------------------------------------------------------
enum ModuleColumn { MColBase = 0, MColSize, MColOrder, MColRefs, MColName, MColPath, MColService, MColCompany, MColSigner, MColDescription };

void EvaluateModuleRisk(const KernelModuleItem& item, RiskAccumulator& risk) {
    if (item.module.dumpStack && item.fileMissing) {
        return;  // kept in memory by the crash dump stack; its original is judged in its own row
    }
    AddSignatureRisk(risk, item.file.get(), item.module.path, item.fileMissing, true);
    AddDriverLocationRisk(risk, item.module.path);
}

// ---- 驱动对象 ----------------------------------------------------------------------
enum DriverColumn { DColObject = 0, DColDirectory, DColService, DColServiceState, DColImagePath, DColModule, DColCompany, DColSigner };

// A read-only view of the kernel image, mapped on first use and kept for the life of the process.
class KernelImageView {
public:
    KernelImageView() {
        wchar_t path[MAX_PATH];
        const UINT length = GetSystemDirectoryW(path, MAX_PATH);
        if (length == 0 || length + _countof(L"\\ntoskrnl.exe") > MAX_PATH) {
            return;
        }
        wcscat_s(path, L"\\ntoskrnl.exe");
        const HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                                        FILE_ATTRIBUTE_NORMAL, nullptr);
        if (file == INVALID_HANDLE_VALUE) {
            return;
        }
        const HANDLE mapping = CreateFileMappingW(file, nullptr, PAGE_READONLY, 0, 0, nullptr);
        const DWORD size = GetFileSize(file, nullptr);
        // The view outlives both handles: the section keeps the file open until it is unmapped.
        CloseHandle(file);
        if (mapping == nullptr) {
            return;
        }
        const void* view = MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0);
        CloseHandle(mapping);
        if (view != nullptr) {
            text_ = static_cast<const wchar_t*>(view);
            size_ = size / sizeof(wchar_t);
        }
    }

    ~KernelImageView() {
        if (text_ != nullptr) {
            UnmapViewOfFile(text_);
        }
    }

    bool Contains(const std::wstring& name) const {
        return text_ != nullptr && !name.empty() &&
               std::search(text_, text_ + size_, name.begin(), name.end(),
                           [](wchar_t a, wchar_t b) { return towlower(a) == towlower(b); }) != text_ + size_;
    }

private:
    const wchar_t* text_ = nullptr;
    size_t size_ = 0;
};

// True when a driver object's name is a string inside ntoskrnl.exe. The kernel brings such an object up
// itself (RegistryHiveCacheDriver on Windows 10 and later): it has no service and no module of its own.
bool NamedByKernel(const std::wstring& name) {
    static const KernelImageView kernel;
    return kernel.Contains(name);
}

bool IsMicrosoftSigned(const std::shared_ptr<const sys::FileInfo>& file) {
    return file != nullptr && file->signature == sys::SignatureStatus::Trusted &&
           IContains(ToLower(file->signer), L"microsoft");
}

void EvaluateDriverObjectRisk(const DriverObjectItem& item, RiskAccumulator& risk) {
    if (item.totalReported != 0) {
        return;  // synthetic totals row
    }
    if (!item.hasService && !item.moduleFound && NamedByKernel(item.name)) {
        return;  // created by the kernel itself; the details say so
    }
    if (!item.hasService && !item.moduleFound) {
        if (!NamedByKernel(item.name)) {
            risk.Add(ui::Risk::High, L"驱动对象没有对应的服务项，也不在已加载模块列表中（可能已被摘链或隐藏）");
        }
    } else if (!item.hasService) {
        // Windows also loads parts of itself on demand without a service entry (win32k, winhvr, file
        // system recognizers): a loaded module with an intact Microsoft signature is one of those.
        if (!(item.file != nullptr && !item.fileMissing && IsMicrosoftSigned(item.file))) {
            risk.Add(ui::Risk::Low, L"没有对应的服务项");
        }
    }
    if (item.serviceRunning && !item.moduleFound) {
        risk.Add(ui::Risk::High, L"服务正在运行，但系统模块列表中找不到对应的内核模块（可能被隐藏）");
    }
    AddSignatureRisk(risk, item.file.get(), item.imagePath, item.fileMissing, true);
    AddDriverLocationRisk(risk, item.imagePath);
}

// ---- 微过滤器 ----------------------------------------------------------------------
enum FilterColumn { FColFilter = 0, FColFrame, FColInstances, FColImagePath, FColServiceState, FColCompany, FColSigner, FColVolumes };

void EvaluateMinifilterRisk(const MinifilterItem& item, RiskAccumulator& risk) {
    if (item.filter.frameId != 0) {
        risk.Add(ui::Risk::High, Format(L"微过滤器加载在非默认帧 (Frame %u)", item.filter.frameId));
    }
    if (!item.hasService) {
        risk.Add(ui::Risk::Medium, L"没有对应的服务项");
    }
    AddSignatureRisk(risk, item.file.get(), item.imagePath, item.fileMissing, true);
    AddDriverLocationRisk(risk, item.imagePath);
}

std::wstring CompanyOf(const std::shared_ptr<const sys::FileInfo>& file) { return file ? file->company : std::wstring(); }

// Kernel addresses are withheld from a process without SeDebugPrivilege: the system reports 0 then.
std::wstring BaseText(const sys::KernelModule& module) {
    return module.base != 0 ? FormatPtr(module.base) : std::wstring(L"（未公开）");
}
std::wstring SignerOf(const std::shared_ptr<const sys::FileInfo>& file) {
    if (file == nullptr) {
        return std::wstring();
    }
    return file->SignatureText();
}

}  // namespace

// ---- 驱动模块 ----------------------------------------------------------------------
void KernelModuleView::Load(std::vector<KernelModuleItem>& items, CancellationToken&) {
    std::vector<sys::KernelModule> modules;
    if (sys::QueryKernelModules(modules).Failed()) {
        return;
    }
    std::vector<sys::ServiceEntry> services;
    sys::QueryServices(services);
    std::unordered_multimap<std::wstring, const sys::ServiceEntry*> byImage;
    for (const auto& service : services) {
        if (sys::IsDriverService(service.type) && !service.imagePath.empty()) {
            byImage.emplace(ToLower(paths::FileName(service.imagePath)), &service);
        }
    }
    items.reserve(modules.size());
    for (auto& module : modules) {
        KernelModuleItem item;
        item.fileMissing = FileMissing(module.path);
        const auto range = byImage.equal_range(ToLower(module.name));
        for (auto it = range.first; it != range.second; ++it) {
            if (!item.serviceName.empty()) {
                item.serviceName += L", ";
            }
            item.serviceName += it->second->name;
        }
        item.module = std::move(module);
        items.push_back(std::move(item));
    }
}

std::vector<ui::Column> KernelModuleView::DefineColumns() const {
    return {
        {L"基址", 150},        {L"大小", 80, LVCFMT_RIGHT}, {L"加载序", 52, LVCFMT_RIGHT}, {L"引用", 46, LVCFMT_RIGHT},
        {L"模块名", 170},      {L"路径", 330},              {L"服务", 150},              {L"公司", 160},
        {L"签名者", 170},      {L"描述", 220},
    };
}

std::wstring KernelModuleView::CountText(size_t count) const { return Format(L"%u 个内核模块", static_cast<unsigned>(count)); }
std::wstring KernelModuleView::StatusText() const { return FlaggedText(model_.get()); }

std::wstring KernelModuleTraits::Text(const KernelModuleItem& item, int column, const Model&) {
    switch (column) {
    case MColBase: return BaseText(item.module);
    case MColSize: return FormatSize(item.module.size);
    case MColOrder: return FormatNumber(item.module.loadOrder);
    case MColRefs: return FormatNumber(item.module.loadCount);
    case MColName: return item.module.name;
    case MColPath: return item.module.path;
    case MColService: return item.serviceName;
    case MColCompany: return CompanyOf(item.file);
    case MColSigner: return item.file ? item.file->SignatureText() : std::wstring();
    case MColDescription: return item.file ? item.file->description : std::wstring();
    default: return std::wstring();
    }
}

ui::Risk KernelModuleTraits::RiskOf(const KernelModuleItem& item) {
    RiskAccumulator risk;
    EvaluateModuleRisk(item, risk);
    return risk.Level();
}

std::wstring KernelModuleRiskText(const KernelModuleItem& item) {
    RiskAccumulator risk;
    EvaluateModuleRisk(item, risk);
    return risk.Text();
}

std::wstring KernelModuleTraits::Details(const KernelModuleItem& item, const Model&) {
    RiskAccumulator risk;
    EvaluateModuleRisk(item, risk);
    DetailText text;
    risk.Describe(text);
    text.Add(L"模块", item.module.name);
    text.Add(L"基址 / 大小", Format(L"%s / %s", BaseText(item.module).c_str(), FormatSize(item.module.size).c_str()));
    if (item.module.base == 0) {
        text.Add(L"说明", L"系统没有向当前进程公开内核模块的加载地址：以管理员身份运行 WinHunter 后可见。");
    }
    if (item.module.dumpStack) {
        text.Add(L"说明", L"崩溃转储驱动副本：系统在启动时为写入崩溃转储文件，在内存中生成的「dump_ + 原驱动名」副本，磁盘上没有同名文件。");
    }
    text.Add(L"内核路径", item.module.ntPath);
    text.Add(L"文件路径", item.module.path);
    text.Add(L"服务", item.serviceName);
    text.Add(L"加载顺序 / 初始化顺序", Format(L"%u / %u", item.module.loadOrder, item.module.initOrder));
    if (item.file != nullptr) {
        text.Add(L"公司", item.file->company);
        text.Add(L"描述", item.file->description);
        text.Add(L"文件版本", item.file->fileVersion);
        text.Add(L"签名", item.file->SignatureText() + (item.file->fromCatalog ? L"（目录签名）" : L""));
    }
    return text.Build();
}

std::wstring KernelModuleTraits::Key(const KernelModuleItem& item) {
    // The path tells modules apart even when every base address is withheld.
    return Format(L"%016llX|%ls", item.module.base, item.module.ntPath.c_str());
}

bool KernelModuleTraits::LessThan(size_t a, size_t b, int column, const Model& model) {
    const auto& left = model.Item(a).module;
    const auto& right = model.Item(b).module;
    switch (column) {
    case MColBase: return left.base < right.base;
    case MColSize: return left.size < right.size;
    case MColOrder: return left.loadOrder < right.loadOrder;
    case MColRefs: return left.loadCount < right.loadCount;
    default: return ui::NaturalCellLess(model, a, b, column);
    }
}

void KernelModuleTraits::FillContextMenu(HMENU, const Model& model, const std::vector<size_t>& rows) {
    ui::ContextMenu& menu = model.Menu();
    const KernelModuleItem& item = model.Item(rows[0]);
    menu.AddOpenLocation(item.module.path);
    menu.AddFileProperties(item.module.path);
    menu.AddCopy(L"模块路径", item.module.path);
    menu.AddCopy(L"基址", FormatPtr(item.module.base));
}

// ---- 驱动对象 ----------------------------------------------------------------------
void DriverObjectView::Load(std::vector<DriverObjectItem>& items, CancellationToken&) {
    std::vector<sys::DriverObject> objects;
    if (sys::QueryDriverObjects(objects).Failed() && objects.empty()) {
        return;
    }
    std::vector<sys::KernelModule> modules;
    sys::QueryKernelModules(modules);
    std::vector<sys::ServiceEntry> services;
    sys::QueryServices(services);
    const auto serviceIndex = IndexServices(services);

    items.reserve(objects.size() + 1);
    for (auto& object : objects) {
        DriverObjectItem item;
        item.name = std::move(object.name);
        item.directory = std::move(object.directory);
        const auto service = serviceIndex.find(ToLower(item.name));
        if (service != serviceIndex.end()) {
            const sys::ServiceEntry& entry = services[service->second];
            if (sys::IsDriverService(entry.type)) {
                item.hasService = true;
                item.serviceName = entry.name;
                item.imagePath = entry.imagePath;
                item.arguments = entry.arguments;
                item.serviceState = sys::ServiceStateName(entry.state);
                item.serviceRunning = entry.state == SERVICE_RUNNING;
            }
        }
        item.moduleFound = FindDriverModule(modules, item.name, item.imagePath, item.moduleName, item.moduleBase);
        if (item.moduleFound && item.imagePath.empty()) {
            for (const auto& module : modules) {
                if (IEquals(module.name, item.moduleName)) {
                    item.imagePath = module.path;
                    break;
                }
            }
        }
        item.fileMissing = FileMissing(item.imagePath);
        items.push_back(std::move(item));
    }

    // Totals from the object manager: fewer visible objects than reported means hidden ones.
    std::vector<sys::ObjectTypeCount> counts;
    if (sys::QueryObjectTypeCounts(counts).Ok()) {
        for (const auto& count : counts) {
            if (IEquals(count.typeName, L"Driver")) {
                DriverObjectItem totals;
                totals.totalReported = count.objects;
                totals.totalVisible = static_cast<uint32_t>(items.size());
                items.insert(items.begin(), std::move(totals));
                break;
            }
        }
    }
}

std::vector<ui::Column> DriverObjectView::DefineColumns() const {
    return {
        {L"驱动对象", 180}, {L"目录", 110},          {L"服务", 150},       {L"服务状态", 90},
        {L"映像路径", 330}, {L"内核模块", 170},      {L"公司", 160},       {L"签名者", 190},
    };
}

std::wstring DriverObjectView::CountText(size_t count) const {
    return Format(L"%u 个驱动对象", static_cast<unsigned>(count > 0 && model_ != nullptr && model_->Item(0).totalReported != 0 ? count - 1 : count));
}

std::wstring DriverObjectTraits::Text(const DriverObjectItem& item, int column, const Model&) {
    if (item.totalReported != 0) {
        if (column == DColObject) {
            return Format(L"统计：对象管理器报告 %u 个 Driver 对象，目录中可见 %u 个", item.totalReported, item.totalVisible);
        }
        return std::wstring();
    }
    switch (column) {
    case DColObject: return item.name;
    case DColDirectory: return item.directory;
    case DColService: return item.serviceName;
    case DColServiceState: return item.hasService ? item.serviceState : std::wstring();
    case DColImagePath: return item.imagePath;
    case DColModule:
        return item.moduleFound ? item.moduleName + L" (" + FormatPtr(item.moduleBase) + L")" : std::wstring(L"未找到");
    case DColCompany: return CompanyOf(item.file);
    case DColSigner: return SignerOf(item.file);
    default: return std::wstring();
    }
}

ui::Risk DriverObjectTraits::RiskOf(const DriverObjectItem& item) {
    RiskAccumulator risk;
    if (item.totalReported != 0) {
        if (item.totalVisible < item.totalReported) {
            risk.Add(ui::Risk::High, L"目录中可见的驱动对象少于对象管理器统计的数量，可能存在被隐藏的驱动对象");
        }
        return risk.Level();
    }
    EvaluateDriverObjectRisk(item, risk);
    return risk.Level();
}

std::wstring DriverObjectTraits::Details(const DriverObjectItem& item, const Model&) {
    RiskAccumulator risk;
    DetailText text;
    if (item.totalReported != 0) {
        text.Add(L"驱动对象", Format(L"对象管理器统计 %u 个，目录中可见 %u 个", item.totalReported, item.totalVisible));
        if (item.totalVisible < item.totalReported) {
            text.Add(L"说明", L"目录枚举结果少于类型统计，通常意味着有驱动对象被从对象目录中摘除或过滤。");
        }
        return text.Build();
    }
    EvaluateDriverObjectRisk(item, risk);
    risk.Describe(text);
    text.Add(L"驱动对象", item.directory + L"\\" + item.name);
    if (!item.hasService && !item.moduleFound && NamedByKernel(item.name)) {
        text.Add(L"说明", L"名称出现在 ntoskrnl.exe 中：这是内核自身创建的驱动对象，没有对应的服务项和模块文件。");
    } else if (!item.hasService && item.moduleFound && item.file != nullptr && !item.fileMissing && IsMicrosoftSigned(item.file)) {
        text.Add(L"说明", L"没有对应的服务项：这是 Windows 按需加载的系统组件（模块文件带微软签名）。");
    }
    text.Add(L"服务", item.hasService ? item.serviceName + L"（" + item.serviceState + L"）" : std::wstring());
    text.Add(L"映像路径", item.imagePath);
    text.Add(L"参数", item.arguments);
    text.Add(L"内核模块", item.moduleFound ? Format(L"%s (%s)", item.moduleName.c_str(), FormatPtr(item.moduleBase).c_str()) : L"未找到");
    if (item.file != nullptr) {
        text.Add(L"公司", item.file->company);
        text.Add(L"描述", item.file->description);
        text.Add(L"文件版本", item.file->fileVersion);
        text.Add(L"签名", item.file->SignatureText() + (item.file->fromCatalog ? L"（目录签名）" : L""));
    }
    return text.Build();
}

std::wstring DriverObjectTraits::Key(const DriverObjectItem& item) {
    return item.totalReported != 0 ? std::wstring(L"\x01totals") : item.directory + L"\\" + item.name;
}

void DriverObjectTraits::FillContextMenu(HMENU, const Model& model, const std::vector<size_t>& rows) {
    ui::ContextMenu& menu = model.Menu();
    const DriverObjectItem& item = model.Item(rows[0]);
    menu.AddOpenLocation(item.imagePath);
    menu.AddFileProperties(item.imagePath);
    menu.AddCopy(L"映像路径", item.imagePath);
}

// ---- 微过滤器 ----------------------------------------------------------------------
void MinifilterView::Load(std::vector<MinifilterItem>& items, CancellationToken&) {
    std::vector<sys::Minifilter> filters;
    if (sys::QueryMinifilters(filters).Failed() && filters.empty()) {
        return;
    }
    std::vector<sys::ServiceEntry> services;
    sys::QueryServices(services);
    const auto serviceIndex = IndexServices(services);
    items.reserve(filters.size());
    for (auto& filter : filters) {
        MinifilterItem item;
        item.filter = std::move(filter);
        const auto service = serviceIndex.find(ToLower(item.filter.name));
        if (service != serviceIndex.end()) {
            item.hasService = true;
            item.imagePath = services[service->second].imagePath;
            item.serviceState = sys::ServiceStateName(services[service->second].state);
        }
        item.fileMissing = FileMissing(item.imagePath);
        items.push_back(std::move(item));
    }
}

std::vector<ui::Column> MinifilterView::DefineColumns() const {
    return {
        {L"名称", 180},       {L"帧", 44, LVCFMT_RIGHT}, {L"实例", 50, LVCFMT_RIGHT}, {L"映像路径", 320},
        {L"服务状态", 80},    {L"公司", 160},            {L"签名者", 190},           {L"实例列表", 420},
    };
}

std::wstring MinifilterView::CountText(size_t count) const { return Format(L"%u 个文件系统过滤器", static_cast<unsigned>(count)); }

std::wstring MinifilterTraits::Text(const MinifilterItem& item, int column, const Model&) {
    switch (column) {
    case FColFilter: return item.filter.name;
    case FColFrame: return std::to_wstring(item.filter.frameId);
    case FColInstances: return std::to_wstring(item.filter.instances.size());
    case FColImagePath: return item.imagePath;
    case FColServiceState: return item.hasService ? item.serviceState : std::wstring();
    case FColCompany: return CompanyOf(item.file);
    case FColSigner: return SignerOf(item.file);
    case FColVolumes: {
        std::wstring text;
        for (const auto& instance : item.filter.instances) {
            if (!text.empty()) {
                text += L"; ";
            }
            text += paths::NtToWin32(instance.volume) + (instance.altitude.empty() ? std::wstring() : L" [" + instance.altitude + L"]");
        }
        return text;
    }
    default: return std::wstring();
    }
}

ui::Risk MinifilterTraits::RiskOf(const MinifilterItem& item) {
    RiskAccumulator risk;
    EvaluateMinifilterRisk(item, risk);
    return risk.Level();
}

std::wstring MinifilterTraits::Details(const MinifilterItem& item, const Model&) {
    RiskAccumulator risk;
    EvaluateMinifilterRisk(item, risk);
    DetailText text;
    risk.Describe(text);
    text.Add(L"过滤器", item.filter.name);
    text.Add(L"帧", std::to_wstring(item.filter.frameId));
    text.Add(L"服务", item.hasService ? item.filter.name + L"（" + item.serviceState + L"）" : std::wstring());
    text.Add(L"映像路径", item.imagePath);
    if (item.file != nullptr) {
        text.Add(L"公司", item.file->company);
        text.Add(L"描述", item.file->description);
        text.Add(L"签名", item.file->SignatureText() + (item.file->fromCatalog ? L"（目录签名）" : L""));
    }
    for (const auto& instance : item.filter.instances) {
        text.Add(L"实例", paths::NtToWin32(instance.volume) + L" → " + instance.name + L" (altitude " + instance.altitude + L")");
    }
    return text.Build();
}

std::wstring MinifilterTraits::Key(const MinifilterItem& item) { return item.filter.name; }

void KernelSelfTest(std::wstring& report) {
    ULONGLONG start = GetTickCount64();
    std::vector<sys::KernelModule> modules;
    const Status moduleStatus = sys::QueryKernelModules(modules);
    // A misread entry layout fills the list with nameless, sizeless rows, so check what came back:
    // every module needs a name inside a reported path and a page-aligned size, ntoskrnl.exe is always
    // loaded, and an administrator gets every base address.
    unsigned named = 0;
    unsigned sized = 0;
    unsigned withBase = 0;
    bool kernel = false;
    for (const auto& module : modules) {
        named += !module.name.empty() && module.ntPath.size() > module.name.size() && module.path.size() >= module.name.size();
        sized += module.size != 0 && (module.size & 0xFFF) == 0;
        withBase += module.base != 0;
        kernel = kernel || IEquals(module.name, L"ntoskrnl.exe");
    }
    const bool modulesOk = moduleStatus.Ok() && !modules.empty() && named == modules.size() && sized == modules.size() && kernel &&
                           (!sys::IsElevated() || withBase == modules.size());
    report += Format(L"[kernel modules] status=%ls count=%u named=%u sized=%u withBase=%u ntoskrnl=%d entrySize=0x%X %ls time=%ums\n",
                     moduleStatus.Hex().c_str(), static_cast<unsigned>(modules.size()), named, sized, withBase, kernel ? 1 : 0,
                     static_cast<unsigned>(sys::KernelModuleEntrySize()), modulesOk ? L"OK" : L"FAILED",
                     static_cast<unsigned>(GetTickCount64() - start));
    unsigned shown = 0;
    for (const auto& module : modules) {
        if (shown++ >= 6) {
            break;
        }
        report += Format(L"  %ls  base=%ls size=%ls  %ls\n", module.name.c_str(), FormatPtr(module.base).c_str(),
                         FormatSize(module.size).c_str(), module.path.c_str());
    }

    std::vector<sys::ObjectTypeCount> counts;
    const Status countStatus = sys::QueryObjectTypeCounts(counts);
    report += Format(L"[object types] status=%ls count=%u\n", countStatus.Hex().c_str(), static_cast<unsigned>(counts.size()));
    for (const auto& count : counts) {
        report += Format(L"  %-16ls objects=%lu handles=%lu\n", count.typeName.c_str(), count.objects, count.handles);
    }

    std::vector<sys::DriverObject> objects;
    const Status objectStatus = sys::QueryDriverObjects(objects);
    report += Format(L"[driver objects] status=%ls count=%u\n", objectStatus.Hex().c_str(), static_cast<unsigned>(objects.size()));
    for (const auto& object : objects) {
        report += Format(L"  %ls\\%ls\n", object.directory.c_str(), object.name.c_str());
    }

    std::vector<sys::Minifilter> filters;
    const Status filterStatus = sys::QueryMinifilters(filters);
    report += Format(L"[minifilters] status=%ls count=%u\n", filterStatus.Hex().c_str(), static_cast<unsigned>(filters.size()));
    for (const auto& filter : filters) {
        report += Format(L"  %ls frame=%u instances=%u\n", filter.name.c_str(), filter.frameId,
                         static_cast<unsigned>(filter.instances.size()));
        for (const auto& instance : filter.instances) {
            report += Format(L"      %ls  %ls  altitude=%ls\n", instance.volume.c_str(), instance.name.c_str(), instance.altitude.c_str());
        }
    }
}

}  // namespace wh::views
