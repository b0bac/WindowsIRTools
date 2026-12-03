#include "pch.h"
#include "ui/context_menu.h"

#include "app.h"
#include "resource.h"
#include "ui/util.h"
#include "views/views.h"

namespace wh::ui {

namespace {
constexpr int kCmdCopyBase = ID_CONTEXT_FIRST + 950;  // up to 40 copy entries
constexpr int kCmdOpenLocation = ID_CONTEXT_FIRST + 991;
constexpr int kCmdFileProperties = ID_CONTEXT_FIRST + 992;
constexpr int kCmdSendToFileTools = ID_CONTEXT_FIRST + 993;
constexpr int kCmdOpenRegKey = ID_CONTEXT_FIRST + 994;
}  // namespace

void ContextMenu::Add(int command, const wchar_t* text) {
    AppendMenuW(menu_, MF_STRING, static_cast<UINT_PTR>(command), text);
}

void ContextMenu::Add(int command, const std::wstring& text) {
    Add(command, text.c_str());
}

void ContextMenu::AddDisabled(const wchar_t* text) {
    AppendMenuW(menu_, MF_STRING | MF_GRAYED, 0, text);
}

void ContextMenu::Separator() {
    AppendMenuW(menu_, MF_SEPARATOR, 0, nullptr);
}

void ContextMenu::AddCopy(const wchar_t* label, const std::wstring& text) {
    if (copies_.size() >= 40) {
        return;
    }
    const std::wstring title = std::wstring(L"复制") + label + (text.empty() ? L"（空）" : L"");
    const UINT_PTR command = text.empty() ? 0 : static_cast<UINT_PTR>(kCmdCopyBase + copies_.size());
    AppendMenuW(menu_, MF_STRING | (text.empty() ? MF_GRAYED : 0), command, title.c_str());
    copies_.push_back(text);
}

void ContextMenu::AddOpenLocation(const std::wstring& path, bool isDirectory) {
    const std::wstring expanded = path;
    const std::wstring title = std::wstring(isDirectory ? L"打开文件夹：" : L"打开文件位置：") + expanded;
    const bool available = !expanded.empty() && GetFileAttributesW(expanded.c_str()) != INVALID_FILE_ATTRIBUTES;
    AppendMenuW(menu_, MF_STRING | (available ? 0 : MF_GRAYED), available ? static_cast<UINT_PTR>(kCmdOpenLocation) : 0,
                title.c_str());
    location_ = expanded;
    hasLocation_ = available;
    locationIsDirectory_ = isDirectory;
}

void ContextMenu::AddFileProperties(const std::wstring& path) {
    const std::wstring title = std::wstring(L"文件属性：") + path;
    const bool available = !path.empty() && GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES;
    AppendMenuW(menu_, MF_STRING | (available ? 0 : MF_GRAYED), available ? static_cast<UINT_PTR>(kCmdFileProperties) : 0,
                title.c_str());
    properties_ = path;
    if (available && App::Get().main() != nullptr && App::Get().main()->ActiveNode() != views::NodeId::FileTools) {
        AppendMenuW(menu_, MF_STRING, static_cast<UINT_PTR>(kCmdSendToFileTools),
                    L"在文件工具中分析 / 查占用 / 强制删除");
    }
}

void ContextMenu::AddOpenRegistryKey(const std::wstring& regPath) {
    if (regPath.empty()) {
        return;
    }
    AppendMenuW(menu_, MF_STRING, static_cast<UINT_PTR>(kCmdOpenRegKey), L"在注册表编辑器中定位");
    regPath_ = regPath;
}

bool ContextMenu::Handle(int command, HWND owner) const {
    if (command >= kCmdCopyBase && command < kCmdCopyBase + static_cast<int>(copies_.size())) {
        CopyTextToClipboard(owner, copies_[static_cast<size_t>(command - kCmdCopyBase)]);
        return true;
    }
    if (command == kCmdOpenLocation && hasLocation_) {
        App::OpenInExplorer(location_);
        return true;
    }
    if (command == kCmdFileProperties && !properties_.empty()) {
        App::ShowFileProperties(owner, properties_);
        return true;
    }
    if (command == kCmdSendToFileTools && !properties_.empty() && App::Get().main() != nullptr) {
        App::Get().main()->NavigateTo(views::NodeId::FileTools, properties_);
        return true;
    }
    if (command == kCmdOpenRegKey && !regPath_.empty() && App::Get().main() != nullptr) {
        App::Get().main()->NavigateTo(views::NodeId::Registry, regPath_);
        return true;
    }
    return false;
}

}  // namespace wh::ui
