#include "pch.h"
#include <initguid.h>
#include <wincodec.h>

#include "ui/util.h"

#include "base/string_util.h"

namespace wh::ui {

bool CopyTextToClipboard(HWND owner, const std::wstring& text) {
    const size_t bytes = (text.size() + 1) * sizeof(wchar_t);
    HGLOBAL memory = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (memory == nullptr) {
        return false;
    }
    void* data = GlobalLock(memory);
    if (data == nullptr) {
        GlobalFree(memory);
        return false;
    }
    memcpy(data, text.c_str(), bytes);
    GlobalUnlock(memory);

    if (!OpenClipboard(owner)) {
        GlobalFree(memory);
        return false;
    }
    const bool ok = EmptyClipboard() && SetClipboardData(CF_UNICODETEXT, memory) != nullptr;
    CloseClipboard();
    if (!ok) {
        GlobalFree(memory);
    }
    return ok;
}

bool SaveWindowImagePng(HWND window, const std::wstring& path) {
    RECT rect;
    if (!GetWindowRect(window, &rect)) {
        return false;
    }
    const int width = rect.right - rect.left;
    const int height = rect.bottom - rect.top;
    if (width <= 0 || height <= 0) {
        return false;
    }

    BITMAPINFO info;
    ZeroMemory(&info, sizeof(info));
    info.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    info.bmiHeader.biWidth = width;
    info.bmiHeader.biHeight = -height;  // top-down, which is what WIC expects
    info.bmiHeader.biPlanes = 1;
    info.bmiHeader.biBitCount = 32;
    info.bmiHeader.biCompression = BI_RGB;

    HDC screen = GetDC(nullptr);
    HDC memory = CreateCompatibleDC(screen);
    void* bits = nullptr;
    HBITMAP bitmap = CreateDIBSection(memory, &info, DIB_RGB_COLORS, &bits, nullptr, 0);
    bool captured = false;
    if (bitmap != nullptr && bits != nullptr) {
        HGDIOBJ old = SelectObject(memory, bitmap);
        // PW_RENDERFULLCONTENT renders DirectComposition-backed content on Windows 8.1+; ignored earlier.
        // Taken from another thread than the window's own, the picture is what the window manager
        // composed by then: a window shown a moment ago comes back with parts missing.
        if (!PrintWindow(window, memory, 0x00000002)) {
            BitBlt(memory, 0, 0, width, height, screen, rect.left, rect.top, SRCCOPY | CAPTUREBLT);
        }
        GdiFlush();
        captured = true;
        SelectObject(memory, old);
    }

    bool ok = false;
    if (captured) {
        IWICImagingFactory* factory = nullptr;
        IWICStream* stream = nullptr;
        IWICBitmapEncoder* encoder = nullptr;
        IWICBitmapFrameEncode* frame = nullptr;
        IPropertyBag2* properties = nullptr;
        WICPixelFormatGUID format = GUID_WICPixelFormat32bppBGRA;
        if (SUCCEEDED(CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER, IID_IWICImagingFactory,
                                       reinterpret_cast<void**>(&factory))) &&
            SUCCEEDED(factory->CreateStream(&stream)) && SUCCEEDED(stream->InitializeFromFilename(path.c_str(), GENERIC_WRITE)) &&
            SUCCEEDED(factory->CreateEncoder(GUID_ContainerFormatPng, nullptr, &encoder)) &&
            SUCCEEDED(encoder->Initialize(stream, WICBitmapEncoderNoCache)) &&
            SUCCEEDED(encoder->CreateNewFrame(&frame, &properties)) && SUCCEEDED(frame->Initialize(properties)) &&
            SUCCEEDED(frame->SetSize(static_cast<UINT>(width), static_cast<UINT>(height))) &&
            SUCCEEDED(frame->SetPixelFormat(&format)) &&
            SUCCEEDED(frame->WritePixels(static_cast<UINT>(height), static_cast<UINT>(width) * 4,
                                         static_cast<UINT>(width) * static_cast<UINT>(height) * 4,
                                         static_cast<BYTE*>(bits)))) {
            ok = SUCCEEDED(frame->Commit()) && SUCCEEDED(encoder->Commit());
        }
        if (properties != nullptr) properties->Release();
        if (frame != nullptr) frame->Release();
        if (encoder != nullptr) encoder->Release();
        if (stream != nullptr) stream->Release();
        if (factory != nullptr) factory->Release();
    }

    if (bitmap != nullptr) {
        DeleteObject(bitmap);
    }
    DeleteDC(memory);
    ReleaseDC(nullptr, screen);
    return ok;
}

std::wstring SaveFileDialog(HWND owner, const wchar_t* filter, const wchar_t* defaultExtension,
                            const std::wstring& suggestedName) {
    wchar_t file[MAX_PATH * 2];
    wcsncpy_s(file, suggestedName.c_str(), _TRUNCATE);
    OPENFILENAMEW dialog;
    ZeroMemory(&dialog, sizeof(dialog));
    dialog.lStructSize = sizeof(dialog);
    dialog.hwndOwner = owner;
    dialog.lpstrFilter = filter;
    dialog.lpstrDefExt = defaultExtension;
    dialog.lpstrFile = file;
    dialog.nMaxFile = _countof(file);
    dialog.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_EXPLORER;
    return GetSaveFileNameW(&dialog) ? std::wstring(file) : std::wstring();
}

std::vector<std::wstring> OpenFileDialogs(HWND owner, const wchar_t* filter, const std::wstring& initialDirectory) {
    std::vector<wchar_t> buffer(32768, L'\0');
    OPENFILENAMEW dialog;
    ZeroMemory(&dialog, sizeof(dialog));
    dialog.lStructSize = sizeof(dialog);
    dialog.hwndOwner = owner;
    dialog.lpstrFilter = filter;
    dialog.lpstrFile = buffer.data();
    dialog.nMaxFile = static_cast<DWORD>(buffer.size());
    if (!initialDirectory.empty()) {
        dialog.lpstrInitialDir = initialDirectory.c_str();
    }
    dialog.Flags = OFN_ALLOWMULTISELECT | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_EXPLORER;
    std::vector<std::wstring> out;
    if (!GetOpenFileNameW(&dialog)) {
        return out;
    }
    const wchar_t* p = buffer.data();
    const std::wstring first = p;
    p += first.size() + 1;
    if (*p == L'\0') {
        out.push_back(first);
        return out;
    }
    std::wstring dir = first;
    if (!dir.empty() && dir.back() != L'\\') {
        dir.push_back(L'\\');
    }
    while (*p != L'\0') {
        const std::wstring name = p;
        out.push_back(dir + name);
        p += name.size() + 1;
    }
    return out;
}

bool WriteUtf8File(const std::wstring& path, const std::wstring& text) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return false;
    }
    const std::string utf8 = WideToUtf8(text);
    DWORD written = 0;
    bool ok = WriteFile(file, "\xEF\xBB\xBF", 3, &written, nullptr) != FALSE;
    ok = (WriteFile(file, utf8.data(), static_cast<DWORD>(utf8.size()), &written, nullptr) != FALSE) && ok;
    CloseHandle(file);
    return ok;
}

bool WriteUtf16File(const std::wstring& path, const std::wstring& text) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return false;
    }
    DWORD written = 0;
    const bool bom = WriteFile(file, "\xFF\xFE", 2, &written, nullptr) != FALSE;
    const bool body = WriteFile(file, text.data(), static_cast<DWORD>(text.size() * sizeof(wchar_t)), &written, nullptr) != FALSE;
    CloseHandle(file);
    return bom && body;
}

}  // namespace wh::ui
