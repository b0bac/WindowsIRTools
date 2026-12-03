#include "pch.h"
#include "sys/network.h"

#include <iphlpapi.h>
#include <lm.h>
#include <ws2spi.h>

#include "base/string_util.h"
#include "sys/indirect.h"
#include "sys/registry.h"
#include "sys/sid.h"

namespace wh::sys {

namespace {

std::wstring Join(const std::vector<std::wstring>& items) {
    std::wstring text;
    for (const auto& item : items) {
        if (item.empty()) {
            continue;
        }
        if (!text.empty()) {
            text += L", ";
        }
        text += item;
    }
    return text;
}

// ---- Winsock catalog -------------------------------------------------------

std::wstring GuidText(const uint8_t* data) {
    return Format(L"{%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X}", data[3], data[2], data[1], data[0],
                  data[5], data[4], data[7], data[6], data[8], data[9], data[10], data[11], data[12], data[13], data[14],
                  data[15]);
}

const wchar_t* FamilyName(INT family) {
    switch (family) {
    case AF_INET: return L"IPv4";
    case AF_INET6: return L"IPv6";
    case 1: return L"AF_UNIX";
    case 28: return L"vSockets (AF_VSOCK)";
    case 34: return L"Hyper-V RAW (AF_HYPERV)";
    case AF_BTH: return L"Bluetooth";
    default: break;
    }
    static thread_local std::wstring text;
    text = Format(L"AF (%d)", family);
    return text.c_str();
}

const wchar_t* SocketTypeName(INT type) {
    switch (type) {
    case SOCK_STREAM: return L"流";
    case SOCK_DGRAM: return L"数据报";
    case SOCK_RAW: return L"原始";
    case SOCK_RDM: return L"RDM";
    case SOCK_SEQPACKET: return L"序列包";
    default: return L"未知";
    }
}

std::wstring NamespaceName(INT value) {
    switch (value) {
    case NS_SAP: return L"NetWare SAP";
    case NS_NDS: return L"NetWare Directory";
    case NS_TCPIP_LOCAL: return L"TCP/IP（本地主机）";
    case NS_TCPIP_HOSTS: return L"TCP/IP（HOSTS）";
    case NS_DNS: return L"DNS";
    case NS_NETBT: return L"NetBT";
    case NS_WINS: return L"WINS";
    case NS_NLA: return L"网络位置感知 (NLA)";
    case NS_BTH: return L"Bluetooth";
    case NS_NTDS: return L"NTDS（Windows 名称解析）";
    case NS_EMAIL: return L"电子邮件地址";
    case NS_PNRPCLOUD: return L"PNRP 云";
    case NS_X500: return L"X.500";
    default: break;
    }
    return Format(L"命名空间 (%d)", value);
}

void CollectProtocolCatalog(RegKey& catalog, const wchar_t* subKey, bool wow64, std::vector<WinsockEntry>& out) {
    RegKey entries;
    if (entries.Open(catalog.Get(), subKey).Failed()) {
        return;
    }
    for (const auto& name : entries.SubKeyNames()) {
        RegKey entry;
        if (entry.Open(entries.Get(), name.c_str()).Failed()) {
            continue;
        }
        const auto packed = entry.ReadBinary(L"PackedCatalogItem");
        if (!packed || packed->size() < sizeof(WSAPROTOCOL_INFOW)) {
            continue;
        }
        // The item starts with CHAR szProviderPath[MAX_PATH] followed by the WSAPROTOCOL_INFOW.
        // Should an older layout ever put the info first, the path string sits behind it.
        size_t infoOffset = 0;
        std::string path;
        const uint8_t* bytes = packed->data();
        constexpr size_t kPathBytes = MAX_PATH;
        const bool pathFirst = packed->size() > kPathBytes && bytes[1] != 0 && bytes[1] < 0x80 &&
                               (bytes[0] == '%' || (bytes[0] >= 'A' && bytes[0] <= 'Z') || (bytes[0] >= 'a' && bytes[0] <= 'z'));
        if (pathFirst) {
            infoOffset = kPathBytes;
            path.assign(reinterpret_cast<const char*>(bytes), strnlen(reinterpret_cast<const char*>(bytes), kPathBytes));
        } else if (packed->size() > sizeof(WSAPROTOCOL_INFOW)) {
            const auto* first = reinterpret_cast<const char*>(bytes + sizeof(WSAPROTOCOL_INFOW));
            path.assign(first, strnlen(first, packed->size() - sizeof(WSAPROTOCOL_INFOW)));
        }
        WSAPROTOCOL_INFOW info;
        memcpy(&info, bytes + infoOffset, sizeof(info));
        const uint32_t chain = static_cast<uint32_t>(info.ProtocolChain.ChainLen);
        WinsockEntry item;
        item.kind = chain > 1 ? WinsockKind::Layered : (chain == 1 ? WinsockKind::Base : WinsockKind::LayerProtocol);
        item.wow64 = wow64;
        const auto protocolName = entry.ReadString(L"ProtocolName");
        item.name = ResolveIndirectString(protocolName ? *protocolName : std::wstring(info.szProtocol));
        item.providerId = GuidText(reinterpret_cast<const uint8_t*>(&info.ProviderId));
        item.family = FamilyName(info.iAddressFamily);
        if (item.kind == WinsockKind::LayerProtocol) {
            item.detail = Format(L"%ls, 协议链长度 0（LSP 分层协议）", SocketTypeName(info.iSocketType));
        } else if (item.kind == WinsockKind::Layered) {
            item.detail = Format(L"%ls, 协议链长度 %u", SocketTypeName(info.iSocketType), chain);
        } else {
            item.detail = Format(L"%ls, 协议 %d", SocketTypeName(info.iSocketType), info.iProtocol);
        }
        item.dllPath = ExpandEnvironment(Utf8ToWide(path));
        out.push_back(std::move(item));
    }
}

void CollectNamespaceCatalog(RegKey& catalog, const wchar_t* subKey, bool wow64, std::vector<WinsockEntry>& out) {
    RegKey entries;
    if (entries.Open(catalog.Get(), subKey).Failed()) {
        return;
    }
    for (const auto& name : entries.SubKeyNames()) {
        RegKey entry;
        if (entry.Open(entries.Get(), name.c_str()).Failed()) {
            continue;
        }
        const auto library = entry.ReadExpandedString(L"LibraryPath");
        if (!library) {
            continue;
        }
        WinsockEntry item;
        item.kind = WinsockKind::Namespace;
        item.wow64 = wow64;
        item.dllPath = ExpandEnvironment(*library);
        const auto display = entry.ReadExpandedString(L"DisplayString");
        item.name = display ? ResolveIndirectString(*display) : *library;
        const auto id = entry.ReadBinary(L"ProviderId");
        item.providerId = id && id->size() == 16 ? GuidText(id->data()) : std::wstring();
        uint32_t space = 0;
        entry.ReadDword(L"SupportedNameSpace", space);
        item.detail = NamespaceName(static_cast<int>(space));
        uint32_t enabled = 1;
        if (entry.ReadDword(L"Enabled", enabled)) {
            item.enabled = enabled != 0;
        } else if (const auto text = entry.ReadString(L"Enabled")) {
            item.enabled = IEquals(*text, L"yes") || *text == L"1";
        }
        out.push_back(std::move(item));
    }
}

// ---- Adapters ---------------------------------------------------------------

bool IsVirtualDescription(const std::wstring& description) {
    static constexpr std::wstring_view kMarkers[] = {
        L"virtual",    L"hyper-v",  L"vmware",      L"virtualbox", L"vmnet",      L"tap-",     L"tap_",       L"openvpn",
        L"wireguard",  L"tailscale", L"zerotier",   L"vpn",        L"loopback",   L"bluetooth", L"蓝牙",      L"wsl",
        L"docker",     L"npcap",    L"npf",         L"vethernet",  L"wan miniport", L"wan 微型端口", L"kernel debug",
        L"内核调试",   L"虚拟",     L"tunnel",      L"pseudo",     L"parallels",  L"qemu",     L"xen",        L"6to4",
        L"teredo",     L"isatap",   L"iphttps",     L"miniport",   L"网桥",       L"direct",   L"dhcp server",
    };
    const std::wstring lower = ToLower(description);
    for (const auto marker : kMarkers) {
        if (IContains(lower, marker)) {
            return true;
        }
    }
    return false;
}

const wchar_t* AdapterTypeName(IFTYPE type) {
    switch (type) {
    case IF_TYPE_ETHERNET_CSMACD: return L"以太网";
    case IF_TYPE_IEEE80211: return L"Wi-Fi";
    case IF_TYPE_SOFTWARE_LOOPBACK: return L"环回";
    case IF_TYPE_TUNNEL: return L"隧道";
    case IF_TYPE_PPP: return L"PPP";
    case IF_TYPE_OTHER: return L"其他";
    case IF_TYPE_PROP_VIRTUAL: return L"专用虚拟";
    case 209: return L"网桥";   // IF_TYPE_BRIDGE
    case IF_TYPE_WWANPP:
    case IF_TYPE_WWANPP2: return L"移动宽带";
    default: break;
    }
    static thread_local std::wstring text;
    text = Format(L"IF (%u)", static_cast<uint32_t>(type));
    return text.c_str();
}

std::wstring AddressText(const SOCKET_ADDRESS& address) { return FormatSocketAddress(address.lpSockaddr); }

std::wstring MacText(const UCHAR* address, ULONG length) {
    std::wstring text;
    for (ULONG i = 0; i < length && i < MAX_ADAPTER_ADDRESS_LENGTH; ++i) {
        if (i != 0) {
            text += L'-';
        }
        text += FormatHex(address[i], 2);
    }
    return text;
}

const wchar_t* OperStatusName(IF_OPER_STATUS status) {
    switch (status) {
    case IfOperStatusUp: return L"已连接";
    case IfOperStatusDown: return L"已断开";
    case IfOperStatusTesting: return L"测试中";
    case IfOperStatusUnknown: return L"未知";
    case IfOperStatusDormant: return L"休眠";
    case IfOperStatusNotPresent: return L"不存在";
    case IfOperStatusLowerLayerDown: return L"下层断开";
    default: return L"未知";
    }
}

// ---- Shares -----------------------------------------------------------------

const wchar_t* ShareTypeName(uint32_t type) {
    switch (type & 0xFF) {
    case STYPE_DISKTREE: return L"磁盘";
    case STYPE_PRINTQ: return L"打印";
    case STYPE_DEVICE: return L"设备";
    case STYPE_IPC: return L"IPC";
    default: return L"未知";
    }
}

std::wstring RightsText(uint32_t mask) {
    if ((mask & FILE_ALL_ACCESS) == FILE_ALL_ACCESS || (mask & GENERIC_ALL) != 0) {
        return L"完全控制";
    }
    std::vector<std::wstring> rights;
    if (mask & (FILE_READ_DATA | GENERIC_READ)) rights.push_back(L"读取");
    if (mask & (FILE_WRITE_DATA | FILE_APPEND_DATA | GENERIC_WRITE)) rights.push_back(L"写入");
    if (mask & DELETE) rights.push_back(L"删除");
    if (rights.empty()) {
        return Format(L"0x%08X", mask);
    }
    return Join(rights);
}

std::wstring SecurityText(const void* securityDescriptor) {
    if (securityDescriptor == nullptr) {
        return std::wstring();
    }
    BOOL present = FALSE;
    BOOL defaulted = FALSE;
    PACL dacl = nullptr;
    if (!GetSecurityDescriptorDacl(reinterpret_cast<PSECURITY_DESCRIPTOR>(const_cast<void*>(securityDescriptor)), &present, &dacl,
                                   &defaulted) ||
        !present) {
        return L"未设置 DACL（仅管理员可访问）";
    }
    if (dacl == nullptr) {
        return L"无 DACL（所有人完全访问）";
    }
    ACL_SIZE_INFORMATION size{};
    if (!GetAclInformation(dacl, &size, sizeof(size), AclSizeInformation)) {
        return std::wstring();
    }
    std::wstring text;
    for (DWORD i = 0; i < size.AceCount && i < 16; ++i) {
        void* raw = nullptr;
        if (!GetAce(dacl, i, &raw)) {
            break;
        }
        const auto* header = static_cast<const ACE_HEADER*>(raw);
        if (header->AceType != ACCESS_ALLOWED_ACE_TYPE && header->AceType != ACCESS_DENIED_ACE_TYPE) {
            continue;
        }
        const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(raw);
        if (!text.empty()) {
            text += L"；";
        }
        text += Format(L"%ls%ls：%ls", header->AceType == ACCESS_DENIED_ACE_TYPE ? L"拒绝 " : L"",
                       AccountFromSid(&ace->SidStart).c_str(), RightsText(ace->Mask).c_str());
    }
    return text;
}

}  // namespace

bool IsUdp(const Connection& connection) noexcept {
    return connection.protocol == NetProtocol::Udp4 || connection.protocol == NetProtocol::Udp6;
}

bool IsListening(const Connection& connection) noexcept {
    return connection.state == MIB_TCP_STATE_LISTEN && !IsUdp(connection);
}

bool IsEstablished(const Connection& connection) noexcept {
    return connection.state == MIB_TCP_STATE_ESTAB && !IsUdp(connection);
}

bool IsPublicEndpoint(const Connection& connection) {
    if (!IsUdp(connection) && connection.state != MIB_TCP_STATE_LISTEN) {
        return false;
    }
    if (connection.localAddress == L"0.0.0.0" || connection.localAddress == L"::") {
        return true;
    }
    return !IStartsWith(connection.localAddress, L"127.") && !IStartsWith(connection.localAddress, L"::1");
}

Status QueryWinsockCatalog(std::vector<WinsockEntry>& out) {
    out.clear();
    RegKey catalog;
    const Status status = catalog.Open(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\WinSock2\\Parameters");
    if (status.Failed()) {
        return status;
    }
    CollectProtocolCatalog(catalog, L"Protocol_Catalog9\\Catalog_Entries64", false, out);
    CollectProtocolCatalog(catalog, L"Protocol_Catalog9\\Catalog_Entries", true, out);
    CollectNamespaceCatalog(catalog, L"NameSpace_Catalog5\\Catalog_Entries64", false, out);
    CollectNamespaceCatalog(catalog, L"NameSpace_Catalog5\\Catalog_Entries", true, out);
    return Status::None();
}

Status QueryAdapters(std::vector<Adapter>& out) {
    out.clear();
    ULONG size = 16 * 1024;
    std::vector<uint8_t> buffer(size);
    ULONG result = ERROR_BUFFER_OVERFLOW;
    for (int attempt = 0; attempt < 4; ++attempt) {
        size = static_cast<ULONG>(buffer.size());
        result = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST, nullptr,
                                      reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buffer.data()), &size);
        if (result != ERROR_BUFFER_OVERFLOW) {
            break;
        }
        buffer.resize(size + 1024);
    }
    if (result != NO_ERROR) {
        return Status::FromWin32(result);
    }
    for (auto* current = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buffer.data()); current != nullptr; current = current->Next) {
        Adapter adapter;
        adapter.name = current->FriendlyName != nullptr ? current->FriendlyName : L"";
        adapter.description = current->Description != nullptr ? current->Description : L"";
        adapter.type = AdapterTypeName(static_cast<IFTYPE>(current->IfType));
        adapter.mac = MacText(current->PhysicalAddress, current->PhysicalAddressLength);
        adapter.status = OperStatusName(static_cast<IF_OPER_STATUS>(current->OperStatus));
        adapter.mtu = current->Mtu;
        adapter.dhcp = (current->Flags & IP_ADAPTER_DHCP_ENABLED) != 0;
        adapter.up = current->OperStatus == IfOperStatusUp;
        adapter.dnsSuffix = current->DnsSuffix != nullptr ? current->DnsSuffix : L"";
        adapter.speed = current->TransmitLinkSpeed;
        for (auto* unicast = current->FirstUnicastAddress; unicast != nullptr; unicast = unicast->Next) {
            const std::wstring text = AddressText(unicast->Address);
            if (!text.empty()) {
                adapter.addresses.push_back(text);
            }
        }
        for (auto* gateway = current->FirstGatewayAddress; gateway != nullptr; gateway = gateway->Next) {
            adapter.gateways.push_back(AddressText(gateway->Address));
        }
        for (auto* dns = current->FirstDnsServerAddress; dns != nullptr; dns = dns->Next) {
            const std::wstring text = AddressText(dns->Address);
            if (!text.empty()) {
                adapter.dnsServers.push_back(text);
            }
        }
        MIB_IF_ROW2 row{};
        row.InterfaceIndex = static_cast<NET_IFINDEX>(current->IfIndex);
        if (GetIfEntry2(&row) == NO_ERROR) {
            adapter.bytesIn = row.InOctets;
            adapter.bytesOut = row.OutOctets;
            adapter.speed = row.TransmitLinkSpeed != 0 ? row.TransmitLinkSpeed : adapter.speed;
            // Software interfaces (VPN, virtual switches, tunneling) have no hardware behind them.
            adapter.virtualAdapter = row.InterfaceAndOperStatusFlags.HardwareInterface == 0;
        }
        adapter.virtualAdapter = adapter.virtualAdapter || IsVirtualDescription(adapter.description) ||
                                 current->IfType == IF_TYPE_TUNNEL || current->IfType == IF_TYPE_SOFTWARE_LOOPBACK;
        out.push_back(std::move(adapter));
    }
    return Status::None();
}

Status QueryShares(std::vector<Share>& out) {
    out.clear();
    PBYTE buffer = nullptr;
    DWORD read = 0;
    DWORD total = 0;
    NET_API_STATUS result = NetShareEnum(nullptr, 502, &buffer, MAX_PREFERRED_LENGTH, &read, &total, nullptr);
    const bool detailed = result == NERR_Success || result == ERROR_MORE_DATA;
    if (!detailed) {
        // Level 502 (security descriptors) needs administrator rights; level 1 works for everyone.
        buffer = nullptr;
        result = NetShareEnum(nullptr, 1, &buffer, MAX_PREFERRED_LENGTH, &read, &total, nullptr);
        if (result != NERR_Success && result != ERROR_MORE_DATA) {
            return Status::FromWin32(static_cast<uint32_t>(result));
        }
        const auto* shares = reinterpret_cast<const SHARE_INFO_1*>(buffer);
        for (DWORD i = 0; i < read; ++i) {
            Share share;
            share.name = shares[i].shi1_netname != nullptr ? shares[i].shi1_netname : L"";
            share.remark = shares[i].shi1_remark != nullptr ? shares[i].shi1_remark : L"";
            share.type = ShareTypeName(shares[i].shi1_type);
            share.hidden = !share.name.empty() && share.name.back() == L'$';
            out.push_back(std::move(share));
        }
    } else {
        const auto* shares = reinterpret_cast<const SHARE_INFO_502*>(buffer);
        for (DWORD i = 0; i < read; ++i) {
            Share share;
            share.name = shares[i].shi502_netname != nullptr ? shares[i].shi502_netname : L"";
            share.path = shares[i].shi502_path != nullptr ? shares[i].shi502_path : L"";
            share.remark = shares[i].shi502_remark != nullptr ? shares[i].shi502_remark : L"";
            share.type = ShareTypeName(shares[i].shi502_type);
            share.permissions = SecurityText(shares[i].shi502_security_descriptor);
            share.currentUses = shares[i].shi502_current_uses;
            share.hidden = !share.name.empty() && share.name.back() == L'$';
            out.push_back(std::move(share));
        }
    }
    if (buffer != nullptr) {
        NetApiBufferFree(buffer);
    }
    return Status::None();
}

Status QueryShareSessions(std::vector<ShareSession>& out) {
    out.clear();
    PBYTE buffer = nullptr;
    DWORD read = 0;
    DWORD total = 0;
    const NET_API_STATUS result = NetSessionEnum(nullptr, nullptr, nullptr, 10, &buffer, MAX_PREFERRED_LENGTH, &read, &total, nullptr);
    if (result != NERR_Success && result != ERROR_MORE_DATA) {
        return Status::FromWin32(static_cast<uint32_t>(result));
    }
    const auto* sessions = reinterpret_cast<const SESSION_INFO_10*>(buffer);
    for (DWORD i = 0; i < read; ++i) {
        ShareSession session;
        session.computer = sessions[i].sesi10_cname != nullptr ? sessions[i].sesi10_cname : L"";
        session.user = sessions[i].sesi10_username != nullptr ? sessions[i].sesi10_username : L"";
        session.secondsConnected = sessions[i].sesi10_time;
        session.secondsIdle = sessions[i].sesi10_idle_time;
        out.push_back(std::move(session));
    }
    if (buffer != nullptr) {
        NetApiBufferFree(buffer);
    }
    return Status::None();
}

Status QuerySharedFiles(std::vector<SharedFile>& out) {
    out.clear();
    PBYTE buffer = nullptr;
    DWORD read = 0;
    DWORD total = 0;
    const NET_API_STATUS result = NetFileEnum(nullptr, nullptr, nullptr, 3, &buffer, MAX_PREFERRED_LENGTH, &read, &total, nullptr);
    if (result != NERR_Success && result != ERROR_MORE_DATA) {
        return Status::FromWin32(static_cast<uint32_t>(result));
    }
    const auto* files = reinterpret_cast<const FILE_INFO_3*>(buffer);
    for (DWORD i = 0; i < read; ++i) {
        SharedFile file;
        file.id = files[i].fi3_id;
        file.path = files[i].fi3_pathname != nullptr ? files[i].fi3_pathname : L"";
        file.user = files[i].fi3_username != nullptr ? files[i].fi3_username : L"";
        file.locks = files[i].fi3_num_locks;
        out.push_back(std::move(file));
    }
    if (buffer != nullptr) {
        NetApiBufferFree(buffer);
    }
    return Status::None();
}

}  // namespace wh::sys
