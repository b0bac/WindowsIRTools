#include "pch.h"
#include "sys/network.h"

#include <cstddef>
#include <iphlpapi.h>
#include <type_traits>
#include <windns.h>

#include "base/log.h"
#include "base/string_util.h"
#include "sys/command.h"
#include "sys/path_util.h"

namespace wh::sys {

namespace {

// MIB ports are in network byte order inside a DWORD.
uint16_t NetworkPort(DWORD port) {
    return static_cast<uint16_t>(((port & 0xFF) << 8) | ((port >> 8) & 0xFF));
}

std::wstring Ipv4Text(uint32_t address) {
    return Format(L"%u.%u.%u.%u", address & 0xFF, (address >> 8) & 0xFF, (address >> 16) & 0xFF, (address >> 24) & 0xFF);
}

void ToLowerInPlace(std::wstring& text) {
    for (wchar_t& c : text) {
        if (c >= L'A' && c <= L'F') {
            c += L'a' - L'A';
        }
    }
}

bool IsV4Mapped(const UCHAR (&bytes)[16]) {
    for (int i = 0; i < 10; ++i) {
        if (bytes[i] != 0) {
            return false;
        }
    }
    return bytes[10] == 0xFF && bytes[11] == 0xFF;
}

// RFC 5952 text form of an IPv6 address; IPv4-mapped addresses become a dotted quad.
std::wstring Ipv6Text(const UCHAR (&bytes)[16], uint32_t scopeId) {
    if (IsV4Mapped(bytes)) {
        return Ipv4Text(bytes[12] | (bytes[13] << 8) | (bytes[14] << 16) | (static_cast<uint32_t>(bytes[15]) << 24));
    }
    uint16_t groups[8];
    for (int i = 0; i < 8; ++i) {
        groups[i] = static_cast<uint16_t>((bytes[2 * i] << 8) | bytes[2 * i + 1]);
    }
    // The longest run of zero groups (two or more) is written as "::".
    int bestStart = -1;
    int bestLength = 1;
    for (int i = 0; i < 8;) {
        if (groups[i] != 0) {
            ++i;
            continue;
        }
        int end = i;
        while (end < 8 && groups[end] == 0) {
            ++end;
        }
        if (end - i > bestLength) {
            bestStart = i;
            bestLength = end - i;
        }
        i = end;
    }
    std::wstring text;
    for (int i = 0; i < 8;) {
        if (i == bestStart) {
            text += L"::";
            i += bestLength;
            continue;
        }
        if (i != 0 && text.back() != L':') {
            text += L':';
        }
        text += FormatHex(groups[i], 1);
        ++i;
    }
    ToLowerInPlace(text);
    if (scopeId != 0) {
        text += Format(L"%%%u", scopeId);
    }
    return text;
}

uint64_t BootFileTime() {
    FILETIME now{};
    GetSystemTimeAsFileTime(&now);
    const uint64_t fileTime = (static_cast<uint64_t>(now.dwHighDateTime) << 32) | now.dwLowDateTime;
    return fileTime - GetTickCount64() * 10000ull;
}

std::vector<uint8_t> OwnerTable(ULONG family, bool tcp, Status& status) {
    std::vector<uint8_t> buffer(64 * 1024);
    for (int attempt = 0; attempt < 8; ++attempt) {
        DWORD size = static_cast<DWORD>(buffer.size());
        const DWORD result =
            tcp ? GetExtendedTcpTable(buffer.data(), &size, FALSE, family, TCP_TABLE_OWNER_MODULE_ALL, 0)
                : GetExtendedUdpTable(buffer.data(), &size, FALSE, family, UDP_TABLE_OWNER_MODULE, 0);
        if (result == NO_ERROR) {
            status = Status::None();
            return buffer;
        }
        if (result != ERROR_INSUFFICIENT_BUFFER) {
            status = Status::FromWin32(result);
            return std::vector<uint8_t>();
        }
        buffer.resize(size + 4096);
    }
    status = Status::FromWin32(ERROR_MORE_DATA);
    return std::vector<uint8_t>();
}

// Rows follow the entry count, padded to the row alignment. All four table types carry
// the owner PID and the creation time in OwningModuleInfo[0] (Windows 8+).
template <typename Table>
void AddRows(const std::vector<uint8_t>& buffer, std::vector<Connection>& out, NetProtocol protocol, uint64_t bootFileTime) {
    using Row = std::remove_reference_t<decltype(Table::table[0])>;
    constexpr size_t first = offsetof(Table, table);
    if (buffer.size() < first) {
        return;
    }
    const uint32_t count = *reinterpret_cast<const DWORD*>(buffer.data());
    if (count > (buffer.size() - first) / sizeof(Row)) {
        return;
    }
    const auto* rows = reinterpret_cast<const Row*>(buffer.data() + first);
    for (uint32_t i = 0; i < count; ++i) {
        const Row& row = rows[i];
        Connection connection;
        connection.protocol = protocol;
        connection.localPort = NetworkPort(row.dwLocalPort);
        connection.processId = row.dwOwningPid;
        if (row.OwningModuleInfo[0] != 0 && bootFileTime > row.OwningModuleInfo[0] * 10000ull) {
            connection.createTime = bootFileTime - row.OwningModuleInfo[0] * 10000ull;
        }
        if constexpr (std::is_same_v<Row, MIB_TCP6ROW_OWNER_MODULE>) {
            connection.localAddress = Ipv6Text(row.ucLocalAddr, row.dwLocalScopeId);
            connection.remoteAddress = Ipv6Text(row.ucRemoteAddr, row.dwRemoteScopeId);
            connection.remotePort = NetworkPort(row.dwRemotePort);
            connection.state = row.dwState;
        } else if constexpr (std::is_same_v<Row, MIB_UDP6ROW_OWNER_MODULE>) {
            connection.localAddress = Ipv6Text(row.ucLocalAddr, row.dwLocalScopeId);
        } else if constexpr (std::is_same_v<Row, MIB_TCPROW_OWNER_MODULE>) {
            connection.localAddress = Ipv4Text(row.dwLocalAddr);
            connection.remoteAddress = Ipv4Text(row.dwRemoteAddr);
            connection.remotePort = NetworkPort(row.dwRemotePort);
            connection.state = row.dwState;
        } else {
            connection.localAddress = Ipv4Text(row.dwLocalAddr);
        }
        out.push_back(std::move(connection));
    }
}

// ---- DNS ------------------------------------------------------------------

// DnsGetCacheDataTable and its entry layout are missing from the SDK headers.
struct WhDnsCacheEntry {
    WhDnsCacheEntry* pNext;
    PWSTR pszName;
    unsigned short wType;
    unsigned short wDataLength;
    unsigned long dwFlags;
};
using DnsGetCacheDataTableFn = DNS_STATUS(WINAPI*)(WhDnsCacheEntry**);

DnsGetCacheDataTableFn DnsCacheTableApi() {
    static const DnsGetCacheDataTableFn api = reinterpret_cast<DnsGetCacheDataTableFn>(
        GetProcAddress(GetModuleHandleW(L"dnsapi.dll"), "DnsGetCacheDataTable"));
    return api;
}


std::wstring NameHost(PCWSTR name) { return name != nullptr ? name : std::wstring(); }

std::wstring RecordText(const DNS_RECORD& record) {
    switch (record.wType) {
    case DNS_TYPE_A: return Ipv4Text(record.Data.A.IpAddress);
    case DNS_TYPE_AAAA: return Ipv6Text(record.Data.AAAA.Ip6Address.IP6Byte, 0);
    case DNS_TYPE_CNAME:
    case DNS_TYPE_PTR:
    case DNS_TYPE_NS:
    case DNS_TYPE_MB:
    case DNS_TYPE_MD:
    case DNS_TYPE_MF:
    case DNS_TYPE_MG:
    case DNS_TYPE_MR:
    case DNS_TYPE_DNAME: return NameHost(record.Data.CNAME.pNameHost);
    case DNS_TYPE_MX: return NameHost(record.Data.MX.pNameExchange);
    case DNS_TYPE_SRV:
        return record.Data.SRV.pNameTarget != nullptr
                   ? Format(L"%ls (优先级 %u, 权重 %u, 端口 %u)", record.Data.SRV.pNameTarget, record.Data.SRV.wPriority,
                            record.Data.SRV.wWeight, record.Data.SRV.wPort)
                   : std::wstring();
    case DNS_TYPE_TEXT: {
        std::wstring text;
        for (DWORD i = 0; i < record.Data.TXT.dwStringCount && i < 8; ++i) {
            const PWSTR s = record.Data.TXT.pStringArray[i];
            if (s == nullptr) {
                continue;
            }
            if (!text.empty()) {
                text += L' ';
            }
            text += s;
        }
        return text;
    }
    case DNS_TYPE_SOA: return NameHost(record.Data.SOA.pNamePrimaryServer);
    default: break;
    }
    return Format(L"(%u 字节)", record.wDataLength);
}

// Reads the cache through DnsGetCacheDataTable. False when the resolver refuses: without
// elevation, or - since Windows 11 24H2 - for every caller except ipconfig.exe and the DNS
// client CIM provider (the function then simply returns FALSE).
bool ReadDnsCacheTable(std::vector<DnsEntry>& out) {
    WhDnsCacheEntry* first = nullptr;
    const DnsGetCacheDataTableFn getTable = DnsCacheTableApi();
    if (getTable == nullptr || getTable(&first) == 0) {
        return false;
    }
    // The nodes and their names come from the resolver's RPC stub, one process-heap block each.
    const WhDnsCacheEntry* current = first;
    while (current != nullptr) {
        const WhDnsCacheEntry* next = current->pNext;
        DnsEntry item;
        item.name = current->pszName != nullptr ? current->pszName : L"";
        item.type = current->wType;
        item.flags = current->dwFlags;
        if (current->pszName != nullptr) {
            DnsFree(const_cast<PWSTR>(current->pszName), DnsFreeFlat);
        }
        DnsFree(const_cast<WhDnsCacheEntry*>(current), DnsFreeFlat);
        out.push_back(std::move(item));
        current = next;
    }
    return true;
}

constexpr ULONGLONG kDnsExportLifetimeMs = 10000;

struct DnsExportCache {
    std::mutex mutex;
    std::vector<DnsEntry> items;
    ULONGLONG tick = 0;
    bool valid = false;
};

// An elevated caller lets the system's own tool export the cache and parses its output.
Status ReadDnsCacheFromSystemTool(std::vector<DnsEntry>& out, std::wstring* method) {
    static DnsExportCache cache;
    std::lock_guard<std::mutex> lock(cache.mutex);
    const ULONGLONG now = GetTickCount64();
    if (cache.valid && now - cache.tick < kDnsExportLifetimeMs) {
        out = cache.items;
        if (method != nullptr) {
            *method = L"ipconfig /displaydns";
        }
        return Status::None();
    }
    std::string raw;
    DWORD exitCode = static_cast<DWORD>(-1);
    const Status status = RunAndCapture(paths::SystemDirectory() + L"\\ipconfig.exe", L"/displaydns", raw, 20000, &exitCode);
    if (status.Failed()) {
        return status;
    }
    if (exitCode != 0) {
        // "The requested operation requires elevation." - the export needs an elevated token.
        return Status::FromWin32(ERROR_ACCESS_DENIED);
    }
    // Without a console the tool writes in the OEM code page.
    const int size = static_cast<int>((std::min)(raw.size(), static_cast<size_t>(16 * 1024 * 1024)));
    const int wideLength = MultiByteToWideChar(GetOEMCP(), 0, raw.data(), size, nullptr, 0);
    std::wstring text(wideLength, L'\0');
    if (wideLength > 0) {
        MultiByteToWideChar(GetOEMCP(), 0, raw.data(), size, text.data(), wideLength);
    }
    out = ParseDnsDisplayOutput(text);
    cache.items = out;
    cache.tick = now;
    cache.valid = true;
    if (method != nullptr) {
        *method = L"ipconfig /displaydns";
    }
    return Status::None();
}

// "label . . . . : value": the first colon followed by a blank or the end of the line
// separates the two, so IPv6 data behind the label stays intact.
bool LabelValue(const std::wstring& line, std::wstring& value) {
    for (size_t i = 0; i < line.size(); ++i) {
        if (line[i] == L':' && (i + 1 == line.size() || line[i + 1] == L' ')) {
            value = Trim(std::wstring_view(line).substr(i + 1));
            return true;
        }
    }
    return false;
}

// The section is printed in the UI language of the machine.
std::wstring DnsSectionName(const std::wstring& localized) {
    static const std::pair<const wchar_t*, const wchar_t*> kSections[] = {
        {L"answer", L"应答"},       {L"答案", L"应答"},
        {L"additional", L"附加"},   {L"额外", L"附加"},
        {L"authority", L"授权"},    {L"授权机构", L"授权"},
        {L"颁发机构", L"授权"},
    };
    for (const auto& section : kSections) {
        if (IEquals(localized, section.first)) {
            return section.second;
        }
    }
    return localized;
}

void AppendDnsPiece(std::wstring& data, const std::wstring& piece) {
    std::wstring text = Trim(piece);
    if (text.size() >= 2 && text.front() == L'"' && text.back() == L'"') {
        text = text.substr(1, text.size() - 2);
    }
    if (text.empty()) {
        return;
    }
    if (!data.empty()) {
        data += L' ';
    }
    data += text;
}

}  // namespace

const wchar_t* ProtocolName(NetProtocol protocol) {
    switch (protocol) {
    case NetProtocol::Tcp4: return L"TCP";
    case NetProtocol::Tcp6: return L"TCPv6";
    case NetProtocol::Udp4: return L"UDP";
    case NetProtocol::Udp6: return L"UDPv6";
    default: return L"";
    }
}

const wchar_t* TcpStateName(uint32_t state) {
    switch (state) {
    case MIB_TCP_STATE_LISTEN: return L"监听";
    case MIB_TCP_STATE_ESTAB: return L"已建立";
    case MIB_TCP_STATE_SYN_SENT: return L"SYN 已发送";
    case MIB_TCP_STATE_SYN_RCVD: return L"SYN 已接收";
    case MIB_TCP_STATE_CLOSED: return L"已关闭";
    case MIB_TCP_STATE_FIN_WAIT1: return L"FIN 等待 1";
    case MIB_TCP_STATE_FIN_WAIT2: return L"FIN 等待 2";
    case MIB_TCP_STATE_CLOSE_WAIT: return L"关闭等待";
    case MIB_TCP_STATE_CLOSING: return L"关闭中";
    case MIB_TCP_STATE_LAST_ACK: return L"最后确认";
    case MIB_TCP_STATE_TIME_WAIT: return L"TIME_WAIT";
    case MIB_TCP_STATE_DELETE_TCB: return L"删除 TCB";
    default: return L"未知";
    }
}

std::wstring FormatSocketAddress(const sockaddr* address) {
    if (address == nullptr) {
        return std::wstring();
    }
    if (address->sa_family == AF_INET) {
        return Ipv4Text(reinterpret_cast<const sockaddr_in*>(address)->sin_addr.S_un.S_addr);
    }
    if (address->sa_family == AF_INET6) {
        const auto* v6 = reinterpret_cast<const sockaddr_in6*>(address);
        return Ipv6Text(v6->sin6_addr.u.Byte, v6->sin6_scope_id);
    }
    return std::wstring();
}

Status QueryConnections(std::vector<Connection>& out) {
    out.clear();
    const uint64_t bootFileTime = BootFileTime();
    Status result;
    const auto run = [&out, &result, bootFileTime](bool tcp, ULONG family, NetProtocol protocol) {
        Status status;
        std::vector<uint8_t> table = OwnerTable(family, tcp, status);
        if (status.Failed()) {
            Log(L"network: %ls table (%u) failed: %ls", tcp ? L"TCP" : L"UDP", family, status.Hex().c_str());
            if (result.Ok()) {
                result = status;
            }
            return;
        }
        if (tcp && family == AF_INET) {
            AddRows<MIB_TCPTABLE_OWNER_MODULE>(table, out, protocol, bootFileTime);
        } else if (tcp) {
            AddRows<MIB_TCP6TABLE_OWNER_MODULE>(table, out, protocol, bootFileTime);
        } else if (family == AF_INET) {
            AddRows<MIB_UDPTABLE_OWNER_MODULE>(table, out, protocol, bootFileTime);
        } else {
            AddRows<MIB_UDP6TABLE_OWNER_MODULE>(table, out, protocol, bootFileTime);
        }
    };
    run(true, AF_INET, NetProtocol::Tcp4);
    run(true, AF_INET6, NetProtocol::Tcp6);
    run(false, AF_INET, NetProtocol::Udp4);
    run(false, AF_INET6, NetProtocol::Udp6);
    return result;
}

Status QueryDnsCache(std::vector<DnsEntry>& out, bool allowSystemTool, std::wstring* method) {
    out.clear();
    if (method != nullptr) {
        method->clear();
    }
    if (!ReadDnsCacheTable(out)) {
        // No elevation, or a Windows build that answers only its own tools.
        return allowSystemTool ? ReadDnsCacheFromSystemTool(out, method) : Status::FromWin32(ERROR_ACCESS_DENIED);
    }
    // DNS_QUERY_CACHE_ONLY reads the resolver cache; nothing is sent on the wire.
    for (auto& item : out) {
        if (item.name.empty()) {
            continue;
        }
        const WORD type = item.type != 0 ? item.type : static_cast<WORD>(DNS_TYPE_ALL);
        PDNS_RECORD records = nullptr;
        if (DnsQuery_W(item.name.c_str(), type, DNS_QUERY_CACHE_ONLY | DNS_QUERY_NO_MULTICAST, nullptr, &records, nullptr) == 0 &&
            records != nullptr) {
            for (PDNS_RECORD record = records; record != nullptr; record = record->pNext) {
                DnsRecord data;
                data.type = record->wType;
                data.ttl = record->dwTtl;
                data.data = RecordText(*record);
                item.records.push_back(std::move(data));
            }
            DnsFree(records, DnsFreeRecordList);
        }
    }
    return Status::None();
}

std::vector<DnsEntry> ParseDnsDisplayOutput(const std::wstring& text) {
    std::vector<DnsEntry> out;
    std::unordered_map<std::wstring, size_t> positionOf;  // name + type -> index into 'out'
    std::vector<std::wstring> block;
    const auto flush = [&out, &positionOf, &block] {
        // A block is the "name / ----" header, a blank line, then one record: name, type,
        // time to live, data length, section and the record data itself. Some languages print
        // the header and its record in the same block, so the record may start at 0 or 2.
        for (size_t start = 0; block.size() >= start + 5 && start < 5; ++start) {
            std::wstring name;
            std::wstring typeText;
            std::wstring ttlText;
            std::wstring lengthText;
            std::wstring section;
            uint64_t type = 0;
            uint64_t ttl = 0;
            uint64_t length = 0;
            if (!(LabelValue(block[start], name) && LabelValue(block[start + 1], typeText) &&
                  LabelValue(block[start + 2], ttlText) && LabelValue(block[start + 3], lengthText) &&
                  LabelValue(block[start + 4], section) && ParseUint(typeText, type) && ParseUint(ttlText, ttl) &&
                  ParseUint(lengthText, length) && !name.empty() && type > 0 && type <= 0xFFFF)) {
                continue;
            }
            DnsRecord record;
            record.type = static_cast<uint16_t>(type);
            record.ttl = static_cast<uint32_t>((std::min)(ttl, static_cast<uint64_t>(0xFFFFFFFFu)));
            record.dataLength = static_cast<uint32_t>((std::min)(length, static_cast<uint64_t>(0xFFFFFFFFu)));
            record.section = DnsSectionName(section);
            std::wstring data;
            std::wstring target;
            for (size_t i = start + 5; i < block.size(); ++i) {
                const std::wstring& line = block[i];
                std::wstring value;
                if (LabelValue(line, value)) {
                    if (!value.empty()) {
                        target = value;
                        AppendDnsPiece(data, value);
                    }
                    continue;
                }
                // Continuation lines: quoted text, the "[Priority] [Weight] [Port]" caption
                // of SRV records, or the three numbers below it.
                if (line.empty() || line[0] == L'[') {
                    continue;
                }
                if (record.type == DNS_TYPE_SRV) {
                    const std::vector<std::wstring> numbers = Split(line, L' ');
                    uint64_t priority = 0;
                    uint64_t weight = 0;
                    uint64_t port = 0;
                    if (numbers.size() == 3 && ParseUint(numbers[0], priority) && ParseUint(numbers[1], weight) &&
                        ParseUint(numbers[2], port)) {
                        data = Format(L"%ls (优先级 %llu, 权重 %llu, 端口 %llu)", target.c_str(),
                                      static_cast<unsigned long long>(priority), static_cast<unsigned long long>(weight),
                                      static_cast<unsigned long long>(port));
                        continue;
                    }
                }
                AppendDnsPiece(data, line);
            }
            record.data = data.empty() && record.dataLength != 0 ? Format(L"(%u 字节)", record.dataLength) : data;
            const std::wstring key = name + L'\0' + std::to_wstring(record.type);
            const auto found = positionOf.find(key);
            if (found == positionOf.end()) {
                DnsEntry entry;
                entry.name = name;
                entry.type = record.type;
                entry.records.push_back(std::move(record));
                positionOf.emplace(key, out.size());
                out.push_back(std::move(entry));
            } else {
                out[found->second].records.push_back(std::move(record));
            }
            break;
        }
        block.clear();
    };
    size_t position = 0;
    for (;;) {
        const size_t end = text.find(L'\n', position);
        std::wstring_view line(text.data() + position, (end == std::wstring::npos ? text.size() : end) - position);
        if (!line.empty() && line.back() == L'\r') {
            line.remove_suffix(1);
        }
        const std::wstring trimmed = Trim(line);
        if (trimmed.empty()) {
            flush();
        } else {
            block.push_back(trimmed);
        }
        if (end == std::wstring::npos) {
            break;
        }
        position = end + 1;
    }
    flush();
    return out;
}

std::wstring DnsTypeName(uint16_t type) {
    switch (type) {
    case DNS_TYPE_A: return L"A";
    case DNS_TYPE_AAAA: return L"AAAA";
    case DNS_TYPE_CNAME: return L"CNAME";
    case DNS_TYPE_PTR: return L"PTR";
    case DNS_TYPE_NS: return L"NS";
    case DNS_TYPE_MX: return L"MX";
    case DNS_TYPE_SRV: return L"SRV";
    case DNS_TYPE_TEXT: return L"TXT";
    case DNS_TYPE_SOA: return L"SOA";
    case DNS_TYPE_WKS: return L"WKS";
    case DNS_TYPE_HINFO: return L"HINFO";
    case DNS_TYPE_MINFO: return L"MINFO";
    case DNS_TYPE_RP: return L"RP";
    case DNS_TYPE_AFSDB: return L"AFSDB";
    case DNS_TYPE_SIG: return L"SIG";
    case DNS_TYPE_KEY: return L"KEY";
    case DNS_TYPE_LOC: return L"LOC";
    case DNS_TYPE_NAPTR: return L"NAPTR";
    case DNS_TYPE_KX: return L"KX";
    case DNS_TYPE_CERT: return L"CERT";
    case DNS_TYPE_A6: return L"A6";
    case DNS_TYPE_DNAME: return L"DNAME";
    case DNS_TYPE_OPT: return L"OPT";
    case DNS_TYPE_DS: return L"DS";
    case DNS_TYPE_RRSIG: return L"RRSIG";
    case DNS_TYPE_NSEC: return L"NSEC";
    case DNS_TYPE_DNSKEY: return L"DNSKEY";
    case DNS_TYPE_DHCID: return L"DHCID";
    case DNS_TYPE_NSEC3: return L"NSEC3";
    case DNS_TYPE_NSEC3PARAM: return L"NSEC3PARAM";
    case DNS_TYPE_TLSA: return L"TLSA";
    case DNS_TYPE_ALL: return L"ALL";
    case 0: return L"";
    default: break;
    }
    return L"TYPE" + std::to_wstring(type);
}

}  // namespace wh::sys
