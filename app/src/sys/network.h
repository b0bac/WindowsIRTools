#pragma once
#include <cstdint>
#include <string>
#include <vector>

#include "base/error.h"

namespace wh::sys {

// ---- Network connections -------------------------------------------------

enum class NetProtocol : uint8_t { Tcp4, Tcp6, Udp4, Udp6 };

struct Connection {
    NetProtocol protocol = NetProtocol::Tcp4;
    std::wstring localAddress;
    uint16_t localPort = 0;
    std::wstring remoteAddress;
    uint16_t remotePort = 0;
    uint32_t state = 0;         // MIB_TCP_STATE_* for TCP, 0 for UDP
    uint32_t processId = 0;
    uint64_t createTime = 0;    // FILETIME; 0 when unknown (Windows 7, UDP)
};

// Every TCP and UDP endpoint of the system together with its owning process.
Status QueryConnections(std::vector<Connection>& out);
const wchar_t* ProtocolName(NetProtocol protocol);
const wchar_t* TcpStateName(uint32_t state);
bool IsUdp(const Connection& connection) noexcept;
bool IsListening(const Connection& connection) noexcept;    // TCP port in LISTEN state
bool IsEstablished(const Connection& connection) noexcept;  // TCP connection in ESTAB state
// A socket that accepts traffic from other machines: bound to every interface or to a
// non-loopback address (TCP listeners and UDP endpoints).
bool IsPublicEndpoint(const Connection& connection);
// Text form of an IPv4 or IPv6 socket address (numeric only, never resolves names).
std::wstring FormatSocketAddress(const sockaddr* address);

// ---- DNS client cache ----------------------------------------------------

struct DnsRecord {
    uint16_t type = 0;
    uint32_t ttl = 0;
    uint32_t dataLength = 0;   // known when read through the system tool, 0 otherwise
    std::wstring data;
    std::wstring section;      // cache section of the record; empty unless read through the system tool
};

struct DnsEntry {
    std::wstring name;
    uint16_t type = 0;
    uint32_t flags = 0;         // resolver cache flags; 0 when read through the system tool
    std::vector<DnsRecord> records;
};

// Contents of the system resolver cache; no query ever leaves the machine.
//
// DnsGetCacheDataTable is read first. Windows 11 24H2 and later answer it only to
// ipconfig.exe, so 'allowSystemTool' lets an elevated caller export the cache through
// "%SystemRoot%\System32\ipconfig.exe /displaydns" instead; 'method' then names the tool.
// The export is kept for ten seconds so that switching pages does not run it again.
Status QueryDnsCache(std::vector<DnsEntry>& out, bool allowSystemTool = true, std::wstring* method = nullptr);
// Parses the text printed by "ipconfig /displaydns" (any UI language).
std::vector<DnsEntry> ParseDnsDisplayOutput(const std::wstring& text);
std::wstring DnsTypeName(uint16_t type);

// ---- Winsock catalog -----------------------------------------------------

enum class WinsockKind : uint8_t { Base, Layered, LayerProtocol, Namespace };

struct WinsockEntry {
    WinsockKind kind = WinsockKind::Base;
    std::wstring name;
    std::wstring dllPath;
    std::wstring providerId;    // "{GUID}"
    std::wstring family;        // address family
    std::wstring detail;        // socket type / protocol / namespace / chain length
    bool enabled = true;
    bool wow64 = false;         // entry of the 32-bit catalog
};

Status QueryWinsockCatalog(std::vector<WinsockEntry>& out);

// ---- Adapters ------------------------------------------------------------

struct Adapter {
    std::wstring name;
    std::wstring description;
    std::wstring type;
    std::wstring mac;
    std::wstring status;
    std::vector<std::wstring> addresses;   // IPv4 and IPv6 unicast addresses
    std::vector<std::wstring> gateways;
    std::vector<std::wstring> dnsServers;
    std::wstring dnsSuffix;
    uint32_t mtu = 0;
    uint64_t speed = 0;         // bits per second
    uint64_t bytesIn = 0;
    uint64_t bytesOut = 0;
    bool dhcp = false;
    bool up = false;
    bool virtualAdapter = false;
};

Status QueryAdapters(std::vector<Adapter>& out);

// ---- Server shares, sessions and open files ------------------------------

struct Share {
    std::wstring name;
    std::wstring path;
    std::wstring remark;
    std::wstring type;
    std::wstring permissions;
    uint32_t currentUses = 0;
    bool hidden = false;        // name ends with '$'
};

struct ShareSession {
    std::wstring computer;
    std::wstring user;
    uint32_t opens = 0;
    uint32_t secondsConnected = 0;
    uint32_t secondsIdle = 0;
};

struct SharedFile {
    uint32_t id = 0;
    std::wstring path;
    std::wstring user;
    uint32_t locks = 0;
};

Status QueryShares(std::vector<Share>& out);
Status QueryShareSessions(std::vector<ShareSession>& out);
Status QuerySharedFiles(std::vector<SharedFile>& out);

}  // namespace wh::sys
