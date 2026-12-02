// LanGuard C++ implementation.
#include "languard.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <future>
#include <iostream>
#include <mutex>
#include <sstream>
#include <thread>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "iphlpapi.lib")
#include <iphlpapi.h>
#include <icmpapi.h>
#endif

namespace languard {

// ---------------------------------------------------------------- utilities

static std::string run_capture(const std::string& cmd) {
#ifdef _WIN32
    FILE* f = _popen(cmd.c_str(), "r");
#else
    FILE* f = popen(cmd.c_str(), "r");
#endif
    if (!f) return "";
    std::string out;
    std::array<char, 4096> buf{};
    while (fgets(buf.data(), static_cast<int>(buf.size()), f)) out += buf.data();
#ifdef _WIN32
    _pclose(f);
#else
    pclose(f);
#endif
    return out;
}

std::string utc_now() {
    std::time_t t = std::time(nullptr);
    std::tm tm{};
#ifdef _WIN32
    gmtime_s(&tm, &t);
#else
    gmtime_r(&t, &tm);
#endif
    char buf[40];
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02d+00:00",
                  tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec);
    return buf;
}

std::string app_dir() {
    std::string base;
#ifdef _WIN32
    const char* appdata = std::getenv("APPDATA");
    base = appdata ? appdata : std::string(std::getenv("USERPROFILE") ? std::getenv("USERPROFILE") : ".");
    base += "\\LanGuard";
    CreateDirectoryA(base.c_str(), nullptr);
#else
    const char* xdg = std::getenv("XDG_DATA_HOME");
    base = xdg ? std::string(xdg) + "/LanGuard" : std::string(std::getenv("HOME") ? std::getenv("HOME") : ".") + "/.local/share/LanGuard";
    run_capture("mkdir -p '" + base + "'");
#endif
    return base;
}

std::optional<std::string> norm_mac(const std::string& raw) {
    std::string hex;
    for (char c : raw) if (std::isxdigit(static_cast<unsigned char>(c))) hex += static_cast<char>(std::tolower(c));
    if (hex.size() != 12) return std::nullopt;
    std::string mac;
    for (int i = 0; i < 12; i += 2) {
        if (i) mac += ':';
        mac += hex.substr(i, 2);
    }
    if (mac == "00:00:00:00:00:00" || mac == "ff:ff:ff:ff:ff:ff") return std::nullopt;
    // multicast bit -> not a host
    if (std::stoi(hex.substr(0, 2), nullptr, 16) & 1) return std::nullopt;
    return mac;
}

bool is_locally_administered(const std::string& mac) {
    if (mac.size() < 2) return false;
    return (std::stoi(mac.substr(0, 2), nullptr, 16) & 0x02) != 0;
}

static std::string oui_of(const std::string& mac) {
    // First three octets. Taking two silently misses every table entry.
    auto p1 = mac.find(':');
    if (p1 == std::string::npos) return "";
    auto p2 = mac.find(':', p1 + 1);
    if (p2 == std::string::npos) return "";
    auto p3 = mac.find(':', p2 + 1);
    return p3 == std::string::npos ? mac : mac.substr(0, p3);
}

std::string vendor_for(const std::optional<std::string>& mac) {
    if (!mac) return "";
    static const std::map<std::string, std::string> vendors{
        {"00:1a:2b", "Intel"}, {"3c:52:82", "Intel"}, {"00:13:ef", "Realtek"},
        {"b8:27:eb", "Raspberry Pi"}, {"dc:a6:32", "Raspberry Pi"},
        {"00:1b:63", "Apple"}, {"3c:22:fb", "Apple"},
        {"44:07:0b", "Google"}, {"00:1e:c0", "Samsung"},
        {"00:26:bb", "Amazon"}, {"00:11:32", "Synology"},
        {"dc:4f:22", "Espressif (ESP32)"}, {"00:17:88", "Philips Hue"},
        {"08:00:27", "VirtualBox"}, {"0a:00:27", "VirtualBox"},
        {"00:15:5d", "Hyper-V"}, {"02:42", "Docker"},
    };
    auto oui = oui_of(*mac);
    auto it = vendors.find(oui);
    if (it != vendors.end()) return it->second;
    return is_locally_administered(*mac) ? "randomised MAC" : "";
}

bool is_private_address(const std::string& addr) {
    unsigned a = 0, b = 0, c = 0, d = 0;
    if (std::sscanf(addr.c_str(), "%u.%u.%u.%u", &a, &b, &c, &d) != 4) return false;
    if (a == 127) return false;
    if (a == 10) return true;
    if (a == 172 && b >= 16 && b <= 31) return true;
    if (a == 192 && b == 168) return true;
    return false;
}

std::string Interface::network() const { return address + "/" + std::to_string(prefix); }

// ---------------------------------------------------------------- network

static bool has_virtual_marker(const std::string& name) {
    static const std::vector<std::string> markers{
        "hyper-v", "vethernet", "virtualbox", "host-only", "wsl", "tailscale", "openvpn",
        "vpn", "loopback", "docker", "vmware", "virtual", "teredo", "isatap", "bluetooth",
        "wi-fi direct", "local area connection*",
    };
    std::string low;
    for (char c : name) low += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    for (auto& m : markers) if (low.find(m) != std::string::npos) return true;
    return false;
}

static std::map<std::string, std::string> interface_macs() {
    // getmac reports device paths, not names; the registry supplies GUID -> Name.
    std::map<std::string, std::string> names;
    std::string reg = run_capture(
        "reg query \"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Network\\"
        "{4d36e972-e325-11ce-bfc1-08002be10318}\" /s");
    std::string current;
    std::istringstream rs(reg);
    std::string line;
    while (std::getline(rs, line)) {
        auto pos = line.find("}\\Connection");
        if (pos != std::string::npos) {
            auto open = line.rfind('{', pos);
            if (open != std::string::npos) {
                current = line.substr(open + 1, pos - open - 1);
                std::transform(current.begin(), current.end(), current.begin(), ::tolower);
                continue;
            }
        }
        auto npos_ = line.find("Name    REG_SZ");
        if (npos_ != std::string::npos && !current.empty()) {
            std::string name = line.substr(npos_ + 12);
            while (!name.empty() && (name.front() == ' ' || name.front() == '\t')) name.erase(name.begin());
            while (!name.empty() && (name.back() == '\r' || name.back() == '\n')) name.pop_back();
            names[current] = name;
            current.clear();
        }
    }

    std::map<std::string, std::string> result;
    std::istringstream gs(run_capture("getmac /fo csv /nh"));
    while (std::getline(gs, line)) {
        auto q1 = line.find('"');
        auto q2 = line.find('"', q1 + 1);
        if (q1 == std::string::npos || q2 == std::string::npos) continue;
        auto mac = norm_mac(line.substr(q1 + 1, q2 - q1 - 1));
        if (!mac) continue;
        auto g1 = line.find('{', q2);
        auto g2 = line.find('}', g1);
        if (g1 == std::string::npos || g2 == std::string::npos) continue;
        std::string guid = line.substr(g1 + 1, g2 - g1 - 1);
        std::transform(guid.begin(), guid.end(), guid.begin(), ::tolower);
        auto it = names.find(guid);
        if (it != names.end()) result[it->second] = *mac;
    }
    return result;
}

static std::optional<std::string> gateway_for(const std::string& iface_name, const std::string& ipconfig) {
    std::string current;
    std::istringstream ss(ipconfig);
    std::string line;
    while (std::getline(ss, line)) {
        std::string low;
        for (char c : line) low += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        if (low.find("ethernet adapter") == 0 || low.find("wireless lan adapter") == 0 ||
            low.find("unknown adapter") == 0 || low.find("tunnel adapter") == 0) {
            current = line;
            continue;
        }
        if (current.empty() || low.find("gateway") == std::string::npos) continue;
        std::string cur_low, if_low;
        for (char c : current) cur_low += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        for (char c : iface_name) if_low += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        if (cur_low.find(if_low) == std::string::npos) continue;
        unsigned a, b, c, d;
        if (std::sscanf(line.c_str() + low.find("gateway"), "%*[^0-9]%u.%u.%u.%u", &a, &b, &c, &d) == 4) {
            char buf[32];
            std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u", a, b, c, d);
            if (a != 0) return std::string(buf);
        }
    }
    return std::nullopt;
}

std::vector<Interface> list_interfaces() {
    std::vector<Interface> found;
    std::string output = run_capture("ipconfig");
    std::string header;
    std::string addr;
    int prefix = 24;

    auto is_header = [](const std::string& line) -> bool {
        // Adapter headers are the only lines that end with ':' and start with an adapter word.
        if (line.empty() || line.back() != ':') return false;
        std::string low;
        for (char c : line) low += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        return low.rfind("ethernet adapter", 0) == 0 || low.rfind("wireless lan adapter", 0) == 0 ||
               low.rfind("unknown adapter", 0) == 0 || low.rfind("tunnel adapter", 0) == 0;
    };

    std::istringstream ss(output);
    std::string line;
    while (std::getline(ss, line)) {
        while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
        if (is_header(line)) {
            header = line.substr(0, line.size() - 1);
            addr.clear();
            prefix = 24;
            continue;
        }
        if (line.find("IPv4") == std::string::npos) continue;
        // "   IPv4 Address. . . : 192.168.12.243(Preferred)"  then mask on the same line is
        // printed as  "...  : 255.255.255.0" in `ipconfig /all`; plain ipconfig shows both
        auto colon = line.find(':');
        if (colon == std::string::npos) continue;
        std::string tail = line.substr(colon + 1);
        unsigned a, b, c, d;
        if (std::sscanf(tail.c_str(), " %u.%u.%u.%u", &a, &b, &c, &d) != 4) continue;
        char buf[32];
        std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u", a, b, c, d);
        addr = buf;

        // mask, if present on the same line
        unsigned m1, m2, m3, m4;
        auto paren = tail.find('(');
        if (paren != std::string::npos &&
            std::sscanf(tail.c_str() + paren, "(%u.%u.%u.%u)", &m1, &m2, &m3, &m4) == 4) {
            unsigned mask = (m1 << 24) | (m2 << 16) | (m3 << 8) | m4;
            int bits = 0;
            while (mask & 0x80000000u) { ++bits; mask <<= 1; }
            if (bits > 0) prefix = bits;
        }

        if (!addr.empty() && !header.empty()) {
            Interface i;
            i.name = header;
            i.address = addr;
            i.prefix = prefix;
            i.is_virtual = has_virtual_marker(i.name);
            i.description = i.name;
            found.push_back(i);
            addr.clear();
        }
    }

    auto macs = interface_macs();
    for (auto& i : found) {
        std::string shortname = i.name;
        auto ap = shortname.find("adapter");
        if (ap != std::string::npos) shortname = shortname.substr(ap + 7);
        while (!shortname.empty() && shortname.front() == ' ') shortname.erase(shortname.begin());
        std::string short_low;
        for (char c : shortname) short_low += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        for (auto& [key, mac] : macs) {
            std::string key_low;
            for (char c : key) key_low += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            if (!short_low.empty() &&
                (short_low == key_low || key_low.find(short_low) != std::string::npos ||
                 short_low.find(key_low) != std::string::npos)) {
                i.mac = mac;
                break;
            }
        }
        if (i.mac) {
            auto it = kVirtualOui.find(oui_of(*i.mac));
            if (it != kVirtualOui.end()) {
                i.is_virtual = true;
                i.description += " [" + it->second + "]";
            }
        }
    }

    for (auto& i : found) i.gateway = gateway_for(i.name, output);

    // de-duplicate by address, preferring the physical entry
    std::map<std::string, Interface> by_addr;
    for (auto& i : found) {
        auto it = by_addr.find(i.address);
        if (it == by_addr.end() || (it->second.is_virtual && !i.is_virtual)) by_addr[i.address] = i;
    }
    std::vector<Interface> result;
    for (auto& [_, i] : by_addr) result.push_back(i);
    return result;
}

Interface pick_lan(bool include_virtual) {
    auto all = list_interfaces();
    std::vector<Interface> candidates;
    for (auto& i : all) {
        if (i.address.rfind("127.", 0) == 0) continue;
        if (!include_virtual && i.is_virtual) continue;
        candidates.push_back(i);
    }
    if (candidates.empty()) {
        std::string listed;
        for (auto& i : all) listed += (listed.empty() ? "" : ", ") + i.name + " (" + i.address + ")";
        if (listed.empty()) listed = "none";
        throw NoLANFound("No physical LAN interface found. Only virtual adapters are present (" +
                         listed + "). Connect to the network you want to inspect, or pass "
                         "--include-virtual.");
    }
    std::sort(candidates.begin(), candidates.end(), [](const Interface& a, const Interface& b) {
        return std::make_tuple(a.gateway.has_value(), is_private_address(a.address)) >
               std::make_tuple(b.gateway.has_value(), is_private_address(b.address));
    });
    Interface chosen = candidates.front();
    if (!is_private_address(chosen.address))
        throw NoLANFound("The only usable interface (" + chosen.name + ", " + chosen.network() +
                         ") is not on a private network. LanGuard only inspects private LAN ranges.");
    return chosen;
}

std::vector<ArpEntry> read_arp_table() {
    std::vector<ArpEntry> entries;
    std::istringstream ss(run_capture("arp -a"));
    std::string line;
    while (std::getline(ss, line)) {
        unsigned a, b, c, d;
        char macbuf[64] = {0};
        char typebuf[32] = {0};
        if (std::sscanf(line.c_str(), " %u.%u.%u.%u %63s %31s", &a, &b, &c, &d, macbuf, typebuf) != 6) continue;
        auto mac = norm_mac(macbuf);
        if (!mac) continue;
        char ip[32];
        std::snprintf(ip, sizeof(ip), "%u.%u.%u.%u", a, b, c, d);
        std::string type = typebuf;
        std::transform(type.begin(), type.end(), type.begin(), ::tolower);
        entries.push_back({ip, *mac, type == "static" ? "arp-static" : "arp"});
    }
    return entries;
}

bool icmp_alive(const std::string& ip, int timeout_ms) {
#ifdef _WIN32
    // IcmpSendEcho through iphlpapi: one call, no process spawn. Shelling out to `ping` for a
    // 254-address sweep spawned 254 processes and made a scan take minutes instead of seconds.
    HANDLE h = IcmpCreateFile();
    if (h == INVALID_HANDLE_VALUE) {
        std::string cmd = "ping -n 1 -w " + std::to_string(timeout_ms) + " " + ip +
                          " >NUL 2>&1 && echo OK";
        return run_capture(cmd).find("OK") != std::string::npos;
    }
    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    inet_pton(AF_INET, ip.c_str(), &sa.sin_addr);
    char reply[sizeof(ICMP_ECHO_REPLY) + 64] = {0};
    DWORD n = IcmpSendEcho(h, sa.sin_addr.s_addr, nullptr, 0, nullptr, reply, sizeof(reply),
                           static_cast<DWORD>(timeout_ms));
    IcmpCloseHandle(h);
    return n > 0;
#else
    std::string cmd = "ping -c 1 -W 1 " + ip + " >/dev/null 2>&1 && echo OK";
    return !run_capture(cmd).empty();
#endif
}

bool tcp_alive(const std::string& ip, float timeout_s) {
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return false;
    DWORD tv = static_cast<DWORD>(timeout_s * 1000);
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    inet_pton(AF_INET, ip.c_str(), &sa.sin_addr);
    bool alive = false;
    for (int port : kProbePorts) {
        sa.sin_port = htons(static_cast<unsigned short>(port));
        if (connect(s, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) == 0) { alive = true; break; }
    }
    closesocket(s);
    return alive;
}

std::vector<int> open_ports(const std::string& ip) {
    std::set<int> ports;
    for (auto& r : kRiskyPorts) ports.insert(r.port);
    for (int p : kProbePorts) ports.insert(p);

    std::vector<int> hits;
    std::mutex mu;
    std::vector<std::future<void>> jobs;
    for (int port : ports) {
        jobs.push_back(std::async(std::launch::async, [&, port] {
            SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            if (s == INVALID_SOCKET) return;
            DWORD tv = 350;
            setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
            sockaddr_in sa{};
            sa.sin_family = AF_INET;
            inet_pton(AF_INET, ip.c_str(), &sa.sin_addr);
            sa.sin_port = htons(static_cast<unsigned short>(port));
            if (connect(s, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) == 0) {
                std::lock_guard<std::mutex> g(mu);
                hits.push_back(port);
            }
            closesocket(s);
        }));
    }
    for (auto& j : jobs) j.get();
    std::sort(hits.begin(), hits.end());
    return hits;
}

// ---------------------------------------------------------------- inventory

Inventory::Inventory(std::string path) {
    path_ = path.empty() ? app_dir() + "\\devices.jsonl" : path;
    load();
}

void Inventory::load() {
    devices.clear();
    std::ifstream in(path_);
    if (!in) return;
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty()) continue;
        // minimal JSON field extraction: the records are flat and machine-written
        auto get = [&](const std::string& key) -> std::optional<std::string> {
            auto k = "\"" + key + "\":";
            auto pos = line.find(k);
            if (pos == std::string::npos) return std::nullopt;
            pos += k.size();
            while (pos < line.size() && line[pos] == ' ') ++pos;
            if (pos < line.size() && line[pos] == '"') {
                auto end = line.find('"', pos + 1);
                if (end == std::string::npos) return std::nullopt;
                return line.substr(pos + 1, end - pos - 1);
            }
            if (line.compare(pos, 4, "null") == 0) return std::string("");
            auto end = line.find_first_of(",}", pos);
            return line.substr(pos, end - pos);
        };
        std::map<std::string, std::string> rec;
        for (auto& k : {"seen_at", "first_seen", "ip", "mac", "state", "vendor"}) {
            auto v = get(k);
            if (v) rec[k] = *v;
        }
        apply(rec);
    }

    // Deduplicate on load, not only in mark_absent: a device first seen without a MAC keeps an
    // `ip:` record, and once its MAC is learned it gains a second key. Both describe one
    // machine, and the stale entry surfaced as the same host listed twice.
    std::set<std::string> ips_with_mac;
    for (auto& [_, d] : devices) if (d.mac) ips_with_mac.insert(d.ip);
    for (auto it = devices.begin(); it != devices.end();) {
        if (it->first.rfind("ip:", 0) == 0 && ips_with_mac.count(it->second.ip))
            it = devices.erase(it);
        else
            ++it;
    }
}

void Inventory::apply(const std::map<std::string, std::string>& rec) {
    auto ipIt = rec.find("ip");
    std::string ip = ipIt != rec.end() ? ipIt->second : "";
    auto macIt = rec.find("mac");
    std::string mac = macIt != rec.end() ? macIt->second : "";
    std::string key = mac.empty() ? "ip:" + ip : mac;

    Device& dev = devices[key];
    if (dev.first_seen.empty()) {
        auto fs = rec.find("first_seen");
        auto sa = rec.find("seen_at");
        dev.first_seen = fs != rec.end() && !fs->second.empty() ? fs->second
                        : (sa != rec.end() ? sa->second : utc_now());
    }
    if (!ip.empty()) dev.ip = ip;
    if (!mac.empty()) dev.mac = mac;
    auto sa = rec.find("seen_at");
    if (sa != rec.end() && !sa->second.empty()) dev.last_seen = sa->second;
    auto st = rec.find("state");
    if (st != rec.end() && !st->second.empty()) dev.state = st->second;
    auto vd = rec.find("vendor");
    if (vd != rec.end() && !vd->second.empty()) dev.vendor = vd->second;
}

void Inventory::observe(const Device& dev) {
    apply({{"seen_at", utc_now()}, {"first_seen", dev.first_seen}, {"ip", dev.ip},
           {"mac", dev.mac ? *dev.mac : ""}, {"state", dev.state}, {"vendor", dev.vendor}});
    std::ofstream out(path_, std::ios::app);
    if (!out) return;
    out << "{\"seen_at\": \"" << utc_now() << "\", \"first_seen\": \"" << dev.first_seen
        << "\", \"ip\": \"" << dev.ip << "\", \"mac\": ";
    if (dev.mac) out << "\"" << *dev.mac << "\"";
    else out << "null";
    out << ", \"state\": \"" << dev.state << "\", \"vendor\": \"" << dev.vendor
        << "\", \"open_ports\": [], \"risk\": " << dev.risk << ", \"notes\": []}\n";
}

std::vector<Device> Inventory::mark_absent(const std::set<std::string>& seen_keys) {
    // A device first seen without a MAC gets a different key once its MAC is learned, and both
    // records then describe one machine - the stale one showed up as a phantom 'gone' entry for
    // this very host. Drop the IP-keyed record when a MAC-keyed one exists for that address.
    std::set<std::string> ips_with_mac;
    for (auto& [_, d] : devices) if (d.mac) ips_with_mac.insert(d.ip);
    for (auto it = devices.begin(); it != devices.end();) {
        if (it->first.rfind("ip:", 0) == 0 && ips_with_mac.count(it->second.ip))
            it = devices.erase(it);
        else
            ++it;
    }

    std::vector<Device> changed;
    for (auto& [key, dev] : devices) {
        if (seen_keys.count(key)) continue;
        if (dev.state == "active" || dev.state == "idle") {
            dev.state = "gone";
            changed.push_back(dev);
        }
    }
    if (changed.empty()) return changed;
    // Persist the transition with the device's EXISTING last_seen: the point of 'gone' is that
    // nothing was heard from it.
    std::ofstream out(path_, std::ios::app);
    if (!out) return changed;
    for (auto& dev : changed) {
        out << "{\"seen_at\": \"" << dev.last_seen << "\", \"first_seen\": \"" << dev.first_seen
            << "\", \"ip\": \"" << dev.ip << "\", \"mac\": ";
        if (dev.mac) out << "\"" << *dev.mac << "\"";
        else out << "null";
        out << ", \"state\": \"gone\", \"vendor\": \"" << dev.vendor
            << "\", \"open_ports\": [], \"risk\": " << dev.risk << ", \"notes\": []}\n";
    }
    return changed;
}

std::vector<Device> Inventory::all() const {
    std::vector<Device> list;
    for (auto& [_, d] : devices) list.push_back(d);
    std::sort(list.begin(), list.end(), [](const Device& a, const Device& b) {
        if ((a.state == "gone") != (b.state == "gone")) return a.state != "gone";
        return a.ip < b.ip;
    });
    return list;
}

}  // namespace languard
