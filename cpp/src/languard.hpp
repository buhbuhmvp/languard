// LanGuard C++ core: interface selection, ARP reading, discovery.
//
// Behaviour must match the Python reference (../languard/core.py) exactly - same three device
// states, same virtual-adapter exclusion, same refusal rules - because the four ports share one
// devices.jsonl and one spec.

#pragma once

#include <string>
#include <vector>
#include <map>
#include <optional>
#include <set>
#include <stdexcept>
#include <tuple>
#include <cctype>
#include <ctime>

namespace languard {

constexpr const char* APP = "LanGuard";
constexpr const char* VERSION = "1.0.0";

inline const std::vector<int> kProbePorts{80, 443, 22, 445, 3389, 8080};

struct RiskyPort {
    int port;
    const char* name;
    const char* severity;
    const char* why;
};

inline const std::vector<RiskyPort> kRiskyPorts{
    {23, "Telnet", "medium", "cleartext remote login; credentials cross the LAN readable"},
    {21, "FTP", "medium", "cleartext file transfer; credentials cross the LAN readable"},
    {445, "SMB", "medium", "file sharing; the usual ransomware entry point on a home LAN"},
    {3389, "RDP", "high", "remote desktop exposed to the LAN; a brute-force target"},
    {1900, "UPnP", "medium", "devices can punch holes through the router without asking"},
    {5555, "ADB", "high", "Android debug bridge; often unauthenticated remote shell"},
    {6379, "Redis", "high", "often unauthenticated; arbitrary file write"},
    {27017, "MongoDB", "high", "historically unauthenticated by default"},
    {5900, "VNC", "high", "remote screen access, frequently with no password on home kit"},
};

// MAC prefixes owned by hypervisors. The Windows adapter NAME is unreliable - VirtualBox's
// host-only NIC enumerates as plain "Ethernet adapter Ethernet 2" - but the MAC is not.
inline const std::map<std::string, std::string> kVirtualOui{
    {"08:00:27", "VirtualBox host-only"}, {"0a:00:27", "VirtualBox host-only"},
    {"00:15:5d", "Hyper-V"}, {"00:50:56", "VMware"}, {"00:0c:29", "VMware"},
    {"02:42", "Docker"}, {"00:16:3e", "Xen"},
};

struct Interface {
    std::string name;
    std::string address;
    int prefix = 24;
    std::optional<std::string> gateway;
    bool is_virtual = false;
    std::optional<std::string> mac;
    std::string description;

    std::string network() const;
};

struct ArpEntry {
    std::string ip;
    std::string mac;
    std::string source;
};

struct Device {
    std::string ip;
    std::optional<std::string> mac;
    std::string state = "gone";      // active | idle | gone
    std::string first_seen;
    std::string last_seen;
    std::string vendor;
    std::vector<int> open_ports;
    int risk = 0;
    std::vector<std::string> notes;

    std::string key() const { return mac ? *mac : "ip:" + ip; }
};

struct Finding {
    std::string device_key;
    std::string title;
    std::string severity;
    std::string confidence;
    std::string evidence;
    std::string detail;
    std::string at;
};

// ---- utilities -------------------------------------------------------------

std::string utc_now();
std::string app_dir();
std::optional<std::string> norm_mac(const std::string& raw);
bool is_locally_administered(const std::string& mac);
std::string vendor_for(const std::optional<std::string>& mac);
bool is_private_address(const std::string& addr);

// ---- network ---------------------------------------------------------------

class NoLANFound : public std::runtime_error {
public:
    explicit NoLANFound(const std::string& what) : std::runtime_error(what) {}
};

std::vector<Interface> list_interfaces();
Interface pick_lan(bool include_virtual = false);
std::vector<ArpEntry> read_arp_table();
bool icmp_alive(const std::string& ip, int timeout_ms = 400);
bool tcp_alive(const std::string& ip, float timeout_s = 0.4f);
std::vector<int> open_ports(const std::string& ip);

// ---- inventory -------------------------------------------------------------

class Inventory {
public:
    explicit Inventory(std::string path = "");
    void load();
    void observe(const Device& dev);
    // Flip devices NOT seen this scan to gone, preserving last_seen, and PERSIST it.
    std::vector<Device> mark_absent(const std::set<std::string>& seen_keys);
    std::vector<Device> all() const;

    std::map<std::string, Device> devices;

private:
    std::string path_;
    void apply(const std::map<std::string, std::string>& rec);
};

// ---- scanner ---------------------------------------------------------------

class Scanner {
public:
    Scanner(Interface lan, Inventory* inv = nullptr);

    std::vector<Device> discover(bool sweep = true);
    std::vector<Finding> check_device(Device& dev, bool port_scan = true);
    std::vector<Finding> check_arp_spoofing();
    std::pair<std::vector<Device>, std::vector<Finding>> run(bool sweep = true,
                                                           bool port_scan = true);

    std::vector<Finding> findings;
    Inventory owned_inventory;

private:
    Interface lan_;
    Inventory* inventory_;
};

// ---- blocking --------------------------------------------------------------

struct BlockRule {
    std::string target_ip;
    std::vector<int> ports;          // empty = all ports
    std::string direction = "both";
    std::string created;
    std::string reason;

    std::string rule_name() const;
};

class BlockError : public std::runtime_error {
public:
    explicit BlockError(const std::string& what) : std::runtime_error(what) {}
};

bool is_elevated();

class Blocker {
public:
    BlockRule block(const std::string& target_ip, std::vector<int> ports = {},
                    const std::string& direction = "both", const std::string& reason = "");
    BlockRule close_port(const std::string& target_ip, int port, const std::string& reason = "");
    int unblock(const std::string& target_ip);
    int unblock_all();
    std::vector<BlockRule> active() const;
    bool verify(const BlockRule& rule) const;

    static void validate(const std::string& target_ip, const std::vector<int>& ports);

private:
    std::vector<BlockRule> rules_;
};

}  // namespace languard
