// LanGuard C++ engine: scanner and blocker, separated from the CLI entry point so the GUI can
// link them without dragging in a second main().
#include "languard.hpp"

#include <algorithm>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <sstream>
#include <thread>

#ifdef _WIN32
#include <windows.h>
#endif

namespace languard {

static const std::map<std::string, int> kSeverityOrder{
    {"info", 0}, {"low", 1}, {"medium", 2}, {"high", 3}, {"critical", 4},
};

// ---------------------------------------------------------------- scanner

Scanner::Scanner(Interface lan, Inventory* inv) : lan_(std::move(lan)), inventory_(inv) {
    if (!inventory_) { owned_inventory = Inventory(); inventory_ = &owned_inventory; }
}

std::vector<Device> Scanner::discover(bool sweep) {
    std::map<std::string, Device> seen;
    std::string now = utc_now();

    auto dot = lan_.address.rfind('.');
    std::string base = lan_.address.substr(0, dot + 1);

    for (auto& e : read_arp_table()) {
        if (e.ip.rfind(base, 0) != 0) continue;
        std::string key = e.mac;
        Device& dev = seen[key];
        if (dev.ip.empty()) {
            dev.ip = e.ip;
            dev.mac = e.mac;
            dev.first_seen = now;
            dev.state = "idle";
        }
        dev.last_seen = now;
        dev.vendor = vendor_for(e.mac);
    }

    if (sweep) {
        std::vector<std::string> hosts;
        for (int host = 1; host < 255; ++host) hosts.push_back(base + std::to_string(host));

        std::mutex mu;
        std::atomic<size_t> next{0};
        auto worker = [&] {
            for (;;) {
                size_t idx = next.fetch_add(1);
                if (idx >= hosts.size()) return;
                const std::string& ip = hosts[idx];
                if (!icmp_alive(ip, 300)) continue;
                std::lock_guard<std::mutex> g(mu);
                bool matched = false;
                for (auto& [_, d] : seen) {
                    if (d.ip == ip) { d.state = "active"; d.last_seen = utc_now(); matched = true; break; }
                }
                if (!matched) {
                    Device d;
                    d.ip = ip;
                    d.state = "active";
                    d.first_seen = now;
                    d.last_seen = now;
                    d.notes.push_back("no MAC observed: identity is the IP, which DHCP may reassign");
                    seen["ip:" + ip] = d;
                }
            }
        };

        std::vector<std::thread> pool;
        for (int i = 0; i < 48; ++i) pool.emplace_back(worker);
        for (auto& t : pool) t.join();
    }

    // A host does not ARP itself, so this machine is often absent from its own ARP table and
    // would otherwise be marked gone by its own scan.
    bool found_self = false;
    for (auto& [_, d] : seen) {
        if (d.ip == lan_.address) {
            d.state = "active";
            found_self = true;
            if (std::find(d.notes.begin(), d.notes.end(), "this machine") == d.notes.end())
                d.notes.push_back("this machine");
        }
    }
    if (!found_self) {
        Device self;
        self.ip = lan_.address;
        self.mac = lan_.mac;
        self.state = "active";
        self.first_seen = now;
        self.last_seen = now;
        self.vendor = vendor_for(lan_.mac);
        self.notes.push_back("this machine");
        seen[self.key()] = self;
    }

    for (auto& [_, d] : seen) inventory_->observe(d);

    std::set<std::string> keys;
    for (auto& [k, _] : seen) keys.insert(k);
    inventory_->mark_absent(keys);

    return inventory_->all();
}

std::vector<Finding> Scanner::check_device(Device& dev, bool port_scan) {
    std::vector<Finding> out;
    if (port_scan && dev.state != "gone") {
        dev.open_ports = open_ports(dev.ip);
        for (int p : dev.open_ports) {
            for (auto& r : kRiskyPorts) {
                if (r.port != p) continue;
                out.push_back({dev.key(), std::string(r.name) + " open on port " + std::to_string(p),
                               r.severity, "confirmed",
                               "TCP connect to " + dev.ip + ":" + std::to_string(p) + " succeeded",
                               r.why, utc_now()});
            }
        }
    }
    if (dev.vendor.empty() && dev.mac) {
        out.push_back({dev.key(), "Unknown hardware vendor", "low", "confirmed",
                       "MAC " + *dev.mac + " is not in the local vendor table and is not randomised",
                       "Not necessarily bad - small vendors are absent from any bundled table.",
                       utc_now()});
    }
    if (dev.mac && dev.state == "gone") {
        out.push_back({dev.key(), "Device offline", "info", "confirmed",
                       "last seen " + dev.last_seen, "No longer answering on this LAN.", utc_now()});
    }
    for (auto& f : out) dev.risk = std::max(dev.risk, kSeverityOrder.at(f.severity));
    findings.insert(findings.end(), out.begin(), out.end());
    return out;
}

std::vector<Finding> Scanner::check_arp_spoofing() {
    std::vector<Finding> out;
    if (!lan_.gateway) return out;
    std::set<std::string> macs;
    for (auto& e : read_arp_table())
        if (e.ip == *lan_.gateway) macs.insert(e.mac);
    if (macs.size() > 1) {
        std::string joined;
        for (auto& m : macs) joined += (joined.empty() ? "" : ", ") + m;
        out.push_back({"gateway:" + *lan_.gateway, "Gateway MAC changed mid-scan", "high", "likely",
                       "gateway " + *lan_.gateway + " answered with MACs " + joined,
                       "Either the router was replaced, or something is impersonating it.",
                       utc_now()});
    }
    return out;
}

std::pair<std::vector<Device>, std::vector<Finding>> Scanner::run(bool sweep, bool port_scan) {
    findings.clear();
    auto devices = discover(sweep);
    for (auto& d : devices) check_device(d, port_scan);
    auto spoof = check_arp_spoofing();
    findings.insert(findings.end(), spoof.begin(), spoof.end());
    std::stable_sort(findings.begin(), findings.end(), [](const Finding& a, const Finding& b) {
        return kSeverityOrder.at(a.severity) > kSeverityOrder.at(b.severity);
    });
    return {devices, findings};
}

// ---------------------------------------------------------------- blocker

bool is_elevated() {
#ifdef _WIN32
    BOOL admin = FALSE;
    PSID group = nullptr;
    SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    if (AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS,
                                 0, 0, 0, 0, 0, 0, &group)) {
        CheckTokenMembership(nullptr, group, &admin);
        FreeSid(group);
    }
    return admin != FALSE;
#else
    return geteuid() == 0;
#endif
}

static std::string netsh(const std::string& args) {
#ifdef _WIN32
    std::string cmd = "netsh " + args + " 2>&1";
    FILE* f = _popen(cmd.c_str(), "r");
    if (!f) return "";
    std::string out;
    char buf[1024];
    while (fgets(buf, sizeof(buf), f)) out += buf;
    _pclose(f);
    return out;
#else
    (void)args;
    return "";
#endif
}

std::string BlockRule::rule_name() const {
    std::string ports = "all";
    if (!this->ports.empty()) {
        ports.clear();
        auto sorted = this->ports;
        std::sort(sorted.begin(), sorted.end());
        for (size_t i = 0; i < sorted.size(); ++i) {
            if (i) ports += "-";
            ports += std::to_string(sorted[i]);
        }
    }
    std::string ip = target_ip;
    std::replace(ip.begin(), ip.end(), '.', '_');
    return std::string("LanGuard-") + ip + "-" + ports + "-" + direction;
}

void Blocker::validate(const std::string& target_ip, const std::vector<int>& ports) {
    if (!is_private_address(target_ip))
        throw BlockError(target_ip + " is not a private address. LanGuard only blocks devices on "
                                     "the LAN it is attached to.");
    for (int p : ports)
        if (p < 1 || p > 65535) throw BlockError("port " + std::to_string(p) + " out of range");
}

BlockRule Blocker::block(const std::string& target_ip, std::vector<int> ports,
                         const std::string& direction, const std::string& reason) {
    validate(target_ip, ports);
    if (!is_elevated())
        throw BlockError("Firewall blocks need Administrator. Run LanGuard elevated, or use "
                         "'pause' (ARP redirect) which needs Npcap but not the firewall.");

    std::sort(ports.begin(), ports.end());
    ports.erase(std::unique(ports.begin(), ports.end()), ports.end());

    BlockRule rule{target_ip, ports, direction, utc_now(), reason};
    std::vector<std::string> dirs = direction == "both" ? std::vector<std::string>{"in", "out"}
                                                        : std::vector<std::string>{direction};
    for (auto& d : dirs) {
        std::string name = rule.rule_name() + "-" + d;
        netsh("advfirewall firewall delete rule name=\"" + name + "\"");
        std::string args = "advfirewall firewall add rule name=\"" + name + "\" dir=" + d +
                           " action=block remoteip=" + target_ip;
        if (!ports.empty()) {
            args += " protocol=TCP localport=";
            for (size_t i = 0; i < ports.size(); ++i) args += (i ? "," : "") + std::to_string(ports[i]);
        }
        auto out = netsh(args);
        if (out.find("Ok") == std::string::npos)
            throw BlockError("netsh refused the rule: " + out.substr(0, 300));
    }
    rules_.push_back(rule);
    return rule;
}

BlockRule Blocker::close_port(const std::string& target_ip, int port, const std::string& reason) {
    return block(target_ip, {port}, "both", reason);
}

int Blocker::unblock(const std::string& target_ip) {
    int removed = 0;
    for (auto it = rules_.begin(); it != rules_.end();) {
        if (it->target_ip != target_ip) { ++it; continue; }
        for (auto& d : {"in", "out"})
            netsh("advfirewall firewall delete rule name=\"" + it->rule_name() + "-" + d + "\"");
        it = rules_.erase(it);
        ++removed;
    }
    if (removed == 0) {
        // No in-memory rules: the firewall may still hold rules from an earlier run.
        std::vector<int> empty;
        for (auto& d : {"in", "out"}) {
            std::string name = BlockRule{target_ip, empty, "both", "", ""}.rule_name() + "-" + d;
            netsh("advfirewall firewall delete rule name=\"" + name + "\"");
        }
    }
    return removed;
}

int Blocker::unblock_all() {
    std::set<std::string> ips;
    for (auto& r : rules_) ips.insert(r.target_ip);
    int total = 0;
    for (auto& ip : ips) total += unblock(ip);
    return total;
}

std::vector<BlockRule> Blocker::active() const { return rules_; }

bool Blocker::verify(const BlockRule& rule) const {
    auto out = netsh("advfirewall firewall show rule name=\"" + rule.rule_name() + "-in\"");
    return out.find(rule.target_ip) != std::string::npos;
}

}  // namespace languard
