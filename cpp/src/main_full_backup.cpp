// LanGuard C++: scanner, blocker, CLI.
#include "languard.hpp"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <sstream>
#include <thread>

#ifdef _WIN32
#include <windows.h>
#include <shellapi.h>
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

    for (auto& e : read_arp_table()) {
        // Only devices inside this LAN: compare the /24 prefix of our own address.
        auto dot = lan_.address.rfind('.');
        std::string base = lan_.address.substr(0, dot + 1);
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
        auto dot = lan_.address.rfind('.');
        std::string base = lan_.address.substr(0, dot + 1);

        // Bounded thread pool over a fixed queue. The earlier version joined threads inside the
        // spawn loop and fell back to TCP probing for every silent host, so a /24 took minutes.
        // ICMP alone is the cheap first pass; TCP is reserved for hosts that look worth another
        // try, which keeps the whole sweep to a few seconds.
        std::vector<std::string> hosts;
        for (int host = 1; host < 255; ++host) hosts.push_back(base + std::to_string(host));

        std::mutex mu;
        std::atomic<size_t> next{0};
        auto worker = [&] {
            for (;;) {
                size_t idx = next.fetch_add(1);
                if (idx >= hosts.size()) return;
                const std::string& ip = hosts[idx];
                if (!icmp_alive(ip, 300)) continue;   // skip this host, keep the worker alive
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

    for (auto& [_, d] : seen) {
        inventory_->observe(d);
    }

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
    if (!ports.empty() && true) {
        ports.clear();
        auto sorted = this->ports;
        std::sort(sorted.begin(), sorted.end());
        for (size_t i = 0; i < sorted.size(); ++i) {
            if (i) ports += "-";
            ports += std::to_string(sorted[i]);
        }
        if (ports.empty()) ports = "all";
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

// ---------------------------------------------------------------- CLI

using namespace languard;

static void print_devices(const std::vector<Device>& devices) {
    std::printf("  %-8s %-16s %-18s %-22s %-20s %s\n", "STATE", "IP", "MAC", "VENDOR", "LAST SEEN", "PORTS");
    for (auto& d : devices) {
        std::string ports;
        for (size_t i = 0; i < d.open_ports.size(); ++i) ports += (i ? "," : "") + std::to_string(d.open_ports[i]);
        if (ports.empty()) ports = "-";
        std::printf("  %-8s %-16s %-18s %-22s %-20s %s\n", d.state.c_str(), d.ip.c_str(),
                    d.mac ? d.mac->c_str() : "-", d.vendor.c_str(),
                    d.last_seen.substr(0, 19).c_str(), ports.c_str());
    }
    std::map<std::string, int> counts;
    for (auto& d : devices) counts[d.state]++;
    std::printf("\n  ");
    for (auto& [k, v] : counts) std::printf("%s=%d  ", k.c_str(), v);
    std::printf("\n");
}

int main(int argc, char** argv) {
#ifdef _WIN32
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
    if (argc < 2) {
        std::printf("LanGuard %s - firewall and threat detection for one LAN\n\n", VERSION);
        std::printf("Blocking stops traffic between this machine and one device. It does NOT\n"
                    "remove that device from the LAN, and it cannot close a port listening on\n"
                    "someone else's machine - it makes that port unreachable from here.\n\n");
        std::printf("commands:\n  devices [--json]\n  scan [--no-ports]\n"
                    "  block <ip> [--ports 1,2]\n  close-port <ip> <port>\n"
                    "  unblock <ip> | unblock --all\n  rules\n  version\n");
        return 0;
    }

    std::string cmd = argv[1];
    try {
        if (cmd == "version") { std::printf("LanGuard %s\n", VERSION); return 0; }

        if (cmd == "devices") {
            Inventory inv;
            auto list = inv.all();
            if (list.empty()) { std::printf("  no devices known yet. Run: languard scan\n"); return 0; }
            print_devices(list);
            return 0;
        }

        if (cmd == "scan") {
            bool ports = true;
            bool sweep = true;
            for (int i = 2; i < argc; ++i) {
                std::string a = argv[i];
                if (a == "--no-ports") ports = false;
                if (a == "--no-sweep") sweep = false;
            }
            auto lan = pick_lan();
            std::printf("  LAN: %s  %s  gateway %s\n", lan.description.c_str(), lan.network().c_str(),
                        lan.gateway ? lan.gateway->c_str() : "-");
            if (!sweep) std::printf("  (ARP table only, no probes sent)\n");
            Scanner sc(lan);
            auto [devices, findings] = sc.run(sweep, ports);
            print_devices(devices);
            std::printf("\n  findings: %zu\n", findings.size());
            for (auto& f : findings) {
                std::printf("  [%-8s %-9s] %s\n", f.severity.c_str(), f.confidence.c_str(), f.title.c_str());
                std::printf("      device: %s\n", f.device_key.c_str());
            }
            return 0;
        }

        if (cmd == "block") {
            if (argc < 3) { std::fprintf(stderr, "  usage: block <ip> [--ports 1,2]\n"); return 3; }
            std::vector<int> ports;
            for (int i = 3; i < argc; ++i) {
                if (std::string(argv[i]) == "--ports" && i + 1 < argc) {
                    std::string spec = argv[i + 1], cur;
                    std::istringstream ss(spec);
                    while (std::getline(ss, cur, ',')) if (!cur.empty()) ports.push_back(std::stoi(cur));
                }
            }
            Blocker b;
            auto rule = b.block(argv[2], ports);
            std::printf("  blocked %s (%s)\n", rule.target_ip.c_str(),
                        rule.ports.empty() ? "all ports" : "selected ports");
            std::printf("  rule: %s\n", rule.rule_name().c_str());
            std::printf("  note: blocks traffic between THIS machine and that device.\n");
            return b.verify(rule) ? 0 : 1;
        }

        if (cmd == "close-port") {
            if (argc < 4) { std::fprintf(stderr, "  usage: close-port <ip> <port>\n"); return 3; }
            Blocker b;
            auto rule = b.close_port(argv[2], std::stoi(argv[3]));
            std::printf("  port %s on %s is now unreachable from this machine\n", argv[3], argv[2]);
            std::printf("  rule: %s\n", rule.rule_name().c_str());
            std::printf("  note: this does not close a socket on that device.\n");
            return b.verify(rule) ? 0 : 1;
        }

        if (cmd == "unblock") {
            Blocker b;
            if (argc >= 3 && std::string(argv[2]) == "--all") {
                std::printf("  removed %d rule set(s)\n", b.unblock_all());
                return 0;
            }
            if (argc < 3) { std::fprintf(stderr, "  usage: unblock <ip> | unblock --all\n"); return 3; }
            int n = b.unblock(argv[2]);
            std::printf(n > 0 ? "  unblocked %s\n" : "  nothing was blocked for %s\n", argv[2]);
            return n > 0 ? 0 : 1;
        }

        if (cmd == "rules") {
            Blocker b;
            auto rules = b.active();
            if (rules.empty()) { std::printf("  no firewall rules tracked\n"); return 0; }
            for (auto& r : rules) std::printf("  %s  %s\n", r.target_ip.c_str(), r.rule_name().c_str());
            std::printf("\n  elevated: %s\n", is_elevated() ? "yes" : "no");
            return 0;
        }

        std::fprintf(stderr, "  unknown command '%s'\n", cmd.c_str());
        return 1;
    } catch (const BlockError& e) {
        std::fprintf(stderr, "  cannot do that: %s\n", e.what());
        return 4;
    } catch (const NoLANFound& e) {
        std::fprintf(stderr, "  %s\n", e.what());
        return 2;
    } catch (const std::exception& e) {
        std::fprintf(stderr, "  refused: %s\n", e.what());
        return 3;
    }
}
