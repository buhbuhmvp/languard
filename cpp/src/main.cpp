// LanGuard C++ CLI. The engine (scanner + blocker) lives in engine.cpp so the GUI can link it
// without pulling in a second main().
#include "languard.hpp"

#include <cstdio>
#include <map>
#include <sstream>
#include <string>
#include <vector>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#endif

using namespace languard;

// ---------------------------------------------------------------- CLI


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
