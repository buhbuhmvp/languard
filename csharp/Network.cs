using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace LanGuard;

/// <summary>
/// LAN interface selection and device discovery.
///
/// The rules that matter, and why they are not optional:
///  * Virtual adapters must be excluded. A machine with Hyper-V, WSL, VirtualBox, Tailscale and
///    a VPN exposes five private addresses; picking the first scans the wrong network.
///  * The MAC OUI is the reliable virtual-adapter signal. VirtualBox's host-only NIC enumerates
///    as plain "Ethernet adapter Ethernet 2" with nothing in the name to mark it virtual.
///  * The gateway belongs to exactly one interface. A fallback returning "any gateway" gives
///    every virtual adapter a default route and hides the real LAN behind a tie-break.
/// </summary>
public static class Network
{
    public static readonly (int Port, string Name, string Severity, string Why)[] RiskyPorts =
    {
        (23,    "Telnet",  "medium", "cleartext remote login; credentials cross the LAN readable"),
        (21,    "FTP",     "medium", "cleartext file transfer; credentials cross the LAN readable"),
        (445,   "SMB",     "medium", "file sharing; the usual ransomware entry point on a home LAN"),
        (3389,  "RDP",     "high",   "remote desktop exposed to the LAN; a brute-force target"),
        (1900,  "UPnP",    "medium", "devices can punch holes through the router without asking"),
        (5555,  "ADB",     "high",   "Android debug bridge; often unauthenticated remote shell"),
        (6379,  "Redis",   "high",   "often unauthenticated; arbitrary file write"),
        (27017, "MongoDB", "high",   "historically unauthenticated by default"),
        (5900,  "VNC",     "high",   "remote screen access, frequently with no password on home kit"),
    };

    public static readonly int[] ProbePorts = { 80, 443, 22, 445, 3389, 8080 };

    private static readonly string[] VirtualMarkers =
    {
        "hyper-v", "vethernet", "virtualbox", "host-only", "wsl", "tailscale", "openvpn",
        "vpn", "loopback", "docker", "vmware", "virtual", "teredo", "isatap", "bluetooth",
        "wi-fi direct", "local area connection*",
    };

    public static readonly Dictionary<string, string> VirtualOui = new()
    {
        ["08:00:27"] = "VirtualBox host-only",
        ["0a:00:27"] = "VirtualBox host-only",
        ["00:15:5d"] = "Hyper-V",
        ["00:50:56"] = "VMware",
        ["00:0c:29"] = "VMware",
        ["02:42"] = "Docker",
        ["00:16:3e"] = "Xen",
    };

    public static readonly Dictionary<string, string> VendorOui = new()
    {
        ["00:1a:2b"] = "Intel", ["3c:52:82"] = "Intel", ["00:13:ef"] = "Realtek",
        ["b8:27:eb"] = "Raspberry Pi", ["dc:a6:32"] = "Raspberry Pi", ["e4:5f:01"] = "Raspberry Pi",
        ["00:1b:63"] = "Apple", ["3c:22:fb"] = "Apple", ["f0:18:98"] = "Apple",
        ["44:07:0b"] = "Google", ["f4:f5:d8"] = "Google",
        ["00:1e:c0"] = "Samsung", ["8c:77:12"] = "Samsung",
        ["00:26:bb"] = "Amazon", ["74:c2:46"] = "Amazon",
        ["00:0c:29"] = "VMware", ["00:50:56"] = "VMware", ["08:00:27"] = "VirtualBox",
        ["0a:00:27"] = "VirtualBox", ["00:15:5d"] = "Hyper-V", ["02:42"] = "Docker",
        ["00:11:32"] = "Synology", ["dc:4f:22"] = "Espressif (ESP32)",
        ["84:0d:8e"] = "Espressif (ESP32)", ["00:17:88"] = "Philips Hue",
        ["ec:b5:fa"] = "Philips Hue",
    };

    public static string UtcNow() => DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss+00:00");

    public static string? NormMac(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        var hex = Regex.Replace(raw, "[^0-9a-fA-F]", "").ToLowerInvariant();
        if (hex.Length != 12) return null;
        var mac = string.Join(":", Enumerable.Range(0, 6).Select(i => hex.Substring(i * 2, 2)));
        if (mac is "00:00:00:00:00:00" or "ff:ff:ff:ff:ff:ff") return null;
        // multicast bit set -> not a host address
        if ((Convert.ToInt32(hex.Substring(0, 2), 16) & 1) != 0) return null;
        return mac;
    }

    public static bool IsLocallyAdministered(string? mac)
    {
        if (string.IsNullOrEmpty(mac)) return false;
        var first = mac.Split(':')[0];
        return (Convert.ToInt32(first, 16) & 0x02) != 0;
    }

    public static string VendorFor(string? mac)
    {
        if (string.IsNullOrEmpty(mac)) return "";
        var oui = string.Join(":", mac.Split(':').Take(3));
        if (VendorOui.TryGetValue(oui, out var v)) return v;
        return IsLocallyAdministered(mac) ? "randomised MAC" : "";
    }

    private static string Run(string exe, string args = "", int timeoutMs = 15000)
    {
        try
        {
            using var p = Process.Start(new ProcessStartInfo(exe, args)
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            });
            if (p is null) return "";
            var output = p.StandardOutput.ReadToEnd();
            if (!p.WaitForExit(timeoutMs))
            {
                try { p.Kill(); } catch { }
            }
            return output;
        }
        catch
        {
            return "";
        }
    }

    public sealed class Interface
    {
        public string Name { get; init; } = "";
        public string Address { get; init; } = "";
        public int Prefix { get; init; } = 24;
        public string? Gateway { get; set; }
        public bool IsVirtual { get; set; }
        public string? Mac { get; set; }
        public string Description { get; set; } = "";

        public IPNetwork Network => IPNetwork.Parse($"{Address}/{Prefix}");
        public override string ToString() => $"{Description} {Address}/{Prefix}";
    }

    /// <summary>Adapter name -> MAC, joined through the registry GUID map.</summary>
    private static Dictionary<string, string> InterfaceMacs()
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var key = @"HKLM\SYSTEM\CurrentControlSet\Control\Network\{4d36e972-e325-11ce-bfc1-08002be10318}";
        var reg = Run("reg", $"query \"{key}\" /s", 25000);

        var names = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        string? current = null;
        foreach (var line in reg.Split('\n'))
        {
            var gm = Regex.Match(line, @"\{([0-9A-Fa-f-]{36})\}\\Connection");
            if (gm.Success) { current = gm.Groups[1].Value.ToLowerInvariant(); continue; }
            var nm = Regex.Match(line, @"^\s+Name\s+REG_SZ\s+(.+)$");
            if (nm.Success && current is not null)
            {
                names[current] = nm.Groups[1].Value.Trim();
                current = null;
            }
        }

        foreach (var line in Run("getmac", "/fo csv /nh").Split('\n'))        {
            var parts = line.Split("\",\"");
            if (parts.Length < 2) continue;
            var mac = NormMac(parts[0].Trim('"', ' '));
            if (mac is null) continue;
            var g = Regex.Match(parts[1], @"\{([0-9A-Fa-f-]{36})\}");
            if (!g.Success) continue;
            if (names.TryGetValue(g.Groups[1].Value.ToLowerInvariant(), out var name))
                result[name] = mac;
        }
        return result;
    }

    public static List<Interface> ListInterfaces()
    {
        var found = new List<Interface>();
        var output = Run("ipconfig");
        string header = "";
        string? addr = null;
        int? prefix = null;

        foreach (var raw in output.Split('\n'))
        {
            var line = raw.TrimEnd();
            if (Regex.IsMatch(line, "adapter", RegexOptions.IgnoreCase) && line.TrimEnd().EndsWith(":"))
            {
                header = line.Trim().TrimEnd(':');
                addr = null; prefix = null;
                continue;
            }
            if (line.Contains("IPv4"))
            {
                var m = Regex.Match(line, @"(\d{1,3}(?:\.\d{1,3}){3})");
                if (!m.Success) continue;
                addr = m.Groups[1].Value;
                var mask = Regex.Match(line, @"(\d{1,3}(?:\.\d{1,3}){3})\s*$");
                prefix = 24;
                if (mask.Success && mask.Groups[1].Value != addr)
                {
                    try { prefix = IPNetwork.Parse($"0.0.0.0/{mask.Groups[1].Value}").PrefixLength; }
                    catch { prefix = 24; }
                }
                if (header.Length > 0)
                {
                    var virt = VirtualMarkers.Any(v => header.Contains(v, StringComparison.OrdinalIgnoreCase));
                    found.Add(new Interface
                    {
                        Name = header, Address = addr, Prefix = prefix.Value,
                        IsVirtual = virt, Description = header,
                    });
                    addr = null; prefix = null;
                }
            }
        }

        var macs = InterfaceMacs();
        foreach (var iface in found)
        {
            var shortName = Regex.Split(iface.Name, "adapter", RegexOptions.IgnoreCase).Last().Trim();
            foreach (var kv in macs)
            {
                if (shortName.Length > 0 &&
                    (string.Equals(shortName, kv.Key, StringComparison.OrdinalIgnoreCase) ||
                     kv.Key.Contains(shortName, StringComparison.OrdinalIgnoreCase) ||
                     shortName.Contains(kv.Key, StringComparison.OrdinalIgnoreCase)))
                {
                    iface.Mac = kv.Value;
                    break;
                }
            }
            if (iface.Mac is not null)
            {
                var oui = string.Join(":", iface.Mac.Split(':').Take(3));
                if (VirtualOui.TryGetValue(oui, out var kind))
                {
                    iface.IsVirtual = true;
                    iface.Description = $"{iface.Description} [{kind}]";
                }
            }
        }

        foreach (var iface in found)
            iface.Gateway = GatewayFor(iface.Name, output);

        return found.GroupBy(i => i.Address).SelectMany(g =>
            g.Where(i => !i.IsVirtual).Take(1).DefaultIfEmpty(g.First())).ToList();
    }

    private static string? GatewayFor(string ifaceName, string ipconfigOutput)
    {
        string? current = null;
        foreach (var raw in ipconfigOutput.Split('\n'))
        {
            var line = raw.Trim();
            if (Regex.IsMatch(line, @"^(ethernet adapter|wireless lan adapter|unknown adapter|tunnel adapter)",
                    RegexOptions.IgnoreCase))
            {
                current = line;
                continue;
            }
            if (current is null || !line.Contains("gateway", StringComparison.OrdinalIgnoreCase)) continue;
            if (!current.Contains(ifaceName.Trim(), StringComparison.OrdinalIgnoreCase)) continue;
            var m = Regex.Match(line, @"(\d{1,3}(?:\.\d{1,3}){3})");
            if (m.Success && !m.Groups[1].Value.StartsWith("0.")) return m.Groups[1].Value;
        }
        return null;
    }

    /// <summary>Choose the physical LAN. Refuses rather than guessing.</summary>
    public static Interface PickLan(bool includeVirtual = false)
    {
        var all = ListInterfaces();
        var candidates = all.Where(i => !IPAddress.Parse(i.Address).Equals(IPAddress.Loopback)
                                        && (includeVirtual || !i.IsVirtual)).ToList();
        if (candidates.Count == 0)
        {
            var listed = all.Count == 0 ? "none" : string.Join(", ", all.Select(i => $"{i.Name} ({i.Address})"));
            throw new InvalidOperationException(
                $"No physical LAN interface found. Only virtual adapters are present ({listed}). " +
                "Connect to the network you want to inspect, or pass --include-virtual.");
        }

        var chosen = candidates
            .OrderByDescending(i => i.Gateway is not null)
            .ThenByDescending(i => IsPrivate(i.Address))
            .ThenByDescending(i => i.Name.Contains("wi-fi", StringComparison.OrdinalIgnoreCase))
            .First();

        if (!IsPrivate(chosen.Address))
            throw new InvalidOperationException(
                $"The only usable interface ({chosen.Name}, {chosen.Address}/{chosen.Prefix}) is not " +
                "on a private network. LanGuard only inspects private LAN ranges.");
        return chosen;
    }

    private static bool IsPrivate(string address)
    {
        if (!IPAddress.TryParse(address, out var ip)) return false;
        var b = ip.GetAddressBytes();
        if (b.Length != 4) return false;
        return b[0] == 10
            || (b[0] == 172 && b[1] >= 16 && b[1] <= 31)
            || (b[0] == 192 && b[1] == 168);
    }

    public sealed record ArpEntry(string Ip, string Mac, string Source);

    public static List<ArpEntry> ReadArpTable()
    {
        var entries = new List<ArpEntry>();
        foreach (var line in Run("arp", "-a").Split('\n'))
        {
            var m = Regex.Match(line, @"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F-]{17})\s+(\S+)");
            if (!m.Success) continue;
            var mac = NormMac(m.Groups[2].Value);
            if (mac is null) continue;
            entries.Add(new ArpEntry(m.Groups[1].Value, mac,
                m.Groups[3].Value.Equals("static", StringComparison.OrdinalIgnoreCase) ? "arp-static" : "arp"));
        }
        return entries;
    }

    public static bool TcpAlive(string ip, float timeoutSeconds = 0.4f)
    {
        foreach (var port in ProbePorts)
        {
            try
            {
                using var c = new TcpClient();
                var task = c.ConnectAsync(ip, port);
                if (task.Wait(TimeSpan.FromSeconds(timeoutSeconds))) return true;
            }
            catch { }
        }
        return false;
    }

    public static bool IcmpAlive(string ip, int timeoutMs = 400)
    {
        try
        {
            using var ping = new Ping();
            var reply = ping.Send(ip, timeoutMs);
            return reply.Status == IPStatus.Success;
        }
        catch { return false; }
    }

    public static List<int> OpenPorts(string ip, IEnumerable<int>? ports = null, float timeoutSeconds = 0.35f)
    {
        var list = (ports ?? RiskyPorts.Select(r => r.Port).Concat(ProbePorts)).Distinct().ToList();
        var hits = new List<int>();
        Parallel.ForEach(list, new ParallelOptions { MaxDegreeOfParallelism = 32 }, port =>
        {
            try
            {
                using var c = new TcpClient();
                var task = c.ConnectAsync(ip, port);
                if (task.Wait(TimeSpan.FromSeconds(timeoutSeconds)))
                    lock (hits) hits.Add(port);
            }
            catch { }
        });
        hits.Sort();
        return hits;
    }
}
