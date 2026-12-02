using System.Net;
using System.Net.NetworkInformation;

namespace LanGuard;

/// <summary>Discovery plus threat checks. One instance per LAN; no default target.</summary>
public sealed class Scanner
{
    public sealed record Finding(string DeviceKey, string Title, string Severity,
        string Confidence, string Evidence, string Detail, string At);

    public static readonly Dictionary<string, int> SeverityOrder = new()
    {
        ["info"] = 0, ["low"] = 1, ["medium"] = 2, ["high"] = 3, ["critical"] = 4,
    };

    private readonly Network.Interface _lan;
    private readonly Inventory _inventory;
    public List<Finding> Findings { get; private set; } = new();

    public Scanner(Network.Interface lan, Inventory? inventory = null)
    {
        _lan = lan;
        _inventory = inventory ?? new Inventory();
    }

    /// <summary>Usable host addresses in a /24-style block, excluding network and broadcast.</summary>
    private static List<string> HostAddresses(IPNetwork net)
    {
        var hosts = new List<string>();
        var b = net.BaseAddress.GetAddressBytes();
        if (b.Length != 4) return hosts
            ;
        int mask = net.PrefixLength;
        if (mask < 24 || mask > 30) return hosts;   // refuse to enumerate anything larger: a /16

        uint baseInt = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
        uint size = 1u << (32 - mask);
        for (uint i = 1; i < size - 1; i++)
        {
            uint v = baseInt + i;
            hosts.Add($"{(v >> 24) & 0xFF}.{(v >> 16) & 0xFF}.{(v >> 8) & 0xFF}.{v & 0xFF}");
        }
        return hosts;
    }

    public List<Inventory.Device> Discover(bool sweep = true)
    {
        var seen = new Dictionary<string, Inventory.Device>();
        var now = Network.UtcNow();

        foreach (var entry in Network.ReadArpTable())
        {
            if (!IPAddress.TryParse(entry.Ip, out var addr) || !_lan.Network.Contains(addr)) continue;
            var key = entry.Mac ?? $"ip:{entry.Ip}";
            if (!seen.TryGetValue(key, out var dev))
            {
                dev = new Inventory.Device
                {
                    Ip = entry.Ip, Mac = entry.Mac, FirstSeen = now, State = "idle",
                };
                seen[key] = dev;
            }
            dev.LastSeen = now;
            dev.Vendor = Network.VendorFor(entry.Mac);
        }

        if (sweep)
        {
            var hosts = HostAddresses(_lan.Network);

            Parallel.ForEach(hosts, new ParallelOptions { MaxDegreeOfParallelism = 64 }, ip =>
            {
                bool alive;
                try { alive = Network.IcmpAlive(ip); }
                catch { alive = false; }
                if (!alive) alive = Network.TcpAlive(ip);
                if (!alive) return;

                lock (seen)
                {
                    var match = seen.Values.FirstOrDefault(d => d.Ip == ip);
                    if (match is not null)
                    {
                        match.State = "active";
                        match.LastSeen = Network.UtcNow();
                    }
                    else
                    {
                        var dev = new Inventory.Device
                        {
                            Ip = ip, Mac = null, State = "active",
                            FirstSeen = Network.UtcNow(), LastSeen = Network.UtcNow(),
                        };
                        dev.Notes.Add("no MAC observed: identity is the IP, which DHCP may reassign");
                        seen[$"ip:{ip}"] = dev;
                    }
                }
            });
        }

        var me = seen.Values.FirstOrDefault(d => d.Ip == _lan.Address);
        if (me is not null)
        {
            me.State = "active";
            if (!me.Notes.Contains("this machine")) me.Notes.Add("this machine");
        }
        else
        {
            // A host does not ARP itself, so this machine is often absent from its own ARP
            // table and would otherwise be marked 'gone' by its own scan.
            var self = new Inventory.Device
            {
                Ip = _lan.Address, Mac = _lan.Mac, State = "active",
                FirstSeen = Network.UtcNow(), LastSeen = Network.UtcNow(),
                Vendor = Network.VendorFor(_lan.Mac),
            };
            self.Notes.Add("this machine");
            seen[self.Key] = self;
        }

        foreach (var dev in seen.Values) _inventory.Observe(dev);
        _inventory.MarkAbsent(seen.Keys.ToHashSet());

        return _inventory.All();
    }

    public List<Finding> CheckDevice(Inventory.Device dev, bool portScan = true)
    {
        var output = new List<Finding>();

        if (portScan && dev.State != "gone")
        {
            var ports = Network.OpenPorts(dev.Ip);
            dev.OpenPorts = ports;
            foreach (var port in ports)
            {
                var risky = Network.RiskyPorts.FirstOrDefault(r => r.Port == port);
                if (risky.Name is null) continue;
                output.Add(new Finding(dev.Key, $"{risky.Name} open on port {port}",
                    risky.Severity, "confirmed",
                    $"TCP connect to {dev.Ip}:{port} succeeded", risky.Why, Network.UtcNow()));
            }
        }

        if (string.IsNullOrEmpty(dev.Vendor) && dev.Mac is not null)
            output.Add(new Finding(dev.Key, "Unknown hardware vendor", "low", "confirmed",
                $"MAC {dev.Mac} is not in the local vendor table and is not randomised",
                "Not necessarily bad - small vendors are absent from any bundled table. It does " +
                "mean the device cannot be identified by make.", Network.UtcNow()));

        if (dev.Mac is not null && dev.State == "gone")
            output.Add(new Finding(dev.Key, "Device offline", "info", "confirmed",
                $"last seen {dev.LastSeen}", "No longer answering on this LAN.", Network.UtcNow()));

        dev.Risk = output.Count == 0 ? 0 : output.Max(f => SeverityOrder[f.Severity]);
        Findings.AddRange(output);
        return output;
    }

    public List<Finding> CheckArpSpoofing()
    {
        var output = new List<Finding>();
        if (_lan.Gateway is null) return output;
        var macs = Network.ReadArpTable()
            .Where(e => e.Ip == _lan.Gateway)
            .Select(e => e.Mac)
            .Distinct()
            .ToList();
        if (macs.Count > 1)
            output.Add(new Finding($"gateway:{_lan.Gateway}", "Gateway MAC changed mid-scan",
                "high", "likely",
                $"gateway {_lan.Gateway} answered with MACs {string.Join(", ", macs)}",
                "Either the router was replaced, or something is impersonating it. " +
                "Impersonating the gateway is how LAN traffic gets intercepted.", Network.UtcNow()));
        return output;
    }

    public (List<Inventory.Device> Devices, List<Finding> Findings) Run(bool sweep = true, bool portScan = true)
    {
        Findings = new List<Finding>();
        var devices = Discover(sweep);
        foreach (var dev in devices) CheckDevice(dev, portScan);
        Findings.AddRange(CheckArpSpoofing());
        Findings = Findings.OrderByDescending(f => SeverityOrder[f.Severity]).ToList();
        return (devices, Findings);
    }
}
