using System.Security.Principal;

namespace LanGuard;

/// <summary>
/// Firewall enforcement: firewall blocks and port closure.
///
/// Two capabilities, named apart because conflating them is how a tool lies:
///
/// BLOCK  (enforced, survives reboot) - a Windows Firewall rule stopping traffic between this
///        machine and one device, on every port or named ports. This is real: the OS packet
///        filter drops the packets. It protects THIS machine and blocks this machine's access.
///
/// CLOSE PORT is a BLOCK scoped to one port. It cannot close a listening socket on another
/// machine - that socket belongs to that machine's OS. It makes the port unreachable from here.
/// </summary>
public static class Blocker
{
    public const string RulePrefix = "LanGuard";

    public sealed class Rule
    {
        [System.Text.Json.Serialization.JsonPropertyName("target_ip")]
        public string TargetIp { get; init; } = "";
        [System.Text.Json.Serialization.JsonPropertyName("ports")]
        public List<int> Ports { get; init; } = new();
        [System.Text.Json.Serialization.JsonPropertyName("direction")]
        public string Direction { get; init; } = "both";
        [System.Text.Json.Serialization.JsonPropertyName("created")]
        public string Created { get; init; } = Network.UtcNow();
        [System.Text.Json.Serialization.JsonPropertyName("reason")]
        public string Reason { get; init; } = "";

        public string RuleName
        {
            get
            {
                var ports = Ports.Count == 0 ? "all" : string.Join("-", Ports.OrderBy(p => p));
                return $"{RulePrefix}-{TargetIp.Replace(".", "_")}-{ports}-{Direction}";
            }
        }
    }

    public static bool IsElevated()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch { return false; }
    }

    private static readonly string StatePath =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            "LanGuard", "blocks.json");

    private static string Netsh(string args)
    {
        try
        {
            using var p = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(
                "netsh", args)
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            });
            if (p is null) return "";
            var text = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
            p.WaitForExit(30000);
            return text;
        }
        catch (Exception ex) { return ex.Message; }
    }

    /// <summary>Refuse anything that would cut this machine off from its own network.</summary>
    public static void Validate(string targetIp, IEnumerable<int> ports)
    {
        if (!System.Net.IPAddress.TryParse(targetIp, out var addr))
            throw new ArgumentException($"'{targetIp}' is not an IP address");
        if (System.Net.IPAddress.IsLoopback(addr))
            throw new ArgumentException("Refusing to block loopback: it is this machine's own stack.");
        if (!Validator.IsPrivate(addr))
            throw new ArgumentException(
                $"{addr} is not a private address. LanGuard only blocks devices on the LAN it is attached to.");
        foreach (var p in ports)
            if (p is < 1 or > 65535)
                throw new ArgumentException($"port {p} out of range");
    }

    public static Rule Block(string targetIp, IEnumerable<int>? ports = null, string direction = "both",
                             string reason = "")
    {
        var portList = (ports ?? Enumerable.Empty<int>()).Distinct().OrderBy(p => p).ToList();
        Validate(targetIp, portList);

        if (!IsElevated())
            throw new UnauthorizedAccessException(
                "Firewall blocks need Administrator. Run LanGuard elevated, or use 'pause' " +
                "(ARP redirect) which needs Npcap but not the firewall.");

        var rule = new Rule { TargetIp = targetIp, Ports = portList, Direction = direction, Reason = reason };
        var dirs = direction == "both" ? new[] { "in", "out" } : new[] { direction };

        foreach (var d in dirs)
        {
            Netsh($"advfirewall firewall delete rule name=\"{rule.RuleName}-{d}\"");
            var args = $"advfirewall firewall add rule name=\"{rule.RuleName}-{d}\" dir={d} " +
                       $"action=block remoteip={targetIp}";
            if (portList.Count > 0)
                args += " protocol=TCP localport=" + string.Join(",", portList);
            var output = Netsh(args);
            if (!output.Contains("Ok", StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException($"netsh refused the rule: {output.Trim()}");
        }

        var all = Load();
        all[rule.RuleName] = rule;
        Save(all);
        return rule;
    }

    public static Rule ClosePort(string targetIp, int port, string reason = "")
        => Block(targetIp, new[] { port }, "both", reason);

    public static int Unblock(string targetIp)
    {
        var all = Load();
        var removed = 0;
        foreach (var (name, rule) in all.Where(kv => kv.Value.TargetIp == targetIp).ToList())
        {
            foreach (var d in new[] { "in", "out" })
                Netsh($"advfirewall firewall delete rule name=\"{name}-{d}\"");
            all.Remove(name);
            removed++;
        }
        if (removed > 0) Save(all);
        return removed;
    }

    public static int UnblockAll()
    {
        var total = 0;
        foreach (var ip in Load().Values.Select(r => r.TargetIp).Distinct().ToList())
            total += Unblock(ip);
        return total;
    }

    /// <summary>Ask Windows whether the rule exists, rather than trusting our own state file.</summary>
    public static bool Verify(Rule rule)
    {
        var output = Netsh($"advfirewall firewall show rule name=\"{rule.RuleName}-in\"");
        return output.Contains(rule.TargetIp, StringComparison.OrdinalIgnoreCase);
    }

    public static List<Rule> Active() =>
        Load().Values.OrderBy(r => r.TargetIp).ThenBy(r => r.Ports.Count).ToList();

    private static Dictionary<string, Rule> Load()
    {
        try
        {
            if (!File.Exists(StatePath)) return new();
            var text = File.ReadAllText(StatePath);
            var list = System.Text.Json.JsonSerializer.Deserialize<List<Rule>>(text);
            return (list ?? new()).ToDictionary(r => r.RuleName);
        }
        catch { return new(); }
    }

    private static void Save(Dictionary<string, Rule> rules)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(StatePath)!);
            File.WriteAllText(StatePath,
                System.Text.Json.JsonSerializer.Serialize(rules.Values.ToList(),
                    new System.Text.Json.JsonSerializerOptions { WriteIndented = true }));
        }
        catch { /* state is advisory; the firewall rule is the truth */ }
    }
}

internal static class Validator
{
    public static bool IsPrivate(System.Net.IPAddress ip)
    {
        var b = ip.GetAddressBytes();
        if (b.Length != 4 || ip.Equals(System.Net.IPAddress.Loopback)) return false;
        return b[0] == 10
            || (b[0] == 172 && b[1] >= 16 && b[1] <= 31)
            || (b[0] == 192 && b[1] == 168);
    }
}
