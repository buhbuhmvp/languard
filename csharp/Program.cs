namespace LanGuard;

/// <summary>LanGuard CLI. Mirrors the Python command surface so scripts port between them.</summary>
public static class Program
{
    private const string Banner = """
LanGuard 1.0.0 - firewall and threat detection for one LAN

Blocking stops traffic between this machine and one device. It does NOT remove that device
from the LAN, and it cannot close a port listening on someone else's machine - it makes that
port unreachable from here.
""";

    public static int Main(string[] args)
    {
        if (args.Length == 0 || args[0] is "-h" or "--help" or "help")
        {
            Console.WriteLine(Banner);
            Console.WriteLine("""
commands:
  devices [--json]                 list the device inventory
  scan [--json] [--no-ports]       discover devices and run checks
  block <ip> [--ports 1,2] [--reason TEXT]
  close-port <ip> <port>           block one port on one device
  unblock <ip> | unblock --all
  rules                            show active firewall rules
  version
""");
            return 0;
        }

        try
        {
            return args[0] switch
            {
                "version" or "--version" => PrintVersion(),
                "devices" => Devices(args),
                "scan" => Scan(args),
                "block" => Block(args),
                "close-port" => ClosePort(args),
                "unblock" => Unblock(args),
                "rules" => Rules(),
                _ => Unknown(args[0]),
            };
        }
        catch (InvalidOperationException ex)
        {
            Console.Error.WriteLine($"  {ex.Message}");
            return 2;
        }
        catch (UnauthorizedAccessException ex)
        {
            Console.Error.WriteLine($"  cannot do that: {ex.Message}");
            return 4;
        }
        catch (ArgumentException ex)
        {
            Console.Error.WriteLine($"  refused: {ex.Message}");
            return 3;
        }
    }

    private static int PrintVersion()
    {
        Console.WriteLine("LanGuard 1.0.0");
        return 0;
    }

    private static int Unknown(string cmd)
    {
        Console.Error.WriteLine($"  unknown command '{cmd}'. Try --help");
        return 1;
    }

    private static void PrintDevices(List<Inventory.Device> devices)
    {
        Console.WriteLine($"{"STATE",-8} {"IP",-16} {"MAC",-18} {"VENDOR",-22} {"LAST SEEN",-20} PORTS");
        foreach (var d in devices)
        {
            var ports = d.OpenPorts.Count > 0 ? string.Join(",", d.OpenPorts) : "-";
            var vendor = d.Vendor.Length > 22 ? d.Vendor[..22] : d.Vendor;
            Console.WriteLine($"{d.State,-8} {d.Ip,-16} {d.Mac ?? "-",-18} {vendor,-22} " +
                              $"{(d.LastSeen.Length >= 19 ? d.LastSeen[..19] : d.LastSeen),-20} {ports}");
        }
        var counts = devices.GroupBy(d => d.State).OrderBy(g => g.Key)
            .Select(g => $"{g.Key}={g.Count()}");
        Console.WriteLine();
        Console.WriteLine("  " + string.Join("  ", counts));
    }

    private static int Devices(string[] args)
    {
        var inv = new Inventory();
        var list = inv.All();
        if (list.Count == 0)
        {
            Console.WriteLine("  no devices known yet. Run: languard scan");
            return 0;
        }
        if (args.Contains("--json"))
            Console.WriteLine(System.Text.Json.JsonSerializer.Serialize(list,
                new System.Text.Json.JsonSerializerOptions { WriteIndented = true }));
        else
            PrintDevices(list);
        return 0;
    }

    private static int Scan(string[] args)
    {
        var lan = Network.PickLan(args.Contains("--include-virtual"));
        Console.WriteLine($"  LAN: {lan.Description}  {lan.Address}/{lan.Prefix}  " +
                          $"gateway {lan.Gateway ?? "-"}");

        var scanner = new Scanner(lan, new Inventory());
        var (devices, findings) = scanner.Run(sweep: true, portScan: !args.Contains("--no-ports"));

        if (args.Contains("--json"))
        {
            Console.WriteLine(System.Text.Json.JsonSerializer.Serialize(new { devices, findings },
                new System.Text.Json.JsonSerializerOptions { WriteIndented = true }));
            return 0;
        }

        PrintDevices(devices);
        Console.WriteLine();
        Console.WriteLine($"  findings: {findings.Count}");
        foreach (var f in findings)
        {
            Console.WriteLine($"  [{f.Severity.ToUpper(),-8} {f.Confidence,-9}] {f.Title}");
            Console.WriteLine($"      device: {f.DeviceKey}");
            Console.WriteLine($"      why:    {(f.Detail.Length > 140 ? f.Detail[..140] : f.Detail)}");
        }
        return 0;
    }

    private static int Block(string[] args)
    {
        if (args.Length < 2)
        {
            Console.Error.WriteLine("  usage: block <ip> [--ports 1,2] [--reason TEXT]");
            return 3;
        }
        var ip = args[1];
        var ports = Array.Empty<int>();
        var idx = Array.IndexOf(args, "--ports");
        if (idx >= 0 && idx + 1 < args.Length)
            ports = args[idx + 1].Split(',').Select(int.Parse).ToArray();

        var rule = Blocker.Block(ip, ports, "both", args.Contains("--reason")
            ? args[Array.IndexOf(args, "--reason") + 1] : "");
        Console.WriteLine($"  blocked {rule.TargetIp} " +
                          $"{(rule.Ports.Count == 0 ? "all ports" : "ports " + string.Join(",", rule.Ports))}");
        Console.WriteLine($"  rule: {rule.RuleName}");
        Console.WriteLine("  note: this blocks traffic between THIS machine and that device. " +
                          "The device remains on the LAN.");
        return Blocker.Verify(rule) ? 0 : 1;
    }

    private static int ClosePort(string[] args)
    {
        if (args.Length < 3)
        {
            Console.Error.WriteLine("  usage: close-port <ip> <port>");
            return 3;
        }
        var rule = Blocker.ClosePort(args[1], int.Parse(args[2]));
        Console.WriteLine($"  port {args[2]} on {args[1]} is now unreachable from this machine");
        Console.WriteLine($"  rule: {rule.RuleName}");
        Console.WriteLine("  note: this does not close a socket on that device - it blocks the port here.");
        return Blocker.Verify(rule) ? 0 : 1;
    }

    private static int Unblock(string[] args)
    {
        if (args.Contains("--all"))
        {
            Console.WriteLine($"  removed {Blocker.UnblockAll()} rule set(s)");
            return 0;
        }
        if (args.Length < 2)
        {
            Console.Error.WriteLine("  usage: unblock <ip> | unblock --all");
            return 3;
        }
        var n = Blocker.Unblock(args[1]);
        Console.WriteLine(n > 0 ? $"  unblocked {args[1]} ({n} rule set(s))"
                                : $"  nothing was blocked for {args[1]}");
        return n > 0 ? 0 : 1;
    }

    private static int Rules()
    {
        var rules = Blocker.Active();
        if (rules.Count == 0)
        {
            Console.WriteLine("  no firewall rules");
            return 0;
        }
        Console.WriteLine($"{"TARGET",-16} {"PORTS",-14} {"DIR",-6} CREATED");
        foreach (var r in rules)
            Console.WriteLine($"{r.TargetIp,-16} " +
                              $"{(r.Ports.Count == 0 ? "all" : string.Join(",", r.Ports)),-14} " +
                              $"{r.Direction,-6} {r.Created}");
        Console.WriteLine();
        Console.WriteLine($"  elevated: {Blocker.IsElevated()}");
        return 0;
    }
}
