using System.Net;

namespace LanGuard;

/// <summary>Persistent device inventory: append-only observation log, collapsed to latest per MAC.</summary>
public sealed class Inventory
{
    public sealed class Device
    {
        public string Ip { get; set; } = "";
        public string? Mac { get; set; }
        public string State { get; set; } = "gone";
        public string FirstSeen { get; set; } = Network.UtcNow();
        public string LastSeen { get; set; } = Network.UtcNow();
        public string Vendor { get; set; } = "";
        public List<int> OpenPorts { get; set; } = new();
        public int Risk { get; set; }
        public List<string> Notes { get; set; } = new();

        public string Key => Mac ?? $"ip:{Ip}";
    }

    private sealed class Record
    {
        // snake_case names, because the JSONL log is shared with the Python and Ruby ports.
        // PascalCase here silently bound nothing and produced one blank device per line.
        [System.Text.Json.Serialization.JsonPropertyName("seen_at")] public string SeenAt { get; set; } = "";
        [System.Text.Json.Serialization.JsonPropertyName("first_seen")] public string FirstSeen { get; set; } = "";
        [System.Text.Json.Serialization.JsonPropertyName("ip")] public string Ip { get; set; } = "";
        [System.Text.Json.Serialization.JsonPropertyName("mac")] public string? Mac { get; set; }
        [System.Text.Json.Serialization.JsonPropertyName("state")] public string State { get; set; } = "idle";
        [System.Text.Json.Serialization.JsonPropertyName("vendor")] public string Vendor { get; set; } = "";
        [System.Text.Json.Serialization.JsonPropertyName("open_ports")] public List<int>? OpenPorts { get; set; }
        [System.Text.Json.Serialization.JsonPropertyName("risk")] public int Risk { get; set; }
        [System.Text.Json.Serialization.JsonPropertyName("notes")] public List<string>? Notes { get; set; }
    }

    public Dictionary<string, Device> Devices { get; } = new();
    public string Path { get; }

    public Inventory(string? path = null)
    {
        Path = path ?? System.IO.Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            "LanGuard", "devices.jsonl");
        Load();
    }

    private void Load()
    {
        Devices.Clear();
        if (!File.Exists(Path)) return;
        foreach (var line in File.ReadLines(Path))
        {
            if (string.IsNullOrWhiteSpace(line)) continue;
            Record? rec;
            try { rec = System.Text.Json.JsonSerializer.Deserialize<Record>(line); }
            catch { continue; }   // a torn final line from a crash must not lose the file
            if (rec is null) continue;
            Apply(rec);
        }
        // Deduplicate on load, not only in MarkAbsent: a device first seen without a MAC keeps
        // an ip: record, and once its MAC is learned it gains a second key. Both describe one
        // machine, and the stale entry surfaced as the same host listed twice.
        var macByIp = Devices.Values
            .Where(d => d.Mac is not null)
            .GroupBy(d => d.Ip)
            .ToDictionary(g => g.Key, g => g.First().Mac!);
        foreach (var stale in Devices.Keys
                     .Where(k => k.StartsWith("ip:") && macByIp.ContainsKey(Devices[k].Ip))
                     .ToList())
            Devices.Remove(stale);
    }

    private void Apply(Record rec)
    {
        var key = rec.Mac ?? $"ip:{rec.Ip}";
        if (!Devices.TryGetValue(key, out var dev))
        {
            dev = new Device
            {
                Ip = rec.Ip,
                Mac = rec.Mac,
                FirstSeen = string.IsNullOrEmpty(rec.FirstSeen) ? rec.SeenAt : rec.FirstSeen,
            };
            Devices[key] = dev;
        }
        if (!string.IsNullOrEmpty(rec.Ip)) dev.Ip = rec.Ip;
        if (!string.IsNullOrEmpty(rec.SeenAt)) dev.LastSeen = rec.SeenAt;
        if (!string.IsNullOrEmpty(rec.State)) dev.State = rec.State;
        if (!string.IsNullOrEmpty(rec.Vendor)) dev.Vendor = rec.Vendor;
        if (rec.OpenPorts is not null) dev.OpenPorts = rec.OpenPorts;
        dev.Risk = rec.Risk;
        if (rec.Notes is not null)
            foreach (var n in rec.Notes)
                if (!dev.Notes.Contains(n)) dev.Notes.Add(n);
    }

    public void Observe(Device dev)
    {
        var rec = new Record
        {
            SeenAt = Network.UtcNow(), FirstSeen = dev.FirstSeen, Ip = dev.Ip, Mac = dev.Mac,
            State = dev.State, Vendor = dev.Vendor, OpenPorts = dev.OpenPorts, Risk = dev.Risk,
            Notes = dev.Notes,
        };
        Apply(rec);
        try
        {
            Directory.CreateDirectory(System.IO.Path.GetDirectoryName(Path)!);
            File.AppendAllText(Path, System.Text.Json.JsonSerializer.Serialize(rec) + "\n");
        }
        catch { /* a full disk must not abort a scan that already succeeded */ }
    }

    /// <summary>
    /// Flip devices NOT observed this scan to 'gone', preserving last_seen, and persist it.
    ///
    /// Without the seen-set this flips every device - including the gateway that just answered.
    /// Without persisting, the change lives only in memory and a reload resurrects the device.
    /// </summary>
    public List<Device> MarkAbsent(HashSet<string> seenKeys)
    {
        // A device first seen without a MAC gets a different key once its MAC is learned, and
        // both records then describe one machine - the stale one showed up as a phantom 'gone'
        // entry for this very host. Drop the IP-keyed record when a MAC-keyed one exists.
        var macByIp = Devices.Values
            .Where(d => d.Mac is not null)
            .GroupBy(d => d.Ip)
            .ToDictionary(g => g.Key, g => g.First().Mac!);
        foreach (var stale in Devices.Keys
                     .Where(k => k.StartsWith("ip:") && macByIp.ContainsKey(Devices[k].Ip))
                     .ToList())
            Devices.Remove(stale);

        var changed = new List<Device>();
        foreach (var (key, dev) in Devices)
        {
            if (seenKeys.Contains(key)) continue;
            if (dev.State is "active" or "idle")
            {
                dev.State = "gone";
                changed.Add(dev);
            }
        }
        if (changed.Count == 0) return changed;

        try
        {
            Directory.CreateDirectory(System.IO.Path.GetDirectoryName(Path)!);
            using var w = File.AppendText(Path);
            foreach (var dev in changed)
            {
                // Written with the device's EXISTING last_seen: the point of 'gone' is that
                // nothing was heard from it.
                w.WriteLine(System.Text.Json.JsonSerializer.Serialize(new Record
                {
                    SeenAt = dev.LastSeen, FirstSeen = dev.FirstSeen, Ip = dev.Ip, Mac = dev.Mac,
                    State = "gone", Vendor = dev.Vendor, OpenPorts = dev.OpenPorts,
                    Risk = dev.Risk, Notes = dev.Notes,
                }));
            }
        }
        catch { }
        return changed;
    }

    public List<Device> All() => Devices.Values
        .OrderBy(d => d.State == "gone")
        .ThenBy(d => IPAddress.TryParse(d.Ip, out var a) ? (uint)BitConverter.ToInt32(a.GetAddressBytes().Reverse().ToArray()) : uint.MaxValue)
        .ToList();
}
