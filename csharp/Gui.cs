using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace LanGuard;

/// <summary>
/// LanGuard desktop console (WinForms).
///
/// Scanning runs on a background task and marshals results back through the UI thread; a /24
/// sweep takes seconds and doing it inline freezes the window, which reads as a crash.
///
/// The enforcement buttons are disabled when the process is not elevated, with the reason shown
/// in the status strip. A button that silently does nothing is worse than one that explains why.
/// </summary>
public sealed class MainForm : Form
{
    private readonly DataGridView _grid = new();
    private readonly ListView _findings = new();
    private readonly TextBox _log = new();
    private readonly Label _lanLabel = new();
    private readonly Label _summary = new();
    private readonly Label _privLabel = new();
    private readonly Button _scanBtn = new();
    private readonly Button _blockBtn = new();
    private readonly Button _closePortBtn = new();
    private readonly Button _unblockBtn = new();
    private readonly ComboBox _filter = new();

    private Network.Interface? _lan;
    private List<Inventory.Device> _devices = new();
    private bool _busy;

    public MainForm()
    {
        Text = "LanGuard 1.0.0";
        Width = 1180;
        Height = 760;
        MinimumSize = new Size(860, 560);
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = Color.FromArgb(15, 17, 21);
        ForeColor = Color.FromArgb(230, 233, 239);
        Font = new Font("Segoe UI", 9F);

        BuildLayout();
        DetectLan();
        RefreshInventory();

        if (!Blocker.IsElevated())
            Log("Not elevated: firewall blocks will be refused. Restart as Administrator to enable them.");
    }

    private void BuildLayout()
    {
        // --- header -------------------------------------------------------
        var header = new Panel { Dock = DockStyle.Top, Height = 56, Padding = new Padding(12, 10, 12, 6) };

        _lanLabel.AutoSize = true;
        _lanLabel.Location = new Point(12, 8);
        _lanLabel.Font = new Font("Segoe UI", 10F, FontStyle.Bold);

        _privLabel.AutoSize = true;
        _privLabel.Location = new Point(12, 30);
        _privLabel.Font = new Font("Segoe UI", 8.5F);
        if (Blocker.IsElevated())
        {
            _privLabel.Text = "Administrator — blocks enabled";
            _privLabel.ForeColor = Color.FromArgb(74, 222, 128);
        }
        else
        {
            _privLabel.Text = "Not elevated — read-only";
            _privLabel.ForeColor = Color.FromArgb(210, 153, 34);
        }

        _scanBtn.Text = "Scan network";
        _scanBtn.Size = new Size(120, 30);
        _scanBtn.Anchor = AnchorStyles.Top | AnchorStyles.Right;
        _scanBtn.FlatStyle = FlatStyle.Flat;
        _scanBtn.Click += async (_, _) => await ScanAsync();

        header.Controls.AddRange(new Control[] { _lanLabel, _privLabel, _scanBtn });
        header.Resize += (_, _) => _scanBtn.Location = new Point(header.Width - 140, 12);
        Controls.Add(header);

        // --- summary ------------------------------------------------------
        _summary.Dock = DockStyle.Top;
        _summary.Height = 30;
        _summary.Padding = new Padding(14, 6, 0, 0);
        Controls.Add(_summary);

        // --- action bar ---------------------------------------------------
        var actions = new FlowLayoutPanel { Dock = DockStyle.Top, Height = 42, Padding = new Padding(12, 6, 0, 0) };

        _filter.Items.AddRange(new object[] { "all", "active", "idle", "gone" });
        _filter.SelectedIndex = 0;
        _filter.Width = 90;
        _filter.DropDownStyle = ComboBoxStyle.DropDownList;
        _filter.SelectedIndexChanged += (_, _) => RenderDevices();

        _blockBtn.Text = "Block all traffic";
        _blockBtn.AutoSize = true;
        _blockBtn.FlatStyle = FlatStyle.Flat;
        _blockBtn.Click += (_, _) => BlockSelected();

        _closePortBtn.Text = "Close port 3389";
        _closePortBtn.AutoSize = true;
        _closePortBtn.FlatStyle = FlatStyle.Flat;
        _closePortBtn.Click += (_, _) => CloseSelectedPort();

        _unblockBtn.Text = "Unblock";
        _unblockBtn.AutoSize = true;
        _unblockBtn.FlatStyle = FlatStyle.Flat;
        _unblockBtn.Click += (_, _) => UnblockSelected();

        actions.Controls.AddRange(new Control[]
        {
            new Label { Text = "Filter:", AutoSize = true, Padding = new Padding(0, 8, 4, 0) },
            _filter, _blockBtn, _closePortBtn, _unblockBtn,
        });
        Controls.Add(actions);

        // --- log (bottom) -------------------------------------------------
        _log.Dock = DockStyle.Bottom;
        _log.Height = 130;
        _log.Multiline = true;
        _log.ScrollBars = ScrollBars.Vertical;
        _log.ReadOnly = true;
        _log.BackColor = Color.FromArgb(23, 26, 33);
        _log.ForeColor = Color.FromArgb(139, 147, 167);
        _log.Font = new Font("Cascadia Mono", 8.5F);
        _log.BorderStyle = BorderStyle.None;
        Controls.Add(_log);

        // --- device grid --------------------------------------------------
        _grid.Dock = DockStyle.Fill;
        _grid.AllowUserToAddRows = false;
        _grid.AllowUserToDeleteRows = false;
        _grid.ReadOnly = true;
        _grid.SelectionMode = DataGridViewSelectionMode.FullRowSelect;
        _grid.MultiSelect = false;
        _grid.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill;
        _grid.BackgroundColor = Color.FromArgb(23, 26, 33);
        _grid.BorderStyle = BorderStyle.None;
        _grid.GridColor = Color.FromArgb(38, 43, 54);
        _grid.EnableHeadersVisualStyles = false;
        _grid.ColumnHeadersDefaultCellStyle.BackColor = Color.FromArgb(23, 26, 33);
        _grid.ColumnHeadersDefaultCellStyle.ForeColor = Color.FromArgb(139, 147, 167);
        _grid.DefaultCellStyle.BackColor = Color.FromArgb(23, 26, 33);
        _grid.DefaultCellStyle.ForeColor = Color.FromArgb(230, 233, 239);
        _grid.DefaultCellStyle.SelectionBackColor = Color.FromArgb(40, 70, 130);

        foreach (var (name, width) in new[]
                 {
                     ("State", 80), ("IP", 130), ("MAC", 140), ("Vendor", 150),
                     ("Last seen", 150), ("Risk", 55), ("Ports", 120),
                 })
        {
            var col = new DataGridViewTextBoxColumn { Name = name, HeaderText = name, FillWeight = width };
            _grid.Columns.Add(col);
        }
        Controls.Add(_grid);

        UpdateActionButtons();
    }

    private void DetectLan()
    {
        try
        {
            _lan = Network.PickLan();
            _lanLabel.Text = $"LAN: {_lan.Address}/{_lan.Prefix}   gateway {_lan.Gateway ?? "none"}";
            Log($"Interface: {_lan.Description}");
        }
        catch (Exception ex)
        {
            _lan = null;
            _lanLabel.Text = "LAN: not found";
            Log(ex.Message);
            _scanBtn.Enabled = false;
        }
    }

    private void RefreshInventory()
    {
        _devices = new Inventory().All();
        RenderDevices();
    }

    private void RenderDevices()
    {
        var filter = _filter.SelectedItem?.ToString() ?? "all";
        var shown = _devices.Where(d => filter == "all" || d.State == filter).ToList();

        _grid.Rows.Clear();
        foreach (var d in shown)
        {
            var idx = _grid.Rows.Add(
                d.State.ToUpperInvariant(), d.Ip, d.Mac ?? "—",
                string.IsNullOrEmpty(d.Vendor) ? "—" : d.Vendor,
                d.LastSeen.Replace("T", " "),
                d.Risk > 0 ? d.Risk.ToString() : "—",
                d.OpenPorts.Count == 0 ? "—" : string.Join(", ", d.OpenPorts));
            _grid.Rows[idx].Tag = d;
            _grid.Rows[idx].Cells[0].Style.ForeColor = d.State switch
            {
                "active" => Color.FromArgb(74, 222, 128),
                "idle" => Color.FromArgb(210, 153, 34),
                _ => Color.Gray,
            };
        }

        var counts = _devices.GroupBy(d => d.State).ToDictionary(g => g.Key, g => g.Count());
        _summary.Text = $"{_devices.Count} devices — active {counts.GetValueOrDefault("active")}, " +
                        $"idle {counts.GetValueOrDefault("idle")}, gone {counts.GetValueOrDefault("gone")}";
        UpdateActionButtons();
    }

    private void UpdateActionButtons()
    {
        var elevated = Blocker.IsElevated();
        var hasSelection = _grid.SelectedRows.Count > 0;
        var enabled = elevated && hasSelection && !_busy;

        _blockBtn.Enabled = enabled;
        _closePortBtn.Enabled = enabled;
        _unblockBtn.Enabled = enabled;

        var tip = !elevated
            ? "Needs Administrator: firewall rules require elevation."
            : !hasSelection ? "Select a device first." : "";
        var tipObj = new ToolTip();
        _blockBtn.Tag = tip;
        if (!string.IsNullOrEmpty(tip))
        {
            tipObj.SetToolTip(_blockBtn, tip);
            tipObj.SetToolTip(_closePortBtn, tip);
            tipObj.SetToolTip(_unblockBtn, tip);
        }
    }

    private Inventory.Device? Selected()
    {
        if (_grid.SelectedRows.Count == 0) return null;
        return _grid.SelectedRows[0].Tag as Inventory.Device;
    }

    private async Task ScanAsync()
    {
        if (_busy || _lan is null) return;
        _busy = true;
        _scanBtn.Enabled = false;
        UpdateActionButtons();
        Log("starting scan…");

        try
        {
            var lan = _lan;
            var (devices, findings) = await Task.Run(() =>
            {
                var scanner = new Scanner(lan, new Inventory());
                return scanner.Run(sweep: true, portScan: true);
            });

            _devices = devices;
            RenderDevices();
            Log($"scan complete: {devices.Count} devices, {findings.Count} findings");
            foreach (var f in findings.Take(8))
                Log($"  [{f.Severity}/{f.Confidence}] {f.Title} — {f.DeviceKey}");
        }
        catch (Exception ex)
        {
            Log($"scan failed: {ex.GetType().Name}: {ex.Message}");
        }
        finally
        {
            _busy = false;
            _scanBtn.Enabled = true;
            UpdateActionButtons();
        }
    }

    private void BlockSelected()
    {
        var dev = Selected();
        if (dev is null) return;

        var answer = MessageBox.Show(
            $"Block ALL traffic between this machine and {dev.Ip}?\n\n" +
            "This does NOT remove the device from the network. It can still reach other LAN " +
            "devices — a printer, a NAS, another guest. A reboot of that device clears its side.\n\n" +
            "The rule survives a reboot of this machine and can be removed with Unblock.",
            "Confirm block",
            MessageBoxButtons.OKCancel, MessageBoxIcon.Warning);
        if (answer != DialogResult.OK) return;

        try
        {
            var rule = Blocker.Block(dev.Ip, Array.Empty<int>(), "both", "from GUI");
            var verified = Blocker.Verify(rule);
            Log($"blocked {dev.Ip} — rule {rule.RuleName} — verified in firewall: {verified}");
            MessageBox.Show(
                $"Blocked all traffic between this machine and {dev.Ip}.\n\n" +
                $"Windows confirms the rule exists: {verified}",
                "Blocked", MessageBoxButtons.OK,
                verified ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
        }
        catch (UnauthorizedAccessException ex)
        {
            Log($"refused: {ex.Message}");
            MessageBox.Show(ex.Message, "Needs administrator",
                MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
        catch (Exception ex)
        {
            Log($"block failed: {ex.GetType().Name}: {ex.Message}");
            MessageBox.Show($"{ex.GetType().Name}: {ex.Message}", "Block failed",
                MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private void CloseSelectedPort()
    {
        var dev = Selected();
        if (dev is null) return;

        const int port = 3389;
        var answer = MessageBox.Show(
            $"Make port {port} on {dev.Ip} unreachable from this machine?\n\n" +
            "This cannot close a program listening on another machine — what it does is drop " +
            "traffic to that port from here.",
            "Confirm close port",
            MessageBoxButtons.OKCancel, MessageBoxIcon.Warning);
        if (answer != DialogResult.OK) return;

        try
        {
            var rule = Blocker.ClosePort(dev.Ip, port, "from GUI");
            var verified = Blocker.Verify(rule);
            Log($"closed port {port} on {dev.Ip} — rule {rule.RuleName} — verified: {verified}");
        }
        catch (Exception ex)
        {
            Log($"close port failed: {ex.GetType().Name}: {ex.Message}");
            MessageBox.Show($"{ex.GetType().Name}: {ex.Message}", "Close port failed",
                MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private void UnblockSelected()
    {
        var dev = Selected();
        if (dev is null) return;

        try
        {
            var removed = Blocker.Unblock(dev.Ip);
            Log($"unblocked {dev.Ip}: {removed} rule set(s) removed");
        }
        catch (Exception ex)
        {
            Log($"unblock failed: {ex.GetType().Name}: {ex.Message}");
        }
    }

    private void Log(string message)
    {
        _log.AppendText(message + Environment.NewLine);
    }
}

/// <summary>Entry point for the GUI build (-p:LanGuardGui=true).</summary>
internal static class GuiProgram
{
    [STAThread]
    private static void Main()
    {
        ApplicationConfiguration.Initialize();
        // Surface uncaught exceptions instead of letting WinForms swallow them: a silent exit
        // gives no clue whether the scan failed or the app crashed.
        Application.ThreadException += (_, e) =>
        {
            try
            {
                var dir = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "LanGuard");
                Directory.CreateDirectory(dir);
                File.WriteAllText(Path.Combine(dir, "gui-crash.txt"), e.Exception.ToString());
            }
            catch { }
            MessageBox.Show(e.Exception.ToString(), "LanGuard error",
                MessageBoxButtons.OK, MessageBoxIcon.Error);
        };
        Application.Run(new MainForm());
    }
}
