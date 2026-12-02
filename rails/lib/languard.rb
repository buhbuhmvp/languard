# frozen_string_literal: true

# LanGuard engine for the Rails app.
#
# Same behaviour contract as the Python reference: three device states, virtual-adapter
# exclusion by name AND MAC OUI, and the inventory persisted as an append-only JSONL log that
# every other port can read.
#
# Kept dependency-free (stdlib only) so the Rails app has no native ext to build beyond its own
# gems, and so the same file can be unit-tested without booting Rails.

require "json"
require "socket"
require "time"
require "fileutils"
require "ipaddr"
require "open3"

module LanGuard
  APP = "LanGuard"
  VERSION = "1.0.0"

  PROBE_PORTS = [80, 443, 22, 445, 3389, 8080].freeze

  RISKY_PORTS = {
    23    => ["Telnet", "medium", "cleartext remote login; credentials cross the LAN readable"],
    21    => ["FTP", "medium", "cleartext file transfer; credentials cross the LAN readable"],
    445   => ["SMB", "medium", "file sharing; the usual ransomware entry point on a home LAN"],
    3389  => ["RDP", "high", "remote desktop exposed to the LAN; a brute-force target"],
    1900  => ["UPnP", "medium", "devices can punch holes through the router without asking"],
    5555  => ["ADB", "high", "Android debug bridge; often unauthenticated remote shell"],
    6379  => ["Redis", "high", "often unauthenticated; arbitrary file write"],
    27017 => ["MongoDB", "high", "historically unauthenticated by default"],
    5900  => ["VNC", "high", "remote screen access, frequently with no password on home kit"]
  }.freeze

  VIRTUAL_MARKERS = %w[
    hyper-v vethernet virtualbox host-only wsl tailscale openvpn vpn loopback
    docker vmware virtual teredo isatap bluetooth "wi-fi direct" "local area connection*"
  ].freeze

  # MAC prefixes owned by hypervisors. The adapter NAME is unreliable - VirtualBox's host-only
  # NIC enumerates as plain "Ethernet adapter Ethernet 2" - but the MAC is not.
  VIRTUAL_OUI = {
    "08:00:27" => "VirtualBox host-only", "0a:00:27" => "VirtualBox host-only",
    "00:15:5d" => "Hyper-V", "00:50:56" => "VMware", "00:0c:29" => "VMware",
    "02:42" => "Docker", "00:16:3e" => "Xen"
  }.freeze

  VENDOR_OUI = {
    "00:1a:2b" => "Intel", "3c:52:82" => "Intel", "00:13:ef" => "Realtek",
    "b8:27:eb" => "Raspberry Pi", "dc:a6:32" => "Raspberry Pi",
    "00:1b:63" => "Apple", "3c:22:fb" => "Apple",
    "44:07:0b" => "Google", "00:1e:c0" => "Samsung", "00:26:bb" => "Amazon",
    "00:11:32" => "Synology", "dc:4f:22" => "Espressif (ESP32)",
    "00:17:88" => "Philips Hue"
  }.freeze

  SEVERITY_ORDER = { "info" => 0, "low" => 1, "medium" => 2, "high" => 3, "critical" => 4 }.freeze

  class NoLANFound < StandardError; end
  class BlockError < StandardError; end

  module_function

  def windows?
    RUBY_PLATFORM.match?(/mswin|mingw|cygwin/)
  end

  def utc_now
    Time.now.utc.strftime("%Y-%m-%dT%H:%M:%S+00:00")
  end

  def app_dir
    base = if windows?
             ENV["APPDATA"] || File.join(Dir.home, "AppData", "Roaming")
           else
             ENV["XDG_DATA_HOME"] || File.join(Dir.home, ".local", "share")
           end
    dir = File.join(base, "LanGuard")
    FileUtils.mkdir_p(dir)
    dir
  end

  # Normalise a MAC to aa:bb:cc:dd:ee:ff, or nil for anything that is not a unicast MAC.
  def norm_mac(raw)
    return nil if raw.nil? || raw.empty?

    hex = raw.gsub(/[^0-9a-fA-F]/, "").downcase
    return nil unless hex.length == 12

    mac = hex.scan(/../).join(":")
    return nil if ["00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"].include?(mac)
    return nil if hex[0, 2].to_i(16).odd?

    mac
  end

  def locally_administered?(mac)
    return false if mac.nil?

    (mac.split(":")[0].to_i(16) & 0x02) != 0
  end

  def oui_of(mac)
    # Three octets. Two silently misses every table entry.
    mac.split(":")[0, 3].join(":")
  end

  def vendor_for(mac)
    return "" if mac.nil?

    hit = VENDOR_OUI[oui_of(mac)]
    return hit if hit
    return "randomised MAC" if locally_administered?(mac)

    ""
  end

  def private_address?(addr)
    ip = IPAddr.new(addr)
    ip.private? && !ip.loopback?
  rescue StandardError
    false
  end

  def capture(*cmd)
    out, _err, _status = Open3.capture3(*cmd)
    out.to_s
  rescue StandardError
    ""
  end

  Interface = Struct.new(:name, :address, :prefix, :gateway, :is_virtual, :mac, :description,
                         keyword_init: true) do
    def network = "#{address}/#{prefix}"
  end

  # Read the default gateway for ONE interface. Returning any gateway for any adapter makes
  # virtual adapters look primary and hides the real LAN behind a tie-break.
  def gateway_for(iface_name, ipconfig)
    current = ""
    ipconfig.each_line do |line|
      low = line.downcase
      if low.start_with?("ethernet adapter", "wireless lan adapter", "unknown adapter",
                         "tunnel adapter")
        current = line.strip
        next
      end
      next if current.empty? || !low.include?("gateway")
      next unless current.downcase.include?(iface_name.strip.downcase)

      m = line.match(/(\d{1,3}(?:\.\d{1,3}){3})/)
      return m[1] if m && !m[1].start_with?("0.")
    end
    nil
  end

  # Adapter name -> MAC. `getmac` reports device paths, so the registry supplies GUID -> Name.
  def adapter_macs
    return {} unless windows?

    key = 'HKLM\SYSTEM\CurrentControlSet\Control\Network\{4d36e972-e325-11ce-bfc1-08002be10318}'
    reg = capture("reg", "query", key, "/s")
    names = {}
    current = nil
    reg.each_line do |line|
      if (m = line.match(/\{([0-9A-Fa-f-]{36})\}\\Connection/))
        current = m[1].downcase
        next
      end
      if (m = line.match(/^\s+Name\s+REG_SZ\s+(.+)$/))
        names[current] = m[1].strip if current
        current = nil
      end
    end

    result = {}
    capture("getmac", "/fo", "csv", "/nh").each_line do |line|
      parts = line.split('","')
      next if parts.length < 2

      mac = norm_mac(parts[0].delete('" '))
      next unless mac

      guid = parts[1][/\{([0-9A-Fa-f-]{36})\}/, 1]
      next unless guid

      name = names[guid.downcase]
      result[name] = mac if name
    end
    result
  end

  def list_interfaces
    return [] unless windows?

    output = capture("ipconfig")
    found = []
    header = ""
    addr = nil
    prefix = 24

    output.each_line do |line|
      stripped = line.strip
      low = stripped.downcase
      if stripped.end_with?(":") &&
         low.start_with?("ethernet adapter", "wireless lan adapter", "unknown adapter",
                          "tunnel adapter")
        header = stripped.chomp(":")
        addr = nil
        prefix = 24
        next
      end
      next unless stripped.include?("IPv4")

      m = stripped.match(/:\s*(\d{1,3}(?:\.\d{1,3}){3})/)
      next unless m

      addr = m[1]
      mask = stripped[/(\d{1,3}(?:\.\d{1,3}){3})\s*\)?\s*$/]
      if mask && mask != addr
        begin
          prefix = IPAddr.new("0.0.0.0/#{mask}").prefix
        rescue StandardError
          prefix = 24
        end
      end
      next if header.empty?

      found << Interface.new(
        name: header, address: addr, prefix: prefix, gateway: nil,
        is_virtual: VIRTUAL_MARKERS.any? { |v| header.downcase.include?(v) },
        mac: nil, description: header
      )
      addr = nil
    end

    macs = adapter_macs
    found.each do |iface|
      short = iface.name.split(/adapter/i).last.to_s.strip.downcase
      macs.each do |name_key, mac|
        key = name_key.downcase
        if !short.empty? && (short == key || key.include?(short) || short.include?(key))
          iface.mac = mac
          break
        end
      end
      next unless iface.mac

      kind = VIRTUAL_OUI[oui_of(iface.mac)]
      next unless kind

      iface.is_virtual = true
      iface.description = "#{iface.description} [#{kind}]"
    end

    found.each { |i| i.gateway = gateway_for(i.name, output) }
    found.uniq(&:address)
  end

  def pick_lan(include_virtual: false)
    all = list_interfaces
    candidates = all.reject do |i|
      i.address.start_with?("127.") || (!include_virtual && i.is_virtual)
    end

    if candidates.empty?
      listed = all.empty? ? "none" : all.map { |i| "#{i.name} (#{i.address})" }.join(", ")
      raise NoLANFound,
            "No physical LAN interface found. Only virtual adapters are present (#{listed}). " \
            "Connect to the network you want to inspect, or pass include_virtual."
    end

    chosen = candidates.max_by do |i|
      [i.gateway ? 1 : 0, private_address?(i.address) ? 1 : 0,
       i.name.downcase.include?("wi-fi") ? 1 : 0]
    end

    unless private_address?(chosen.address)
      raise NoLANFound,
            "The only usable interface (#{chosen.name}, #{chosen.network}) is not on a " \
            "private network. LanGuard only inspects private LAN ranges."
    end
    chosen
  end

  ArpEntry = Struct.new(:ip, :mac, :source, keyword_init: true)

  def read_arp_table
    return [] unless windows?

    capture("arp", "-a").each_line.filter_map do |line|
      m = line.match(/^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F-]{17})\s+(\S+)/)
      next unless m

      mac = norm_mac(m[2])
      next unless mac

      ArpEntry.new(ip: m[1], mac: mac,
                   source: m[3].downcase == "static" ? "arp-static" : "arp")
    end
  end

  def icmp_alive?(ip, timeout_ms = 400)
    out = capture("ping", "-n", "1", "-w", timeout_ms.to_s, ip).upcase
    out.include?("TTL=") || out.include?("BYTES=")
  end

  def tcp_alive?(ip, timeout_s = 0.4)
    PROBE_PORTS.any? do |port|
      begin
        Socket.tcp(ip, port, connect_timeout: timeout_s) { true }
      rescue StandardError
        false
      end
    end
  end

  def open_ports(ip, timeout_s = 0.35)
    ports = (RISKY_PORTS.keys + PROBE_PORTS).uniq.sort
    hits = []
    mutex = Mutex.new
    threads = ports.map do |port|
      Thread.new do
        begin
          Socket.tcp(ip, port, connect_timeout: timeout_s) do
            mutex.synchronize { hits << port }
          end
        rescue StandardError
          nil
        end
      end
    end
    threads.each(&:join)
    hits.sort
  end

  Device = Struct.new(:ip, :mac, :state, :first_seen, :last_seen, :vendor, :open_ports,
                      :risk, :notes, keyword_init: true) do
    def key = mac || "ip:#{ip}"

    def to_h
      { "ip" => ip, "mac" => mac, "state" => state, "first_seen" => first_seen,
        "last_seen" => last_seen, "vendor" => vendor, "open_ports" => open_ports,
        "risk" => risk, "notes" => notes }
    end
  end

  Finding = Struct.new(:device_key, :title, :severity, :confidence, :evidence, :detail, :at,
                       keyword_init: true) do
    def to_h = to_h_from_members

    def to_h_from_members
      { "device_key" => device_key, "title" => title, "severity" => severity,
        "confidence" => confidence, "evidence" => evidence, "detail" => detail, "at" => at }
    end
  end
end

require_relative "engine/inventory"
require_relative "engine/scanner"
require_relative "engine/blocker"
