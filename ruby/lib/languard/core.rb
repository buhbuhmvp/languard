# frozen_string_literal: true

# LanGuard core for Ruby - interface selection, ARP reading, inventory.
#
# Behaviour is specified in ../PORT-SPEC.md and must match the Python reference exactly:
# same three device states, same virtual-adapter exclusion, same refusal rules.

require "json"
require "socket"
require "time"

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

  # Adapter name fragments meaning "not the physical LAN".
  VIRTUAL_MARKERS = %w[
    hyper-v vethernet virtualbox host-only wsl tailscale openvpn vpn loopback
    docker vmware virtual teredo isatap bluetooth wi-fi\ direct local\ area\ connection*
  ].freeze

  # MAC prefixes owned by hypervisors. The Windows adapter NAME is unreliable - VirtualBox's
  # host-only NIC enumerates as plain "Ethernet adapter Ethernet 2" - but the MAC is not.
  VIRTUAL_OUI = {
    "08:00:27" => "VirtualBox host-only",
    "0a:00:27" => "VirtualBox host-only",
    "00:15:5d" => "Hyper-V",
    "00:50:56" => "VMware",
    "00:0c:29" => "VMware",
    "02:42"    => "Docker",
    "00:16:3e" => "Xen"
  }.freeze

  VENDOR_OUI = {
    "00:1a:2b" => "Intel", "3c:52:82" => "Intel", "00:13:ef" => "Realtek",
    "b8:27:eb" => "Raspberry Pi", "dc:a6:32" => "Raspberry Pi", "e4:5f:01" => "Raspberry Pi",
    "00:1b:63" => "Apple", "3c:22:fb" => "Apple", "f0:18:98" => "Apple",
    "44:07:0b" => "Google", "f4:f5:d8" => "Google",
    "00:1e:c0" => "Samsung", "8c:77:12" => "Samsung",
    "00:26:bb" => "Amazon", "74:c2:46" => "Amazon",
    "00:0c:29" => "VMware", "00:50:56" => "VMware", "08:00:27" => "VirtualBox",
    "0a:00:27" => "VirtualBox", "00:15:5d" => "Hyper-V", "02:42" => "Docker",
    "00:11:32" => "Synology", "dc:4f:22" => "Espressif (ESP32)", "84:0d:8e" => "Espressif (ESP32)",
    "00:17:88" => "Philips Hue", "ec:b5:fa" => "Philips Hue"
  }.freeze

  class NoLANSuitable < StandardError; end

  module_function

  def windows?
    RUBY_PLATFORM.match?(/mswin|mingw|cygwin/)
  end

  def utcnow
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
    return nil if hex[0, 2].to_i(16).odd? # multicast bit

    mac
  end

  def is_locally_administered(mac)
    return false if mac.nil?

    (mac.split(":")[0].to_i(16) & 0x02) != 0
  end

  def vendor_for(mac)
    return "" if mac.nil?

    hit = VENDOR_OUI[mac.split(":")[0, 3].join(":")]
    return hit if hit
    return "randomised MAC" if is_locally_administered(mac)

    ""
  end

  def run_cmd(args, timeout: 12)
    out = IO.popen(args, err: %i[child out], &:read)
    out.to_s
  rescue StandardError
    ""
  end

  Interface = Struct.new(:name, :address, :prefix, :gateway, :is_virtual, :mac, :description,
                         keyword_init: true) do
    def network
      "#{address}/#{prefix}"
    end

    def to_h
      { name: name, address: address, prefix: prefix, gateway: gateway,
        is_virtual: is_virtual, mac: mac, description: description, network: network }
    end
  end

  # Read the default gateway for ONE interface only. Returning any gateway for any adapter
  # makes virtual adapters look primary and hides the real LAN behind a tie-break.
  def gateway_for(iface_name)
    return nil unless windows?

    out = run_cmd(["ipconfig"])
    current = ""
    out.each_line do |line|
      stripped = line.strip
      if stripped.match?(/\A(ethernet adapter|wireless lan adapter|unknown adapter|tunnel adapter)/i)
        current = stripped
        next
      end
      next unless line.match?(/gateway/i)
      next if current.empty?
      next unless current.downcase.include?(iface_name.strip.downcase)

      m = line.match(/(\d{1,3}(?:\.\d{1,3}){3})/)
      return m[1] if m && !m[1].start_with?("0.")
    end
    nil
  end

  # GUID -> friendly adapter name, from the registry. `getmac` reports device paths, not names,
  # so this is the join that makes adapter->MAC possible without elevation.
  def adapter_names_by_guid
    return {} unless windows?

    key = 'HKLM\SYSTEM\CurrentControlSet\Control\Network\{4d36e972-e325-11ce-bfc1-08002be10318}'
    out = run_cmd(["reg", "query", key, "/s"], timeout: 25)
    map = {}
    current = nil
    out.each_line do |line|
      if (m = line.match(/\{([0-9A-Fa-f-]{36})\}\\Connection/))
        current = m[1].downcase
        next
      end
      next unless (m = line.match(/^\s+Name\s+REG_SZ\s+(.+)$/))

      map[current] = m[1].strip if current
      current = nil
    end
    map
  end

  def iface_macs
    names = adapter_names_by_guid
    out = run_cmd(["getmac", "/fo", "csv", "/nh"])
    result = {}
    out.each_line do |line|
      parts = line.split('","').map { |p| p.delete('" ') }
      next if parts.length < 2

      mac = norm_mac(parts[0])
      next unless mac

      guid = parts[1][/\{([0-9A-Fa-f-]{36})\}/, 1]
      next unless guid

      name = names[guid.downcase]
      result[name.downcase] = mac if name
    end
    result
  end

  def list_interfaces
    return [] unless windows?

    found = []
    header = ""
    addr = nil
    prefix = nil
    run_cmd(["ipconfig"]).each_line do |line|
      if line.match?(/adapter/i) && line.strip.end_with?(":")
        header = line.strip.chomp(":")
        addr = nil
        prefix = nil
        next
      end
      if line.include?("IPv4")
        m = line.match(/(\d{1,3}(?:\.\d{1,3}){3})/)
        next unless m

        addr = m[1]
        mask = line[/(\d{1,3}(?:\.\d{1,3}){3})\s*$/]
        if mask && mask != addr
          prefix = IPAddr.new("0.0.0.0/#{mask}").prefix rescue 24
        end
        prefix ||= 24
        if addr && prefix && !header.empty?
          virt = VIRTUAL_MARKERS.any? { |m2| header.downcase.include?(m2) }
          found << Interface.new(name: header, address: addr, prefix: prefix,
                                 gateway: nil, is_virtual: virt, mac: nil,
                                 description: header)
          addr = nil
          prefix = nil
        end
      end
    end

    macs = iface_macs
    found.each do |i|
      short = i.name.split(/adapter/i).last.to_s.strip.downcase
      macs.each do |name_key, mac|
        if !short.empty? && (short == name_key || short.include?(name_key) || name_key.include?(short))
          i.mac = mac
          break
        end
      end
      next unless i.mac

      oui = i.mac.split(":")[0, 3].join(":")
      if VIRTUAL_OUI[oui]
        i.is_virtual = true
        i.description = "#{i.description} [#{VIRTUAL_OUI[oui]}]"
      end
    end

    found.each { |i| i.gateway = gateway_for(i.name) }
    found.uniq(&:address)
  end

  # Choose the physical LAN. Refuse rather than guess.
  def pick_lan(include_virtual: false)
    ifaces = list_interfaces
    candidates = ifaces.reject do |i|
      i.address == "127.0.0.1" || i.address.start_with?("127.") ||
        (!include_virtual && i.is_virtual)
    end

    if candidates.empty?
      listed = ifaces.map { |i| "#{i.name} (#{i.address})" }.join(", ")
      listed = "none" if listed.empty?
      raise NoLANSuitable,
            "No physical LAN interface found. Only virtual adapters are present (#{listed}). " \
            "Connect to the network you want to inspect, or use --include-virtual."
    end

    chosen = candidates.max_by do |i|
      [i.gateway ? 1 : 0,
       private_net?(i.address) ? 1 : 0,
       i.name.downcase.include?("wi-fi") ? 1 : 0]
    end

    unless private_net?(chosen.address)
      raise NoLANSuitable,
            "The only usable interface (#{chosen.name}, #{chosen.address}/#{chosen.prefix}) " \
            "is not on a private network. LanGuard only inspects private LAN ranges."
    end
    chosen
  end

  def private_net?(addr)
    ip = IPAddr.new(addr)
    ip.private?
  rescue StandardError
    false
  end

  ArpEntry = Struct.new(:ip, :mac, :source, keyword_init: true)

  def read_arp_table
    return [] unless windows?

    entries = []
    run_cmd(["arp", "-a"]).each_line do |line|
      m = line.match(/^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F-]{17})\s+(\S+)/)
      next unless m

      mac = norm_mac(m[2])
      next unless mac

      entries << ArpEntry.new(ip: m[1], mac: mac, source: m[3].downcase == "static" ? "arp-static" : "arp")
    end
    entries
  end

  Device = Struct.new(:ip, :mac, :state, :first_seen, :last_seen, :vendor, :open_ports, :risk,
                      :notes, keyword_init: true) do
    def key
      mac || "ip:#{ip}"
    end

    def to_h
      { ip: ip, mac: mac, state: state, first_seen: first_seen, last_seen: last_seen,
        vendor: vendor, open_ports: open_ports, risk: risk, notes: notes }
    end
  end
end
