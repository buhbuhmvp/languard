# frozen_string_literal: true

module LanGuard
  # Discovery plus threat checks. One instance per LAN; no default target.
  class Scanner
    attr_reader :lan, :inventory, :findings

    def initialize(lan, inventory = nil)
      @lan = lan
      @inventory = inventory || Inventory.new
      @findings = []
    end

    def discover(sweep: true)
      net = lan.network
      base = net[%r{^(.*)\.}, 1] + "."
      now = LanGuard.utc_now
      seen = {}

      LanGuard.read_arp_table.each do |entry|
        next unless entry.ip.start_with?(base)

        key = entry.mac
        dev = (seen[key] ||= LanGuard::Device.new(
          ip: entry.ip, mac: entry.mac, state: "idle", first_seen: now,
          last_seen: now, vendor: LanGuard.vendor_for(entry.mac),
          open_ports: [], risk: 0, notes: []
        ))
        dev.last_seen = now
      end

      if sweep
        hosts = (1..254).map { |h| "#{base}#{h}" }
        mu = Mutex.new
        queue = hosts.dup
        workers = Array.new(48) do
          Thread.new do
            loop do
              ip = mu.synchronize { queue.shift }
              break if ip.nil?
              next unless LanGuard.icmp_alive?(ip, 300)

              mu.synchronize do
                match = seen.values.find { |d| d.ip == ip }
                if match
                  match.state = "active"
                  match.last_seen = LanGuard.utc_now
                else
                  dev = LanGuard::Device.new(
                    ip: ip, mac: nil, state: "active", first_seen: now,
                    last_seen: now, vendor: "", open_ports: [], risk: 0,
                    notes: ["no MAC observed: identity is the IP, which DHCP may reassign"]
                  )
                  seen["ip:#{ip}"] = dev
                end
              end
            end
          end
        end
        workers.each(&:join)
      end

      if (me = seen.values.find { |d| d.ip == lan.address })
        me.state = "active"
        me.notes << "this machine" unless me.notes.include?("this machine")
      else
        # This machine is often absent from its own ARP table (a host does not ARP itself), so
        # it must be added explicitly or it gets marked 'gone' by its own scan.
        dev = LanGuard::Device.new(
          ip: lan.address, mac: lan.mac, state: "active", first_seen: now,
          last_seen: now, vendor: LanGuard.vendor_for(lan.mac), open_ports: [], risk: 0,
          notes: ["this machine"]
        )
        seen[dev.key] = dev
      end

      seen.each_value { |dev| inventory.observe(dev) }
      inventory.mark_absent(seen.keys.to_set)
      inventory.all
    end

    def check_device(dev, port_scan: true)
      out = []
      if port_scan && dev.state != "gone"
        dev.open_ports = LanGuard.open_ports(dev.ip)
        dev.open_ports.each do |port|
          entry = LanGuard::RISKY_PORTS[port]
          next unless entry

          name, sev, why = entry
          out << LanGuard::Finding.new(
            device_key: dev.key, title: "#{name} open on port #{port}",
            severity: sev, confidence: "confirmed",
            evidence: "TCP connect to #{dev.ip}:#{port} succeeded",
            detail: why, at: LanGuard.utc_now
          )
        end
      end

      if dev.vendor.to_s.empty? && dev.mac
        out << LanGuard::Finding.new(
          device_key: dev.key, title: "Unknown hardware vendor", severity: "low",
          confidence: "confirmed",
          evidence: "MAC #{dev.mac} is not in the local vendor table and is not randomised",
          detail: "Not necessarily bad - small vendors are absent from any bundled table.",
          at: LanGuard.utc_now
        )
      end

      if dev.mac && dev.state == "gone"
        out << LanGuard::Finding.new(
          device_key: dev.key, title: "Device offline", severity: "info",
          confidence: "confirmed", evidence: "last seen #{dev.last_seen}",
          detail: "No longer answering on this LAN.", at: LanGuard.utc_now
        )
      end

      dev.risk = out.map { |f| LanGuard::SEVERITY_ORDER[f.severity] }.max.to_i
      @findings.concat(out)
      out
    end

    def check_arp_spoofing
      gateway = lan.gateway
      return [] unless gateway

      macs = LanGuard.read_arp_table.select { |e| e.ip == gateway }.map(&:mac).uniq
      return [] unless macs.size > 1

      [LanGuard::Finding.new(
        device_key: "gateway:#{gateway}", title: "Gateway MAC changed mid-scan",
        severity: "high", confidence: "likely",
        evidence: "gateway #{gateway} answered with MACs #{macs.join(', ')}",
        detail: "Either the router was replaced, or something is impersonating it. " \
                "Impersonating the gateway is how LAN traffic gets intercepted.",
        at: LanGuard.utc_now
      )]
    end

    def run(sweep: true, port_scan: true)
      @findings = []
      devices = discover(sweep: sweep)
      devices.each { |dev| check_device(dev, port_scan: port_scan) }
      @findings.concat(check_arp_spoofing)
      @findings.sort_by! { |f| -LanGuard::SEVERITY_ORDER[f.severity] }
      [devices, @findings]
    end
  end
end

require "set"
