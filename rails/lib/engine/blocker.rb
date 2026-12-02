# frozen_string_literal: true

module LanGuard
  # Firewall enforcement.
  #
  # BLOCK is enforced and survives reboot: a Windows Firewall rule stopping traffic between this
  # machine and one device. CLOSE PORT is a BLOCK scoped to one port - it cannot close a socket
  # on another machine, it makes that port unreachable from here.
  class Blocker
    RULE_PREFIX = "LanGuard"

    def self.elevated?
      return true unless LanGuard.windows?

      !!system("net session >NUL 2>&1")
    end

    # Refuse anything that would cut this machine off from its own network.
    def self.validate!(target_ip, ports)
      unless target_ip.to_s.match?(/\A(\d{1,3}\.){3}\d{1,3}\z/)
        raise BlockError, "#{target_ip.inspect} is not an IP address"
      end
      raise BlockError, "Refusing to block loopback: it is this machine's own stack." \
        if target_ip.start_with?("127.")

      unless LanGuard.private_address?(target_ip)
        raise BlockError,
              "#{target_ip} is not a private address. LanGuard only blocks devices on the " \
              "LAN it is attached to."
      end

      ports.each do |p|
        raise BlockError, "port #{p} out of range" unless p.is_a?(Integer) && p.between?(1, 65_535)
      end
    end

    def self.rule_name(target_ip, ports, direction)
      shape = ports.empty? ? "all" : ports.sort.join("-")
      "#{RULE_PREFIX}-#{target_ip.tr('.', '_')}-#{shape}-#{direction}"
    end

    def self.netsh(*args)
      out, _err, = Open3.capture3("netsh", *args)
      out.to_s
    rescue StandardError
      ""
    end

    def self.block(target_ip, ports = [], direction = "both", _reason = "")
      ports = Array(ports).map(&:to_i).uniq.sort
      validate!(target_ip, ports)

      raise BlockError,
            "Firewall blocks need Administrator. Run LanGuard elevated, or use the ARP " \
            "redirect (pause) which needs Npcap but not the firewall." unless elevated?

      dirs = direction == "both" ? %w[in out] : [direction]
      dirs.each do |d|
        name = "#{rule_name(target_ip, ports, direction)}-#{d}"
        # Deleting a non-existent rule returns non-zero; that is fine and must not be an error.
        netsh("advfirewall", "firewall", "delete", "rule", "name=#{name}")
        args = ["advfirewall", "firewall", "add", "rule", "name=#{name}",
                "dir=#{d}", "action=block", "remoteip=#{target_ip}"]
        unless ports.empty?
          args << "protocol=TCP"
          args << "localport=#{ports.join(',')}"
        end
        out = netsh(*args)
        raise BlockError, "netsh refused the rule: #{out.strip[0, 300]}" unless out.include?("Ok")
      end

      { "target_ip" => target_ip, "ports" => ports, "direction" => direction,
        "rule_name" => rule_name(target_ip, ports, direction) }
    end

    def self.close_port(target_ip, port, reason = "")
      block(target_ip, [port], "both", reason)
    end

    def self.unblock(target_ip)
      removed = 0
      shapes = ["all"] + Array(LanGuard::RISKY_PORTS.keys)
      shapes.each do |shape|
        %w[in out].each do |d|
          name = "#{rule_name(target_ip, shape == 'all' ? [] : [shape], 'both')}-#{d}"
          out = netsh("advfirewall", "firewall", "delete", "rule", "name=#{name}")
          removed += 1 if out.include?("Ok")
        end
      end
      removed
    end

    # Ask Windows whether the rule exists, rather than trusting our own state.
    def self.verify(target_ip, ports = [])
      name = "#{rule_name(target_ip, ports, 'both')}-in"
      netsh("advfirewall", "firewall", "show", "rule", "name=#{name}").include?(target_ip)
    end
  end
end
